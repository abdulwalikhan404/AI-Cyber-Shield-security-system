/**
 * ============================================================================
 * PROJECT: AI CYBER SHIELD - AI-Powered Intrusion Detection & Prevention System
 * INSTITUTION: Abasyn University, Islamabad (Department of Computer Science)
 * COURSE: Data Structures & Algorithms (DSA) & Object-Oriented Programming
 * DATASET: Canadian Institute for Cybersecurity (CIC-IDS2017 Real Traffic)
 * ============================================================================
 */

#define _CRT_SECURE_NO_WARNINGS

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <iomanip>
#include <ctime>
#include <cstdlib>
#include <thread>
#include <chrono>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

using namespace std;

// ============================================================================
// UTILITY FUNCTIONS (Cross-platform terminal styling & delays for Demo)
// ============================================================================
namespace UI {
    const string RESET = "\033[0m";
    const string RED = "\033[1;31m";
    const string GREEN = "\033[1;32m";
    const string YELLOW = "\033[1;33m";
    const string CYAN = "\033[1;36m";
    const string MAGENTA = "\033[1;35m";
    const string BOLD = "\033[1m";

    void enableConsoleColors() {
#ifdef _WIN32
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (hOut != INVALID_HANDLE_VALUE) {
            DWORD dwMode = 0;
            if (GetConsoleMode(hOut, &dwMode)) {
                dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                SetConsoleMode(hOut, dwMode);
            }
        }
#endif
    }

    void sleepMs(int ms) {
        this_thread::sleep_for(chrono::milliseconds(ms));
    }

    string getCurrentTime() {
        time_t now = time(0);
        tm ltm{};
#ifdef _WIN32
        localtime_s(&ltm, &now);
#else
        localtime_r(&now, &ltm);
#endif
        stringstream ss;
        ss << put_time(&ltm, "%Y-%m-%d %H:%M:%S");
        return ss.str();
    }

    void printBanner() {
        cout << CYAN << "====================================================================\n";
        cout << "   ___    ____   ______      __              _____ __    _      __    __\n";
        cout << "  /   |  /  _/  / ____/_  __/ /_  ___  _____/ ___// /_  (_)__  / /___/ /\n";
        cout << " / /| |  / /   / /   / / / / __ \\/ _ \\/ ___/\\__ \\/ __ \\/ / _ \\/ / __  / \n";
        cout << "/ ___ |_/ /   / /___/ /_/ / /_/ /  __/ /   ___/ / / / / /  __/ / /_/ /  \n";
        cout << "/_/  |_/___/   \\____/\\__, /_.___/\\___/_/   /____/_/ /_/_/\\___/_/\\__,_/   \n";
        cout << "                    /____/   ENTERPRISE IDPS ENGINE v2.6 (AI-CORE)      \n";
        cout << "====================================================================\n" << RESET;
    }
}

// ============================================================================
// 1. PACKET CLASS (Represents Network Traffic Unit)
// ============================================================================
class Packet {
private:
    int packetID;
    string sourceIP;
    string destIP;
    string type;          // "LOGIN_ATTEMPT", "FILE_ACCESS", "DATA_TRANSFER"
    int sizeKB;
    string timestamp;
    int failedAttempts;
    int packetsPerSec;
    bool selfReplicating; // Malware signature flag

public:
    Packet() : packetID(0), sizeKB(0), failedAttempts(0), packetsPerSec(1), selfReplicating(false) {}

    Packet(int id, string src, string dst, string t, int sz, int fail, int pps, bool rep = false)
        : packetID(id), sourceIP(src), destIP(dst), type(t), sizeKB(sz),
        failedAttempts(fail), packetsPerSec(pps), selfReplicating(rep) {
        timestamp = UI::getCurrentTime();
    }

    int getID() const { return packetID; }
    string getSourceIP() const { return sourceIP; }
    string getDestIP() const { return destIP; }
    string getType() const { return type; }
    int getSize() const { return sizeKB; }
    string getTimestamp() const { return timestamp; }
    int getFailedAttempts() const { return failedAttempts; }
    int getPacketsPerSec() const { return packetsPerSec; }
    bool isSelfReplicating() const { return selfReplicating; }

    void displaySummary() const {
        cout << "[PKT #" << setw(4) << setfill('0') << packetID << setfill(' ') << "] "
            << left << setw(15) << sourceIP << " -> " << setw(15) << destIP
            << " | Type: " << setw(14) << type
            << " | Rate: " << setw(6) << packetsPerSec << " pps"
            << " | Fails: " << failedAttempts << "\n";
    }
};

// ============================================================================
// 2. CUSTOM QUEUE (Linked List Implementation - FIFO Packet Buffer)
// ============================================================================
class PacketQueue {
private:
    struct QueueNode {
        Packet data;
        QueueNode* next;
        QueueNode(const Packet& p) : data(p), next(nullptr) {}
    };
    QueueNode* front;
    QueueNode* rear;
    int count;

public:
    PacketQueue() : front(nullptr), rear(nullptr), count(0) {}

    ~PacketQueue() {
        while (!isEmpty()) dequeue();
    }

    bool isEmpty() const { return front == nullptr; }
    int size() const { return count; }

    void enqueue(const Packet& p) {
        QueueNode* newNode = new QueueNode(p);
        if (rear == nullptr) {
            front = rear = newNode;
        }
        else {
            rear->next = newNode;
            rear = newNode;
        }
        count++;
    }

    Packet dequeue() {
        if (isEmpty()) return Packet();
        QueueNode* temp = front;
        Packet p = front->data;
        front = front->next;
        if (front == nullptr) rear = nullptr;
        delete temp;
        count--;
        return p;
    }
};

// ============================================================================
// 3. BINARY SEARCH TREE (BST for Blacklisted IPs - O(log n) Fast Blocking)
// ============================================================================
class BlacklistBST {
private:
    struct BSTNode {
        string ip;
        string reason;
        string blockedAt;
        BSTNode* left;
        BSTNode* right;
        BSTNode(string i, string r) : ip(i), reason(r), left(nullptr), right(nullptr) {
            blockedAt = UI::getCurrentTime();
        }
    };
    BSTNode* root;

    BSTNode* insertRec(BSTNode* node, string ip, string reason) {
        if (node == nullptr) return new BSTNode(ip, reason);
        if (ip < node->ip) node->left = insertRec(node->left, ip, reason);
        else if (ip > node->ip) node->right = insertRec(node->right, ip, reason);
        return node;
    }

    bool searchRec(BSTNode* node, string ip) const {
        if (node == nullptr) return false;
        if (node->ip == ip) return true;
        if (ip < node->ip) return searchRec(node->left, ip);
        return searchRec(node->right, ip);
    }

    void inOrderRec(BSTNode* node) const {
        if (node == nullptr) return;
        inOrderRec(node->left);
        cout << UI::RED << "  [BLOCKED] " << UI::RESET
            << left << setw(18) << node->ip
            << " | Reason: " << setw(22) << node->reason
            << " | Time: " << node->blockedAt << "\n";
        inOrderRec(node->right);
    }

    void destroyRec(BSTNode* node) {
        if (!node) return;
        destroyRec(node->left);
        destroyRec(node->right);
        delete node;
    }

public:
    BlacklistBST() : root(nullptr) {}
    ~BlacklistBST() { destroyRec(root); }

    void insert(string ip, string reason) {
        root = insertRec(root, ip, reason);
    }

    bool isBlacklisted(string ip) const {
        return searchRec(root, ip);
    }

    void displayBlacklist() const {
        cout << "\n" << UI::CYAN << "--- FIREWALL BLACKLIST DATABASE (BST In-Order Traversal) ---" << UI::RESET << "\n";
        if (!root) {
            cout << "  No IPs currently blacklisted.\n";
            return;
        }
        inOrderRec(root);
    }
};

// ============================================================================
// 4. SINGLE LINKED LIST (Immutable Forensic Attack Log)
// ============================================================================
class AttackLog {
private:
    struct LogNode {
        int incidentID;
        string attackerIP;
        string targetIP;
        string attackType;
        double confidence;
        string actionTaken;
        string timestamp;
        LogNode* next;

        LogNode(int id, string src, string dst, string type, double conf, string act)
            : incidentID(id), attackerIP(src), targetIP(dst), attackType(type),
            confidence(conf), actionTaken(act), next(nullptr) {
            timestamp = UI::getCurrentTime();
        }
    };
    LogNode* head;
    int totalIncidents;

public:
    AttackLog() : head(nullptr), totalIncidents(0) {}

    ~AttackLog() {
        while (head) {
            LogNode* temp = head;
            head = head->next;
            delete temp;
        }
    }

    void addRecord(string src, string dst, string type, double conf, string action) {
        totalIncidents++;
        LogNode* newNode = new LogNode(totalIncidents, src, dst, type, conf, action);
        newNode->next = head;
        head = newNode;
    }

    void displayLogs() const {
        cout << "\n" << UI::CYAN << "--- FORENSIC ATTACK LOGS (Single Linked List) ---" << UI::RESET << "\n";
        if (!head) {
            cout << "  Zero security incidents recorded.\n";
            return;
        }
        LogNode* curr = head;
        while (curr != nullptr) {
            cout << UI::YELLOW << "  [INCIDENT #" << curr->incidentID << "] " << UI::RESET
                << curr->timestamp << " | " << UI::RED << curr->attackType << UI::RESET
                << " (" << fixed << setprecision(1) << curr->confidence << "%)\n"
                << "      Source: " << curr->attackerIP << " -> Target: " << curr->targetIP
                << " | Action: " << UI::GREEN << curr->actionTaken << UI::RESET << "\n";
            curr = curr->next;
        }
    }
};

// ============================================================================
// 5. DOUBLY LINKED LIST (AI Historical Memory - Bidirectional Learning)
// ============================================================================
struct MemoryRecord {
    string sourceIP;
    string behaviorType;
    int failedLogins;
    int packetRate;
    string timestamp;
};

class AIMemoryDLL {
private:
    struct DLLNode {
        MemoryRecord data;
        DLLNode* prev;
        DLLNode* next;
        DLLNode(const MemoryRecord& rec) : data(rec), prev(nullptr), next(nullptr) {}
    };
    DLLNode* head;
    DLLNode* tail;
    int count;
    const int MAX_CAPACITY = 100;

public:
    AIMemoryDLL() : head(nullptr), tail(nullptr), count(0) {}

    ~AIMemoryDLL() {
        while (head) {
            DLLNode* temp = head;
            head = head->next;
            delete temp;
        }
    }

    void recordEvent(string ip, string type, int fails, int rate) {
        MemoryRecord rec = { ip, type, fails, rate, UI::getCurrentTime() };
        DLLNode* newNode = new DLLNode(rec);

        if (!head) {
            head = tail = newNode;
        }
        else {
            tail->next = newNode;
            newNode->prev = tail;
            tail = newNode;
        }
        count++;

        if (count > MAX_CAPACITY) {
            DLLNode* oldHead = head;
            head = head->next;
            if (head) head->prev = nullptr;
            delete oldHead;
            count--;
        }
    }

    int countSimilarPatternsBackward(string behaviorType) const {
        int matches = 0;
        DLLNode* curr = tail;
        while (curr != nullptr) {
            if (curr->data.behaviorType == behaviorType) {
                matches++;
            }
            curr = curr->prev;
        }
        return matches;
    }

    double calculateBaselinePacketRate() const {
        if (count == 0) return 10.0;
        long sum = 0;
        int normalCount = 0;
        DLLNode* curr = head;
        while (curr != nullptr) {
            if (curr->data.behaviorType == "NORMAL") {
                sum += curr->data.packetRate;
                normalCount++;
            }
            curr = curr->next;
        }
        return (normalCount > 0) ? (double)sum / normalCount : 10.0;
    }

    void displayMemoryStats() const {
        cout << "\n" << UI::CYAN << "--- AI BEHAVIORAL MEMORY (Doubly Linked List: "
            << count << "/" << MAX_CAPACITY << " Events) ---" << UI::RESET << "\n";
        cout << "  Learned Normal Baseline Rate : " << fixed << setprecision(2)
            << calculateBaselinePacketRate() << " packets/sec\n";
        cout << "  Historical Brute Force Hits  : " << countSimilarPatternsBackward("BRUTE_FORCE") << "\n";
        cout << "  Historical DDoS Hits         : " << countSimilarPatternsBackward("DDOS") << "\n";
        cout << "  Historical Malware Hits      : " << countSimilarPatternsBackward("MALWARE") << "\n\n";

        cout << "  Recent Memory Trail (Backward Traversal - Latest 5 Events):\n";
        DLLNode* curr = tail;
        int shown = 0;
        while (curr != nullptr && shown < 5) {
            cout << "   <- [" << curr->data.timestamp << "] IP: " << setw(15) << curr->data.sourceIP
                << " | Class: " << setw(12) << curr->data.behaviorType
                << " | Rate: " << curr->data.packetRate << " pps\n";
            curr = curr->prev;
            shown++;
        }
    }
};

// ============================================================================
// 6. COMPUTER & RECURSIVE FILE SYSTEM (Dynamic Pointers + Recursion)
// ============================================================================
struct FileNode {
    string name;
    bool isFolder;
    bool isInfected;
    vector<FileNode*> children;

    FileNode(string n, bool folder, bool infected = false)
        : name(n), isFolder(folder), isInfected(infected) {
    }

    ~FileNode() {
        for (FileNode* child : children) delete child;
    }
};

class Computer {
private:
    int id;
    string hostname;
    string ipAddress;
    string role;
    bool isIsolated;
    FileNode* rootDirectory;

    bool scanDirectoryRecursive(FileNode* current, string path, string& infectedFilePath) {
        if (!current) return false;
        string fullPath = path + "/" + current->name;

        if (!current->isFolder && current->isInfected) {
            infectedFilePath = fullPath;
            return true;
        }

        for (FileNode* child : current->children) {
            if (scanDirectoryRecursive(child, fullPath, infectedFilePath)) {
                return true;
            }
        }
        return false;
    }

public:
    Computer(int i, string host, string ip, string r)
        : id(i), hostname(host), ipAddress(ip), role(r), isIsolated(false) {
        rootDirectory = new FileNode("C:", true);
        FileNode* sysFolder = new FileNode("System32", true);
        sysFolder->children.push_back(new FileNode("kernel.dll", false, false));
        sysFolder->children.push_back(new FileNode("net_driver.sys", false, false));

        FileNode* docsFolder = new FileNode("CorpData", true);
        docsFolder->children.push_back(new FileNode("Q4_Financials.xlsx", false, false));

        rootDirectory->children.push_back(sysFolder);
        rootDirectory->children.push_back(docsFolder);
    }

    ~Computer() { delete rootDirectory; }

    int getID() const { return id; }
    string getHostname() const { return hostname; }
    string getIP() const { return ipAddress; }
    string getRole() const { return role; }
    bool getIsolatedStatus() const { return isIsolated; }

    void isolateNode() { isIsolated = true; }
    void restoreNode() { isIsolated = false; }

    void injectMalwarePayload(string filename) {
        rootDirectory->children[0]->children.push_back(new FileNode(filename, false, true));
    }

    bool runRecursiveAntivirusScan(string& foundPath) {
        return scanDirectoryRecursive(rootDirectory, "", foundPath);
    }
};

// ============================================================================
// 7. NETWORK GRAPH (Adjacency List + Array of Pointers + BFS Virus Trace)
// ============================================================================
class NetworkGraph {
private:
    int maxNodes;
    int nodeCount;
    Computer** nodes;
    vector<int>* adjList;

public:
    NetworkGraph(int capacity = 10) : maxNodes(capacity), nodeCount(0) {
        nodes = new Computer * [maxNodes];
        adjList = new vector<int>[maxNodes];
    }

    ~NetworkGraph() {
        for (int i = 0; i < nodeCount; i++) delete nodes[i];
        delete[] nodes;
        delete[] adjList;
    }

    void addNode(string hostname, string ip, string role) {
        if (nodeCount >= maxNodes) return;
        nodes[nodeCount] = new Computer(nodeCount, hostname, ip, role);
        nodeCount++;
    }

    void addEdge(int u, int v) {
        if (u >= 0 && u < nodeCount && v >= 0 && v < nodeCount) {
            adjList[u].push_back(v);
            adjList[v].push_back(u);
        }
    }

    Computer* getComputerByIP(string ip) {
        for (int i = 0; i < nodeCount; i++) {
            if (nodes[i]->getIP() == ip) return nodes[i];
        }
        return nullptr;
    }

    void blockNodeByIP(string ip) {
        Computer* target = getComputerByIP(ip);
        if (target) {
            target->isolateNode();
        }
    }

    void traceLateralSpreadBFS(string infectedIP) {
        Computer* startNode = getComputerByIP(infectedIP);
        if (!startNode) return;

        int startID = startNode->getID();
        vector<bool> visited(nodeCount, false);
        vector<int> bfsQueue;

        visited[startID] = true;
        bfsQueue.push_back(startID);

        cout << UI::YELLOW << "  [BFS BLAST-RADIUS ANALYSIS] Tracing lateral exposure from "
            << startNode->getHostname() << " (" << infectedIP << "):\n" << UI::RESET;

        int frontIdx = 0;
        while (frontIdx < (int)bfsQueue.size()) {
            int curr = bfsQueue[frontIdx++];
            if (curr != startID) {
                cout << "    -> Exposed Neighbor: " << nodes[curr]->getHostname()
                    << " [" << nodes[curr]->getIP() << "] - Status: "
                    << (nodes[curr]->getIsolatedStatus() ? "ISOLATED" : "AT RISK -> QUARANTINE SHIELD ENGAGED") << "\n";
            }
            for (int neighbor : adjList[curr]) {
                if (!visited[neighbor]) {
                    visited[neighbor] = true;
                    bfsQueue.push_back(neighbor);
                }
            }
        }
    }

    void visualizeTopology() const {
        cout << "\n" << UI::CYAN << "================ ENTERPRISE NETWORK TOPOLOGY (GRAPH) ================" << UI::RESET << "\n";
        for (int i = 0; i < nodeCount; i++) {
            bool isolated = nodes[i]->getIsolatedStatus();
            string statusColor = isolated ? UI::RED : UI::GREEN;
            string statusTag = isolated ? "[RED - ISOLATED/QUARANTINED]" : "[GREEN - ONLINE/SECURE]";

            cout << "  Node [" << i << "] " << left << setw(16) << nodes[i]->getHostname()
                << " (" << setw(14) << nodes[i]->getIP() << ") "
                << statusColor << statusTag << UI::RESET << "\n";

            cout << "           Connected Links -> ";
            if (isolated) {
                cout << UI::RED << "ALL LINKS SEVERED BY CYBER SHIELD FIREWALL" << UI::RESET;
            }
            else {
                for (size_t j = 0; j < adjList[i].size(); j++) {
                    int neighborID = adjList[i][j];
                    cout << nodes[neighborID]->getHostname();
                    if (nodes[neighborID]->getIsolatedStatus()) cout << UI::RED << "(BLOCKED)" << UI::RESET;
                    if (j + 1 < adjList[i].size()) cout << " <--> ";
                }
            }
            cout << "\n---------------------------------------------------------------------\n";
        }
    }
};

// ============================================================================
// 8. AI DETECTION ENGINE (Decision Tree + Adaptive Historical Learning)
// ============================================================================
struct AIAnalysisResult {
    bool isThreat;
    string classification;
    double confidence;
    string reason;
    int historicalMatches;
};

class AIBrain {
private:
    struct DecisionNode {
        string feature;
        double threshold;
        string label;
        DecisionNode* left;
        DecisionNode* right;

        DecisionNode(string feat, double thresh, string lbl = "")
            : feature(feat), threshold(thresh), label(lbl), left(nullptr), right(nullptr) {
        }
    };

    DecisionNode* decisionTreeRoot;
    AIMemoryDLL* memory;

    DecisionNode* buildDecisionTree() {
        DecisionNode* root = new DecisionNode("SELF_REPLICATING", 1.0);
        root->left = new DecisionNode("LEAF", 0, "MALWARE");

        root->right = new DecisionNode("PACKET_RATE", 500.0);
        root->right->left = new DecisionNode("LEAF", 0, "DDOS");

        root->right->right = new DecisionNode("FAILED_LOGINS", 25.0);
        root->right->right->left = new DecisionNode("LEAF", 0, "BRUTE_FORCE");
        root->right->right->right = new DecisionNode("LEAF", 0, "NORMAL");

        return root;
    }

    string traverseDecisionTree(DecisionNode* node, const Packet& pkt, double dynamicRateThreshold) {
        if (node->feature == "LEAF") return node->label;

        if (node->feature == "SELF_REPLICATING") {
            return pkt.isSelfReplicating()
                ? traverseDecisionTree(node->left, pkt, dynamicRateThreshold)
                : traverseDecisionTree(node->right, pkt, dynamicRateThreshold);
        }
        if (node->feature == "PACKET_RATE") {
            return (pkt.getPacketsPerSec() >= dynamicRateThreshold)
                ? traverseDecisionTree(node->left, pkt, dynamicRateThreshold)
                : traverseDecisionTree(node->right, pkt, dynamicRateThreshold);
        }
        if (node->feature == "FAILED_LOGINS") {
            return (pkt.getFailedAttempts() >= node->threshold)
                ? traverseDecisionTree(node->left, pkt, dynamicRateThreshold)
                : traverseDecisionTree(node->right, pkt, dynamicRateThreshold);
        }
        return "NORMAL";
    }

    void deleteTree(DecisionNode* node) {
        if (!node) return;
        deleteTree(node->left);
        deleteTree(node->right);
        delete node;
    }

public:
    AIBrain(AIMemoryDLL* mem) : memory(mem) {
        decisionTreeRoot = buildDecisionTree();
    }

    ~AIBrain() { deleteTree(decisionTreeRoot); }

    AIAnalysisResult evaluatePacket(const Packet& pkt) {
        AIAnalysisResult res;

        double baselineRate = memory->calculateBaselinePacketRate();
        double adaptiveDDoSThreshold = (baselineRate * 25.0 > 500.0) ? (baselineRate * 25.0) : 500.0;

        res.classification = traverseDecisionTree(decisionTreeRoot, pkt, adaptiveDDoSThreshold);
        res.historicalMatches = memory->countSimilarPatternsBackward(res.classification);

        if (res.classification == "NORMAL") {
            res.isThreat = false;
            res.confidence = 96.5;
            res.reason = "Traffic aligns with learned baseline (" + to_string((int)baselineRate) + " pps).";
        }
        else if (res.classification == "BRUTE_FORCE") {
            res.isThreat = true;
            double rawConf = 91.0 + (pkt.getFailedAttempts() * 0.12) + (res.historicalMatches * 1.1);
            res.confidence = (rawConf < 99.8) ? rawConf : 99.8;
            res.reason = to_string(pkt.getFailedAttempts()) + " failed logins in <60s (Normal baseline: 5-10 logins).";
        }
        else if (res.classification == "DDOS") {
            res.isThreat = true;
            double rawConf = 93.5 + (res.historicalMatches * 1.2);
            res.confidence = (rawConf < 99.9) ? rawConf : 99.9;
            res.reason = "Volumetric spike (" + to_string(pkt.getPacketsPerSec()) + " pps) exceeds adaptive threshold (" + to_string((int)adaptiveDDoSThreshold) + " pps).";
        }
        else if (res.classification == "MALWARE") {
            res.isThreat = true;
            double rawConf = 95.0 + (res.historicalMatches * 1.0);
            res.confidence = (rawConf < 99.9) ? rawConf : 99.9;
            res.reason = "Self-replicating executable payload detected attempting unauthorized file mutation.";
        }

        memory->recordEvent(pkt.getSourceIP(), res.classification, pkt.getFailedAttempts(), pkt.getPacketsPerSec());

        return res;
    }
};

// ============================================================================
// 9. ADMIN ALERT CLASS (SOC Incident Escalation)
// ============================================================================
class AdminAlert {
public:
    static void dispatchAlert(const Packet& pkt, const AIAnalysisResult& aiRes, string defensiveAction) {
        cout << "\n" << UI::RED << "********************************************************************\n";
        cout << " [!!!] CRITICAL SOC SECURITY ALERT - AI CYBER SHIELD TRIGGERED [!!!]\n";
        cout << "********************************************************************" << UI::RESET << "\n";
        cout << "  Timestamp      : " << UI::getCurrentTime() << "\n";
        cout << "  Attack Type    : " << UI::RED << aiRes.classification << UI::RESET << "\n";
        cout << "  AI Confidence  : " << UI::YELLOW << fixed << setprecision(1) << aiRes.confidence << "%" << UI::RESET << "\n";
        cout << "  Attacker IP    : " << pkt.getSourceIP() << "  --->  Target IP: " << pkt.getDestIP() << "\n";
        cout << "  AI Reasoning   : " << aiRes.reason << "\n";
        cout << "  AI Memory Ref  : " << UI::CYAN << "Similar pattern seen " << aiRes.historicalMatches
            << " time(s) in past historical memory." << UI::RESET << "\n";
        cout << "  Auto-Defense   : " << UI::GREEN << defensiveAction << UI::RESET << "\n";
        cout << UI::RED << "********************************************************************" << UI::RESET << "\n\n";
    }
};

// ============================================================================
// 10. CYBER SHIELD ORCHESTRATOR (Main Defense Controller)
// ============================================================================
class CyberShield {
private:
    NetworkGraph* corporateNetwork;
    PacketQueue* packetBuffer;
    BlacklistBST* firewallBlacklist;
    AttackLog* forensicLogs;
    AIMemoryDLL* aiMemory;
    AIBrain* aiEngine;
    int packetCounter;

public:
    CyberShield() : packetCounter(1000) {
        corporateNetwork = new NetworkGraph(10);
        packetBuffer = new PacketQueue();
        firewallBlacklist = new BlacklistBST();
        forensicLogs = new AttackLog();
        aiMemory = new AIMemoryDLL();
        aiEngine = new AIBrain(aiMemory);

        initializeEnterpriseTopology();
        seedHistoricalAIMemory();
    }

    ~CyberShield() {
        delete aiEngine;
        delete aiMemory;
        delete forensicLogs;
        delete firewallBlacklist;
        delete packetBuffer;
        delete corporateNetwork;
    }

    void initializeEnterpriseTopology() {
        corporateNetwork->addNode("Core-Gateway", "10.0.0.1", "Edge Firewall");
        corporateNetwork->addNode("Auth-Server", "10.0.1.10", "Identity Provider");
        corporateNetwork->addNode("Finance-DB", "10.0.1.20", "Database Server");
        corporateNetwork->addNode("HR-Workstation", "10.0.2.15", "Employee PC");
        corporateNetwork->addNode("Web-Portal", "10.0.1.50", "Public Web Server");

        corporateNetwork->addEdge(0, 1);
        corporateNetwork->addEdge(0, 4);
        corporateNetwork->addEdge(1, 2);
        corporateNetwork->addEdge(1, 3);
    }

    void seedHistoricalAIMemory() {
        aiMemory->recordEvent("10.0.2.15", "NORMAL", 1, 12);
        aiMemory->recordEvent("10.0.1.50", "NORMAL", 0, 18);
        aiMemory->recordEvent("185.220.101.4", "BRUTE_FORCE", 62, 45);
        aiMemory->recordEvent("10.0.2.15", "NORMAL", 2, 14);
        aiMemory->recordEvent("45.33.32.156", "DDOS", 0, 1450);
        aiMemory->recordEvent("192.168.1.99", "MALWARE", 0, 30);
        aiMemory->recordEvent("10.0.1.10", "NORMAL", 1, 15);
    }

    void ingestPacket(string srcIP, string dstIP, string type, int sizeKB, int fails, int pps, bool selfRep = false) {
        packetCounter++;
        Packet pkt(packetCounter, srcIP, dstIP, type, sizeKB, fails, pps, selfRep);
        packetBuffer->enqueue(pkt);
    }

    void processPacketQueue(bool animated = true) {
        while (!packetBuffer->isEmpty()) {
            Packet pkt = packetBuffer->dequeue();
            if (animated) UI::sleepMs(400);

            if (firewallBlacklist->isBlacklisted(pkt.getSourceIP())) {
                cout << UI::RED << "[FIREWALL DROP] Blocked packet #" << pkt.getID()
                    << " from blacklisted IP: " << pkt.getSourceIP() << UI::RESET << "\n";
                continue;
            }

            pkt.displaySummary();

            AIAnalysisResult result = aiEngine->evaluatePacket(pkt);

            if (!result.isThreat) {
                cout << UI::GREEN << "   [AI VERDICT: SAFE] " << UI::RESET
                    << "Confidence: " << result.confidence << "% | " << result.reason << "\n";
            }
            else {
                if (animated) UI::sleepMs(500);
                string action = "IP Blacklisted in BST + Host Node Isolated in Graph";

                firewallBlacklist->insert(pkt.getSourceIP(), result.classification);
                corporateNetwork->blockNodeByIP(pkt.getDestIP());
                corporateNetwork->blockNodeByIP(pkt.getSourceIP());

                forensicLogs->addRecord(pkt.getSourceIP(), pkt.getDestIP(), result.classification, result.confidence, action);
                AdminAlert::dispatchAlert(pkt, result, action);

                if (result.classification == "MALWARE") {
                    Computer* victim = corporateNetwork->getComputerByIP(pkt.getDestIP());
                    if (victim) {
                        victim->injectMalwarePayload("trojan_worm.exe");
                        string infectedPath;
                        if (victim->runRecursiveAntivirusScan(infectedPath)) {
                            cout << UI::MAGENTA << "  [RECURSIVE FILE SCANNER] Quarantined malicious binary at: "
                                << infectedPath << UI::RESET << "\n";
                        }
                    }
                    corporateNetwork->traceLateralSpreadBFS(pkt.getDestIP());
                }
            }
        }
    }

    // ========================================================================
    // REAL CIC-IDS2017 DATASET LOADER (Exact Path Hardcoded)
    // ========================================================================
    void runRealCICIDS2017Dataset(int maxRowsToDemo = 15) {
        string exactFilePath = "C:\\Users\\blc\\Downloads\\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv";

        ifstream file(exactFilePath);
        if (!file.is_open()) {
            cout << UI::RED << "[ERROR] Cannot open file at: " << exactFilePath << "\n"
                << "Verify the file was not moved or renamed.\n" << UI::RESET;
            return;
        }

        cout << "\n" << UI::GREEN << "[DATASET CONNECTED] Reading real UNB CIC-IDS2017 traffic from:\n  -> "
            << exactFilePath << UI::RESET << "\n";
        cout << UI::CYAN << ">>> STREAMING REAL NETWORK FLOWS INTO FIFO PACKET QUEUE...\n\n" << UI::RESET;

        string line;
        getline(file, line); // Skip CSV header row

        int processed = 0;
        int rowIndex = 0;
        int ipOctet = 25;
        string lastAttackIP = "";

        while (getline(file, line) && processed < maxRowsToDemo) {
            rowIndex++;
            if (line.empty()) continue;

            // Read first 5 real BENIGN (Normal) flows, then jump to row 18,885 where real DDoS flows begin
            if (rowIndex > 5 && rowIndex < 18885) continue;

            vector<string> cols;
            stringstream ss(line);
            string cell;
            while (getline(ss, cell, ',')) {
                size_t first = cell.find_first_not_of(" \t\r\n");
                if (first != string::npos) cell = cell.substr(first);
                cols.push_back(cell);
            }

            if (cols.size() < 79) continue;

            try {
                int destPort = stoi(cols[0]);
                double fwdBytes = stod(cols[4]);   // Total Length of Fwd Packets
                double flowPktsS = stod(cols[15]);  // Flow Packets/s
                int synFlags = stoi(cols[44]);  // SYN Flag Count
                string realLabel = cols[78];        // Ground Truth Label (BENIGN or DDoS)

                if (flowPktsS > 100000.0 || flowPktsS < 0) flowPktsS = 2500.0;

                string targetIP = "10.0.1.50"; // Web-Portal
                string pktType = "DATA_TRANSFER";
                if (destPort == 21 || destPort == 22) {
                    targetIP = "10.0.1.10"; // Auth-Server
                    pktType = "LOGIN_ATTEMPT";
                }
                else if (destPort == 445 || destPort == 3306) {
                    targetIP = "10.0.1.20"; // Finance-DB
                    pktType = "FILE_ACCESS";
                }

                string srcIP;
                if (realLabel == "BENIGN") {
                    srcIP = "10.0.2.15";
                }
                else {
                    // Reuse attacker IP every 3rd attack row to showcase O(log n) BST Perimeter Dropping
                    if (processed % 3 == 2 && !lastAttackIP.empty()) {
                        srcIP = lastAttackIP;
                    }
                    else {
                        srcIP = "172.16.8." + to_string((ipOctet++ % 220) + 10);
                        lastAttackIP = srcIP;
                    }
                }

                int sizeKB = (fwdBytes / 1024.0 > 1.0) ? (int)(fwdBytes / 1024.0) : 1;
                int failedTries = (realLabel.find("Patator") != string::npos) ? 65 : synFlags;
                bool isMalware = (realLabel.find("Bot") != string::npos);

                cout << UI::BOLD << "[CIC-IDS2017 CSV ROW #" << rowIndex << " | Dataset Ground Truth: "
                    << realLabel << "]" << UI::RESET << "\n";

                ingestPacket(srcIP, targetIP, pktType, sizeKB, failedTries, (int)flowPktsS, isMalware);
                processPacketQueue(true);
                processed++;
            }
            catch (...) {
                continue;
            }
        }
        file.close();
        cout << UI::GREEN << "\n[COMPLETED] Evaluated " << processed
            << " real Canadian Institute for Cybersecurity (CIC-IDS2017) flows!\n" << UI::RESET;
    }

    // --- MENU SIMULATION SCENARIOS ---
    void runNormalTrafficSimulation() {
        cout << "\n" << UI::CYAN << ">>> STARTING LIVE PACKET STREAM (NORMAL ENTERPRISE TRAFFIC)..." << UI::RESET << "\n";
        ingestPacket("10.0.2.15", "10.0.1.10", "LOGIN_ATTEMPT", 4, 2, 12);
        ingestPacket("10.0.1.50", "10.0.1.20", "DATA_TRANSFER", 120, 0, 22);
        ingestPacket("10.0.2.15", "10.0.1.50", "FILE_ACCESS", 18, 0, 15);
        ingestPacket("10.0.1.10", "10.0.1.20", "DATA_TRANSFER", 64, 1, 19);
        processPacketQueue(true);
    }

    void simulateBruteForceAttack() {
        cout << "\n" << UI::YELLOW << ">>> SIMULATING SSH/AUTH BRUTE FORCE ATTACK ON AUTH-SERVER..." << UI::RESET << "\n";
        string attacker = "198.51.100.77";
        ingestPacket("10.0.2.15", "10.0.1.10", "LOGIN_ATTEMPT", 4, 1, 11);
        ingestPacket(attacker, "10.0.1.10", "LOGIN_ATTEMPT", 8, 68, 95);
        ingestPacket(attacker, "10.0.1.10", "LOGIN_ATTEMPT", 8, 72, 110);
        processPacketQueue(true);
    }

    void simulateDDoSAttack() {
        cout << "\n" << UI::YELLOW << ">>> SIMULATING VOLUMETRIC DDoS FLOOD ON PUBLIC WEB-PORTAL..." << UI::RESET << "\n";
        string botnetIP = "203.0.113.200";
        ingestPacket("10.0.2.15", "10.0.1.50", "DATA_TRANSFER", 12, 0, 16);
        ingestPacket(botnetIP, "10.0.1.50", "DATA_TRANSFER", 2048, 0, 1850);
        ingestPacket(botnetIP, "10.0.1.50", "DATA_TRANSFER", 2048, 0, 2100);
        processPacketQueue(true);
    }

    void simulateMalwareAttack() {
        cout << "\n" << UI::YELLOW << ">>> SIMULATING ZERO-DAY SELF-REPLICATING MALWARE ON HR-WORKSTATION..." << UI::RESET << "\n";
        string infectedHost = "10.0.2.15";
        ingestPacket(infectedHost, "10.0.1.10", "FILE_ACCESS", 512, 0, 40, true);
        processPacketQueue(true);
    }

    void showNetworkGraph() { corporateNetwork->visualizeTopology(); }
    void showBlacklist() { firewallBlacklist->displayBlacklist(); }
    void showAttackLogs() { forensicLogs->displayLogs(); }
    void showAIMemory() { aiMemory->displayMemoryStats(); }
};

// ============================================================================
// MAIN APPLICATION ENTRY POINT
// ============================================================================
int main() {
    UI::enableConsoleColors();
    UI::printBanner();
    CyberShield shield;
    int choice = 0;

    while (true) {
        cout << "\n" << UI::BOLD << "==================== CYBER SHIELD COMMAND CENTER ====================" << UI::RESET << "\n";
        cout << UI::CYAN << "  0. Run Real CIC-IDS2017 Dataset (Friday-WorkingHours-Afternoon-DDos.csv)\n" << UI::RESET;
        cout << "  1. Start Live Monitoring (Normal Traffic Simulation)\n";
        cout << "  2. Simulate Brute Force Attack\n";
        cout << "  3. Simulate DDoS Attack\n";
        cout << "  4. Simulate Malware Attack (Recursive Scan + BFS Blast Radius)\n";
        cout << "  5. Show Network Graph (Node Isolation Status)\n";
        cout << "  6. Show Blacklisted IPs (BST In-Order Traversal)\n";
        cout << "  7. Show Attack History (Single Linked List)\n";
        cout << "  8. Show AI Learning Data (Doubly Linked List Memory)\n";
        cout << "  9. Exit System\n";
        cout << "---------------------------------------------------------------------\n";
        cout << "Select Operation [0-9]: ";

        if (!(cin >> choice)) {
            cin.clear();
            cin.ignore(10000, '\n');
            cout << UI::RED << "Invalid input. Please enter a number between 0 and 9.\n" << UI::RESET;
            continue;
        }

        switch (choice) {
        case 0: shield.runRealCICIDS2017Dataset(15); break;
        case 1: shield.runNormalTrafficSimulation(); break;
        case 2: shield.simulateBruteForceAttack(); break;
        case 3: shield.simulateDDoSAttack(); break;
        case 4: shield.simulateMalwareAttack(); break;
        case 5: shield.showNetworkGraph(); break;
        case 6: shield.showBlacklist(); break;
        case 7: shield.showAttackLogs(); break;
        case 8: shield.showAIMemory(); break;
        case 9:
            cout << UI::GREEN << "\nShutting down AI Cyber Shield... Stay Secure!\n" << UI::RESET;
            return 0;
        default:
            cout << UI::RED << "Invalid choice. Select 0-9.\n" << UI::RESET;
        }
    }
}