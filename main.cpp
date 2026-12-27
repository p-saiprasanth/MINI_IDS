#include <iostream>
#include <fstream>
#include <queue>
#include <unordered_map>
#include <string>
#include <array>
#include <memory>
#include <cctype>
#include <limits>

using namespace std;

// Use an unsigned byte index so non-ASCII log text is never out of bounds.
// unique_ptr takes care of releasing the nodes when the detector exits.
struct TrieNode {
    array<unique_ptr<TrieNode>, 256> children{};
    bool isEndOfWord = false;
};

class Trie {
private:
    TrieNode root;

public:
    void insert(const string &word) {
        TrieNode *current = &root;
        for (unsigned char ch : word) {
            auto &child = current->children[ch];
            if (!child) child.reset(new TrieNode());
            current = child.get();
        }
        current->isEndOfWord = true;
    }

    bool searchInText(const string &text) const {
        for (size_t i = 0; i < text.size(); ++i) {
            const TrieNode *current = &root;
            for (size_t j = i; j < text.size(); ++j) {
                unsigned char ch = static_cast<unsigned char>(text[j]);
                if (!current->children[ch]) break;
                current = current->children[ch].get();
                if (current->isEndOfWord) return true;
            }
        }
        return false;
    }
};

// The documented log format uses a whitespace-delimited IP=<address> field.
// Return an empty identifier when that field is missing or empty.
string extractIP(const string &log) {
    size_t pos = log.find("IP=");
    while (pos != string::npos && pos > 0 &&
           !isspace(static_cast<unsigned char>(log[pos - 1]))) {
        pos = log.find("IP=", pos + 3);
    }
    if (pos == string::npos) return "";
    size_t begin = pos + 3;
    size_t end = begin;
    while (end < log.size() && !isspace(static_cast<unsigned char>(log[end]))) ++end;
    return log.substr(begin, end - begin);
}

int main(int argc, char **argv) {
    if (argc > 2) {
        cerr << "Usage: mini_ids [log-file]\n";
        return 2;
    }
    const string path = argc == 2 ? argv[1] : "logs.txt";
    ifstream file(path);
    if (!file) {
        cerr << "Error opening " << path << " file!\n";
        return 1;
    }

    queue<string> logQueue;
    unordered_map<string, size_t> failedAttempts;
    string line;
    Trie suspiciousPatterns;

    // SQL Injection patterns
    suspiciousPatterns.insert("' OR '1'='1");
    suspiciousPatterns.insert("DROP TABLE");
    suspiciousPatterns.insert("UNION SELECT");

    // Dangerous commands
    suspiciousPatterns.insert("sudo rm -rf");
    suspiciousPatterns.insert("shutdown");
    suspiciousPatterns.insert("wget malicious");

    cout << "----- MINI IDS STARTED -----\n";

    // Process bounded batches instead of keeping the entire file in memory.
    auto processQueue = [&]() {
        while (!logQueue.empty()) {
            const string currentLog = logQueue.front();
            logQueue.pop();
            cout << "\nProcessing Log: " << currentLog << '\n';
            const string ip = extractIP(currentLog);
            if (currentLog.find("Failed login") != string::npos) {
                // Missing IP fields must not be combined into a fictitious source.
                if (!ip.empty()) {
                    size_t &count = failedAttempts[ip];
                    if (count < numeric_limits<size_t>::max()) ++count;
                    if (count >= 3) cout << "[ALERT] Brute Force Attack Detected from IP: " << ip << '\n';
                }
            }
            if (suspiciousPatterns.searchInText(currentLog)) {
                cout << "[ALERT] Suspicious Activity Detected from IP: "
                     << (ip.empty() ? "Unknown" : ip) << '\n';
            }
        }
    };

    while (getline(file, line)) {
        logQueue.push(line);
        if (logQueue.size() >= 256) processQueue();
    }
    processQueue();
    if (file.bad()) {
        cerr << "Error while reading " << path << '\n';
        return 1;
    }
    cout << "\n----- IDS SCAN COMPLETED -----\n";
    return 0;
}
