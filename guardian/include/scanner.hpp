#pragma once
#include <string>
#include <unordered_map>
#include <set>

namespace guardian {

struct SignatureEntry { std::string name, severity; };

class SignatureScanner {
public:
    bool load_signatures(const std::string& db_path);
    void scan_directory(const std::string& path);
    void scan_file(const std::string& path);
    size_t signature_count() const { return db_.size(); }
private:
    std::unordered_map<std::string,SignatureEntry> db_;
    std::set<std::string> seen_real_paths_;
    void apply_heuristics(const std::string& path);
};

} // namespace guardian
