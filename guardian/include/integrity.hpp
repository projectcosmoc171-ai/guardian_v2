#pragma once
#include <string>
#include <vector>

namespace guardian {

class IntegrityChecker {
public:
    explicit IntegrityChecker(std::string baseline_path);
    bool create_baseline(const std::vector<std::string>& paths);
    bool check_against_baseline();
private:
    std::string baseline_path_;
};

} // namespace guardian
