#pragma once
#include <string>
#include <cstdint>

namespace guardian {

class SHA256 {
public:
    SHA256();
    void update(const uint8_t* data, size_t len);
    void update(const std::string& data);
    std::string hexdigest();
private:
    void transform(const uint8_t* chunk);
    void pad();
    uint32_t state_[8];
    uint64_t bitlen_;
    uint8_t  buffer_[64];
    size_t   buffer_len_;
};

// Hash a file on disk. Returns lowercase hex sha256 or "" on failure.
std::string sha256_file(const std::string& path);

} // namespace guardian
