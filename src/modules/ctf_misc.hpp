#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace osint::ctf_misc {

struct BinarySectionInfo {
    std::string name;
    uint64_t virtual_addr = 0;
    uint64_t virtual_size = 0;
    uint64_t raw_size = 0;
    std::string permissions;
    double entropy = 0.0;
};

struct BinaryInspectResult {
    bool ok = false;
    std::string error;
    std::string format;
    std::string architecture;
    std::string binary_type;
    uint64_t entry_point = 0;
    std::vector<std::string> mitigations;
    std::vector<BinarySectionInfo> sections;
    std::vector<std::string> notes;
};

struct PatternExtractResult {
    std::vector<std::string> flags;
    std::vector<std::string> urls;
    std::vector<std::string> ips;
    std::vector<std::string> emails;
    std::vector<std::string> hashes;
    std::vector<std::string> jwts;
    std::vector<std::string> base64_candidates;
};

struct ServiceBannerResult {
    bool ok = false;
    std::string host;
    int port = 0;
    long long latency_ms = 0;
    std::string banner;
    std::string error;
};

BinaryInspectResult InspectBinaryHeaders(const std::vector<uint8_t>& bytes);
PatternExtractResult ExtractPatternsFromText(std::string_view text, std::string_view custom_flag_prefix = "");
ServiceBannerResult GrabSingleServiceBanner(
    std::string_view host,
    int port,
    std::string_view send_payload = "",
    int timeout_ms = 3500);

}
