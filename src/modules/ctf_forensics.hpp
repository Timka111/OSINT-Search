#pragma once

#include "modules/image_osint.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace osint::ctf_forensics {

struct EmbeddedArtifact {
    size_t offset = 0;
    size_t size_hint = 0;
    std::string signature_name;
    std::string extension;
    std::string note;
};

struct PngChunkInfo {
    size_t offset = 0;
    std::string type;
    uint32_t length = 0;
    uint32_t crc_stored = 0;
    uint32_t crc_computed = 0;
    bool crc_ok = false;
    std::string details;
};

struct PcapSummary {
    bool is_pcap = false;
    uint32_t total_packets = 0;
    uint32_t ipv4_packets = 0;
    uint32_t tcp_packets = 0;
    uint32_t udp_packets = 0;
    uint32_t icmp_packets = 0;
    std::vector<std::string> http_snippets;
    std::vector<std::string> flag_hits;
};

struct ForensicsReport {
    bool loaded = false;
    std::string file_path;
    std::string file_name;
    std::string error;

    size_t file_size = 0;
    std::vector<uint8_t> bytes;
    std::string detected_type;
    std::string expected_ext;
    bool extension_mismatch = false;

    std::string md5_hex;
    std::string sha256_hex;
    uint32_t crc32 = 0;
    double shannon_entropy = 0.0;
    std::string entropy_verdict;
    std::array<float, 64> entropy_buckets{};

    size_t trailing_offset = 0;
    size_t trailing_bytes = 0;
    std::string trailing_preview;

    std::vector<EmbeddedArtifact> embedded;
    std::vector<PngChunkInfo> png_chunks;
    std::vector<std::pair<std::string, std::string>> png_text_meta;
    PcapSummary pcap;

    std::vector<std::string> ascii_strings;
    std::vector<std::string> flag_hits;
    std::vector<std::string> ioc_hits;
};

struct LsbExtractResult {
    std::string printable_preview;
    std::vector<std::string> detected_strings;
    std::vector<std::string> flag_hits;
    std::string magic_hint;
};

uint32_t ComputeCrc32(const uint8_t* data, size_t len);
double ComputeShannonEntropy(const uint8_t* data, size_t len);
std::string DetectMagicType(const uint8_t* data, size_t len, std::string* out_ext = nullptr);

ForensicsReport AnalyzeBytesForensics(
    std::vector<uint8_t> raw_bytes,
    std::string_view file_name,
    std::string_view file_path = "",
    size_t min_string_len = 5);

ForensicsReport AnalyzeFileForensics(
    std::string_view utf8_path,
    size_t min_string_len = 5);

std::vector<size_t> SearchBytes(
    const std::vector<uint8_t>& haystack,
    std::string_view query,
    bool hex_mode,
    size_t max_hits = 200);

bool ExtractSliceToFile(
    const std::vector<uint8_t>& bytes,
    size_t offset,
    size_t length,
    std::string_view dest_utf8,
    std::string* err_out = nullptr);

void BuildBitPlanePreviewRgba(
    const image::LoadedImage& img,
    int mode,
    int max_dim,
    int& out_w,
    int& out_h,
    std::vector<uint8_t>& out_rgba);

LsbExtractResult ExtractLsbText(
    const image::LoadedImage& img,
    int channel_mode,
    int bit_index = 0,
    size_t max_out_bytes = 16384);

}
