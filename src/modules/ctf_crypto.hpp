#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace osint::ctf_crypto {

struct MagicDecodeStep {
    std::string method;
    std::string output;
};

struct MagicDecodeResult {
    std::vector<MagicDecodeStep> steps;
    std::string final_text;
};

struct ScoredCandidate {
    std::string label;
    std::string text;
    double score = 0.0;
    bool has_flag = false;
};

struct MultiHashResult {
    std::string md5;
    std::string sha1;
    std::string sha256;
    std::string sha512;
    std::string crc32;
    std::string hmac_sha256;
};

struct RsaMathResult {
    bool ok = false;
    std::string error;
    uint64_t n = 0;
    uint64_t phi = 0;
    uint64_t gcd_val = 0;
    uint64_t d = 0;
    uint64_t decrypted_m = 0;
    bool has_decrypted = false;
    std::string decrypted_hex;
    std::string decrypted_ascii;
};

struct BaseConvertResult {
    bool ok = false;
    std::string dec_str;
    std::string hex_str;
    std::string bin_str;
    std::string oct_str;
    std::string ascii_str;
};

std::string Base64EncodeStr(std::string_view input);
std::string Base64DecodeStr(std::string_view input, bool* ok_out = nullptr);
std::string Base32EncodeStr(std::string_view input);
std::string Base32DecodeStr(std::string_view input, bool* ok_out = nullptr);
std::string Base58EncodeStr(std::string_view input);
std::string Base58DecodeStr(std::string_view input, bool* ok_out = nullptr);
std::string HexEncodeStr(std::string_view input, bool spaced = false);
std::string HexDecodeStr(std::string_view input, bool* ok_out = nullptr);
std::string UrlDecodeStr(std::string_view input);
std::string HtmlEntityDecodeStr(std::string_view input);
std::string BinaryEncodeStr(std::string_view input);
std::string BinaryDecodeStr(std::string_view input, bool* ok_out = nullptr);
std::string DecimalAsciiEncodeStr(std::string_view input);
std::string DecimalAsciiDecodeStr(std::string_view input, bool* ok_out = nullptr);
std::string MorseEncodeStr(std::string_view input);
std::string MorseDecodeStr(std::string_view input, bool* ok_out = nullptr);
std::string ReverseStr(std::string_view input);

std::string CaesarShift(std::string_view input, int shift);
std::vector<ScoredCandidate> CaesarAllShifts(std::string_view input);
std::string Rot47Transform(std::string_view input);
std::string AtbashTransform(std::string_view input);
std::string VigenereTransform(std::string_view input, std::string_view key, bool decrypt);
std::string RailFenceDecode(std::string_view input, int rails);

std::string XorTransform(std::string_view input, std::string_view key, bool input_is_hex, bool key_is_hex, bool output_hex);
std::vector<ScoredCandidate> AnalyzeSingleByteXor(std::string_view input, bool input_is_hex, size_t top_n = 12);

MagicDecodeResult MagicAutoDecode(std::string_view input, int max_depth = 8);

MultiHashResult ComputeAllHashes(std::string_view input, std::string_view hmac_key = "");
std::vector<std::string> IdentifyHashFormat(std::string_view sample);

BaseConvertResult ConvertNumberBase(std::string_view input);
RsaMathResult ComputeRsaMath(uint64_t p, uint64_t q, uint64_t e, uint64_t ciphertext, bool has_ciphertext);

}
