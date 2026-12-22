#include "modules/ctf_crypto.hpp"
#include "core/crypto_utils.hpp"
#include "modules/ctf_forensics.hpp"
#include "modules/ctf_web.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <sstream>

namespace osint::ctf_crypto {

namespace {

std::string ComputeBCryptHashHex(const wchar_t* alg_id, const uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string out_hex;

    if (BCryptOpenAlgorithmProvider(&hAlg, alg_id, nullptr, 0) != 0) return {};
    DWORD obj_len = 0, hash_len = 0, cb = 0;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) == 0 &&
        BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &cb, 0) == 0 &&
        obj_len > 0 && hash_len > 0) {
        std::vector<UCHAR> obj(obj_len);
        std::vector<UCHAR> digest(hash_len);
        if (BCryptCreateHash(hAlg, &hHash, obj.data(), obj_len, nullptr, 0, 0) == 0) {
            if (BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0 &&
                BCryptFinishHash(hHash, digest.data(), hash_len, 0) == 0) {
                static constexpr char kHex[] = "0123456789abcdef";
                out_hex.reserve(digest.size() * 2);
                for (UCHAR b : digest) {
                    out_hex.push_back(kHex[(b >> 4) & 0x0F]);
                    out_hex.push_back(kHex[b & 0x0F]);
                }
            }
            BCryptDestroyHash(hHash);
        }
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return out_hex;
}

double ScoreReadableText(std::string_view s, bool* out_flag = nullptr) {
    if (s.empty()) return -100.0;
    static constexpr double kFreq[26] = {
        8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.2, 0.8, 4.0, 2.4,
        6.7, 7.5, 1.9, 0.1, 6.0, 6.3, 9.1, 2.8, 1.0, 2.4, 0.2, 2.0, 0.1
    };
    double score = 0.0;
    size_t printable = 0;
    for (unsigned char c : s) {
        if (c >= 'a' && c <= 'z') {
            score += kFreq[c - 'a'];
            ++printable;
        } else if (c >= 'A' && c <= 'Z') {
            score += kFreq[c - 'A'] * 0.92;
            ++printable;
        } else if (c == ' ') {
            score += 9.5;
            ++printable;
        } else if (c >= '0' && c <= '9') {
            score += 2.0;
            ++printable;
        } else if (c == '_' || c == '{' || c == '}' || c == '-' || c == '.' || c == ',' || c == ':' || c == '/') {
            score += 1.5;
            ++printable;
        } else if (c >= 0x20 && c <= 0x7E) {
            score += 0.2;
            ++printable;
        } else if (c == '\r' || c == '\n' || c == '\t') {
            score += 1.0;
            ++printable;
        } else {
            score -= 18.0;
        }
    }
    const std::string low = utils::ToLowerAscii(s);
    const bool has_flag = (low.find("flag{") != std::string::npos ||
                           low.find("ctf{") != std::string::npos ||
                           low.find("htb{") != std::string::npos ||
                           low.find("picoctf{") != std::string::npos);
    if (out_flag) *out_flag = has_flag;
    double norm = score / static_cast<double>(s.size());
    if (has_flag) norm += 40.0;
    if (printable * 100 < s.size() * 80) norm -= 20.0;
    return norm;
}

bool IsMostlyPrintable(std::string_view s) {
    if (s.empty()) return false;
    size_t ok = 0;
    for (unsigned char c : s) {
        if ((c >= 0x20 && c <= 0x7E) || c == '\r' || c == '\n' || c == '\t' || c >= 0xC0) ++ok;
    }
    return ok * 100 >= s.size() * 90;
}

uint64_t MulMod64(uint64_t a, uint64_t b, uint64_t mod) {
    if (mod == 0) return 0;
    return static_cast<uint64_t>((static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b)) % mod);
}

uint64_t PowMod64(uint64_t base, uint64_t exp, uint64_t mod) {
    if (mod <= 1) return 0;
    uint64_t res = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1u) res = MulMod64(res, base, mod);
        base = MulMod64(base, base, mod);
        exp >>= 1u;
    }
    return res;
}

uint64_t Gcd64(uint64_t a, uint64_t b) {
    while (b != 0) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

bool ModInv64(uint64_t a, uint64_t m, uint64_t& out_inv) {
    if (m <= 1) return false;
    __int128 t = 0, newt = 1;
    __int128 r = static_cast<__int128>(m), newr = static_cast<__int128>(a % m);
    while (newr != 0) {
        __int128 q = r / newr;
        __int128 tmp_t = t - q * newt;
        t = newt;
        newt = tmp_t;
        __int128 tmp_r = r - q * newr;
        r = newr;
        newr = tmp_r;
    }
    if (r > 1) return false;
    if (t < 0) t += static_cast<__int128>(m);
    out_inv = static_cast<uint64_t>(t);
    return true;
}

struct MorsePair { char ch; const char* code; };
constexpr MorsePair kMorseTable[] = {
    {'A', ".-"}, {'B', "-..."}, {'C', "-.-."}, {'D', "-.."}, {'E', "."}, {'F', "..-."},
    {'G', "--."}, {'H', "...."}, {'I', ".."}, {'J', ".---"}, {'K', "-.-"}, {'L', ".-.."},
    {'M', "--"}, {'N', "-."}, {'O', "---"}, {'P', ".--."}, {'Q', "--.-"}, {'R', ".-."},
    {'S', "..."}, {'T', "-"}, {'U', "..-"}, {'V', "...-"}, {'W', ".--"}, {'X', "-..-"},
    {'Y', "-.--"}, {'Z', "--.."},
    {'0', "-----"}, {'1', ".----"}, {'2', "..---"}, {'3', "...--"}, {'4', "....-"},
    {'5', "....."}, {'6', "-...."}, {'7', "--..."}, {'8', "---.."}, {'9', "----."},
    {'_', "..--.-"}, {'-', "-....-"}, {'.', ".-.-.-"}, {',', "--..--"}, {'?', "..--.."},
    {'/', "-..-."}, {'@', ".--.-."}
};

}

std::string Base64EncodeStr(std::string_view input) {
    static constexpr char kB64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((input.size() + 2) / 3) * 4);
    for (size_t i = 0; i < input.size(); i += 3) {
        uint32_t v = static_cast<uint32_t>(static_cast<unsigned char>(input[i])) << 16;
        if (i + 1 < input.size()) v |= static_cast<uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8;
        if (i + 2 < input.size()) v |= static_cast<uint32_t>(static_cast<unsigned char>(input[i + 2]));
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back((i + 1 < input.size()) ? kB64[(v >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < input.size()) ? kB64[v & 0x3F] : '=');
    }
    return out;
}

std::string Base64DecodeStr(std::string_view input, bool* ok_out) {
    std::string clean;
    clean.reserve(input.size());
    for (unsigned char c : input) {
        if (std::isspace(c)) continue;
        if (std::isalnum(c) || c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
            clean.push_back(static_cast<char>(c));
        } else {
            if (ok_out) *ok_out = false;
            return {};
        }
    }
    if (clean.size() < 4) {
        if (ok_out) *ok_out = false;
        return {};
    }
    std::string dec = ctf_web::Base64UrlDecode(clean);
    if (ok_out) *ok_out = !dec.empty();
    return dec;
}

std::string Base32EncodeStr(std::string_view input) {
    static constexpr char kB32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string out;
    uint32_t buf = 0;
    int bits = 0;
    for (unsigned char c : input) {
        buf = (buf << 8) | c;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(kB32[(buf >> bits) & 0x1F]);
        }
    }
    if (bits > 0) {
        out.push_back(kB32[(buf << (5 - bits)) & 0x1F]);
    }
    while ((out.size() % 8) != 0) out.push_back('=');
    return out;
}

std::string Base32DecodeStr(std::string_view input, bool* ok_out) {
    std::string out;
    uint32_t buf = 0;
    int bits = 0;
    size_t valid_chars = 0;
    for (unsigned char raw : input) {
        if (std::isspace(raw) || raw == '=') continue;
        unsigned char c = static_cast<unsigned char>(std::toupper(raw));
        int v = -1;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= '2' && c <= '7') v = 26 + (c - '2');
        else {
            if (ok_out) *ok_out = false;
            return {};
        }
        ++valid_chars;
        buf = (buf << 5) | static_cast<uint32_t>(v);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((buf >> bits) & 0xFF));
        }
    }
    if (ok_out) *ok_out = (valid_chars >= 4 && !out.empty());
    return out;
}

std::string Base58EncodeStr(std::string_view input) {
    static constexpr char kAlpha[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (input.empty()) return {};
    size_t zeros = 0;
    while (zeros < input.size() && input[zeros] == 0) ++zeros;

    std::vector<uint8_t> digits((input.size() - zeros) * 138 / 100 + 2, 0);
    size_t length = 0;
    for (size_t i = zeros; i < input.size(); ++i) {
        int carry = static_cast<unsigned char>(input[i]);
        size_t j = 0;
        for (auto it = digits.rbegin(); (carry != 0 || j < length) && it != digits.rend(); ++it, ++j) {
            carry += 256 * (*it);
            *it = static_cast<uint8_t>(carry % 58);
            carry /= 58;
        }
        length = j;
    }
    auto it = digits.begin() + static_cast<ptrdiff_t>(digits.size() - length);
    while (it != digits.end() && *it == 0) ++it;
    std::string out(zeros, '1');
    for (; it != digits.end(); ++it) out.push_back(kAlpha[*it]);
    return out;
}

std::string Base58DecodeStr(std::string_view input, bool* ok_out) {
    static constexpr std::string_view kAlpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    std::string s = utils::Trim(input);
    if (s.empty()) {
        if (ok_out) *ok_out = false;
        return {};
    }
    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1') ++zeros;
    std::vector<uint8_t> b256(s.size() * 733 / 1000 + 2, 0);
    size_t length = 0;
    for (size_t i = zeros; i < s.size(); ++i) {
        size_t pos = kAlpha.find(s[i]);
        if (pos == std::string_view::npos) {
            if (ok_out) *ok_out = false;
            return {};
        }
        int carry = static_cast<int>(pos);
        size_t j = 0;
        for (auto it = b256.rbegin(); (carry != 0 || j < length) && it != b256.rend(); ++it, ++j) {
            carry += 58 * (*it);
            *it = static_cast<uint8_t>(carry % 256);
            carry /= 256;
        }
        length = j;
    }
    auto it = b256.begin() + static_cast<ptrdiff_t>(b256.size() - length);
    while (it != b256.end() && *it == 0) ++it;
    std::string out(zeros, '\0');
    for (; it != b256.end(); ++it) out.push_back(static_cast<char>(*it));
    if (ok_out) *ok_out = !out.empty();
    return out;
}

std::string HexEncodeStr(std::string_view input, bool spaced) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(input.size() * (spaced ? 3 : 2));
    for (size_t i = 0; i < input.size(); ++i) {
        if (spaced && i > 0) out.push_back(' ');
        const unsigned char b = static_cast<unsigned char>(input[i]);
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

std::string HexDecodeStr(std::string_view input, bool* ok_out) {
    std::string cleaned;
    cleaned.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(input[i]);
        if (c == '0' && i + 1 < input.size() && (input[i + 1] == 'x' || input[i + 1] == 'X')) {
            ++i;
            continue;
        }
        if (c == '\\' && i + 1 < input.size() && (input[i + 1] == 'x' || input[i + 1] == 'X')) {
            ++i;
            continue;
        }
        if (std::isspace(c) || c == ':' || c == '-' || c == ',') continue;
        if (!std::isxdigit(c)) {
            if (ok_out) *ok_out = false;
            return {};
        }
        cleaned.push_back(static_cast<char>(c));
    }
    if (cleaned.size() < 2 || (cleaned.size() % 2) != 0) {
        if (ok_out) *ok_out = false;
        return {};
    }
    std::string out;
    out.reserve(cleaned.size() / 2);
    for (size_t i = 0; i < cleaned.size(); i += 2) {
        unsigned int v = 0;
        std::sscanf(cleaned.c_str() + i, "%2x", &v);
        out.push_back(static_cast<char>(v & 0xFFu));
    }
    if (ok_out) *ok_out = !out.empty();
    return out;
}

std::string UrlDecodeStr(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size() &&
            std::isxdigit(static_cast<unsigned char>(input[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(input[i + 2]))) {
            unsigned int v = 0;
            char hex[3] = {input[i + 1], input[i + 2], '\0'};
            std::sscanf(hex, "%2x", &v);
            out.push_back(static_cast<char>(v & 0xFFu));
            i += 2;
        } else if (input[i] == '+') {
            out.push_back(' ');
        } else {
            out.push_back(input[i]);
        }
    }
    return out;
}

std::string HtmlEntityDecodeStr(std::string_view input) {
    std::string out(input);
    auto repl = [&](std::string_view from, std::string_view to) {
        size_t pos = 0;
        while ((pos = out.find(from, pos)) != std::string::npos) {
            out.replace(pos, from.size(), to);
            pos += to.size();
        }
    };
    repl("&lt;", "<");
    repl("&gt;", ">");
    repl("&quot;", "\"");
    repl("&#39;", "'");
    repl("&apos;", "'");
    repl("&nbsp;", " ");
    repl("&amp;", "&");
    return out;
}

std::string BinaryEncodeStr(std::string_view input) {
    std::string out;
    out.reserve(input.size() * 9);
    for (size_t i = 0; i < input.size(); ++i) {
        if (i > 0) out.push_back(' ');
        unsigned char b = static_cast<unsigned char>(input[i]);
        for (int k = 7; k >= 0; --k) out.push_back(((b >> k) & 1u) ? '1' : '0');
    }
    return out;
}

std::string BinaryDecodeStr(std::string_view input, bool* ok_out) {
    std::string bits;
    for (char c : input) {
        if (c == '0' || c == '1') bits.push_back(c);
        else if (!std::isspace(static_cast<unsigned char>(c))) {
            if (ok_out) *ok_out = false;
            return {};
        }
    }
    if (bits.size() < 8 || (bits.size() % 8) != 0) {
        if (ok_out) *ok_out = false;
        return {};
    }
    std::string out;
    out.reserve(bits.size() / 8);
    for (size_t i = 0; i < bits.size(); i += 8) {
        uint8_t b = 0;
        for (int k = 0; k < 8; ++k) b = static_cast<uint8_t>((b << 1) | (bits[i + k] == '1' ? 1 : 0));
        out.push_back(static_cast<char>(b));
    }
    if (ok_out) *ok_out = !out.empty();
    return out;
}

std::string DecimalAsciiEncodeStr(std::string_view input) {
    std::string out;
    for (size_t i = 0; i < input.size(); ++i) {
        if (i > 0) out.push_back(' ');
        out += std::to_string(static_cast<unsigned int>(static_cast<unsigned char>(input[i])));
    }
    return out;
}

std::string DecimalAsciiDecodeStr(std::string_view input, bool* ok_out) {
    std::string norm(input);
    for (char& c : norm) {
        if (c == ',' || c == ';' || c == '\t' || c == '\r' || c == '\n') c = ' ';
    }
    std::istringstream iss(norm);
    std::string tok;
    std::string out;
    while (iss >> tok) {
        for (char c : tok) {
            if (!std::isdigit(static_cast<unsigned char>(c))) {
                if (ok_out) *ok_out = false;
                return {};
            }
        }
        int v = std::atoi(tok.c_str());
        if (v < 0 || v > 255) {
            if (ok_out) *ok_out = false;
            return {};
        }
        out.push_back(static_cast<char>(v));
    }
    if (ok_out) *ok_out = (out.size() >= 2);
    return out;
}

std::string MorseEncodeStr(std::string_view input) {
    std::string out;
    for (unsigned char raw : input) {
        if (raw == ' ') {
            if (!out.empty() && out.back() != ' ') out.push_back(' ');
            out += "/ ";
            continue;
        }
        char u = static_cast<char>(std::toupper(raw));
        for (const auto& mp : kMorseTable) {
            if (mp.ch == u) {
                if (!out.empty() && out.back() != ' ') out.push_back(' ');
                out += mp.code;
                break;
            }
        }
    }
    return utils::Trim(out);
}

std::string MorseDecodeStr(std::string_view input, bool* ok_out) {
    std::string out;
    size_t valid_tokens = 0;
    std::istringstream iss{std::string(input)};
    std::string tok;
    while (iss >> tok) {
        if (tok == "/" || tok == "|") {
            out.push_back(' ');
            continue;
        }
        bool matched = false;
        for (const auto& mp : kMorseTable) {
            if (tok == mp.code) {
                out.push_back(mp.ch);
                ++valid_tokens;
                matched = true;
                break;
            }
        }
        if (!matched) {
            if (ok_out) *ok_out = false;
            return {};
        }
    }
    if (ok_out) *ok_out = (valid_tokens >= 2);
    return out;
}

std::string ReverseStr(std::string_view input) {
    std::string out(input);
    std::reverse(out.begin(), out.end());
    return out;
}

std::string CaesarShift(std::string_view input, int shift) {
    const int s = ((shift % 26) + 26) % 26;
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        if (c >= 'A' && c <= 'Z') out.push_back(static_cast<char>('A' + (c - 'A' + s) % 26));
        else if (c >= 'a' && c <= 'z') out.push_back(static_cast<char>('a' + (c - 'a' + s) % 26));
        else out.push_back(c);
    }
    return out;
}

std::vector<ScoredCandidate> CaesarAllShifts(std::string_view input) {
    std::vector<ScoredCandidate> list;
    list.reserve(25);
    for (int sh = 1; sh <= 25; ++sh) {
        ScoredCandidate sc;
        sc.label = "ROT-" + std::to_string(sh);
        sc.text = CaesarShift(input, sh);
        sc.score = ScoreReadableText(sc.text, &sc.has_flag);
        list.push_back(std::move(sc));
    }
    std::sort(list.begin(), list.end(), [](const ScoredCandidate& a, const ScoredCandidate& b) {
        return a.score > b.score;
    });
    return list;
}

std::string Rot47Transform(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        if (c >= 33 && c <= 126) out.push_back(static_cast<char>(33 + ((c - 33 + 47) % 94)));
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string AtbashTransform(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        if (c >= 'A' && c <= 'Z') out.push_back(static_cast<char>('Z' - (c - 'A')));
        else if (c >= 'a' && c <= 'z') out.push_back(static_cast<char>('z' - (c - 'a')));
        else out.push_back(c);
    }
    return out;
}

std::string VigenereTransform(std::string_view input, std::string_view key, bool decrypt) {
    std::string kletters;
    for (unsigned char c : key) {
        if (std::isalpha(c)) kletters.push_back(static_cast<char>(std::toupper(c)));
    }
    if (kletters.empty()) return std::string(input);

    std::string out;
    out.reserve(input.size());
    size_t ki = 0;
    for (char c : input) {
        if (c >= 'A' && c <= 'Z') {
            int k = kletters[ki++ % kletters.size()] - 'A';
            if (decrypt) k = 26 - k;
            out.push_back(static_cast<char>('A' + (c - 'A' + k) % 26));
        } else if (c >= 'a' && c <= 'z') {
            int k = kletters[ki++ % kletters.size()] - 'A';
            if (decrypt) k = 26 - k;
            out.push_back(static_cast<char>('a' + (c - 'a' + k) % 26));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string RailFenceDecode(std::string_view input, int rails) {
    if (rails < 2 || input.size() < 2) return std::string(input);
    const size_t n = input.size();
    std::vector<int> row_of(n, 0);
    int r = 0;
    int dir = 1;
    for (size_t i = 0; i < n; ++i) {
        row_of[i] = r;
        if (r == 0) dir = 1;
        else if (r == rails - 1) dir = -1;
        r += dir;
    }
    std::vector<size_t> row_counts(static_cast<size_t>(rails), 0);
    for (int rr : row_of) ++row_counts[static_cast<size_t>(rr)];

    std::vector<size_t> row_pos(static_cast<size_t>(rails), 0);
    size_t off = 0;
    for (int rr = 0; rr < rails; ++rr) {
        row_pos[static_cast<size_t>(rr)] = off;
        off += row_counts[static_cast<size_t>(rr)];
    }

    std::string out(n, '\0');
    for (size_t i = 0; i < n; ++i) {
        out[i] = input[row_pos[static_cast<size_t>(row_of[i])]++];
    }
    return out;
}

std::string XorTransform(std::string_view input, std::string_view key, bool input_is_hex, bool key_is_hex, bool output_hex) {
    bool ok1 = true, ok2 = true;
    std::string data = input_is_hex ? HexDecodeStr(input, &ok1) : std::string(input);
    std::string kbytes = key_is_hex ? HexDecodeStr(key, &ok2) : std::string(key);
    if (!ok1 || !ok2 || data.empty() || kbytes.empty()) return {};

    std::string res(data.size(), '\0');
    for (size_t i = 0; i < data.size(); ++i) {
        res[i] = static_cast<char>(static_cast<unsigned char>(data[i]) ^
                                   static_cast<unsigned char>(kbytes[i % kbytes.size()]));
    }
    return output_hex ? HexEncodeStr(res, false) : res;
}

std::vector<ScoredCandidate> AnalyzeSingleByteXor(std::string_view input, bool input_is_hex, size_t top_n) {
    bool ok = true;
    std::string data = input_is_hex ? HexDecodeStr(input, &ok) : std::string(input);
    if (!ok || data.empty()) return {};

    std::vector<ScoredCandidate> cands;
    cands.reserve(256);
    for (int k = 1; k < 256; ++k) {
        std::string plain(data.size(), '\0');
        for (size_t i = 0; i < data.size(); ++i) {
            plain[i] = static_cast<char>(static_cast<unsigned char>(data[i]) ^ static_cast<uint8_t>(k));
        }
        ScoredCandidate sc;
        char lbl[32];
        if (k >= 0x20 && k <= 0x7E) std::snprintf(lbl, sizeof(lbl), "0x%02X ('%c')", k, static_cast<char>(k));
        else std::snprintf(lbl, sizeof(lbl), "0x%02X", k);
        sc.label = lbl;
        sc.text = plain;
        sc.score = ScoreReadableText(plain, &sc.has_flag);
        cands.push_back(std::move(sc));
    }
    std::sort(cands.begin(), cands.end(), [](const ScoredCandidate& a, const ScoredCandidate& b) {
        return a.score > b.score;
    });
    if (cands.size() > top_n) cands.resize(top_n);
    return cands;
}

MagicDecodeResult MagicAutoDecode(std::string_view input, int max_depth) {
    MagicDecodeResult res;
    std::string cur = utils::Trim(input);
    res.final_text = cur;
    if (cur.empty()) return res;

    for (int step = 0; step < std::clamp(max_depth, 1, 12); ++step) {
        bool progressed = false;

        if (cur.find('%') != std::string::npos) {
            std::string u = UrlDecodeStr(cur);
            if (u != cur && IsMostlyPrintable(u)) {
                res.steps.push_back({"URL Decode", u});
                cur = std::move(u);
                progressed = true;
                continue;
            }
        }

        bool ok = false;
        std::string bin_d = BinaryDecodeStr(cur, &ok);
        if (ok && IsMostlyPrintable(bin_d)) {
            res.steps.push_back({"Binary (8-bit)", bin_d});
            cur = std::move(bin_d);
            progressed = true;
            continue;
        }

        std::string morse_d = MorseDecodeStr(cur, &ok);
        if (ok && IsMostlyPrintable(morse_d)) {
            res.steps.push_back({"Morse Code", morse_d});
            cur = std::move(morse_d);
            progressed = true;
            continue;
        }

        std::string hex_d = HexDecodeStr(cur, &ok);
        if (ok && hex_d.size() >= 3 && IsMostlyPrintable(hex_d)) {
            res.steps.push_back({"Hex (Base16)", hex_d});
            cur = std::move(hex_d);
            progressed = true;
            continue;
        }

        std::string dec_d = DecimalAsciiDecodeStr(cur, &ok);
        if (ok && dec_d.size() >= 3 && IsMostlyPrintable(dec_d) && cur.find(' ') != std::string::npos) {
            res.steps.push_back({"Decimal ASCII", dec_d});
            cur = std::move(dec_d);
            progressed = true;
            continue;
        }

        bool all_b32_chars = (cur.size() >= 8);
        for (unsigned char c : cur) {
            if (std::isspace(c) || c == '=') continue;
            if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7'))) {
                all_b32_chars = false;
                break;
            }
        }
        if (all_b32_chars) {
            std::string b32_d = Base32DecodeStr(cur, &ok);
            if (ok && b32_d.size() >= 3 && IsMostlyPrintable(b32_d)) {
                res.steps.push_back({"Base32", b32_d});
                cur = std::move(b32_d);
                progressed = true;
                continue;
            }
        }

        if (cur.size() >= 8 && cur.find(' ') == std::string::npos) {
            std::string b64_d = Base64DecodeStr(cur, &ok);
            if (ok && b64_d.size() >= 3 && IsMostlyPrintable(b64_d) && b64_d != cur) {
                bool likely_plain_word = true;
                for (unsigned char c : cur) {
                    if (!std::isalpha(c)) {
                        likely_plain_word = false;
                        break;
                    }
                }
                if (!likely_plain_word || b64_d.find('{') != std::string::npos || b64_d.find(' ') != std::string::npos) {
                    res.steps.push_back({"Base64", b64_d});
                    cur = std::move(b64_d);
                    progressed = true;
                    continue;
                }
            }
        }

        if (!progressed) break;
    }

    res.final_text = cur;
    return res;
}

MultiHashResult ComputeAllHashes(std::string_view input, std::string_view hmac_key) {
    MultiHashResult out;
    const auto* ptr = reinterpret_cast<const uint8_t*>(input.data());
    out.md5 = utils::ComputeMd5Hex(input);
    out.sha1 = ComputeBCryptHashHex(BCRYPT_SHA1_ALGORITHM, ptr, input.size());
    out.sha256 = utils::ComputeSha256Hex(input);
    out.sha512 = ComputeBCryptHashHex(BCRYPT_SHA512_ALGORITHM, ptr, input.size());
    char cbuf[16];
    std::snprintf(cbuf, sizeof(cbuf), "%08x", ctf_forensics::ComputeCrc32(ptr, input.size()));
    out.crc32 = cbuf;
    if (!hmac_key.empty()) {
        const std::string raw = ctf_web::ComputeHmacSha256Raw(hmac_key, input);
        out.hmac_sha256 = HexEncodeStr(raw, false);
    }
    return out;
}

std::vector<std::string> IdentifyHashFormat(std::string_view sample) {
    std::vector<std::string> res;
    std::string s = utils::Trim(sample);
    if (s.empty()) return res;

    if (s.rfind("$2a$", 0) == 0 || s.rfind("$2b$", 0) == 0 || s.rfind("$2y$", 0) == 0) {
        res.push_back("bcrypt (Blowfish) — 60 chars");
        return res;
    }
    if (s.rfind("$argon2", 0) == 0) {
        res.push_back("Argon2id / Argon2i / Argon2d");
        return res;
    }
    if (s.rfind("$6$", 0) == 0) {
        res.push_back("Unix sha512crypt ($6$)");
        return res;
    }
    if (s.rfind("$5$", 0) == 0) {
        res.push_back("Unix sha256crypt ($5$)");
        return res;
    }
    if (s.rfind("$1$", 0) == 0) {
        res.push_back("Unix md5crypt ($1$)");
        return res;
    }
    if (s.rfind("pbkdf2:", 0) == 0 || s.rfind("pbkdf2_sha256$", 0) == 0) {
        res.push_back("PBKDF2 (Django / Werkzeug)");
        return res;
    }
    if (s.rfind("eyJ", 0) == 0 && s.find('.') != std::string::npos) {
        res.push_back("JWT (JSON Web Token) — inspect in WEB -> JWT Inspector");
        return res;
    }

    bool all_hex = true;
    for (unsigned char c : s) {
        if (!std::isxdigit(c)) {
            all_hex = false;
            break;
        }
    }
    if (all_hex) {
        switch (s.size()) {
            case 8: res.push_back("CRC32 / Adler32 (32-bit hex)"); break;
            case 16: res.push_back("MySQL323 / Half-MD5 / 64-bit hex"); break;
            case 32:
                res.push_back("MD5 (128-bit)");
                res.push_back("NTLM / MD4 (128-bit)");
                break;
            case 40:
                res.push_back("SHA-1 (160-bit)");
                res.push_back("RIPEMD-160 / MySQL5");
                break;
            case 56: res.push_back("SHA-224 / SHA3-224 (224-bit)"); break;
            case 64:
                res.push_back("SHA-256 (256-bit)");
                res.push_back("SHA3-256 / BLAKE2s");
                break;
            case 96: res.push_back("SHA-384 (384-bit)"); break;
            case 128:
                res.push_back("SHA-512 (512-bit)");
                res.push_back("Whirlpool / BLAKE2b");
                break;
            default:
                res.push_back("Raw hexadecimal byte string (" + std::to_string(s.size() / 2) + " bytes)");
                break;
        }
    } else {
        res.push_back("Non-hex format (possibly Base64/Base32/custom encoding — try Magic Auto-Decode)");
    }
    return res;
}

BaseConvertResult ConvertNumberBase(std::string_view input) {
    BaseConvertResult res;
    std::string s = utils::Trim(input);
    if (s.empty()) return res;

    uint64_t val = 0;
    bool parsed = false;
    try {
        if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) {
            val = std::stoull(s.substr(2), nullptr, 16);
            parsed = true;
        } else if (s.rfind("0b", 0) == 0 || s.rfind("0B", 0) == 0) {
            val = std::stoull(s.substr(2), nullptr, 2);
            parsed = true;
        } else if (s.rfind("0o", 0) == 0 || s.rfind("0O", 0) == 0) {
            val = std::stoull(s.substr(2), nullptr, 8);
            parsed = true;
        } else {
            bool all_dec = true;
            for (char c : s) {
                if (!std::isdigit(static_cast<unsigned char>(c))) { all_dec = false; break; }
            }
            if (all_dec) {
                val = std::stoull(s, nullptr, 10);
                parsed = true;
            }
        }
    } catch (...) {
        parsed = false;
    }

    if (!parsed) return res;
    res.ok = true;
    res.dec_str = std::to_string(val);
    char hbuf[32], obuf[32];
    std::snprintf(hbuf, sizeof(hbuf), "0x%llx", static_cast<unsigned long long>(val));
    std::snprintf(obuf, sizeof(obuf), "0o%llo", static_cast<unsigned long long>(val));
    res.hex_str = hbuf;
    res.oct_str = obuf;

    std::string b;
    uint64_t tmp = val;
    if (tmp == 0) b = "0";
    while (tmp > 0) {
        b.push_back((tmp & 1u) ? '1' : '0');
        tmp >>= 1u;
    }
    std::reverse(b.begin(), b.end());
    res.bin_str = "0b" + b;

    std::string ascii;
    for (int shift = 56; shift >= 0; shift -= 8) {
        uint8_t byte = static_cast<uint8_t>((val >> shift) & 0xFFu);
        if (byte == 0 && ascii.empty()) continue;
        ascii.push_back((byte >= 0x20 && byte <= 0x7E) ? static_cast<char>(byte) : '.');
    }
    res.ascii_str = ascii;
    return res;
}

RsaMathResult ComputeRsaMath(uint64_t p, uint64_t q, uint64_t e, uint64_t ciphertext, bool has_ciphertext) {
    RsaMathResult res;
    if (p < 2 || q < 2 || e < 2) {
        res.error = "p, q, e must be >= 2";
        return res;
    }
    const unsigned __int128 n128 = static_cast<unsigned __int128>(p) * static_cast<unsigned __int128>(q);
    if (n128 > 0xFFFFFFFFFFFFFFFFULL) {
        res.error = "n = p * q exceeds 64-bit integer range (use smaller educational parameters)";
        return res;
    }
    res.n = static_cast<uint64_t>(n128);
    res.phi = (p - 1) * (q - 1);
    res.gcd_val = Gcd64(e, res.phi);
    if (res.gcd_val != 1) {
        res.error = "e and phi(n) are not coprime (gcd != 1)";
        return res;
    }
    if (!ModInv64(e, res.phi, res.d)) {
        res.error = "Modular inverse d does not exist";
        return res;
    }
    res.ok = true;
    if (has_ciphertext) {
        res.has_decrypted = true;
        res.decrypted_m = PowMod64(ciphertext, res.d, res.n);
        char hbuf[32];
        std::snprintf(hbuf, sizeof(hbuf), "0x%llx", static_cast<unsigned long long>(res.decrypted_m));
        res.decrypted_hex = hbuf;
        std::string asc;
        for (int shift = 56; shift >= 0; shift -= 8) {
            uint8_t byte = static_cast<uint8_t>((res.decrypted_m >> shift) & 0xFFu);
            if (byte == 0 && asc.empty()) continue;
            asc.push_back((byte >= 0x20 && byte <= 0x7E) ? static_cast<char>(byte) : '.');
        }
        res.decrypted_ascii = asc;
    }
    return res;
}

}
