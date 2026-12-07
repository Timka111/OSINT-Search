#include "core/crypto_utils.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <vector>

namespace osint::utils {

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::string Trim(std::string_view s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return std::string(s.substr(start, end - start));
}

std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

std::string DigitsOnly(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char ch : s) {
        if (std::isdigit(ch)) {
            out.push_back(static_cast<char>(ch));
        }
    }
    return out;
}

bool ContainsInsensitive(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return true;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](char a, char b) {
            return std::tolower(static_cast<unsigned char>(a)) ==
                   std::tolower(static_cast<unsigned char>(b));
        });
    return it != haystack.end();
}

std::string ReplaceAll(std::string str, std::string_view from, std::string_view to) {
    if (from.empty()) return str;
    size_t pos = 0;
    while ((pos = str.find(from, pos)) != std::string::npos) {
        str.replace(pos, from.size(), to);
        pos += to.size();
    }
    return str;
}

std::string UrlEncode(std::string_view value) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(value.size() * 3);
    for (unsigned char c : value) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else if (c == ' ') {
            out.push_back('+');
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

namespace {

std::string ComputeWinBCryptHash(std::string_view input, LPCWSTR alg_id) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    DWORD cbHashObj = 0;
    DWORD cbData = 0;
    DWORD cbHash = 0;

    if (BCryptOpenAlgorithmProvider(&hAlg, alg_id, nullptr, 0) < 0) {
        return {};
    }

    auto cleanup = [&]() {
        if (hHash) BCryptDestroyHash(hHash);
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    };

    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&cbHashObj), sizeof(DWORD), &cbData, 0) < 0 ||
        BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&cbHash), sizeof(DWORD), &cbData, 0) < 0) {
        cleanup();
        return {};
    }

    std::vector<UCHAR> hashObj(cbHashObj);
    std::vector<UCHAR> hashBytes(cbHash);

    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), cbHashObj, nullptr, 0, 0) < 0) {
        cleanup();
        return {};
    }

    if (!input.empty()) {
        if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                           static_cast<ULONG>(input.size()), 0) < 0) {
            cleanup();
            return {};
        }
    }

    if (BCryptFinishHash(hHash, hashBytes.data(), cbHash, 0) < 0) {
        cleanup();
        return {};
    }

    cleanup();

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(cbHash * 2);
    for (UCHAR b : hashBytes) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

}

std::string ComputeMd5Hex(std::string_view input) {
    return ComputeWinBCryptHash(input, BCRYPT_MD5_ALGORITHM);
}

std::string ComputeSha256Hex(std::string_view input) {
    return ComputeWinBCryptHash(input, BCRYPT_SHA256_ALGORITHM);
}

std::string NowTimeHms() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_local{};
    localtime_s(&tm_local, &tt);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tm_local.tm_hour, tm_local.tm_min, tm_local.tm_sec);
    return std::string(buf);
}

std::string NowTimestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_local{};
    localtime_s(&tm_local, &tt);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
                  tm_local.tm_year + 1900, tm_local.tm_mon + 1, tm_local.tm_mday,
                  tm_local.tm_hour, tm_local.tm_min, tm_local.tm_sec);
    return std::string(buf);
}

std::string DecodeHtmlEntities(std::string_view text) {
    std::string out(text);
    out = ReplaceAll(std::move(out), "&amp;", "&");
    out = ReplaceAll(std::move(out), "&lt;", "<");
    out = ReplaceAll(std::move(out), "&gt;", ">");
    out = ReplaceAll(std::move(out), "&quot;", "\"");
    out = ReplaceAll(std::move(out), "&#39;", "'");
    out = ReplaceAll(std::move(out), "&apos;", "'");
    out = ReplaceAll(std::move(out), "&#x27;", "'");
    out = ReplaceAll(std::move(out), "&nbsp;", " ");
    return out;
}

std::string ExtractHtmlTitle(std::string_view html) {
    const std::string lower = ToLowerAscii(html);
    const size_t open_pos = lower.find("<title");
    if (open_pos == std::string::npos) return {};
    const size_t gt = lower.find('>', open_pos);
    if (gt == std::string::npos) return {};
    const size_t close_pos = lower.find("</title>", gt + 1);
    if (close_pos == std::string::npos || close_pos <= gt + 1) return {};
    return SanitizeSingleLine(DecodeHtmlEntities(html.substr(gt + 1, close_pos - (gt + 1))), 160);
}

std::string ExtractMetaContent(std::string_view html, std::string_view key) {
    const std::string lower_html = ToLowerAscii(html);
    const std::string lower_key = ToLowerAscii(key);

    size_t pos = 0;
    while ((pos = lower_html.find("<meta", pos)) != std::string::npos) {
        const size_t end_tag = lower_html.find('>', pos);
        if (end_tag == std::string::npos) break;
        const std::string_view tag_lower(lower_html.data() + pos, end_tag - pos + 1);
        const std::string_view tag_raw(html.data() + pos, end_tag - pos + 1);

        if (tag_lower.find("\"" + lower_key + "\"") != std::string::npos ||
            tag_lower.find("'" + lower_key + "'") != std::string::npos) {
            size_t content_pos = tag_lower.find("content=");
            if (content_pos != std::string::npos) {
                content_pos += 8;
                if (content_pos < tag_raw.size()) {
                    const char quote = tag_raw[content_pos];
                    if (quote == '"' || quote == '\'') {
                        const size_t val_start = content_pos + 1;
                        const size_t val_end = tag_raw.find(quote, val_start);
                        if (val_end != std::string::npos) {
                            return SanitizeSingleLine(
                                DecodeHtmlEntities(tag_raw.substr(val_start, val_end - val_start)), 220);
                        }
                    }
                }
            }
        }
        pos = end_tag + 1;
    }
    return {};
}

std::string SanitizeSingleLine(std::string_view text, size_t max_len) {
    std::string out;
    out.reserve(std::min(text.size(), max_len));
    bool prev_space = true;
    for (unsigned char ch : text) {
        if (ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ') {
            if (!prev_space) {
                out.push_back(' ');
                prev_space = true;
            }
        } else if (ch >= 0x20 || ch >= 0x80) {
            out.push_back(static_cast<char>(ch));
            prev_space = false;
        }
        if (out.size() >= max_len) {
            out.append("...");
            break;
        }
    }
    return Trim(out);
}

TargetKind DetectTargetKind(std::string_view input) {
    std::string s = Trim(input);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        s = Trim(s.substr(1, s.size() - 2));
    }
    if (s.empty()) return TargetKind::Username;

    if (s.find('@') != std::string::npos && s.find(' ') == std::string::npos) {
        if (s.front() == '@') {
            return TargetKind::Username;
        }
        if (s.find('.') != std::string::npos) {
            return TargetKind::Email;
        }
    }

    bool only_phone_chars = true;
    int digit_count = 0;
    for (unsigned char ch : s) {
        if (std::isdigit(ch)) {
            ++digit_count;
        } else if (ch != '+' && ch != '-' && ch != '(' && ch != ')' && ch != ' ' && ch != '.') {
            only_phone_chars = false;
            break;
        }
    }
    if (only_phone_chars && digit_count >= 7 && digit_count <= 16) {
        return TargetKind::Phone;
    }

    std::string lower = ToLowerAscii(s);
    auto ends_with = [&](std::string_view suffix) {
        return lower.size() >= suffix.size() &&
               lower.compare(lower.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    if (ends_with(".png") || ends_with(".jpg") || ends_with(".jpeg") ||
        ends_with(".bmp") || ends_with(".webp") || ends_with(".gif") ||
        ends_with(".tif") || ends_with(".tiff") || ends_with(".heic")) {
        if (lower.rfind("http://", 0) != 0 && lower.rfind("https://", 0) != 0) {
            return TargetKind::Image;
        }
    }

    if (lower.rfind("https://t.me/", 0) == 0 || lower.rfind("http://t.me/", 0) == 0 ||
        lower.rfind("t.me/", 0) == 0 || lower.rfind("https://telegram.me/", 0) == 0 ||
        lower.rfind("telegram.me/", 0) == 0) {
        return TargetKind::Telegram;
    }
    if (lower.rfind("http://", 0) == 0 || lower.rfind("https://", 0) == 0) {
        return TargetKind::DomainOrIp;
    }
    if (s.find(':') != std::string::npos && s.find(' ') == std::string::npos) {
        return TargetKind::DomainOrIp;
    }
    if (s.find('.') != std::string::npos && s.find(' ') == std::string::npos) {
        bool all_ip = true;
        for (unsigned char c : s) {
            if (!std::isdigit(c) && c != '.') {
                all_ip = false;
                break;
            }
        }
        if (all_ip) return TargetKind::DomainOrIp;

        const size_t last_dot = lower.rfind('.');
        const std::string tld = lower.substr(last_dot + 1);
        if (tld.size() >= 2 && tld.size() <= 10) {
            return TargetKind::DomainOrIp;
        }
    }

    if (s.find(' ') != std::string::npos && s.find('@') == std::string::npos &&
        s.find('/') == std::string::npos && s.find('\\') == std::string::npos &&
        s.find(':') == std::string::npos) {
        int words = 0;
        bool valid_fio_shape = true;
        size_t pos = 0;
        while (pos < s.size()) {
            while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) ++pos;
            if (pos >= s.size()) break;
            size_t end = pos;
            while (end < s.size() && !std::isspace(static_cast<unsigned char>(s[end]))) {
                unsigned char ch = static_cast<unsigned char>(s[end]);
                if (ch < 0x80 && !std::isalpha(ch) && ch != '-' && ch != '.') {
                    valid_fio_shape = false;
                    break;
                }
                ++end;
            }
            if (!valid_fio_shape || (end - pos) < 1) {
                valid_fio_shape = false;
                break;
            }
            ++words;
            pos = end;
        }
        if (valid_fio_shape && words >= 2 && words <= 4) {
            return TargetKind::FullName;
        }
    }

    if (s.find(' ') == std::string::npos && s.find('@') == std::string::npos &&
        s.find('/') == std::string::npos && s.find('.') == std::string::npos &&
        s.size() >= 6) {
        bool pure_cyr = true;
        for (size_t i = 0; i < s.size(); ++i) {
            unsigned char b = static_cast<unsigned char>(s[i]);
            if (b == '-') continue;
            if ((b == 0xD0 || b == 0xD1) && i + 1 < s.size()) {
                ++i;
                continue;
            }
            pure_cyr = false;
            break;
        }
        if (pure_cyr) {
            return TargetKind::FullName;
        }
    }

    return TargetKind::Username;
}

std::string TargetKindLabel(TargetKind kind) {
    switch (kind) {
        case TargetKind::Auto: return "AUTO";
        case TargetKind::Phone: return "PHONE";
        case TargetKind::Username: return "USERNAME";
        case TargetKind::Email: return "EMAIL";
        case TargetKind::DomainOrIp: return "DOMAIN/IP";
        case TargetKind::Image: return "PHOTO/IMG";
        case TargetKind::Telegram: return "TELEGRAM";
        case TargetKind::GeoInt: return "GEOINT";
        case TargetKind::FullName: return "FIO / NAME";
    }
    return "UNKNOWN";
}

std::string MatchStatusLabel(MatchStatus status) {
    switch (status) {
        case MatchStatus::Confirmed: return "CONFIRMED";
        case MatchStatus::Probable: return "PROBABLE";
        case MatchStatus::NotFound: return "NOT FOUND";
        case MatchStatus::BlockedOrWaf: return "WAF/LIMIT";
        case MatchStatus::Error: return "ERROR";
    }
    return "UNKNOWN";
}

std::string SearchCountryLabel(SearchCountry country) {
    switch (country) {
        case SearchCountry::Auto: return "Авто (по коду)";
        case SearchCountry::Russia: return "Россия (+7)";
        case SearchCountry::Belarus: return "Беларусь (+375)";
        case SearchCountry::Ukraine: return "Украина (+380)";
        case SearchCountry::Kazakhstan: return "Казахстан (+7 7XX)";
        case SearchCountry::Uzbekistan: return "Узбекистан (+998)";
        case SearchCountry::Azerbaijan: return "Азербайджан (+994)";
        case SearchCountry::Armenia: return "Армения (+374)";
        case SearchCountry::Georgia: return "Грузия (+995)";
        case SearchCountry::Kyrgyzstan: return "Кыргызстан (+996)";
        case SearchCountry::Moldova: return "Молдова (+373)";
        case SearchCountry::Poland: return "Польша (+48)";
        case SearchCountry::Germany: return "Германия (+49)";
        case SearchCountry::Turkey: return "Турция (+90)";
        case SearchCountry::UK: return "Великобритания (+44)";
        case SearchCountry::USA: return "США / Канада (+1)";
    }
    return "Авто (по коду)";
}

std::string SearchCountryGoogleGl(SearchCountry country) {
    switch (country) {
        case SearchCountry::Auto: return {};
        case SearchCountry::Russia: return "ru";
        case SearchCountry::Belarus: return "by";
        case SearchCountry::Ukraine: return "ua";
        case SearchCountry::Kazakhstan: return "kz";
        case SearchCountry::Uzbekistan: return "uz";
        case SearchCountry::Azerbaijan: return "az";
        case SearchCountry::Armenia: return "am";
        case SearchCountry::Georgia: return "ge";
        case SearchCountry::Kyrgyzstan: return "kg";
        case SearchCountry::Moldova: return "md";
        case SearchCountry::Poland: return "pl";
        case SearchCountry::Germany: return "de";
        case SearchCountry::Turkey: return "tr";
        case SearchCountry::UK: return "uk";
        case SearchCountry::USA: return "us";
    }
    return {};
}

std::string SearchCountryYandexDomain(SearchCountry country) {
    switch (country) {
        case SearchCountry::Belarus: return "yandex.by";
        case SearchCountry::Kazakhstan: return "yandex.kz";
        case SearchCountry::Uzbekistan: return "yandex.uz";
        case SearchCountry::Turkey: return "yandex.com.tr";
        default: return "yandex.ru";
    }
}

bool OpenUrlInBrowser(std::string_view url) {
    if (url.empty()) return false;
    std::wstring wurl = Utf8ToWide(url);
    HINSTANCE res = ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(res) > 32;
}

}
