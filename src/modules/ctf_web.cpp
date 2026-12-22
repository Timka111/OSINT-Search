#include "modules/ctf_web.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"

#include <nlohmann/json.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <regex>
#include <set>
#include <sstream>

namespace osint::ctf_web {

namespace {

std::string NormalizeUrl(std::string_view raw) {
    std::string u = utils::Trim(raw);
    if (u.empty()) return {};
    const std::string low = utils::ToLowerAscii(u);
    if (low.rfind("http://", 0) != 0 && low.rfind("https://", 0) != 0) {
        u = "https://" + u;
    }
    return u;
}

std::string ExtractOriginUrl(std::string_view url) {
    std::string u = NormalizeUrl(url);
    const size_t scheme = u.find("://");
    if (scheme == std::string::npos) return u;
    const size_t slash = u.find('/', scheme + 3);
    if (slash == std::string::npos) return u;
    return u.substr(0, slash);
}

std::string FormatUnixTimeUtc(long long ts) {
    if (ts <= 0) return {};
    std::time_t tt = static_cast<std::time_t>(ts);
    std::tm gmt{};
    if (gmtime_s(&gmt, &tt) != 0) return std::to_string(ts);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
                  gmt.tm_year + 1900, gmt.tm_mon + 1, gmt.tm_mday,
                  gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
    return buf;
}

void AppendUniqueStr(std::vector<std::string>& vec, std::string val, size_t max_count) {
    val = utils::Trim(val);
    if (val.empty() || vec.size() >= max_count) return;
    for (const auto& ex : vec) {
        if (ex == val) return;
    }
    vec.push_back(std::move(val));
}

void AnalyzeHtmlAndSecurity(WebInspectorResult& out) {
    auto get_hdr = [&](std::string_view key) -> std::string {
        auto it = out.response_headers.find(utils::ToLowerAscii(key));
        return it != out.response_headers.end() ? it->second : std::string{};
    };

    out.server_banner = get_hdr("server");
    const std::string powered = get_hdr("x-powered-by");
    if (!out.server_banner.empty()) AppendUniqueStr(out.technologies, "Server: " + out.server_banner, 16);
    if (!powered.empty()) AppendUniqueStr(out.technologies, "Powered-By: " + powered, 16);

    struct SecRule { const char* hdr; const char* note_ok; const char* note_miss; };
    static constexpr SecRule kRules[] = {
        {"strict-transport-security", "HSTS enabled", "Missing HSTS header"},
        {"content-security-policy", "CSP policy configured", "Missing Content-Security-Policy"},
        {"x-frame-options", "Clickjacking framing restricted", "Missing X-Frame-Options"},
        {"x-content-type-options", "MIME sniffing prevented", "Missing X-Content-Type-Options: nosniff"},
        {"referrer-policy", "Referrer policy set", "Missing Referrer-Policy"},
        {"permissions-policy", "Browser permissions restricted", "Missing Permissions-Policy"},
        {"access-control-allow-origin", "CORS header present", "No CORS header (same-origin default)"}
    };
    for (const auto& r : kRules) {
        std::string v = get_hdr(r.hdr);
        HeaderAuditItem item;
        item.header_name = r.hdr;
        item.value = v;
        if (!v.empty()) {
            item.ok = true;
            item.status = "SET";
            item.note = r.note_ok;
            if (std::string_view(r.hdr) == "access-control-allow-origin" && v == "*") {
                item.ok = false;
                item.status = "WILDCARD";
                item.note = "CORS allows all origins (*)";
            }
        } else {
            item.ok = (std::string_view(r.hdr) == "access-control-allow-origin");
            item.status = item.ok ? "DEFAULT" : "MISSING";
            item.note = r.note_miss;
        }
        out.security_audit.push_back(std::move(item));
    }

    const std::string cookie = get_hdr("set-cookie");
    if (!cookie.empty()) {
        const std::string clow = utils::ToLowerAscii(cookie);
        const bool has_http = clow.find("httponly") != std::string::npos;
        const bool has_sec = clow.find("secure") != std::string::npos;
        const bool has_ss = clow.find("samesite") != std::string::npos;
        HeaderAuditItem ci;
        ci.header_name = "set-cookie";
        ci.value = utils::SanitizeSingleLine(cookie, 120);
        ci.ok = has_http && has_sec && has_ss;
        ci.status = ci.ok ? "HARDENED" : "CHECK";
        ci.note = std::string("HttpOnly=") + (has_http ? "yes" : "no") +
                  ", Secure=" + (has_sec ? "yes" : "no") +
                  ", SameSite=" + (has_ss ? "yes" : "no");
        out.security_audit.push_back(std::move(ci));
    }

    if (out.response_body.empty()) return;
    const std::string sample = out.response_body.size() > 160000
        ? out.response_body.substr(0, 160000)
        : out.response_body;
    const std::string slow = utils::ToLowerAscii(sample);

    if (slow.find("wp-content") != std::string::npos) AppendUniqueStr(out.technologies, "WordPress", 16);
    if (slow.find("__next_data__") != std::string::npos || slow.find("/_next/") != std::string::npos) AppendUniqueStr(out.technologies, "Next.js", 16);
    if (slow.find("ng-version") != std::string::npos) AppendUniqueStr(out.technologies, "Angular", 16);
    if (slow.find("data-reactroot") != std::string::npos || slow.find("react") != std::string::npos) AppendUniqueStr(out.technologies, "React", 16);
    if (slow.find("vue") != std::string::npos) AppendUniqueStr(out.technologies, "Vue.js", 16);
    if (slow.find("csrfmiddlewaretoken") != std::string::npos) AppendUniqueStr(out.technologies, "Django", 16);
    if (slow.find("laravel") != std::string::npos) AppendUniqueStr(out.technologies, "Laravel", 16);
    if (slow.find("flask") != std::string::npos || slow.find("werkzeug") != std::string::npos) AppendUniqueStr(out.technologies, "Flask / Werkzeug", 16);
    if (slow.find("swagger") != std::string::npos || slow.find("openapi") != std::string::npos) AppendUniqueStr(out.technologies, "OpenAPI / Swagger", 16);

    try {
        std::smatch tm;
        std::regex title_re(R"(<title[^>]*>([^<]{1,200})</title>)", std::regex::icase);
        if (std::regex_search(sample, tm, title_re) && tm.size() >= 2) {
            out.page_title = utils::SanitizeSingleLine(tm[1].str(), 140);
        }

        std::regex comment_re(R"(<!--([\s\S]{1,400}?)-->)");
        for (std::sregex_iterator it(sample.begin(), sample.end(), comment_re), end; it != end; ++it) {
            AppendUniqueStr(out.html_comments, utils::SanitizeSingleLine((*it)[1].str(), 220), 40);
        }

        std::regex href_re(R"re((?:href|action)\s*=\s*["']([^"'#]{1,220})["'])re", std::regex::icase);
        for (std::sregex_iterator it(sample.begin(), sample.end(), href_re), end; it != end; ++it) {
            AppendUniqueStr(out.extracted_links, (*it)[1].str(), 60);
        }

        std::regex form_re(R"(<form[^>]{0,240}>)", std::regex::icase);
        for (std::sregex_iterator it(sample.begin(), sample.end(), form_re), end; it != end; ++it) {
            AppendUniqueStr(out.extracted_forms, utils::SanitizeSingleLine((*it)[0].str(), 180), 24);
        }

        std::regex script_re(R"re(<script[^>]+src\s*=\s*["']([^"']{1,220})["'])re", std::regex::icase);
        for (std::sregex_iterator it(sample.begin(), sample.end(), script_re), end; it != end; ++it) {
            AppendUniqueStr(out.extracted_scripts, (*it)[1].str(), 40);
        }

        std::regex flag_re(R"((?:^|[^A-Za-z0-9])((?:flag|ctf|htb|picoctf|ductf|thm|cybr|uctf)\{[^\}\r\n]{2,120}\}))", std::regex::icase);
        for (std::sregex_iterator it(sample.begin(), sample.end(), flag_re), end; it != end; ++it) {
            AppendUniqueStr(out.pattern_hits, "FLAG: " + (*it)[1].str(), 30);
        }

        std::regex jwt_re(R"(\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}\b)");
        for (std::sregex_iterator it(sample.begin(), sample.end(), jwt_re), end; it != end; ++it) {
            AppendUniqueStr(out.pattern_hits, "JWT: " + (*it)[0].str(), 30);
        }
    } catch (...) {
    }
}

}

std::string Base64UrlDecode(std::string_view input) {
    static constexpr int8_t kDec[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,62,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    std::string out;
    out.reserve((input.size() * 3) / 4 + 2);
    int val = 0;
    int valb = -8;
    for (unsigned char c : input) {
        if (c == '=' || std::isspace(c)) continue;
        const int8_t d = kDec[c];
        if (d < 0) break;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

std::string Base64UrlEncode(const uint8_t* data, size_t len) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTab[(v >> 18) & 0x3F]);
        out.push_back(kTab[(v >> 12) & 0x3F]);
        if (i + 1 < len) out.push_back(kTab[(v >> 6) & 0x3F]);
        if (i + 2 < len) out.push_back(kTab[v & 0x3F]);
    }
    return out;
}

std::string ComputeHmacSha256Raw(std::string_view key, std::string_view message) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    std::string digest;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        return {};
    }
    DWORD obj_len = 0, hash_len = 0, cb = 0;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) == 0 &&
        BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &cb, 0) == 0 &&
        obj_len > 0 && hash_len > 0) {
        std::vector<UCHAR> obj(obj_len);
        std::vector<UCHAR> out(hash_len);
        std::vector<UCHAR> kbuf(key.begin(), key.end());
        PUCHAR kptr = kbuf.empty() ? reinterpret_cast<PUCHAR>(obj.data()) : kbuf.data();
        if (BCryptCreateHash(hAlg, &hHash, obj.data(), obj_len, kptr, static_cast<ULONG>(kbuf.size()), 0) == 0) {
            if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())),
                               static_cast<ULONG>(message.size()), 0) == 0 &&
                BCryptFinishHash(hHash, out.data(), hash_len, 0) == 0) {
                digest.assign(reinterpret_cast<const char*>(out.data()), out.size());
            }
            BCryptDestroyHash(hHash);
        }
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return digest;
}

std::vector<std::pair<std::string, std::string>> ParseRawHeadersText(std::string_view raw) {
    std::vector<std::pair<std::string, std::string>> out;
    std::istringstream iss{std::string(raw)};
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t colon = line.find(':');
        if (colon != std::string::npos && colon > 0) {
            std::string k = utils::Trim(line.substr(0, colon));
            std::string v = utils::Trim(line.substr(colon + 1));
            if (!k.empty()) out.emplace_back(std::move(k), std::move(v));
        }
    }
    return out;
}

std::string BuildCurlCommand(const WebRequestSpec& req) {
    std::string cmd = "curl -i -X " + (req.method.empty() ? "GET" : req.method);
    if (req.follow_redirects) cmd += " -L";
    for (const auto& [k, v] : ParseRawHeadersText(req.raw_headers)) {
        cmd += " -H \"" + k + ": " + v + "\"";
    }
    if (!req.body.empty()) {
        cmd += " --data-raw \"" + utils::SanitizeSingleLine(req.body, 512) + "\"";
    }
    cmd += " \"" + NormalizeUrl(req.url) + "\"";
    return cmd;
}

WebInspectorResult ExecuteWebInspect(
    const WebRequestSpec& spec,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    WebInspectorResult out;
    const std::string url = NormalizeUrl(spec.url);
    out.curl_command = BuildCurlCommand(spec);
    if (url.empty()) {
        out.error_message = "Empty target URL";
        return out;
    }

    HttpRequestOptions opts;
    opts.timeout_ms = spec.timeout_ms > 500 ? spec.timeout_ms : settings.timeout_ms;
    opts.follow_redirects = spec.follow_redirects;
    opts.max_body_bytes = 512 * 1024;
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    auto headers = ParseRawHeadersText(spec.raw_headers);
    HttpResponse r = HttpRequest(spec.method, url, spec.body, headers, opts);
    out.ok = r.ok;
    out.status_code = r.status_code;
    out.latency_ms = r.latency_ms;
    out.final_url = r.final_url;
    out.error_message = r.error_message;
    out.response_headers = std::move(r.headers);
    out.response_body = std::move(r.body);

    if (out.ok) {
        AnalyzeHtmlAndSecurity(out);
    }
    return out;
}

PublicMetaResult FetchPublicWebMetadata(
    std::string_view raw_url,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    PublicMetaResult out;
    out.base_url = ExtractOriginUrl(raw_url);
    if (out.base_url.empty()) return out;

    HttpRequestOptions opts;
    opts.timeout_ms = (std::min)(settings.timeout_ms, 6000);
    opts.max_body_bytes = 128 * 1024;
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    HttpResponse rr = HttpGet(out.base_url + "/robots.txt", opts);
    out.robots_status = rr.status_code;
    if (rr.ok && rr.status_code == 200) {
        out.robots_body = rr.body;
        std::istringstream iss(rr.body);
        std::string line;
        while (std::getline(iss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::string low = utils::ToLowerAscii(utils::Trim(line));
            if (low.rfind("disallow:", 0) == 0) {
                std::string p = utils::Trim(line.substr(line.find(':') + 1));
                if (!p.empty()) AppendUniqueStr(out.disallowed_paths, p, 80);
            } else if (low.rfind("sitemap:", 0) == 0) {
                std::string sm = utils::Trim(line.substr(line.find(':') + 1));
                if (!sm.empty()) AppendUniqueStr(out.sitemap_urls, sm, 20);
            }
        }
    }

    if (!(cancel_flag && cancel_flag->load())) {
        HttpResponse rs = HttpGet(out.base_url + "/sitemap.xml", opts);
        out.sitemap_status = rs.status_code;
        if (rs.ok && rs.status_code == 200) {
            out.sitemap_body = rs.body.substr(0, (std::min<size_t>)(rs.body.size(), 16000));
            try {
                std::regex loc_re(R"(<loc>\s*([^<\s]{4,240})\s*</loc>)", std::regex::icase);
                for (std::sregex_iterator it(out.sitemap_body.begin(), out.sitemap_body.end(), loc_re), end; it != end; ++it) {
                    AppendUniqueStr(out.sitemap_urls, (*it)[1].str(), 40);
                }
            } catch (...) {
            }
        }
    }

    if (!(cancel_flag && cancel_flag->load())) {
        HttpResponse rsec = HttpGet(out.base_url + "/.well-known/security.txt", opts);
        out.security_txt_status = rsec.status_code;
        if (rsec.ok && rsec.status_code == 200) {
            out.security_txt_body = rsec.body.substr(0, (std::min<size_t>)(rsec.body.size(), 8192));
        }
    }

    out.ok = (out.robots_status == 200 || out.sitemap_status == 200 || out.security_txt_status == 200);
    return out;
}

JwtInspectResult InspectJwtToken(
    std::string_view token,
    std::string_view verify_hs256_secret) {
    JwtInspectResult out;
    std::string clean = utils::Trim(token);
    if (clean.rfind("Bearer ", 0) == 0 || clean.rfind("bearer ", 0) == 0) {
        clean = utils::Trim(clean.substr(7));
    }
    const size_t d1 = clean.find('.');
    const size_t d2 = (d1 != std::string::npos) ? clean.find('.', d1 + 1) : std::string::npos;
    if (d1 == std::string::npos || d2 == std::string::npos || clean.find('.', d2 + 1) != std::string::npos) {
        out.error = "Invalid JWT format (expected 3 dot-separated Base64URL segments)";
        return out;
    }

    out.raw_header_b64 = clean.substr(0, d1);
    out.raw_payload_b64 = clean.substr(d1 + 1, d2 - d1 - 1);
    out.raw_sig_b64 = clean.substr(d2 + 1);

    const std::string hdr_raw = Base64UrlDecode(out.raw_header_b64);
    const std::string pay_raw = Base64UrlDecode(out.raw_payload_b64);

    auto jh = nlohmann::json::parse(hdr_raw, nullptr, false);
    auto jp = nlohmann::json::parse(pay_raw, nullptr, false);
    if (jh.is_discarded() || !jh.is_object()) {
        out.error = "Header segment is not valid JSON";
        return out;
    }
    if (jp.is_discarded() || !jp.is_object()) {
        out.error = "Payload segment is not valid JSON";
        return out;
    }

    out.valid_structure = true;
    out.header_json = jh.dump(2);
    out.payload_json = jp.dump(2);
    out.algorithm = jutil::GetStr(jh, "alg", 32);
    out.token_type = jutil::GetStr(jh, "typ", 32);

    const std::string alg_low = utils::ToLowerAscii(out.algorithm);
    if (alg_low == "none" || out.algorithm.empty()) {
        out.audit_notes.push_back("WARNING: Algorithm is 'none' or missing (unsigned token)");
    } else if (alg_low == "hs256" || alg_low == "hs384" || alg_low == "hs512") {
        out.audit_notes.push_back("Symmetric HMAC algorithm (" + out.algorithm + "): protect shared secret strength");
    } else if (alg_low.rfind("rs", 0) == 0 || alg_low.rfind("es", 0) == 0 || alg_low == "eddsa") {
        out.audit_notes.push_back("Asymmetric signature algorithm (" + out.algorithm + ")");
    }
    if (jh.contains("jku") || jh.contains("x5u") || jh.contains("kid")) {
        out.audit_notes.push_back("Header contains key reference parameter (kid/jku/x5u) — verify strict allowlist validation");
    }

    const long long now_ts = static_cast<long long>(std::time(nullptr));
    bool has_exp = false;
    for (auto it = jp.begin(); it != jp.end(); ++it) {
        const std::string& k = it.key();
        std::string v_str;
        if (it.value().is_string()) v_str = it.value().get<std::string>();
        else if (it.value().is_boolean()) v_str = it.value().get<bool>() ? "true" : "false";
        else if (it.value().is_number_integer()) {
            long long num = it.value().get<long long>();
            v_str = std::to_string(num);
            if (k == "exp" || k == "iat" || k == "nbf") {
                v_str += " (" + FormatUnixTimeUtc(num) + ")";
                if (k == "exp") {
                    has_exp = true;
                    if (num < now_ts) {
                        out.audit_notes.push_back("Token is EXPIRED (exp < current UTC time)");
                    } else {
                        out.audit_notes.push_back("Token expiration valid until " + FormatUnixTimeUtc(num));
                    }
                }
            }
        } else {
            v_str = it.value().dump();
        }
        out.claims_summary.emplace_back(k, v_str);
    }
    if (!has_exp) {
        out.audit_notes.push_back("NOTE: Missing 'exp' (expiration) claim");
    }

    if (!verify_hs256_secret.empty() && alg_low == "hs256") {
        out.signature_checked = true;
        const std::string signing_input = out.raw_header_b64 + "." + out.raw_payload_b64;
        const std::string raw_mac = ComputeHmacSha256Raw(verify_hs256_secret, signing_input);
        const std::string expected_b64 = Base64UrlEncode(
            reinterpret_cast<const uint8_t*>(raw_mac.data()), raw_mac.size());
        out.signature_valid = (expected_b64 == out.raw_sig_b64);
    }

    return out;
}

std::vector<std::pair<std::string, std::string>> ParseUrlQueryParams(std::string_view url) {
    std::vector<std::pair<std::string, std::string>> params;
    const size_t qm = url.find('?');
    if (qm == std::string_view::npos) return params;
    std::string_view qs = url.substr(qm + 1);
    const size_t hash = qs.find('#');
    if (hash != std::string_view::npos) qs = qs.substr(0, hash);

    size_t start = 0;
    while (start < qs.size()) {
        size_t amp = qs.find('&', start);
        if (amp == std::string_view::npos) amp = qs.size();
        std::string_view pair = qs.substr(start, amp - start);
        if (!pair.empty()) {
            size_t eq = pair.find('=');
            if (eq != std::string_view::npos) {
                params.emplace_back(std::string(pair.substr(0, eq)), std::string(pair.substr(eq + 1)));
            } else {
                params.emplace_back(std::string(pair), "");
            }
        }
        start = amp + 1;
    }
    return params;
}

}
