#include "modules/domain_ip_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"

#include <nlohmann/json.hpp>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>

#include <algorithm>
#include <cctype>
#include <sstream>
#include <utility>

namespace osint::network {

namespace {

struct WsaInitializer {
    WsaInitializer() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WsaInitializer() {
        WSACleanup();
    }
};

void EnsureWinsock() {
    static WsaInitializer init;
    (void)init;
}

std::vector<std::string> RunDnsQuery(std::string_view domain, WORD qtype) {
    std::vector<std::string> results;
    if (domain.empty()) return results;

    std::wstring wdom = utils::Utf8ToWide(domain);
    PDNS_RECORDW pRoot = nullptr;
    DNS_STATUS status = DnsQuery_W(
        wdom.c_str(),
        qtype,
        DNS_QUERY_STANDARD,
        nullptr,
        reinterpret_cast<PDNS_RECORD*>(&pRoot),
        nullptr);
    if (status != 0 || !pRoot) {
        return results;
    }

    std::vector<std::pair<WORD, std::string>> mx_items;

    for (PDNS_RECORDW rec = pRoot; rec != nullptr; rec = rec->pNext) {
        if (rec->wType != qtype) continue;

        if (qtype == DNS_TYPE_A) {
            IN_ADDR addr{};
            addr.S_un.S_addr = rec->Data.A.IpAddress;
            char buf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
                results.emplace_back(buf);
            }
        } else if (qtype == DNS_TYPE_AAAA) {
            char buf[INET6_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET6, &rec->Data.AAAA.Ip6Address, buf, sizeof(buf))) {
                results.emplace_back(buf);
            }
        } else if (qtype == DNS_TYPE_MX && rec->Data.MX.pNameExchange) {
            std::string host = utils::WideToUtf8(rec->Data.MX.pNameExchange);
            mx_items.emplace_back(rec->Data.MX.wPreference, host);
        } else if (qtype == DNS_TYPE_NS && rec->Data.NS.pNameHost) {
            results.push_back(utils::WideToUtf8(rec->Data.NS.pNameHost));
        } else if (qtype == DNS_TYPE_TEXT) {
            std::string joined;
            for (DWORD i = 0; i < rec->Data.TXT.dwStringCount; ++i) {
                if (rec->Data.TXT.pStringArray[i]) {
                    joined += utils::WideToUtf8(rec->Data.TXT.pStringArray[i]);
                }
            }
            if (!joined.empty()) results.push_back(std::move(joined));
        }
    }

    if (qtype == DNS_TYPE_MX && !mx_items.empty()) {
        std::sort(mx_items.begin(), mx_items.end(), [](const auto& a, const auto& b) {
            return a.first < b.first;
        });
        for (const auto& [prio, host] : mx_items) {
            results.push_back("[" + std::to_string(prio) + "] " + host);
        }
    }

    DnsRecordListFree(pRoot, DnsFreeRecordList);
    return results;
}

std::string QueryWhoisSingle(const std::string& server, const std::string& query, int timeout_ms) {
    EnsureWinsock();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* res = nullptr;
    if (getaddrinfo(server.c_str(), "43", &hints, &res) != 0 || !res) {
        return {};
    }

    SOCKET sock = INVALID_SOCKET;
    for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == INVALID_SOCKET) continue;

        DWORD tv = static_cast<DWORD>(std::clamp(timeout_ms, 1500, 10000));
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

        if (connect(sock, rp->ai_addr, static_cast<int>(rp->ai_addrlen)) == 0) {
            break;
        }
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);

    if (sock == INVALID_SOCKET) {
        return {};
    }

    // ARIN / Verisign friendly query format
    std::string payload = query + "\r\n";
    send(sock, payload.c_str(), static_cast<int>(payload.size()), 0);

    std::string response;
    char buf[4096];
    int received = 0;
    while ((received = recv(sock, buf, sizeof(buf), 0)) > 0) {
        response.append(buf, static_cast<size_t>(received));
        if (response.size() > 64 * 1024) break;
    }

    closesocket(sock);
    return response;
}

std::string ExtractWhoisField(std::string_view raw, std::initializer_list<std::string_view> keys) {
    std::istringstream iss{std::string(raw)};
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string trimmed = utils::Trim(line);
        if (trimmed.empty() || trimmed[0] == '%' || trimmed[0] == '#') continue;

        const size_t colon = trimmed.find(':');
        if (colon == std::string::npos) continue;
        std::string key = utils::ToLowerAscii(utils::Trim(trimmed.substr(0, colon)));
        std::string val = utils::Trim(trimmed.substr(colon + 1));
        if (val.empty()) continue;

        for (std::string_view wanted : keys) {
            if (key == utils::ToLowerAscii(wanted)) {
                return utils::SanitizeSingleLine(val, 140);
            }
        }
    }
    return {};
}

void RunWhoisLookup(const std::string& target, int timeout_ms, NetworkIntel& out) {
    std::string server = "whois.iana.org";
    std::string raw = QueryWhoisSingle(server, target, timeout_ms);
    if (raw.empty()) return;

    std::string refer = ExtractWhoisField(raw, {"refer", "whois server", "registrar whois server"});
    if (!refer.empty() && refer != server) {
        std::string sub_raw = QueryWhoisSingle(refer, target, timeout_ms);
        if (!sub_raw.empty()) {
            server = refer;
            raw = std::move(sub_raw);

            // Some registrars list an even more specific registrar WHOIS
            std::string refer2 = ExtractWhoisField(raw, {"registrar whois server"});
            if (!refer2.empty() && refer2 != server && refer2.find(' ') == std::string::npos) {
                std::string sub2 = QueryWhoisSingle(refer2, target, timeout_ms);
                if (!sub2.empty() && sub2.size() > 120) {
                    server = refer2;
                    raw = std::move(sub2);
                }
            }
        }
    }

    out.whois_server = server;
    out.registrar = ExtractWhoisField(raw, {"registrar", "orgname", "org-name", "descr", "netname", "owner"});
    out.creation_date = ExtractWhoisField(raw, {"creation date", "created", "created on", "regdate"});
    out.expiry_date = ExtractWhoisField(raw, {"registry expiry date", "registrar registration expiration date", "paid-till", "expires", "expiry date"});
    out.whois_raw = raw.size() > 16000 ? raw.substr(0, 16000) + "\n...[truncated]" : raw;
}

} // namespace

DnsBundle QueryDnsAll(std::string_view domain) {
    DnsBundle b;
    b.a = RunDnsQuery(domain, DNS_TYPE_A);
    b.aaaa = RunDnsQuery(domain, DNS_TYPE_AAAA);
    b.mx = RunDnsQuery(domain, DNS_TYPE_MX);
    b.ns = RunDnsQuery(domain, DNS_TYPE_NS);
    b.txt = RunDnsQuery(domain, DNS_TYPE_TEXT);
    return b;
}

std::vector<std::string> QueryDnsMx(std::string_view domain) {
    return RunDnsQuery(domain, DNS_TYPE_MX);
}

std::vector<std::string> QueryDnsTxt(std::string_view domain) {
    return RunDnsQuery(domain, DNS_TYPE_TEXT);
}

bool IsIpAddress(std::string_view target) {
    std::string s = utils::Trim(target);
    if (s.empty()) return false;
    IN_ADDR v4{};
    if (inet_pton(AF_INET, s.c_str(), &v4) == 1) return true;
    IN6_ADDR v6{};
    if (inet_pton(AF_INET6, s.c_str(), &v6) == 1) return true;
    return false;
}

std::string NormalizeHostTarget(std::string_view raw_input) {
    std::string s = utils::Trim(raw_input);
    std::string lower = utils::ToLowerAscii(s);
    if (lower.rfind("https://", 0) == 0) s = s.substr(8);
    else if (lower.rfind("http://", 0) == 0) s = s.substr(7);

    const size_t slash = s.find('/');
    if (slash != std::string::npos) s = s.substr(0, slash);
    const size_t qm = s.find('?');
    if (qm != std::string::npos) s = s.substr(0, qm);

    // Strip :port for domain or IPv4 (preserve IPv6 with multiple colons)
    const size_t first_colon = s.find(':');
    const size_t last_colon = s.rfind(':');
    if (first_colon != std::string::npos && first_colon == last_colon) {
        s = s.substr(0, first_colon);
    }
    return utils::Trim(s);
}

NetworkIntel AnalyzeDomainOrIp(
    std::string_view raw_input,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    NetworkIntel out;
    out.target = NormalizeHostTarget(raw_input);
    if (out.target.empty()) return out;

    out.is_ip = IsIpAddress(out.target);

    if (!out.is_ip) {
        DnsBundle dns = QueryDnsAll(out.target);
        out.ipv4_records = std::move(dns.a);
        out.ipv6_records = std::move(dns.aaaa);
        out.mx_records = std::move(dns.mx);
        out.ns_records = std::move(dns.ns);
        out.txt_records = std::move(dns.txt);
        out.resolved_ok = !out.ipv4_records.empty() || !out.ipv6_records.empty();
    } else {
        out.resolved_ok = true;
        if (out.target.find(':') == std::string::npos) {
            out.ipv4_records.push_back(out.target);
        } else {
            out.ipv6_records.push_back(out.target);
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    HttpRequestOptions req_opts;
    req_opts.timeout_ms = settings.timeout_ms;
    req_opts.user_agent = settings.user_agent;
    req_opts.cancel_flag = cancel_flag;

    // GeoIP & ASN intelligence (ip-api.com primary + ipwho.is fallback)
    if (settings.enable_online_geo) {
        const std::string geo_target = out.is_ip
            ? out.target
            : (!out.ipv4_records.empty() ? out.ipv4_records.front() : out.target);
        const std::string geo_url =
            "http://ip-api.com/json/" + utils::UrlEncode(geo_target) +
            "?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting,query";

        HttpResponse geo_resp = HttpGet(geo_url, req_opts);
        if (geo_resp.ok && geo_resp.status_code == 200) {
            auto j = nlohmann::json::parse(geo_resp.body, nullptr, false);
            if (j.is_object() && j.value("status", "") == "success") {
                out.geo_ok = true;
                out.geo_ip = j.value("query", geo_target);
                out.country = j.value("country", "");
                out.country_code = j.value("countryCode", "");
                out.region = j.value("regionName", "");
                out.city = j.value("city", "");
                out.isp = j.value("isp", "");
                out.org = j.value("org", "");
                out.asn = j.value("as", "");
                out.timezone = j.value("timezone", "");
                out.reverse_dns = j.value("reverse", "");
                out.lat = j.value("lat", 0.0);
                out.lon = j.value("lon", 0.0);
                out.is_mobile = j.value("mobile", false);
                out.is_proxy = j.value("proxy", false);
                out.is_hosting = j.value("hosting", false);
            }
        }

        if (!out.geo_ok && !(cancel_flag && cancel_flag->load())) {
            HttpRequestOptions fb_opts = req_opts;
            fb_opts.timeout_ms = std::max(req_opts.timeout_ms, 10000);
            HttpResponse fb_resp = HttpGet("https://ipwho.is/" + utils::UrlEncode(geo_target), fb_opts);
            if (fb_resp.ok && fb_resp.status_code == 200) {
                auto j = nlohmann::json::parse(fb_resp.body, nullptr, false);
                if (j.is_object() && j.value("success", false)) {
                    out.geo_ok = true;
                    out.geo_ip = j.value("ip", geo_target);
                    out.country = j.value("country", "");
                    out.country_code = j.value("country_code", "");
                    out.region = j.value("region", "");
                    out.city = j.value("city", "");
                    out.lat = j.value("latitude", 0.0);
                    out.lon = j.value("longitude", 0.0);
                    if (j.contains("connection") && j["connection"].is_object()) {
                        const auto& conn = j["connection"];
                        out.isp = conn.value("isp", "");
                        out.org = conn.value("org", "");
                        if (conn.contains("asn") && conn["asn"].is_number_integer()) {
                            out.asn = "AS" + std::to_string(conn["asn"].get<long long>()) + " " + out.org;
                        }
                    }
                    if (j.contains("timezone") && j["timezone"].is_object()) {
                        out.timezone = j["timezone"].value("id", "");
                    }
                }
            }
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    // WHOIS lookup via TCP port 43
    if (settings.enable_whois) {
        RunWhoisLookup(out.target, settings.timeout_ms, out);
    }

    if (cancel_flag && cancel_flag->load()) return out;

    // HTTP/HTTPS banner & security headers audit (for domains or direct web hosts)
    if (!out.is_ip) {
        HttpResponse http_resp = HttpGet("https://" + out.target, req_opts);
        if (!http_resp.ok) {
            http_resp = HttpGet("http://" + out.target, req_opts);
        }
        if (http_resp.ok) {
            out.http_status = http_resp.status_code;
            out.page_title = utils::ExtractHtmlTitle(http_resp.body);
            if (auto it = http_resp.headers.find("server"); it != http_resp.headers.end()) {
                out.http_server = it->second;
            }
            const std::pair<const char*, const char*> sec_checks[] = {
                {"strict-transport-security", "HSTS"},
                {"content-security-policy", "CSP"},
                {"x-frame-options", "X-Frame-Options"},
                {"x-content-type-options", "X-Content-Type-Options"},
                {"cf-ray", "Cloudflare CDN"},
                {"x-powered-by", "X-Powered-By"}
            };
            for (const auto& [hdr, label] : sec_checks) {
                auto it = http_resp.headers.find(hdr);
                if (it != http_resp.headers.end()) {
                    out.security_headers.emplace_back(label, utils::SanitizeSingleLine(it->second, 100));
                } else if (std::string_view(hdr) != "cf-ray" && std::string_view(hdr) != "x-powered-by") {
                    out.security_headers.emplace_back(label, "MISSING");
                }
            }
        }
    }

    return out;
}

} // namespace osint::network
