#include "modules/domain_ip_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"

#include <nlohmann/json.hpp>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>

#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>
#include <thread>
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

        DWORD tv = static_cast<DWORD>(std::clamp(timeout_ms, 1500, 9000));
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

void QueryRdap(const std::string& target, bool is_ip, const HttpRequestOptions& req_opts, NetworkIntel& out) {
    const std::string url = is_ip
        ? ("https://rdap.org/ip/" + utils::UrlEncode(target))
        : ("https://rdap.org/domain/" + utils::UrlEncode(target));
    HttpResponse r = HttpGet(url, req_opts);
    if (!r.ok || r.status_code != 200) return;
    auto j = nlohmann::json::parse(r.body, nullptr, false);
    if (!j.is_object()) return;
    out.rdap_name = jutil::GetStr(j, "name");
    out.rdap_handle = jutil::GetStr(j, "handle");
    out.rdap_country = jutil::GetStr(j, "country");
}

void AddUniqDomStr(std::vector<std::string>& dst, std::string val, size_t cap) {
    val = utils::SanitizeSingleLine(val, 180);
    if (val.empty()) return;
    for (const auto& ex : dst) {
        if (utils::ToLowerAscii(ex) == utils::ToLowerAscii(val)) return;
    }
    if (dst.size() < cap) dst.push_back(std::move(val));
}

void QueryHackerTargetSubdomains(const std::string& domain, const HttpRequestOptions& req_opts, std::set<std::string>& uniq) {
    HttpRequestOptions ht_opts = req_opts;
    ht_opts.timeout_ms = (std::min)(req_opts.timeout_ms, 5500);
    HttpResponse r = HttpGet("https://api.hackertarget.com/hostsearch/?q=" + utils::UrlEncode(domain), ht_opts);
    if (!r.ok || r.status_code != 200 || utils::ContainsInsensitive(r.body, "API count exceeded") ||
        utils::ContainsInsensitive(r.body, "error check")) {
        return;
    }
    std::istringstream iss(r.body);
    std::string line;
    while (std::getline(iss, line) && uniq.size() < 80) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t comma = line.find(',');
        if (comma == std::string::npos || comma == 0) continue;
        std::string host = utils::ToLowerAscii(utils::Trim(line.substr(0, comma)));
        if (host.find('.') != std::string::npos && host.find('*') == std::string::npos) {
            uniq.insert(std::move(host));
        }
    }
}

void QueryCrtShSubdomains(const std::string& domain, const HttpRequestOptions& req_opts, NetworkIntel& out) {
    std::set<std::string> uniq(out.subdomains.begin(), out.subdomains.end());
    std::string crt_body;
    std::string cs_body;
    std::thread t_crt([&]() {
        HttpRequestOptions crt_opts = req_opts;
        crt_opts.timeout_ms = (std::max)(req_opts.timeout_ms, 7000);
        crt_opts.max_body_bytes = 512 * 1024;
        const std::string url = "https://crt.sh/?q=%25." + utils::UrlEncode(domain) + "&output=json";
        HttpResponse r = HttpGet(url, crt_opts);
        if (r.ok && r.status_code == 200) crt_body = std::move(r.body);
    });
    std::thread t_cs([&]() {
        HttpRequestOptions cs_opts = req_opts;
        cs_opts.timeout_ms = (std::min)(req_opts.timeout_ms, 5500);
        cs_opts.max_body_bytes = 512 * 1024;
        const std::string url =
            "https://api.certspotter.com/v1/issuances?domain=" +
            utils::UrlEncode(domain) + "&include_subdomains=true&expand=dns_names";
        HttpResponse r = HttpGet(url, cs_opts);
        if (r.ok && r.status_code == 200) cs_body = std::move(r.body);
    });
    std::thread t_ht([&]() {
        QueryHackerTargetSubdomains(domain, req_opts, uniq);
    });
    if (t_ht.joinable()) t_ht.join();
    if (t_crt.joinable()) t_crt.join();
    if (t_cs.joinable()) t_cs.join();

    if (!cs_body.empty()) {
        std::set<std::string> cs_seen;
        auto jcs = nlohmann::json::parse(cs_body, nullptr, false);
        if (jcs.is_array()) {
            const std::string low_dom = utils::ToLowerAscii(domain);
            for (const auto& iss : jcs) {
                if (!iss.is_object() || !iss.contains("dns_names") || !iss["dns_names"].is_array()) continue;
                for (const auto& dn : iss["dns_names"]) {
                    if (!dn.is_string()) continue;
                    std::string low = utils::ToLowerAscii(utils::Trim(dn.get<std::string>()));
                    if (low.empty() || low.find('*') != std::string::npos) continue;
                    if (low == low_dom || low.ends_with("." + low_dom)) {
                        cs_seen.insert(low);
                        if (uniq.size() < 90) uniq.insert(low);
                    }
                }
            }
        }
        out.certspotter_count = static_cast<int>(cs_seen.size());
    }

    if (!crt_body.empty()) {
        auto j = nlohmann::json::parse(crt_body, nullptr, false);
        if (j.is_array()) {
            for (const auto& entry : j) {
                if (!entry.is_object()) continue;
                std::string names = jutil::GetStr(entry, "name_value", 300);
                std::istringstream iss(names);
                std::string item;
                while (iss >> item) {
                    std::string low = utils::ToLowerAscii(utils::Trim(item));
                    if (low.empty() || low.find('*') != std::string::npos) continue;
                    if (low.find('.') != std::string::npos) {
                        uniq.insert(low);
                    }
                    if (uniq.size() >= 90) break;
                }
                if (uniq.size() >= 90) break;
            }
        }
    }
    out.subdomains.assign(uniq.begin(), uniq.end());
}

void ParseRipeStatPayloads(std::string_view net_body, std::string_view abuse_body, NetworkIntel& out) {
    if (!net_body.empty()) {
        auto j = nlohmann::json::parse(net_body, nullptr, false);
        if (j.is_object() && j.contains("data") && j["data"].is_object()) {
            out.ripe_prefix = jutil::GetStr(j["data"], "prefix", 64);
            if (out.asn.empty() && j["data"].contains("asns") && j["data"]["asns"].is_array() && !j["data"]["asns"].empty()) {
                out.asn = "AS" + std::to_string(j["data"]["asns"][0].get<long long>());
            }
        }
    }
    if (!abuse_body.empty()) {
        auto ja = nlohmann::json::parse(abuse_body, nullptr, false);
        if (ja.is_object() && ja.contains("data") && ja["data"].is_object()) {
            const auto& d = ja["data"];
            if (d.contains("abuse_contacts") && d["abuse_contacts"].is_array() && !d["abuse_contacts"].empty()) {
                if (d["abuse_contacts"][0].is_string()) {
                    out.ripe_abuse_email = d["abuse_contacts"][0].get<std::string>();
                }
            }
        }
    }
}

void ParseOtxGeneralJson(std::string_view body, NetworkIntel& out) {
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_object()) return;
    if (j.contains("pulse_info") && j["pulse_info"].is_object()) {
        out.otx_pulse_count = static_cast<int>(jutil::GetInt(j["pulse_info"], "count", 0));
    }
    std::string sum = "Pulses: " + std::to_string(out.otx_pulse_count);
    const std::string rep = jutil::GetStr(j, "reputation", 32);
    if (!rep.empty() && rep != "0") sum += " | Rep: " + rep;
    if (j.contains("validation") && j["validation"].is_array() && !j["validation"].empty()) {
        const auto& v0 = j["validation"][0];
        if (v0.is_object()) {
            const std::string vn = jutil::GetStr(v0, "name", 48);
            if (!vn.empty()) sum += " | " + vn;
        }
    }
    out.otx_summary = sum;
}

void ParseUrlScanSearchJson(std::string_view body, NetworkIntel& out) {
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_object() || !j.contains("results") || !j["results"].is_array()) return;
    for (const auto& r : j["results"]) {
        if (!r.is_object() || !r.contains("page") || !r["page"].is_object()) continue;
        const auto& pg = r["page"];
        const std::string url = jutil::GetStr(pg, "url", 140);
        const std::string ip = jutil::GetStr(pg, "ip", 48);
        const std::string c = jutil::GetStr(pg, "country", 16);
        std::string line = url;
        if (!ip.empty()) line += " [" + ip + (c.empty() ? "" : ("/" + c)) + "]";
        AddUniqDomStr(out.urlscan_hits, line, 10);
    }
}

}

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

void ParseShodanInternetDbJson(std::string_view json_body, NetworkIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object()) return;
    if (j.contains("ports") && j["ports"].is_array()) {
        for (const auto& p : j["ports"]) {
            if (p.is_number_integer()) out.shodan_open_ports.push_back(p.get<int>());
            if (out.shodan_open_ports.size() >= 32) break;
        }
    }
    if (j.contains("hostnames") && j["hostnames"].is_array()) {
        for (const auto& h : j["hostnames"]) {
            if (h.is_string()) AddUniqDomStr(out.shodan_hostnames, h.get<std::string>(), 16);
        }
    }
    if (j.contains("vulns") && j["vulns"].is_array()) {
        for (const auto& v : j["vulns"]) {
            if (v.is_string()) AddUniqDomStr(out.shodan_vulns, v.get<std::string>(), 20);
        }
    }
    if (j.contains("tags") && j["tags"].is_array()) {
        for (const auto& t : j["tags"]) {
            if (t.is_string()) AddUniqDomStr(out.shodan_tags, t.get<std::string>(), 12);
        }
    }
}

void ParseHudsonRockDomainJson(std::string_view json_body, NetworkIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object()) return;
    out.domain_stealer_checked = true;
    out.domain_stealer_total = static_cast<int>(jutil::GetInt(j, "total", 0));
    out.domain_stealer_employees = static_cast<int>(jutil::GetInt(j, "employees", 0));
    out.domain_stealer_users = static_cast<int>(jutil::GetInt(j, "users", 0));
    out.domain_stealer_third_parties = static_cast<int>(jutil::GetInt(j, "third_parties", 0));
    std::string last = jutil::GetStr(j, "last_employee_compromised", 32);
    if (last.empty()) last = jutil::GetStr(j, "last_user_compromised", 32);
    if (last.size() >= 10 && last[10] == 'T') last = last.substr(0, 10);
    out.domain_stealer_last_date = last;
    if (j.contains("stealerFamilies") && j["stealerFamilies"].is_object()) {
        for (auto it = j["stealerFamilies"].begin(); it != j["stealerFamilies"].end(); ++it) {
            if (it.key() == "total" || !it.value().is_number_integer()) continue;
            AddUniqDomStr(out.domain_stealer_families,
                          it.key() + " (" + std::to_string(it.value().get<long long>()) + ")", 8);
        }
    }
    if (j.contains("data") && j["data"].is_object()) {
        const auto& d = j["data"];
        for (const char* k : {"employees_urls", "users_urls"}) {
            if (d.contains(k) && d[k].is_array()) {
                for (const auto& item : d[k]) {
                    if (!item.is_object()) continue;
                    const std::string u = jutil::GetStr(item, "url", 140);
                    const long long occ = jutil::GetInt(item, "occurrence", 0);
                    if (!u.empty()) {
                        AddUniqDomStr(out.domain_stealer_urls,
                                      occ > 0 ? (u + " (" + std::to_string(occ) + "x)") : u, 12);
                    }
                }
            }
        }
    }
}

void QueryDomainStealerIntel(
    std::string_view domain,
    const AppSettings& settings,
    NetworkIntel& out,
    const std::atomic<bool>* cancel_flag) {
    if (domain.empty() || (cancel_flag && cancel_flag->load())) return;
    HttpRequestOptions opts;
    opts.timeout_ms = (std::min)(settings.timeout_ms, 5500);
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;
    HttpResponse r = HttpGet(
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=" + utils::UrlEncode(domain),
        opts);
    if (r.ok && r.status_code == 200) {
        ParseHudsonRockDomainJson(r.body, out);
    }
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
            if (j.is_object() && jutil::GetStr(j, "status") == "success") {
                out.geo_ok = true;
                out.geo_ip = jutil::GetStr(j, "query");
                if (out.geo_ip.empty()) out.geo_ip = geo_target;
                out.country = jutil::GetStr(j, "country");
                out.country_code = jutil::GetStr(j, "countryCode");
                out.region = jutil::GetStr(j, "regionName");
                out.city = jutil::GetStr(j, "city");
                out.isp = jutil::GetStr(j, "isp");
                out.org = jutil::GetStr(j, "org");
                out.asn = jutil::GetStr(j, "as");
                out.timezone = jutil::GetStr(j, "timezone");
                out.reverse_dns = jutil::GetStr(j, "reverse");
                out.lat = jutil::GetDouble(j, "lat", 0.0);
                out.lon = jutil::GetDouble(j, "lon", 0.0);
                out.is_mobile = jutil::GetBool(j, "mobile", false);
                out.is_proxy = jutil::GetBool(j, "proxy", false);
                out.is_hosting = jutil::GetBool(j, "hosting", false);
            }
        }

        if (!out.geo_ok && !(cancel_flag && cancel_flag->load())) {
            HttpRequestOptions fb_opts = req_opts;
            fb_opts.timeout_ms = (std::max)(req_opts.timeout_ms, 9000);
            HttpResponse fb_resp = HttpGet("https://ipwho.is/" + utils::UrlEncode(geo_target), fb_opts);
            if (fb_resp.ok && fb_resp.status_code == 200) {
                auto j = nlohmann::json::parse(fb_resp.body, nullptr, false);
                if (j.is_object() && jutil::GetBool(j, "success", false)) {
                    out.geo_ok = true;
                    out.geo_ip = jutil::GetStr(j, "ip");
                    if (out.geo_ip.empty()) out.geo_ip = geo_target;
                    out.country = jutil::GetStr(j, "country");
                    out.country_code = jutil::GetStr(j, "country_code");
                    out.region = jutil::GetStr(j, "region");
                    out.city = jutil::GetStr(j, "city");
                    out.lat = jutil::GetDouble(j, "latitude", 0.0);
                    out.lon = jutil::GetDouble(j, "longitude", 0.0);
                    if (j.contains("connection") && j["connection"].is_object()) {
                        const auto& conn = j["connection"];
                        out.isp = jutil::GetStr(conn, "isp");
                        out.org = jutil::GetStr(conn, "org");
                        long long asn_num = jutil::GetInt(conn, "asn", 0);
                        if (asn_num > 0) {
                            out.asn = "AS" + std::to_string(asn_num) + " " + out.org;
                        }
                    }
                    if (j.contains("timezone") && j["timezone"].is_object()) {
                        out.timezone = jutil::GetStr(j["timezone"], "id");
                    }
                }
            }
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    if (settings.enable_whois) {
        RunWhoisLookup(out.target, settings.timeout_ms, out);
        if (!(cancel_flag && cancel_flag->load())) {
            QueryRdap(out.target, out.is_ip, req_opts, out);
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    const std::string primary_ip = out.is_ip
        ? out.target
        : (!out.ipv4_records.empty() ? out.ipv4_records.front() : (!out.geo_ip.empty() ? out.geo_ip : std::string{}));

    std::string shodan_body;
    std::string ripe_net_body;
    std::string ripe_abuse_body;
    std::string otx_body;
    std::string urlscan_body;

    HttpRequestOptions fast_opts = req_opts;
    fast_opts.timeout_ms = (std::min)(settings.timeout_ms, 5500);

    std::vector<std::thread> threat_workers;
    if (!primary_ip.empty() && primary_ip.find(':') == std::string::npos) {
        threat_workers.emplace_back([&]() {
            HttpResponse r = HttpGet("https://internetdb.shodan.io/" + utils::UrlEncode(primary_ip), fast_opts);
            if (r.ok && r.status_code == 200) shodan_body = std::move(r.body);
        });
        threat_workers.emplace_back([&]() {
            HttpResponse r1 = HttpGet("https://stat.ripe.net/data/network-info/data.json?resource=" + utils::UrlEncode(primary_ip), fast_opts);
            if (r1.ok && r1.status_code == 200) ripe_net_body = std::move(r1.body);
            if (!(cancel_flag && cancel_flag->load())) {
                HttpResponse r2 = HttpGet("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=" + utils::UrlEncode(primary_ip), fast_opts);
                if (r2.ok && r2.status_code == 200) ripe_abuse_body = std::move(r2.body);
            }
        });
    }
    threat_workers.emplace_back([&]() {
        const std::string otx_url = out.is_ip
            ? ("https://otx.alienvault.com/api/v1/indicators/IPv4/" + utils::UrlEncode(out.target) + "/general")
            : ("https://otx.alienvault.com/api/v1/indicators/domain/" + utils::UrlEncode(out.target) + "/general");
        HttpResponse r = HttpGet(otx_url, fast_opts);
        if (r.ok && r.status_code == 200) otx_body = std::move(r.body);
    });
    if (!out.is_ip) {
        threat_workers.emplace_back([&]() {
            QueryDomainStealerIntel(out.target, settings, out, cancel_flag);
        });
        threat_workers.emplace_back([&]() {
            HttpResponse r = HttpGet("https://urlscan.io/api/v1/search/?q=domain:" + utils::UrlEncode(out.target) + "&size=5", fast_opts);
            if (r.ok && r.status_code == 200) urlscan_body = std::move(r.body);
        });
    }

    if (!out.is_ip) {
        if (settings.enable_crt_sh) {
            QueryCrtShSubdomains(out.target, req_opts, out);
        }

        if (!(cancel_flag && cancel_flag->load())) {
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

            HttpResponse rob = HttpGet("https://" + out.target + "/robots.txt", req_opts);
            out.has_robots_txt = (rob.ok && rob.status_code == 200 && !rob.body.empty());
            HttpResponse sec = HttpGet("https://" + out.target + "/.well-known/security.txt", req_opts);
            out.has_security_txt = (sec.ok && sec.status_code == 200 && !sec.body.empty());
        }
    }

    for (auto& tw : threat_workers) {
        if (tw.joinable()) tw.join();
    }
    if (!shodan_body.empty()) ParseShodanInternetDbJson(shodan_body, out);
    if (!ripe_net_body.empty() || !ripe_abuse_body.empty()) ParseRipeStatPayloads(ripe_net_body, ripe_abuse_body, out);
    if (!otx_body.empty()) ParseOtxGeneralJson(otx_body, out);
    if (!urlscan_body.empty()) ParseUrlScanSearchJson(urlscan_body, out);

    const std::string enc = utils::UrlEncode(out.target);
    const std::string ya_dom = utils::SearchCountryYandexDomain(settings.country);
    const std::string gl = utils::SearchCountryGoogleGl(settings.country);
    const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
    const std::string idx_q = utils::UrlEncode(out.is_ip ? out.target : ("site:" + out.target));

    out.osint_links.emplace_back("Shodan", "https://www.shodan.io/search?query=" + enc);
    out.osint_links.emplace_back("Censys", "https://search.censys.io/search?resource=hosts&q=" + enc);
    out.osint_links.emplace_back(
        "VirusTotal",
        std::string(out.is_ip ? "https://www.virustotal.com/gui/ip-address/" : "https://www.virustotal.com/gui/domain/") + enc);
    out.osint_links.emplace_back(
        "AlienVault OTX",
        std::string(out.is_ip ? "https://otx.alienvault.com/indicator/ip/" : "https://otx.alienvault.com/indicator/domain/") + enc);
    if (!out.is_ip) {
        out.osint_links.emplace_back("URLScan.io", "https://urlscan.io/search/#" + enc);
        out.osint_links.emplace_back("crt.sh", "https://crt.sh/?q=" + enc);
        out.osint_links.emplace_back("Wayback Machine", "https://web.archive.org/web/*/" + enc);
    }
    out.osint_links.emplace_back("Google (Индекс)", "https://www.google.com/search?q=" + idx_q + gl_param);
    out.osint_links.emplace_back("Yandex (" + ya_dom + ")", "https://" + ya_dom + "/search/?text=" + idx_q);

    return out;
}

}
