#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string>
#include <string_view>
#include <vector>

namespace osint::network {

struct DnsBundle {
    std::vector<std::string> a;
    std::vector<std::string> aaaa;
    std::vector<std::string> mx;
    std::vector<std::string> ns;
    std::vector<std::string> txt;
};

DnsBundle QueryDnsAll(std::string_view domain);
std::vector<std::string> QueryDnsMx(std::string_view domain);
std::vector<std::string> QueryDnsTxt(std::string_view domain);

bool IsIpAddress(std::string_view target);
std::string NormalizeHostTarget(std::string_view raw_input);

void ParseShodanInternetDbJson(std::string_view json_body, NetworkIntel& out);
void ParseHudsonRockDomainJson(std::string_view json_body, NetworkIntel& out);
void QueryDomainStealerIntel(
    std::string_view domain,
    const AppSettings& settings,
    NetworkIntel& out,
    const std::atomic<bool>* cancel_flag = nullptr);

NetworkIntel AnalyzeDomainOrIp(
    std::string_view raw_input,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
