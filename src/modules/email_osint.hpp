#pragma once

#include "core/types.hpp"

#include <atomic>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace osint::email {

bool IsFreeEmailDomain(std::string_view domain);
std::string NormalizeBreachKey(std::string_view name_or_source);
std::string StripHtmlTags(std::string_view html, size_t max_len = 520);

void ParseGravatarJson(std::string_view json_body, std::string_view hash_hex, EmailIntel& out);
void ParseXposedOrNotAnalyticsJson(std::string_view json_body, EmailIntel& out);
void ParseXposedOrNotCheckJson(std::string_view json_body, EmailIntel& out);
void ParseLeakCheckJson(std::string_view json_body, EmailIntel& out);
void ParseHudsonRockJson(std::string_view json_body, EmailIntel& out);
void ParseHkpIndex(std::string_view body, std::string_view keyserver_label, std::string_view target_email, EmailIntel& out, bool is_proton = false);
void ParseWebFingerJson(std::string_view json_body, EmailIntel& out);

void EnrichBreachesFromCatalog(
    std::vector<EmailBreachRecord>& breaches,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

size_t GetCachedBreachCatalogSize();

void QueryLeakCheckSubject(
    std::string_view subject,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    bool& checked_out,
    int& found_count_out,
    std::vector<std::string>& exposed_fields_out,
    std::vector<EmailBreachRecord>& breaches_out);

void QueryUsernameExposure(
    std::string_view username,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    bool& checked_out,
    int& leakcheck_count_out,
    std::vector<std::string>& exposed_fields_out,
    std::vector<EmailBreachRecord>& breaches_out,
    bool& stealer_found_out,
    std::string& stealer_summary_out,
    std::vector<EmailStealerEntry>& stealer_entries_out);

EmailIntel AnalyzeEmail(
    std::string_view raw_email,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
