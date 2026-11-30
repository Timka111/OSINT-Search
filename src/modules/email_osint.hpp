#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string_view>

namespace osint::email {

void ParseGravatarJson(std::string_view json_body, std::string_view hash_hex, EmailIntel& out);
void ParseXposedOrNotAnalyticsJson(std::string_view json_body, EmailIntel& out);
void ParseXposedOrNotCheckJson(std::string_view json_body, EmailIntel& out);
void ParseLeakCheckJson(std::string_view json_body, EmailIntel& out);
void ParseHudsonRockJson(std::string_view json_body, EmailIntel& out);
void ParseHkpIndex(std::string_view body, std::string_view keyserver_label, std::string_view target_email, EmailIntel& out, bool is_proton = false);
void ParseWebFingerJson(std::string_view json_body, EmailIntel& out);

EmailIntel AnalyzeEmail(
    std::string_view raw_email,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
