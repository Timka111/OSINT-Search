#pragma once

#include "core/types.hpp"

#include <atomic>
#include <functional>
#include <string_view>
#include <vector>

namespace osint::username {

// Returns built-in platforms (and loads overrides/additions from config/platforms.json if present).
std::vector<PlatformSpec> LoadPlatforms();

// Evaluates an HTML/JSON response against a PlatformSpec (also exported for unit tests).
UsernameHit EvaluatePlatformResponse(
    const PlatformSpec& spec,
    std::string_view username,
    int http_code,
    long long latency_ms,
    std::string_view final_url,
    std::string_view body,
    std::string_view error_msg);

using HitCallback = std::function<void(const UsernameHit& hit, size_t completed, size_t total)>;

std::vector<UsernameHit> HuntUsername(
    std::string_view raw_username,
    const std::vector<PlatformSpec>& platforms,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    HitCallback on_hit = nullptr);

} // namespace osint::username
