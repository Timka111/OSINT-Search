#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string_view>

namespace osint::email {

EmailIntel AnalyzeEmail(
    std::string_view raw_email,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

} // namespace osint::email
