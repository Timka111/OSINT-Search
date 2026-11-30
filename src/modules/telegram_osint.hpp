#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string>
#include <string_view>

namespace osint::telegram {

std::string NormalizeTelegramUsername(std::string_view raw_input);

TelegramIntel ParseTelegramHtml(
    std::string_view username,
    std::string_view profile_html,
    std::string_view channel_html,
    SearchCountry country = SearchCountry::Auto);

TelegramIntel AnalyzeTelegramProfile(
    std::string_view raw_input,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
