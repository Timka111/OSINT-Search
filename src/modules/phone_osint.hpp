#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string_view>

namespace osint::phone {

PhoneIntel AnalyzePhoneNumber(std::string_view raw_input, SearchCountry region_hint = SearchCountry::Auto);

void EnrichPhoneBreachesOnline(
    PhoneIntel& out,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
