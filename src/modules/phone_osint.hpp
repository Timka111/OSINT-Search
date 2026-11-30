#pragma once

#include "core/types.hpp"

#include <string_view>

namespace osint::phone {

PhoneIntel AnalyzePhoneNumber(std::string_view raw_input, SearchCountry region_hint = SearchCountry::Auto);

}
