#pragma once

#include "core/types.hpp"

#include <string>
#include <string_view>

namespace osint::utils {

std::wstring Utf8ToWide(std::string_view utf8);
std::string WideToUtf8(std::wstring_view wide);

std::string Trim(std::string_view s);
std::string ToLowerAscii(std::string_view s);
std::string DigitsOnly(std::string_view s);
bool ContainsInsensitive(std::string_view haystack, std::string_view needle);
std::string ReplaceAll(std::string str, std::string_view from, std::string_view to);
std::string UrlEncode(std::string_view value);

std::string ComputeMd5Hex(std::string_view input);
std::string ComputeSha256Hex(std::string_view input);

std::string NowTimeHms();
std::string NowTimestamp();

std::string DecodeHtmlEntities(std::string_view text);
std::string ExtractHtmlTitle(std::string_view html);
std::string ExtractMetaContent(std::string_view html, std::string_view key);
std::string SanitizeSingleLine(std::string_view text, size_t max_len = 220);

TargetKind DetectTargetKind(std::string_view input);
std::string TargetKindLabel(TargetKind kind);
std::string MatchStatusLabel(MatchStatus status);
std::string SearchCountryLabel(SearchCountry country);
std::string SearchCountryGoogleGl(SearchCountry country);
std::string SearchCountryYandexDomain(SearchCountry country);

bool OpenUrlInBrowser(std::string_view url);

}
