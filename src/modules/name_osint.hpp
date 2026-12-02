#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string>
#include <string_view>
#include <vector>

namespace osint::names {

std::string TransliterateCyrillicToLatin(std::string_view utf8_text);

bool ValidateHumanName(std::string_view raw_text, NameCandidate& out_candidate);

std::vector<NameCandidate> ExtractValidNamesFromText(
    std::string_view text,
    std::string_view source_label,
    std::string_view parent_key,
    int base_confidence = 65);

bool InferValidNameFromEmailLocalPart(
    std::string_view local_part,
    NameCandidate& out_candidate);

void MergeCandidateName(std::vector<NameCandidate>& dest, NameCandidate cand);

FullNameIntel AnalyzeFullName(
    std::string_view raw_name,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
