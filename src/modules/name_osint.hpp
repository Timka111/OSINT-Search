#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string>
#include <string_view>
#include <vector>

namespace osint::names {

std::string TransliterateCyrillicToLatin(std::string_view utf8_text);
std::string TransliterateLatinToCyrillic(std::string_view latin_text);
std::vector<std::string> GenerateTransliterationVariants(std::string_view utf8_name);
std::vector<std::string> ExpandAlternateGivenNames(std::string_view first_name);

int ComputeDamerauLevenshtein(std::string_view a, std::string_view b);

int ComputeFioMatchScore(
    std::string_view query_fio,
    std::string_view candidate_fio,
    std::string* out_basis = nullptr);

bool ValidateHumanName(
    std::string_view raw_text,
    NameCandidate& out_candidate,
    bool allow_single_part = false,
    bool from_structured_profile = false);

std::vector<NameCandidate> ExtractValidNamesFromText(
    std::string_view text,
    std::string_view source_label,
    std::string_view parent_key,
    int base_confidence = 65);

bool InferValidNameFromEmailLocalPart(
    std::string_view local_part,
    NameCandidate& out_candidate);

std::vector<NameCandidate> InferValidNamesFromHandle(
    std::string_view handle,
    std::string_view source_label = "Анализ идентификатора",
    std::string_view parent_key = "");

void MergeCandidateName(std::vector<NameCandidate>& dest, NameCandidate cand);

FullNameIntel AnalyzeFullName(
    std::string_view raw_name,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
