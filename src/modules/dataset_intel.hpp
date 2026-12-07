#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string>
#include <string_view>
#include <vector>

struct HWND__;
using HWND = HWND__*;

namespace osint::datasets {

void EnsureSyntheticDemoDatasetLoaded();
bool LoadSyntheticDemoDataset();
void ClearAllDatasets();
bool RemoveDatasetById(int dataset_id);

bool ImportDatasetFromFile(
    std::string_view utf8_path,
    bool mark_as_security_incident,
    std::string* err_out = nullptr);

bool ImportDatasetFromContent(
    std::string_view dataset_name,
    std::string_view format_ext,
    std::string_view content,
    std::string_view origin_path,
    bool is_synthetic,
    bool mark_as_security_incident,
    std::string* err_out = nullptr);

std::string PromptOpenDatasetFile(HWND owner);

std::vector<ImportedDataset> ListImportedDatasets();
std::vector<DatasetIntersectionStat> ComputeDatasetIntersections();
std::vector<std::pair<std::string, int>> FindRepeatedIdentifiers(size_t limit = 30);

std::vector<RankedIdentityMatch> SearchDatasetsByFio(
    std::string_view fio_query,
    int min_similarity_pct = 58);

std::vector<DatasetRecord> SearchDatasetsByIdentifier(
    std::string_view raw_identifier,
    TargetKind kind_hint = TargetKind::Auto);

std::vector<NameCandidate> ExtractCandidateNamesForIdentifier(
    std::string_view raw_identifier,
    TargetKind kind_hint,
    std::string_view parent_key);

std::vector<BreachIncidentInfo> SearchKnownBreachIncidents(
    std::string_view filter_query,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr,
    size_t max_results = 120);

std::vector<DataSourceTelemetry> BuildModularSourceRegistry(const ScanSession& s, size_t platform_count);

bool TryGetCachedSession(TargetKind kind, std::string_view target, ScanSession& out_session);
void StoreCachedSession(const ScanSession& session);
void ClearSessionCache();
size_t GetCachedSessionCount();

}
