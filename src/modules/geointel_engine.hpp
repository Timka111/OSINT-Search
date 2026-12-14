#pragma once

#include "core/types.hpp"
#include "modules/image_osint.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace osint::geointel {

enum class EngineMode {
    NativeGemini = 0,
    OpenAiCompatible = 1,
    ExternalGeoIntelWeb = 2,
    ExternalGeoIntelCli = 3,
    AutoZeroApi = 4
};

struct GeoIntelQuery {
    std::string image_url;
    std::string context_info;
    std::string location_guess;
    std::string osint_hints;
    bool use_crop = false;
};

struct GeoIntelProbeResult {
    bool available = false;
    std::string status_text;
    std::vector<std::string> models;
};

std::string GetEnvApiKey();
std::string EffectiveApiKey(const AppSettings& settings);
std::string ResolveConfigFilePath();

bool LoadGeoIntelConfig(AppSettings& settings, std::string_view explicit_path = "");
bool SaveGeoIntelConfig(
    const AppSettings& settings,
    std::string_view explicit_path = "",
    std::string* err_out = nullptr);

std::string DetectImageMimeType(const std::vector<uint8_t>& bytes, std::string_view filename = "");
std::string EncodeBase64(const uint8_t* data, size_t len);

std::string BuildGeoIntelPrompt(
    std::string_view context_info,
    std::string_view location_guess,
    std::string_view osint_hints = "");

bool ExtractGeminiResponseText(
    std::string_view response_body,
    std::string& out_text,
    std::string* err_out = nullptr);

bool ExtractOpenAiResponseText(
    std::string_view response_body,
    std::string& out_text,
    std::string* err_out = nullptr);

bool ParseGeoIntelResponse(
    std::string_view raw_text,
    GeoIntelAnalysis& out,
    std::string* err_out = nullptr);

std::string FormatGeoIntelJson(const GeoIntelAnalysis& res);

bool DetectLocalOllamaVisionModel(
    std::string& out_model,
    std::vector<std::string>* all_models = nullptr);

std::string ResolveSetupScriptPath();

GeoIntelProbeResult ProbeGeoIntelBackend(
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

GeoIntelAnalysis AnalyzeImageWithGeoIntel(
    const image::LoadedImage& img,
    const image::CropRectNorm& crop,
    const GeoIntelQuery& query,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
