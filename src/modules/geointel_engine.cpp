#include "modules/geointel_engine.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"
#include "modules/geoint_osint.hpp"

#include <nlohmann/json.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <regex>
#include <sstream>
#include <vector>

namespace osint::geointel {

namespace {

constexpr size_t kMaxImageBytes = 20 * 1024 * 1024;
constexpr size_t kMaxLocations = 5;
constexpr size_t kMaxContextLen = 1000;

std::string ReadWinEnvVar(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed <= 1) return {};
    std::wstring buf(needed, L'\0');
    DWORD got = GetEnvironmentVariableW(name, buf.data(), needed);
    if (got == 0) return {};
    buf.resize(got);
    return utils::Trim(utils::WideToUtf8(buf));
}

std::string NormalizeConfidenceLabel(std::string_view raw, int& out_pct) {
    std::string low = utils::ToLowerAscii(utils::Trim(raw));
    if (low.find("high") != std::string::npos || low.find("высок") != std::string::npos) {
        out_pct = 90;
        return "High";
    }
    if (low.find("low") != std::string::npos || low.find("низк") != std::string::npos) {
        out_pct = 35;
        return "Low";
    }
    out_pct = 65;
    return "Medium";
}

bool TryReadJsonDouble(const nlohmann::json& obj, const char* key, double& out_val) {
    if (!obj.is_object() || !obj.contains(key)) return false;
    const auto& v = obj[key];
    if (v.is_number()) {
        double d = v.get<double>();
        if (std::isfinite(d)) {
            out_val = d;
            return true;
        }
        return false;
    }
    if (v.is_string()) {
        std::string s = utils::Trim(v.get<std::string>());
        if (s.empty()) return false;
        std::replace(s.begin(), s.end(), ',', '.');
        char* endp = nullptr;
        double d = std::strtod(s.c_str(), &endp);
        if (endp != s.c_str() && std::isfinite(d)) {
            out_val = d;
            return true;
        }
    }
    return false;
}

bool ValidateGeoCoord(double lat, double lon) {
    if (!std::isfinite(lat) || !std::isfinite(lon)) return false;
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) return false;
    if (std::abs(lat) < 0.0001 && std::abs(lon) < 0.0001) return false;
    return true;
}

bool ParseSingleLocationJson(const nlohmann::json& loc, GeoIntelLocation& out) {
    if (!loc.is_object()) return false;
    out.country = utils::Trim(jutil::GetStr(loc, "country", 120));
    out.state = utils::Trim(jutil::GetStr(loc, "state", 120));
    if (out.state.empty()) out.state = utils::Trim(jutil::GetStr(loc, "region", 120));
    out.city = utils::Trim(jutil::GetStr(loc, "city", 120));
    out.explanation = utils::Trim(jutil::GetStr(loc, "explanation", 1200));

    std::string conf_raw = jutil::GetStr(loc, "confidence", 32);
    out.confidence = NormalizeConfidenceLabel(conf_raw, out.confidence_pct);

    double lat = 0.0;
    double lon = 0.0;
    bool got_lat = false;
    bool got_lon = false;
    if (loc.contains("coordinates") && loc["coordinates"].is_object()) {
        const auto& c = loc["coordinates"];
        got_lat = TryReadJsonDouble(c, "latitude", lat) || TryReadJsonDouble(c, "lat", lat);
        got_lon = TryReadJsonDouble(c, "longitude", lon) || TryReadJsonDouble(c, "lng", lon) || TryReadJsonDouble(c, "lon", lon);
    }
    if (!got_lat) got_lat = TryReadJsonDouble(loc, "latitude", lat) || TryReadJsonDouble(loc, "lat", lat);
    if (!got_lon) got_lon = TryReadJsonDouble(loc, "longitude", lon) || TryReadJsonDouble(loc, "lng", lon) || TryReadJsonDouble(loc, "lon", lon);

    if (got_lat && got_lon && ValidateGeoCoord(lat, lon)) {
        out.lat = lat;
        out.lon = lon;
        out.has_coord = true;
        out.maps_url = geoint::BuildGoogleMapsUrl(lat, lon);
        out.yandex_url = geoint::BuildYandexMapsUrl(lat, lon);
        out.street_view_url = geoint::BuildStreetViewUrl(lat, lon);
    }

    if (out.country.empty() && out.city.empty() && !out.has_coord) return false;
    if (out.country.empty()) out.country = "Unknown";
    if (out.city.empty()) out.city = "Unknown";
    return true;
}

std::string CleanMarkdownJson(std::string_view raw) {
    std::string s(raw);
    auto strip_token = [&](std::string_view tok) {
        size_t pos = 0;
        while ((pos = s.find(tok, pos)) != std::string::npos) {
            s.erase(pos, tok.size());
        }
    };
    strip_token("```json");
    strip_token("```JSON");
    strip_token("```");
    s = utils::Trim(s);

    const size_t first_brace = s.find('{');
    if (first_brace != std::string::npos) {
        const size_t last_brace = s.rfind('}');
        if (last_brace != std::string::npos && last_brace > first_brace) {
            s = s.substr(first_brace, last_brace - first_brace + 1);
        } else {
            s = s.substr(first_brace);
        }
    }
    return utils::Trim(s);
}

bool PopulateFromParsedJson(const nlohmann::json& data, GeoIntelAnalysis& out) {
    if (!data.is_object()) return false;
    out.interpretation = utils::Trim(jutil::GetStr(data, "interpretation", 2400));
    out.locations.clear();

    if (data.contains("locations") && data["locations"].is_array()) {
        for (const auto& item : data["locations"]) {
            GeoIntelLocation loc;
            if (ParseSingleLocationJson(item, loc)) {
                out.locations.push_back(std::move(loc));
                if (out.locations.size() >= kMaxLocations) break;
            }
        }
    } else if (data.contains("city") || data.contains("country")) {
        GeoIntelLocation loc;
        if (ParseSingleLocationJson(data, loc)) {
            out.locations.push_back(std::move(loc));
        }
    }

    if (out.locations.empty()) return false;
    std::stable_sort(out.locations.begin(), out.locations.end(),
        [](const GeoIntelLocation& a, const GeoIntelLocation& b) {
            return a.confidence_pct > b.confidence_pct;
        });
    out.raw_json = FormatGeoIntelJson(out);
    return true;
}

bool TryRepairTruncatedJson(std::string_view cleaned, GeoIntelAnalysis& out) {
    static constexpr const char* kClosings[] = {
        "\"}]}",
        "\"}]",
        "\"}",
        "}]}",
        "}]",
        "}",
        "\"}}]}",
        "}}]}"
    };
    for (const char* suffix : kClosings) {
        std::string candidate = std::string(cleaned) + suffix;
        auto parsed = nlohmann::json::parse(candidate, nullptr, false);
        if (!parsed.is_discarded() && PopulateFromParsedJson(parsed, out)) {
            if (out.interpretation.empty()) out.interpretation = "Analysis was truncated";
            return true;
        }
    }

    try {
        std::string text(cleaned);
        std::smatch im;
        std::regex interp_re(R"re("interpretation"\s*:\s*"([^"]*)")re");
        if (std::regex_search(text, im, interp_re) && im.size() >= 2) {
            out.interpretation = im[1].str();
        } else {
            out.interpretation = "Partial location extracted from truncated response";
        }

        std::regex loc_re(
            R"re("country"\s*:\s*"([^"]*)"[^}]*"city"\s*:\s*"([^"]*)"[^}]*"confidence"\s*:\s*"([^"]*)")re");
        std::sregex_iterator it(text.begin(), text.end(), loc_re);
        std::sregex_iterator end;
        std::regex lat_re(R"re("lat(?:itude)?"\s*:\s*(-?\d+(?:\.\d+)?))re");
        std::regex lon_re2(R"re("(?:longitude|lng|lon)"\s*:\s*(-?\d+(?:\.\d+)?))re");

        out.locations.clear();
        for (; it != end && out.locations.size() < kMaxLocations; ++it) {
            GeoIntelLocation loc;
            loc.country = (*it)[1].str();
            loc.city = (*it)[2].str();
            loc.confidence = NormalizeConfidenceLabel((*it)[3].str(), loc.confidence_pct);
            loc.explanation = "Extracted from partial response";

            size_t seg_start = static_cast<size_t>(it->position());
            size_t seg_end = std::min(text.size(), seg_start + 500);
            std::string seg = text.substr(seg_start, seg_end - seg_start);
            std::smatch lm1, lm2;
            if (std::regex_search(seg, lm1, lat_re) && std::regex_search(seg, lm2, lon_re2)) {
                double lat = std::strtod(lm1[1].str().c_str(), nullptr);
                double lon = std::strtod(lm2[1].str().c_str(), nullptr);
                if (ValidateGeoCoord(lat, lon)) {
                    loc.lat = lat;
                    loc.lon = lon;
                    loc.has_coord = true;
                    loc.maps_url = geoint::BuildGoogleMapsUrl(lat, lon);
                    loc.yandex_url = geoint::BuildYandexMapsUrl(lat, lon);
                    loc.street_view_url = geoint::BuildStreetViewUrl(lat, lon);
                }
            }
            out.locations.push_back(std::move(loc));
        }
        if (!out.locations.empty()) {
            out.raw_json = FormatGeoIntelJson(out);
            return true;
        }
    } catch (...) {
    }
    return false;
}

bool FindTextRecursive(const nlohmann::json& node, std::string& out_text) {
    if (node.is_object()) {
        if (node.contains("text") && node["text"].is_string()) {
            if (!node.value("thought", false)) {
                std::string s = node["text"].get<std::string>();
                if (!utils::Trim(s).empty()) {
                    out_text = std::move(s);
                    return true;
                }
            }
        }
        for (auto it = node.begin(); it != node.end(); ++it) {
            if (FindTextRecursive(it.value(), out_text)) return true;
        }
    } else if (node.is_array()) {
        for (const auto& el : node) {
            if (FindTextRecursive(el, out_text)) return true;
        }
    }
    return false;
}

bool HasActiveCrop(const image::CropRectNorm& crop) {
    return crop.x0 > 0.01f || crop.y0 > 0.01f || crop.x1 < 0.99f || crop.y1 < 0.99f;
}

bool IsSupportedDirectMime(std::string_view mime) {
    return mime == "image/jpeg" || mime == "image/png" || mime == "image/webp" || mime == "image/gif";
}

bool PrepareImagePayload(
    const image::LoadedImage& img,
    const image::CropRectNorm& crop,
    const GeoIntelQuery& query,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    std::vector<uint8_t>& out_bytes,
    std::string& out_mime,
    std::string* err_out) {
    const std::string url = utils::Trim(query.image_url);
    if (!url.empty() && img.rgba.empty()) {
        HttpRequestOptions opts;
        opts.timeout_ms = 12000;
        opts.max_body_bytes = kMaxImageBytes + 1024;
        opts.user_agent = settings.user_agent;
        opts.accept = "image/*,*/*;q=0.8";
        opts.cancel_flag = cancel_flag;

        HttpResponse r = HttpGet(url, opts);
        if (!r.ok || r.status_code < 200 || r.status_code >= 300 || r.body.empty()) {
            if (err_out) *err_out = "Failed to download image URL (HTTP " + std::to_string(r.status_code) + ")";
            return false;
        }
        if (r.body.size() > kMaxImageBytes) {
            if (err_out) *err_out = "Downloaded image exceeds 20 MB limit";
            return false;
        }
        auto ct_it = r.headers.find("content-type");
        if (ct_it != r.headers.end() && !ct_it->second.empty()) {
            std::string ct_low = utils::ToLowerAscii(ct_it->second);
            if (ct_low.rfind("image/", 0) != 0 && ct_low.find("octet-stream") == std::string::npos) {
                if (err_out) *err_out = "URL did not return an image (Content-Type: " + ct_it->second + ")";
                return false;
            }
        }
        out_bytes.assign(r.body.begin(), r.body.end());
        out_mime = DetectImageMimeType(out_bytes, url);
        return true;
    }

    if (img.rgba.empty() || img.width <= 0 || img.height <= 0) {
        if (err_out) *err_out = "No image loaded for GeoIntel analysis";
        return false;
    }

    const bool use_crop = query.use_crop && HasActiveCrop(crop);
    if (!use_crop && !img.file_path.empty()) {
        std::error_code ec;
        std::filesystem::path p(utils::Utf8ToWide(img.file_path));
        if (std::filesystem::is_regular_file(p, ec)) {
            const auto fsz = std::filesystem::file_size(p, ec);
            if (!ec && fsz > 16 && fsz <= kMaxImageBytes) {
                std::ifstream ifs(p, std::ios::binary);
                if (ifs) {
                    std::vector<uint8_t> raw(static_cast<size_t>(fsz));
                    ifs.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(fsz));
                    if (ifs.gcount() == static_cast<std::streamsize>(fsz)) {
                        std::string mime = DetectImageMimeType(raw, img.file_name);
                        if (IsSupportedDirectMime(mime)) {
                            out_bytes = std::move(raw);
                            out_mime = std::move(mime);
                            return true;
                        }
                    }
                }
            }
        }
    }

    image::CropRectNorm region = use_crop ? crop : image::CropRectNorm{0.0f, 0.0f, 1.0f, 1.0f};
    out_bytes = image::EncodeRgbaRegionForUploadJpeg(img, region, 1600);
    if (out_bytes.empty()) {
        if (err_out) *err_out = "Failed to encode image as JPEG";
        return false;
    }
    if (out_bytes.size() > kMaxImageBytes) {
        out_bytes = image::EncodeRgbaRegionForUploadJpeg(img, region, 1024);
    }
    out_mime = "image/jpeg";
    return !out_bytes.empty();
}

std::string QuoteWinArg(std::string_view arg) {
    std::string out = "\"";
    for (char c : arg) {
        if (c == '"') out += "\\\"";
        else out.push_back(c);
    }
    out.push_back('"');
    return out;
}

bool RunHiddenProcess(
    const std::wstring& cmd_line,
    DWORD timeout_ms,
    const std::atomic<bool>* cancel_flag,
    DWORD& out_exit_code,
    std::string& out_stdout,
    DWORD& out_launch_err) {
    out_exit_code = 1;
    out_launch_err = 0;
    out_stdout.clear();

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hRead = nullptr;
    HANDLE hWrite = nullptr;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        out_launch_err = GetLastError();
        return false;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmd_line;
    BOOL ok = CreateProcessW(
        nullptr,
        mutable_cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);
    CloseHandle(hWrite);
    if (!ok) {
        out_launch_err = GetLastError();
        CloseHandle(hRead);
        return false;
    }

    auto drain_pipe = [&]() {
        char buf[4096];
        DWORD avail = 0;
        while (PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD got = 0;
            if (!ReadFile(hRead, buf, sizeof(buf), &got, nullptr) || got == 0) break;
            if (out_stdout.size() < 131072) {
                out_stdout.append(buf, got);
            }
        }
    };

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    bool finished = false;
    while (std::chrono::steady_clock::now() < deadline) {
        if (cancel_flag && cancel_flag->load()) {
            TerminateProcess(pi.hProcess, 1);
            break;
        }
        drain_pipe();
        DWORD wait_r = WaitForSingleObject(pi.hProcess, 100);
        if (wait_r == WAIT_OBJECT_0) {
            finished = true;
            break;
        }
    }
    if (!finished) {
        TerminateProcess(pi.hProcess, 1);
    }
    drain_pipe();
    GetExitCodeProcess(pi.hProcess, &out_exit_code);
    CloseHandle(hRead);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return true;
}

std::string StripTrailingSlash(std::string s) {
    s = utils::Trim(s);
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

std::string ExtractHttpApiError(const HttpResponse& r) {
    if (!r.ok && r.status_code == 0) {
        return r.error_message.empty() ? "Network request failed" : r.error_message;
    }
    if (!r.body.empty()) {
        auto j = nlohmann::json::parse(r.body, nullptr, false);
        if (j.is_object()) {
            if (j.contains("error")) {
                if (j["error"].is_object()) {
                    std::string m = jutil::GetStr(j["error"], "message", 240);
                    if (!m.empty()) return "HTTP " + std::to_string(r.status_code) + ": " + m;
                } else if (j["error"].is_string()) {
                    std::string m = j["error"].get<std::string>();
                    std::string d = jutil::GetStr(j, "details", 180);
                    return "HTTP " + std::to_string(r.status_code) + ": " + m + (d.empty() ? "" : (" (" + d + ")"));
                }
            }
            std::string msg = jutil::GetStr(j, "message", 200);
            if (!msg.empty()) return "HTTP " + std::to_string(r.status_code) + ": " + msg;
        }
    }
    return "HTTP " + std::to_string(r.status_code);
}

}

std::string GetEnvApiKey() {
    static constexpr const wchar_t* kVars[] = {
        L"GEMINI_API_KEY",
        L"GEOINTEL_API_KEY",
        L"GOOGLE_API_KEY"
    };
    for (const wchar_t* v : kVars) {
        std::string val = ReadWinEnvVar(v);
        if (!val.empty() && val != "your_api_key_here") return val;
    }
    return {};
}

std::string EffectiveApiKey(const AppSettings& settings) {
    std::string k = utils::Trim(settings.geointel_api_key);
    if (!k.empty() && k != "your_api_key_here") return k;
    return GetEnvApiKey();
}

std::string ResolveConfigFilePath() {
    wchar_t exe_buf[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, exe_buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::filesystem::path exe_dir = std::filesystem::path(exe_buf).parent_path();
        std::error_code ec;
        if (std::filesystem::exists(exe_dir / "config", ec)) {
            return utils::WideToUtf8((exe_dir / "config" / "geointel_config.json").wstring());
        }
        std::filesystem::path parent_cfg = exe_dir.parent_path() / "config";
        if (std::filesystem::exists(parent_cfg, ec)) {
            return utils::WideToUtf8((parent_cfg / "geointel_config.json").wstring());
        }
        return utils::WideToUtf8((exe_dir / "config" / "geointel_config.json").wstring());
    }
    return "config/geointel_config.json";
}

bool LoadGeoIntelConfig(AppSettings& settings, std::string_view explicit_path) {
    const std::string path_str = explicit_path.empty() ? ResolveConfigFilePath() : std::string(explicit_path);
    std::filesystem::path p(utils::Utf8ToWide(path_str));
    std::error_code ec;
    if (std::filesystem::is_regular_file(p, ec)) {
        std::ifstream ifs(p, std::ios::binary);
        if (ifs) {
            std::string raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            auto j = nlohmann::json::parse(raw, nullptr, false);
            if (j.is_object()) {
                if (j.contains("mode") && j["mode"].is_number_integer()) {
                    settings.geointel_mode = std::clamp(j["mode"].get<int>(), 0, 3);
                }
                std::string k = jutil::GetStr(j, "api_key", 256);
                if (!k.empty()) settings.geointel_api_key = k;
                std::string m = jutil::GetStr(j, "model", 128);
                if (!m.empty()) settings.geointel_model = m;
                std::string ep = jutil::GetStr(j, "endpoint", 256);
                if (!ep.empty()) settings.geointel_endpoint = ep;
                std::string web = jutil::GetStr(j, "web_url", 256);
                if (!web.empty()) settings.geointel_web_url = web;
                std::string cli = jutil::GetStr(j, "cli_path", 256);
                if (!cli.empty()) settings.geointel_cli_path = cli;
                if (j.contains("timeout_sec") && j["timeout_sec"].is_number_integer()) {
                    settings.geointel_timeout_sec = std::clamp(j["timeout_sec"].get<int>(), 15, 180);
                }
                if (settings.geointel_api_key.empty()) {
                    settings.geointel_api_key = GetEnvApiKey();
                }
                return true;
            }
        }
    }
    if (settings.geointel_api_key.empty()) {
        settings.geointel_api_key = GetEnvApiKey();
    }
    return false;
}

bool SaveGeoIntelConfig(const AppSettings& settings, std::string_view explicit_path, std::string* err_out) {
    const std::string path_str = explicit_path.empty() ? ResolveConfigFilePath() : std::string(explicit_path);
    std::filesystem::path p(utils::Utf8ToWide(path_str));
    std::error_code ec;
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    nlohmann::json j = {
        {"mode", settings.geointel_mode},
        {"api_key", settings.geointel_api_key},
        {"model", settings.geointel_model},
        {"endpoint", settings.geointel_endpoint},
        {"web_url", settings.geointel_web_url},
        {"cli_path", settings.geointel_cli_path},
        {"timeout_sec", settings.geointel_timeout_sec}
    };
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err_out) *err_out = "Cannot write config file: " + path_str;
        return false;
    }
    const std::string dump = j.dump(2);
    ofs.write(dump.data(), static_cast<std::streamsize>(dump.size()));
    if (!ofs.good()) {
        if (err_out) *err_out = "Failed writing config bytes";
        return false;
    }
    return true;
}

std::string DetectImageMimeType(const std::vector<uint8_t>& bytes, std::string_view filename) {
    if (bytes.size() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF) {
        return "image/jpeg";
    }
    if (bytes.size() >= 8 &&
        bytes[0] == 0x89 && bytes[1] == 'P' && bytes[2] == 'N' && bytes[3] == 'G' &&
        bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A) {
        return "image/png";
    }
    if (bytes.size() >= 12 &&
        bytes[0] == 'R' && bytes[1] == 'I' && bytes[2] == 'F' && bytes[3] == 'F' &&
        bytes[8] == 'W' && bytes[9] == 'E' && bytes[10] == 'B' && bytes[11] == 'P') {
        return "image/webp";
    }
    if (bytes.size() >= 6 &&
        bytes[0] == 'G' && bytes[1] == 'I' && bytes[2] == 'F' && bytes[3] == '8' &&
        (bytes[4] == '7' || bytes[4] == '9') && bytes[5] == 'a') {
        return "image/gif";
    }

    std::string low = utils::ToLowerAscii(filename);
    const size_t qm = low.find('?');
    if (qm != std::string::npos) low.resize(qm);
    if (low.size() >= 4 && low.compare(low.size() - 4, 4, ".png") == 0) return "image/png";
    if (low.size() >= 5 && low.compare(low.size() - 5, 5, ".webp") == 0) return "image/webp";
    if (low.size() >= 4 && low.compare(low.size() - 4, 4, ".gif") == 0) return "image/gif";
    return "image/jpeg";
}

std::string EncodeBase64(const uint8_t* data, size_t len) {
    static constexpr char kB64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (i + 2 < len) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kB64[(v >> 18) & 0x3F]);
        out.push_back(kB64[(v >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kB64[(v >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kB64[v & 0x3F] : '=');
    }
    return out;
}

std::string BuildGeoIntelPrompt(
    std::string_view context_info,
    std::string_view location_guess,
    std::string_view osint_hints) {
    std::string prompt =
R"GEOPROMPT(You are an expert geolocation analyst. Your task is to determine the precise geographic location shown in an image using a systematic, hierarchical chain-of-thought methodology.

You MUST respond with a valid JSON object in the following format:

{
  "interpretation": "A SHORT 3-5 sentence summary: what you see, what it tells you, and your conclusion.",
  "locations": [
    {
      "country": "Country name",
      "state": "State/region/province",
      "city": "City or nearest settlement",
      "confidence": "High/Medium/Low",
      "coordinates": {
        "latitude": 12.3456,
        "longitude": 78.9012
      },
      "explanation": "Concise summary of the key evidence supporting this specific location"
    }
  ]
}

=== METHODOLOGY ===

Follow these three phases IN ORDER. Document your concise findings in the "interpretation" field.

--- PHASE 1: SYSTEMATIC EVIDENCE GATHERING ---

Examine the image across ALL 8 evidence categories:

1. TEXT & SIGNAGE
   - Written language, script system (Latin, Cyrillic, Arabic, CJK, Devanagari, Thai, etc.)
   - Business names, street signs, highway markers, billboards
   - Phone number formats (country code, digit grouping), domain names (.ru, .by, .de, .co.uk, etc.)
   - Speed limit units (km/h vs mph), distance signs

2. ROAD INFRASTRUCTURE
   - Driving side (left vs right), road surface quality and type
   - Lane markings style (white/yellow, dashed/solid), road sign shape/color/mounting
   - Bollard, guardrail, and traffic light design and placement

3. ARCHITECTURE & BUILT ENVIRONMENT
   - Building style (Soviet bloc, European, colonial, Mediterranean, Nordic, East Asian, etc.)
   - Roof type, construction materials, building era indicators
   - Window style, door design, balcony patterns, fencing and wall types

4. VEHICLES & TRANSPORTATION
   - Vehicle makes and region-specific models, license plate shape/color/format
   - Public transit type (tram, trolleybus, bus livery, marshrutka, metro signage)

5. VEGETATION & NATURAL ENVIRONMENT
   - Biome type, tree species (birch, pine, palm, eucalyptus, etc.), soil color
   - Terrain (flat, hilly, mountainous, coastal) and water features

6. CLIMATE & ATMOSPHERIC CONDITIONS
   - Sun angle and shadow direction (indicates latitude and hemisphere)
   - Sky conditions, apparent season, light quality and color temperature

7. INFRASTRUCTURE & UTILITIES
   - Power lines and utility poles (wooden, concrete, steel), street light design
   - Sidewalk, curb, drainage, and telecommunications equipment

8. CULTURAL & SOCIOECONOMIC INDICATORS
   - Clothing, store chains and commercial patterns, religious or cultural structures, advertising style

--- PHASE 2: HIERARCHICAL LOCATION DEDUCTION ---

Step 1: HEMISPHERE & CLIMATE ZONE
Step 2: CONTINENT / MAJOR REGION
Step 3: COUNTRY (converge at least 3 independent pieces of evidence from different Phase 1 categories)
Step 4: REGION / STATE / PROVINCE
Step 5: CITY / AREA (landmarks, street names, business names, recognizable districts)
Step 6: PRECISE COORDINATES (always estimate latitude and longitude as accurately as possible)

--- PHASE 3: CROSS-VALIDATION ---

- Check consistency across ALL observed categories; explicitly note contradictions if any
- Calibrate confidence: High = 4+ evidence categories converge, Medium = 2-3 categories converge, Low = 1 category or speculative

=== CRITICAL RULES ===

1. NEVER refuse to guess. ALWAYS provide at least one location with numeric latitude and longitude coordinates.
2. Your response MUST be a valid JSON object only. No markdown code blocks or extra text before/after JSON.
3. Provide up to 3 possible locations ordered by confidence (highest first).
4. Keep "interpretation" concise (3-5 sentences) and each "explanation" to 2-3 sentences.)GEOPROMPT";

    std::string ctx = utils::Trim(context_info);
    if (ctx.size() > kMaxContextLen) ctx.resize(kMaxContextLen);
    if (!ctx.empty()) {
        prompt += "\n\nAdditional context provided by the user:\n" + ctx;
    }

    std::string guess = utils::Trim(location_guess);
    if (guess.size() > kMaxContextLen) guess.resize(kMaxContextLen);
    if (!guess.empty()) {
        prompt += "\n\nUser suggests this might be in: " + guess;
    }

    std::string hints = utils::Trim(osint_hints);
    if (hints.size() > kMaxContextLen) hints.resize(kMaxContextLen);
    if (!hints.empty()) {
        prompt += "\n\nExtracted technical telemetry from image (OCR / EXIF / Solar):\n" + hints;
    }

    prompt += "\n\nRemember: Respond with a valid JSON object only.";
    return prompt;
}

bool ExtractGeminiResponseText(
    std::string_view response_body,
    std::string& out_text,
    std::string* err_out) {
    out_text.clear();
    auto data = nlohmann::json::parse(response_body, nullptr, false);
    if (data.is_discarded() || !data.is_object()) {
        if (err_out) *err_out = "Invalid JSON received from Vision API";
        return false;
    }
    if (data.contains("promptFeedback") && data["promptFeedback"].is_object()) {
        std::string reason = jutil::GetStr(data["promptFeedback"], "blockReason", 64);
        if (!reason.empty()) {
            if (err_out) *err_out = "Request blocked by API safety filter (" + reason + ")";
            return false;
        }
    }
    if (!data.contains("candidates") || !data["candidates"].is_array() || data["candidates"].empty()) {
        if (err_out) *err_out = "No 'candidates' array in API response";
        return false;
    }

    const auto& cand = data["candidates"][0];
    if (cand.is_object() && cand.contains("content") && cand["content"].is_object()) {
        const auto& content = cand["content"];
        if (content.contains("parts") && content["parts"].is_array()) {
            std::string joined_non_thought;
            std::string fallback_any;
            for (const auto& part : content["parts"]) {
                if (!part.is_object() || !part.contains("text") || !part["text"].is_string()) continue;
                std::string t = part["text"].get<std::string>();
                if (utils::Trim(t).empty()) continue;
                fallback_any = t;
                if (!part.value("thought", false)) {
                    if (!joined_non_thought.empty()) joined_non_thought += "\n";
                    joined_non_thought += t;
                }
            }
            if (!joined_non_thought.empty()) {
                out_text = std::move(joined_non_thought);
                return true;
            }
            if (!fallback_any.empty()) {
                out_text = std::move(fallback_any);
                return true;
            }
        }
        if (content.contains("text") && content["text"].is_string()) {
            out_text = content["text"].get<std::string>();
            if (!utils::Trim(out_text).empty()) return true;
        }
    }

    if (FindTextRecursive(data, out_text)) return true;

    if (err_out) {
        std::string fr = cand.is_object() ? jutil::GetStr(cand, "finishReason", 64) : "";
        *err_out = fr.empty()
            ? "Could not locate text content in API response"
            : ("Empty text in API response (finishReason: " + fr + ")");
    }
    return false;
}

bool ExtractOpenAiResponseText(
    std::string_view response_body,
    std::string& out_text,
    std::string* err_out) {
    out_text.clear();
    auto data = nlohmann::json::parse(response_body, nullptr, false);
    if (data.is_discarded() || !data.is_object()) {
        if (err_out) *err_out = "Invalid JSON received from endpoint";
        return false;
    }
    if (data.contains("choices") && data["choices"].is_array() && !data["choices"].empty()) {
        const auto& c0 = data["choices"][0];
        if (c0.is_object() && c0.contains("message") && c0["message"].is_object()) {
            const auto& msg = c0["message"];
            if (msg.contains("content")) {
                if (msg["content"].is_string()) {
                    out_text = msg["content"].get<std::string>();
                    if (!utils::Trim(out_text).empty()) return true;
                } else if (msg["content"].is_array()) {
                    std::string joined;
                    for (const auto& item : msg["content"]) {
                        if (item.is_object() && item.contains("text") && item["text"].is_string()) {
                            if (!joined.empty()) joined += "\n";
                            joined += item["text"].get<std::string>();
                        }
                    }
                    if (!utils::Trim(joined).empty()) {
                        out_text = std::move(joined);
                        return true;
                    }
                }
            }
        }
        if (c0.is_object() && c0.contains("text") && c0["text"].is_string()) {
            out_text = c0["text"].get<std::string>();
            if (!utils::Trim(out_text).empty()) return true;
        }
    }
    if (data.contains("locations") && data["locations"].is_array()) {
        out_text = std::string(response_body);
        return true;
    }
    if (err_out) *err_out = "No 'choices[0].message.content' found in endpoint response";
    return false;
}

bool ParseGeoIntelResponse(
    std::string_view raw_text,
    GeoIntelAnalysis& out,
    std::string* err_out) {
    const std::string cleaned = CleanMarkdownJson(raw_text);
    if (cleaned.empty()) {
        if (err_out) *err_out = "Empty geolocation response";
        return false;
    }

    auto parsed = nlohmann::json::parse(cleaned, nullptr, false);
    if (!parsed.is_discarded()) {
        if (parsed.is_object() && parsed.contains("error") && !parsed.contains("locations")) {
            std::string e = jutil::GetStr(parsed, "error", 160);
            std::string d = jutil::GetStr(parsed, "details", 160);
            if (err_out) *err_out = e + (d.empty() ? "" : (": " + d));
            return false;
        }
        if (PopulateFromParsedJson(parsed, out)) {
            return true;
        }
        if (err_out) *err_out = "JSON parsed, but no valid 'locations' array was found";
        return false;
    }

    if (TryRepairTruncatedJson(cleaned, out)) {
        return true;
    }

    if (err_out) *err_out = "Failed to parse geolocation JSON response";
    return false;
}

std::string FormatGeoIntelJson(const GeoIntelAnalysis& res) {
    nlohmann::json locs = nlohmann::json::array();
    for (const auto& l : res.locations) {
        nlohmann::json item = {
            {"country", l.country},
            {"state", l.state},
            {"city", l.city},
            {"confidence", l.confidence},
            {"coordinates", {
                {"latitude", l.lat},
                {"longitude", l.lon}
            }},
            {"explanation", l.explanation}
        };
        locs.push_back(std::move(item));
    }
    nlohmann::json root = {
        {"interpretation", res.interpretation},
        {"locations", std::move(locs)}
    };
    return root.dump(2);
}

GeoIntelProbeResult ProbeGeoIntelBackend(
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    GeoIntelProbeResult res;
    const EngineMode mode = static_cast<EngineMode>(std::clamp(settings.geointel_mode, 0, 3));

    if (mode == EngineMode::ExternalGeoIntelWeb) {
        const std::string base = StripTrailingSlash(
            settings.geointel_web_url.empty() ? "http://127.0.0.1:5000" : settings.geointel_web_url);
        HttpRequestOptions opts;
        opts.timeout_ms = 4000;
        opts.cancel_flag = cancel_flag;
        HttpResponse hr = HttpGet(base + "/api/health", opts);
        if (!hr.ok || hr.status_code != 200) {
            res.available = false;
            res.status_text = "GeoIntel Web недоступен (" + base + "): " + ExtractHttpApiError(hr);
            return res;
        }
        res.available = true;
        res.status_text = "GeoIntel Web активен (" + base + ", " + std::to_string(hr.latency_ms) + " ms)";
        HttpResponse mr = HttpGet(base + "/api/models", opts);
        if (mr.ok && mr.status_code == 200) {
            auto j = nlohmann::json::parse(mr.body, nullptr, false);
            if (j.is_object() && j.contains("models") && j["models"].is_object()) {
                for (auto it = j["models"].begin(); it != j["models"].end(); ++it) {
                    res.models.push_back(it.key());
                }
            }
        }
        return res;
    }

    if (mode == EngineMode::ExternalGeoIntelCli) {
        const std::string cli = utils::Trim(settings.geointel_cli_path).empty() ? "geointel" : utils::Trim(settings.geointel_cli_path);
        DWORD exit_code = 1;
        DWORD launch_err = 0;
        std::string out_txt;
        std::wstring cmd = utils::Utf8ToWide(QuoteWinArg(cli) + " --help");
        if (RunHiddenProcess(cmd, 5000, cancel_flag, exit_code, out_txt, launch_err) && exit_code == 0) {
            res.available = true;
            res.status_text = "CLI найден: " + cli;
            return res;
        }
        if (RunHiddenProcess(L"python -m geointel --help", 5000, cancel_flag, exit_code, out_txt, launch_err) && exit_code == 0) {
            res.available = true;
            res.status_text = "CLI найден: python -m geointel";
            return res;
        }
        if (RunHiddenProcess(L"py -m geointel --help", 5000, cancel_flag, exit_code, out_txt, launch_err) && exit_code == 0) {
            res.available = true;
            res.status_text = "CLI найден: py -m geointel";
            return res;
        }
        res.available = false;
        res.status_text = "Пакет geointel не найден (установите: pip install geointel)";
        return res;
    }

    if (mode == EngineMode::NativeGemini) {
        const std::string api_key = EffectiveApiKey(settings);
        if (api_key.empty()) {
            res.available = false;
            res.status_text = "Не указан API ключ (введите ключ или задайте GEMINI_API_KEY)";
            return res;
        }
        const std::string base = StripTrailingSlash(
            settings.geointel_endpoint.empty()
                ? "https://generativelanguage.googleapis.com/v1beta/models"
                : settings.geointel_endpoint);
        const std::string model = utils::Trim(settings.geointel_model).empty()
            ? "gemini-2.5-flash"
            : utils::Trim(settings.geointel_model);
        HttpRequestOptions opts;
        opts.timeout_ms = 6000;
        opts.cancel_flag = cancel_flag;
        HttpResponse hr = HttpGet(base + "/" + model, opts, {{"x-goog-api-key", api_key}});
        if (hr.ok && hr.status_code == 200) {
            res.available = true;
            res.status_text = "Подключено: " + model + " (" + std::to_string(hr.latency_ms) + " ms)";
            return res;
        }
        res.available = false;
        res.status_text = "Ошибка проверки API: " + ExtractHttpApiError(hr);
        return res;
    }

    const std::string ep = StripTrailingSlash(settings.geointel_endpoint);
    if (ep.empty()) {
        res.available = false;
        res.status_text = "Укажите URL Vision API (OpenRouter / Ollama / LM Studio)";
        return res;
    }
    std::string models_url = ep;
    const size_t pos = models_url.find("/chat/completions");
    if (pos != std::string::npos) {
        models_url = models_url.substr(0, pos) + "/models";
    }
    HttpRequestOptions opts;
    opts.timeout_ms = 5000;
    opts.cancel_flag = cancel_flag;
    std::vector<std::pair<std::string, std::string>> hdrs;
    const std::string key = EffectiveApiKey(settings);
    if (!key.empty()) hdrs.emplace_back("Authorization", "Bearer " + key);
    HttpResponse hr = HttpGet(models_url, opts, hdrs);
    if (hr.ok && hr.status_code >= 200 && hr.status_code < 300) {
        res.available = true;
        res.status_text = "Vision Endpoint доступен (" + std::to_string(hr.latency_ms) + " ms)";
        auto j = nlohmann::json::parse(hr.body, nullptr, false);
        if (j.is_object() && j.contains("data") && j["data"].is_array()) {
            for (size_t i = 0; i < std::min<size_t>(j["data"].size(), 20); ++i) {
                std::string mid = jutil::GetStr(j["data"][i], "id", 100);
                if (!mid.empty()) res.models.push_back(mid);
            }
        }
    } else {
        res.available = false;
        res.status_text = "Endpoint недоступен: " + ExtractHttpApiError(hr);
    }
    return res;
}

GeoIntelAnalysis AnalyzeImageWithGeoIntel(
    const image::LoadedImage& img,
    const image::CropRectNorm& crop,
    const GeoIntelQuery& query,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    GeoIntelAnalysis out;
    out.attempted = true;
    const auto t0 = std::chrono::steady_clock::now();

    const EngineMode mode = static_cast<EngineMode>(std::clamp(settings.geointel_mode, 0, 3));
    const std::string api_key = EffectiveApiKey(settings);
    const std::string model = utils::Trim(settings.geointel_model).empty()
        ? "gemini-2.5-flash"
        : utils::Trim(settings.geointel_model);
    out.model_used = model;

    const int timeout_ms = std::clamp(settings.geointel_timeout_sec, 15, 180) * 1000;

    auto finish_time = [&]() {
        const auto t1 = std::chrono::steady_clock::now();
        out.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    };

    if (mode == EngineMode::ExternalGeoIntelWeb) {
        const std::string base = StripTrailingSlash(
            settings.geointel_web_url.empty() ? "http://127.0.0.1:5000" : settings.geointel_web_url);
        out.backend_used = "GeoIntel Web (" + base + ")";

        nlohmann::json body;
        const std::string url = utils::Trim(query.image_url);
        if (!url.empty() && img.rgba.empty()) {
            body["image"] = url;
        } else {
            std::vector<uint8_t> bytes;
            std::string mime;
            std::string img_err;
            if (!PrepareImagePayload(img, crop, query, settings, cancel_flag, bytes, mime, &img_err)) {
                out.error_message = img_err;
                finish_time();
                return out;
            }
            body["image"] = "data:" + mime + ";base64," + EncodeBase64(bytes.data(), bytes.size());
        }
        if (!model.empty()) body["model"] = model;
        std::string ctx = utils::Trim(query.context_info);
        if (!query.osint_hints.empty()) {
            if (!ctx.empty()) ctx += " | ";
            ctx += query.osint_hints;
        }
        if (!ctx.empty()) body["context"] = ctx.substr(0, 500);
        if (!utils::Trim(query.location_guess).empty()) {
            body["guess"] = utils::Trim(query.location_guess).substr(0, 500);
        }
        if (!api_key.empty()) body["api_key"] = api_key;

        std::vector<std::pair<std::string, std::string>> headers;
        if (!api_key.empty()) headers.emplace_back("X-Api-Key", api_key);

        HttpRequestOptions opts;
        opts.timeout_ms = timeout_ms;
        opts.max_body_bytes = 2 * 1024 * 1024;
        opts.cancel_flag = cancel_flag;

        HttpResponse r = HttpPostJson(base + "/api/analyze", body.dump(), headers, opts);
        if (!r.ok || r.status_code != 200) {
            out.error_message = "GeoIntel Web API error: " + ExtractHttpApiError(r);
            finish_time();
            return out;
        }
        std::string parse_err;
        if (!ParseGeoIntelResponse(r.body, out, &parse_err)) {
            out.error_message = parse_err;
            finish_time();
            return out;
        }
        out.ok = true;
        finish_time();
        return out;
    }

    if (mode == EngineMode::ExternalGeoIntelCli) {
        const std::string cli = utils::Trim(settings.geointel_cli_path).empty()
            ? "geointel"
            : utils::Trim(settings.geointel_cli_path);
        out.backend_used = "GeoIntel CLI (" + cli + ")";

        wchar_t tmp_dir[MAX_PATH]{};
        GetTempPathW(MAX_PATH, tmp_dir);
        const std::filesystem::path tmp_base(tmp_dir);
        const std::string stamp = std::to_string(GetTickCount64());

        std::string target_img_arg;
        std::filesystem::path temp_img_path;
        const std::string url = utils::Trim(query.image_url);
        const bool use_crop = query.use_crop && HasActiveCrop(crop);

        if (!url.empty() && img.rgba.empty()) {
            target_img_arg = url;
        } else if (!use_crop && !img.file_path.empty() &&
                   std::filesystem::is_regular_file(utils::Utf8ToWide(img.file_path))) {
            target_img_arg = img.file_path;
        } else {
            std::vector<uint8_t> bytes;
            std::string mime;
            std::string img_err;
            if (!PrepareImagePayload(img, crop, query, settings, cancel_flag, bytes, mime, &img_err)) {
                out.error_message = img_err;
                finish_time();
                return out;
            }
            temp_img_path = tmp_base / ("osint_geointel_in_" + stamp + ".jpg");
            std::ofstream ofs(temp_img_path, std::ios::binary | std::ios::trunc);
            if (!ofs) {
                out.error_message = "Failed to create temporary image for GeoIntel CLI";
                finish_time();
                return out;
            }
            ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            ofs.close();
            target_img_arg = utils::WideToUtf8(temp_img_path.wstring());
        }

        const std::filesystem::path temp_out_path = tmp_base / ("osint_geointel_out_" + stamp + ".json");
        auto cleanup_temps = [&]() {
            std::error_code ec;
            if (!temp_img_path.empty()) std::filesystem::remove(temp_img_path, ec);
            std::filesystem::remove(temp_out_path, ec);
        };

        std::string args = " --image " + QuoteWinArg(target_img_arg) +
                           " --output " + QuoteWinArg(utils::WideToUtf8(temp_out_path.wstring()));
        std::string ctx = utils::Trim(query.context_info);
        if (!query.osint_hints.empty()) {
            if (!ctx.empty()) ctx += " | ";
            ctx += query.osint_hints;
        }
        if (!ctx.empty()) args += " --context " + QuoteWinArg(ctx.substr(0, 500));
        if (!utils::Trim(query.location_guess).empty()) {
            args += " --guess " + QuoteWinArg(utils::Trim(query.location_guess).substr(0, 500));
        }
        if (!api_key.empty()) args += " --api-key " + QuoteWinArg(api_key);

        DWORD exit_code = 1;
        DWORD launch_err = 0;
        std::string proc_out;
        bool launched = RunHiddenProcess(
            utils::Utf8ToWide(QuoteWinArg(cli) + args),
            static_cast<DWORD>(timeout_ms),
            cancel_flag,
            exit_code,
            proc_out,
            launch_err);
        if (!launched) {
            out.backend_used = "GeoIntel CLI (python -m geointel)";
            launched = RunHiddenProcess(
                utils::Utf8ToWide("python -m geointel" + args),
                static_cast<DWORD>(timeout_ms),
                cancel_flag,
                exit_code,
                proc_out,
                launch_err);
        }
        if (!launched) {
            out.backend_used = "GeoIntel CLI (py -m geointel)";
            launched = RunHiddenProcess(
                utils::Utf8ToWide("py -m geointel" + args),
                static_cast<DWORD>(timeout_ms),
                cancel_flag,
                exit_code,
                proc_out,
                launch_err);
        }
        if (!launched) {
            cleanup_temps();
            out.error_message = "GeoIntel CLI не найден. Установите 'pip install geointel' или выберите режим Native Gemini API.";
            finish_time();
            return out;
        }

        std::string json_raw;
        std::error_code ec;
        if (std::filesystem::is_regular_file(temp_out_path, ec)) {
            std::ifstream ifs(temp_out_path, std::ios::binary);
            if (ifs) {
                json_raw.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            }
        }
        cleanup_temps();

        if (json_raw.empty()) {
            json_raw = proc_out;
        }
        std::string parse_err;
        if (!ParseGeoIntelResponse(json_raw, out, &parse_err)) {
            std::string snippet = utils::SanitizeSingleLine(proc_out, 200);
            out.error_message = snippet.empty() ? parse_err : ("CLI error: " + snippet);
            finish_time();
            return out;
        }
        out.ok = true;
        finish_time();
        return out;
    }

    std::vector<uint8_t> img_bytes;
    std::string img_mime;
    std::string img_err;
    if (!PrepareImagePayload(img, crop, query, settings, cancel_flag, img_bytes, img_mime, &img_err)) {
        out.error_message = img_err;
        finish_time();
        return out;
    }
    const std::string img_b64 = EncodeBase64(img_bytes.data(), img_bytes.size());
    const std::string prompt = BuildGeoIntelPrompt(query.context_info, query.location_guess, query.osint_hints);

    HttpRequestOptions opts;
    opts.timeout_ms = timeout_ms;
    opts.max_body_bytes = 2 * 1024 * 1024;
    opts.user_agent = "OSINT-Search/2.5 GeoIntel";
    opts.cancel_flag = cancel_flag;

    if (mode == EngineMode::NativeGemini) {
        out.backend_used = "Native GeoIntel (" + model + ")";
        if (api_key.empty()) {
            out.error_message = "Требуется API ключ (нажмите «Настройки GeoIntel» или задайте GEMINI_API_KEY)";
            finish_time();
            return out;
        }

        std::string base = StripTrailingSlash(
            settings.geointel_endpoint.empty()
                ? "https://generativelanguage.googleapis.com/v1beta/models"
                : settings.geointel_endpoint);

        nlohmann::json payload = {
            {"contents", nlohmann::json::array({
                {
                    {"parts", nlohmann::json::array({
                        {{"text", prompt}},
                        {
                            {"inline_data", {
                                {"mime_type", img_mime},
                                {"data", img_b64}
                            }}
                        }
                    })}
                }
            })},
            {"generationConfig", {
                {"temperature", 0.3},
                {"topK", 40},
                {"topP", 0.95},
                {"maxOutputTokens", 16384}
            }}
        };

        const std::string payload_str = payload.dump();
        const std::vector<std::pair<std::string, std::string>> headers = {
            {"x-goog-api-key", api_key}
        };

        std::string ep_url = base + "/" + model + ":generateContent";
        HttpResponse r = HttpPostJson(ep_url, payload_str, headers, opts);

        if (r.status_code == 404 && !(cancel_flag && cancel_flag->load())) {
            std::string alt_base = base;
            const size_t p_beta = alt_base.find("/v1beta/");
            const size_t p_v1 = alt_base.find("/v1/");
            if (p_beta != std::string::npos) {
                alt_base.replace(p_beta, 8, "/v1/");
                r = HttpPostJson(alt_base + "/" + model + ":generateContent", payload_str, headers, opts);
            } else if (p_v1 != std::string::npos) {
                alt_base.replace(p_v1, 4, "/v1beta/");
                r = HttpPostJson(alt_base + "/" + model + ":generateContent", payload_str, headers, opts);
            }
        }

        if (!r.ok || r.status_code != 200) {
            out.error_message = ExtractHttpApiError(r);
            finish_time();
            return out;
        }

        std::string text_content;
        std::string ext_err;
        if (!ExtractGeminiResponseText(r.body, text_content, &ext_err)) {
            out.error_message = ext_err;
            finish_time();
            return out;
        }

        std::string parse_err;
        if (!ParseGeoIntelResponse(text_content, out, &parse_err)) {
            out.error_message = parse_err;
            finish_time();
            return out;
        }

        out.ok = true;
        finish_time();
        return out;
    }

    const std::string ep = StripTrailingSlash(
        settings.geointel_endpoint.empty()
            ? "https://openrouter.ai/api/v1/chat/completions"
            : settings.geointel_endpoint);
    out.backend_used = "Vision API (" + model + ")";

    nlohmann::json payload = {
        {"model", model},
        {"temperature", 0.3},
        {"max_tokens", 4096},
        {"messages", nlohmann::json::array({
            {
                {"role", "user"},
                {"content", nlohmann::json::array({
                    {{"type", "text"}, {"text", prompt}},
                    {
                        {"type", "image_url"},
                        {"image_url", {{"url", "data:" + img_mime + ";base64," + img_b64}}}
                    }
                })}
            }
        })}
    };

    std::vector<std::pair<std::string, std::string>> headers;
    if (!api_key.empty()) {
        headers.emplace_back("Authorization", "Bearer " + api_key);
    }

    HttpResponse r = HttpPostJson(ep, payload.dump(), headers, opts);
    if (!r.ok || r.status_code != 200) {
        out.error_message = ExtractHttpApiError(r);
        finish_time();
        return out;
    }

    std::string text_content;
    std::string ext_err;
    if (!ExtractOpenAiResponseText(r.body, text_content, &ext_err)) {
        out.error_message = ext_err;
        finish_time();
        return out;
    }

    std::string parse_err;
    if (!ParseGeoIntelResponse(text_content, out, &parse_err)) {
        out.error_message = parse_err;
        finish_time();
        return out;
    }

    out.ok = true;
    finish_time();
    return out;
}

}
