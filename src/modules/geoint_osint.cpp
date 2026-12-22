#include "modules/geoint_osint.hpp"
#include "modules/geointel_engine.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"
#include "modules/phone_osint.hpp"

#include <nlohmann/json.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace osint::geoint {

namespace {

constexpr double kPi = 3.14159265358979323846;

double DegToRad(double deg) {
    return deg * (kPi / 180.0);
}

double RadToDeg(double rad) {
    return rad * (180.0 / kPi);
}

double WrapDeg360(double deg) {
    double r = std::fmod(deg, 360.0);
    if (r < 0.0) r += 360.0;
    return r;
}

double WrapLon180(double deg) {
    double r = WrapDeg360(deg);
    if (r > 180.0) r -= 360.0;
    return r;
}

double AngDiffDeg(double a, double b) {
    double d = std::abs(WrapDeg360(a) - WrapDeg360(b));
    if (d > 180.0) d = 360.0 - d;
    return d;
}

double DefaultCountryUtcOffset(SearchCountry c, bool& known) {
    known = true;
    switch (c) {
        case SearchCountry::Russia:
        case SearchCountry::Belarus:
        case SearchCountry::Turkey:
            return 3.0;
        case SearchCountry::Ukraine:
        case SearchCountry::Moldova:
            return 2.0;
        case SearchCountry::Kazakhstan:
        case SearchCountry::Uzbekistan:
            return 5.0;
        case SearchCountry::Azerbaijan:
        case SearchCountry::Armenia:
        case SearchCountry::Georgia:
            return 4.0;
        case SearchCountry::Kyrgyzstan:
            return 6.0;
        case SearchCountry::Poland:
        case SearchCountry::Germany:
            return 1.0;
        case SearchCountry::UK:
            return 0.0;
        case SearchCountry::USA:
            return -5.0;
        case SearchCountry::Auto:
            break;
    }
    known = false;
    return 0.0;
}

struct CountryBBox {
    double min_lat;
    double max_lat;
    double min_lon;
    double max_lon;
    double center_lat;
    double center_lon;
    const char* iso;
};

bool GetCountryBBox(SearchCountry c, CountryBBox& box) {
    switch (c) {
        case SearchCountry::Russia:
            box = {41.2, 77.7, 19.6, 179.9, 55.7558, 37.6173, "ru"}; return true;
        case SearchCountry::Belarus:
            box = {51.2, 56.2, 23.1, 32.8, 53.9006, 27.5590, "by"}; return true;
        case SearchCountry::Ukraine:
            box = {44.2, 52.4, 22.1, 40.2, 50.4501, 30.5234, "ua"}; return true;
        case SearchCountry::Kazakhstan:
            box = {40.5, 55.5, 46.4, 87.4, 51.1694, 71.4491, "kz"}; return true;
        case SearchCountry::Uzbekistan:
            box = {37.1, 45.6, 55.9, 73.2, 41.2995, 69.2401, "uz"}; return true;
        case SearchCountry::Azerbaijan:
            box = {38.3, 41.9, 44.7, 50.6, 40.4093, 49.8671, "az"}; return true;
        case SearchCountry::Armenia:
            box = {38.8, 41.3, 43.4, 46.7, 40.1872, 44.5152, "am"}; return true;
        case SearchCountry::Georgia:
            box = {41.0, 43.6, 40.0, 46.8, 41.7151, 44.8271, "ge"}; return true;
        case SearchCountry::Kyrgyzstan:
            box = {39.1, 43.3, 69.2, 80.3, 42.8746, 74.5698, "kg"}; return true;
        case SearchCountry::Moldova:
            box = {45.4, 48.5, 26.6, 30.2, 47.0105, 28.8638, "md"}; return true;
        case SearchCountry::Poland:
            box = {49.0, 54.9, 14.1, 24.2, 52.2297, 21.0122, "pl"}; return true;
        case SearchCountry::Germany:
            box = {47.2, 55.1, 5.8, 15.1, 52.5200, 13.4050, "de"}; return true;
        case SearchCountry::Turkey:
            box = {35.8, 42.2, 25.6, 44.9, 41.0082, 28.9784, "tr"}; return true;
        case SearchCountry::UK:
            box = {49.8, 60.9, -8.7, 1.8, 51.5074, -0.1278, "gb"}; return true;
        case SearchCountry::USA:
            box = {24.4, 49.4, -124.8, -66.9, 40.7128, -74.0060, "us"}; return true;
        case SearchCountry::Auto:
            break;
    }
    return false;
}

bool PointOnIsoAltitude(
    const SolarEphemeris& eph,
    double elevation_deg,
    double out_bearing_deg,
    double& out_lat,
    double& out_lon) {
    const double z = DegToRad(90.0 - std::clamp(elevation_deg, -89.0, 89.9));
    const double phi_s = DegToRad(eph.subsolar_lat);
    const double lam_s = DegToRad(eph.subsolar_lon);
    const double br = DegToRad(out_bearing_deg);

    const double sin_phi = std::clamp(
        std::sin(phi_s) * std::cos(z) + std::cos(phi_s) * std::sin(z) * std::cos(br),
        -1.0, 1.0);
    const double phi = std::asin(sin_phi);
    const double y = std::sin(br) * std::sin(z) * std::cos(phi_s);
    const double x = std::cos(z) - std::sin(phi_s) * std::sin(phi);
    const double lam = lam_s + std::atan2(y, x);

    out_lat = RadToDeg(phi);
    out_lon = WrapLon180(RadToDeg(lam));
    return std::isfinite(out_lat) && std::isfinite(out_lon);
}

std::string FormatCoordPair(double lat, double lon) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.5f, %.5f", lat, lon);
    return std::string(buf);
}

std::string Base64EncodeBytes(const uint8_t* data, size_t len) {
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

std::string Base64EncodeUtf16Le(std::wstring_view ws) {
    return Base64EncodeBytes(
        reinterpret_cast<const uint8_t*>(ws.data()),
        ws.size() * sizeof(wchar_t));
}

void AddUniquePoi(std::vector<GeoPoiPlace>& list, GeoPoiPlace poi, double ref_lat, double ref_lon, bool has_ref) {
    if (poi.name.empty() && poi.address.empty()) return;
    if (std::abs(poi.lat) < 0.0001 && std::abs(poi.lon) < 0.0001) return;
    if (has_ref) {
        poi.distance_km = HaversineKm(ref_lat, ref_lon, poi.lat, poi.lon);
    }
    poi.maps_url = BuildGoogleMapsUrl(poi.lat, poi.lon);
    poi.yandex_url = BuildYandexMapsUrl(poi.lat, poi.lon);
    poi.street_view_url = BuildStreetViewUrl(poi.lat, poi.lon);

    for (const auto& existing : list) {
        if (HaversineKm(existing.lat, existing.lon, poi.lat, poi.lon) < 0.03 &&
            utils::ToLowerAscii(existing.name) == utils::ToLowerAscii(poi.name)) {
            return;
        }
    }
    if (list.size() < 24) list.push_back(std::move(poi));
}

bool ParseSignedOffsetHours(std::string_view s, double& out_hours) {
    std::string clean = utils::Trim(s);
    if (clean.empty()) return false;
    int sign = 1;
    if (clean.front() == '+') {
        clean.erase(clean.begin());
    } else if (clean.front() == '-') {
        sign = -1;
        clean.erase(clean.begin());
    }
    int hh = 0, mm = 0;
    if (std::sscanf(clean.c_str(), "%d:%d", &hh, &mm) >= 1) {
        if (hh >= 0 && hh <= 14 && mm >= 0 && mm < 60) {
            out_hours = sign * (static_cast<double>(hh) + static_cast<double>(mm) / 60.0);
            return true;
        }
    }
    return false;
}

std::string RunHiddenPowerShell(std::string_view encoded_cmd, DWORD timeout_ms) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hReadOut = nullptr;
    HANDLE hWriteOut = nullptr;
    if (!CreatePipe(&hReadOut, &hWriteOut, &sa, 0)) return {};
    SetHandleInformation(hReadOut, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWriteOut;
    si.hStdError = nullptr;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};
    std::wstring cmd =
        L"powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " +
        utils::Utf8ToWide(encoded_cmd);

    BOOL ok = CreateProcessW(
        nullptr,
        cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);

    CloseHandle(hWriteOut);
    if (!ok) {
        CloseHandle(hReadOut);
        return {};
    }

    std::string output;
    char buf[4096];
    DWORD wait_res = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wait_res == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
    }

    DWORD bytes_avail = 0;
    while (PeekNamedPipe(hReadOut, nullptr, 0, nullptr, &bytes_avail, nullptr) && bytes_avail > 0) {
        DWORD read_n = 0;
        if (!ReadFile(hReadOut, buf, sizeof(buf), &read_n, nullptr) || read_n == 0) break;
        output.append(buf, read_n);
        if (output.size() > 65536) break;
    }

    CloseHandle(hReadOut);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return output;
}

void AppendCommonMapLinks(double lat, double lon, int y, int m, int d, int h, int min, const std::string& prefix,
                          std::vector<std::pair<std::string, std::string>>& links) {
    links.emplace_back(prefix + "Google Maps", BuildGoogleMapsUrl(lat, lon));
    links.emplace_back(prefix + "Street View", BuildStreetViewUrl(lat, lon));
    links.emplace_back(prefix + "Yandex Maps", BuildYandexMapsUrl(lat, lon));
    links.emplace_back(prefix + "SunCalc 3D Shadows", BuildSunCalcUrl(lat, lon, y, m, d, h, min));
    char osm[128];
    std::snprintf(osm, sizeof(osm), "https://www.openstreetmap.org/?mlat=%.5f&mlon=%.5f#map=17/%.5f/%.5f", lat, lon, lat, lon);
    links.emplace_back(prefix + "OpenStreetMap", osm);
}

struct CityRef {
    const char* name;
    SearchCountry country;
    const char* iso;
    double lat;
    double lon;
};

constexpr CityRef kCityRefs[] = {
    {"Москва", SearchCountry::Russia, "RU", 55.7558, 37.6173},
    {"Санкт-Петербург", SearchCountry::Russia, "RU", 59.9343, 30.3351},
    {"Новосибирск", SearchCountry::Russia, "RU", 55.0084, 82.9357},
    {"Екатеринбург", SearchCountry::Russia, "RU", 56.8389, 60.6057},
    {"Казань", SearchCountry::Russia, "RU", 55.7887, 49.1221},
    {"Нижний Новгород", SearchCountry::Russia, "RU", 56.2965, 43.9361},
    {"Самара", SearchCountry::Russia, "RU", 53.1959, 50.1002},
    {"Краснодар", SearchCountry::Russia, "RU", 45.0355, 38.9753},
    {"Сочи", SearchCountry::Russia, "RU", 43.5855, 39.7231},
    {"Ростов-на-Дону", SearchCountry::Russia, "RU", 47.2357, 39.7015},
    {"Уфа", SearchCountry::Russia, "RU", 54.7388, 55.9721},
    {"Волгоград", SearchCountry::Russia, "RU", 48.7080, 44.5133},
    {"Красноярск", SearchCountry::Russia, "RU", 56.0153, 92.8932},
    {"Иркутск", SearchCountry::Russia, "RU", 52.2870, 104.3050},
    {"Владивосток", SearchCountry::Russia, "RU", 43.1155, 131.8855},
    {"Калининград", SearchCountry::Russia, "RU", 54.7104, 20.4522},
    {"Мурманск", SearchCountry::Russia, "RU", 68.9792, 33.0925},
    {"Минск", SearchCountry::Belarus, "BY", 53.9006, 27.5590},
    {"Брест", SearchCountry::Belarus, "BY", 52.0976, 23.7341},
    {"Гродно", SearchCountry::Belarus, "BY", 53.6694, 23.8131},
    {"Гомель", SearchCountry::Belarus, "BY", 52.4345, 30.9754},
    {"Витебск", SearchCountry::Belarus, "BY", 55.1848, 30.2016},
    {"Могилёв", SearchCountry::Belarus, "BY", 53.8981, 30.3325},
    {"Киев", SearchCountry::Ukraine, "UA", 50.4501, 30.5234},
    {"Львов", SearchCountry::Ukraine, "UA", 49.8397, 24.0297},
    {"Одесса", SearchCountry::Ukraine, "UA", 46.4825, 30.7233},
    {"Харьков", SearchCountry::Ukraine, "UA", 49.9935, 36.2304},
    {"Днепр", SearchCountry::Ukraine, "UA", 48.4647, 35.0462},
    {"Астана", SearchCountry::Kazakhstan, "KZ", 51.1694, 71.4491},
    {"Алматы", SearchCountry::Kazakhstan, "KZ", 43.2220, 76.8512},
    {"Шымкент", SearchCountry::Kazakhstan, "KZ", 42.3417, 69.5901},
    {"Ташкент", SearchCountry::Uzbekistan, "UZ", 41.2995, 69.2401},
    {"Баку", SearchCountry::Azerbaijan, "AZ", 40.4093, 49.8671},
    {"Ереван", SearchCountry::Armenia, "AM", 40.1872, 44.5152},
    {"Тбилиси", SearchCountry::Georgia, "GE", 41.7151, 44.8271},
    {"Бишкек", SearchCountry::Kyrgyzstan, "KG", 42.8746, 74.5698},
    {"Кишинёв", SearchCountry::Moldova, "MD", 47.0105, 28.8638},
    {"Варшава", SearchCountry::Poland, "PL", 52.2297, 21.0122},
    {"Краков", SearchCountry::Poland, "PL", 50.0647, 19.9450},
    {"Гданьск", SearchCountry::Poland, "PL", 54.3520, 18.6466},
    {"Берлин", SearchCountry::Germany, "DE", 52.5200, 13.4050},
    {"Мюнхен", SearchCountry::Germany, "DE", 48.1351, 11.5820},
    {"Гамбург", SearchCountry::Germany, "DE", 53.5511, 9.9937},
    {"Франкфурт", SearchCountry::Germany, "DE", 50.1109, 8.6821},
    {"Стамбул", SearchCountry::Turkey, "TR", 41.0082, 28.9784},
    {"Анталья", SearchCountry::Turkey, "TR", 36.8969, 30.7133},
    {"Лондон", SearchCountry::UK, "GB", 51.5074, -0.1278},
    {"Манчестер", SearchCountry::UK, "GB", 53.4808, -2.2426},
    {"Нью-Йорк", SearchCountry::USA, "US", 40.7128, -74.0060},
    {"Чикаго", SearchCountry::USA, "US", 41.8781, -87.6298},
    {"Лос-Анджелес", SearchCountry::USA, "US", 34.0522, -118.2437},
    {"Майами", SearchCountry::USA, "US", 25.7617, -80.1918},
    {"Париж", SearchCountry::Auto, "FR", 48.8566, 2.3522},
    {"Прага", SearchCountry::Auto, "CZ", 50.0755, 14.4378},
    {"Вена", SearchCountry::Auto, "AT", 48.2082, 16.3738},
    {"Рим", SearchCountry::Auto, "IT", 41.9028, 12.4964},
    {"Мадрид", SearchCountry::Auto, "ES", 40.4168, -3.7038},
    {"Стокгольм", SearchCountry::Auto, "SE", 59.3293, 18.0686},
    {"Хельсинки", SearchCountry::Auto, "FI", 60.1699, 24.9384},
    {"Рига", SearchCountry::Auto, "LV", 56.9496, 24.1052},
    {"Вильнюс", SearchCountry::Auto, "LT", 54.6872, 25.2797},
    {"Дубай", SearchCountry::Auto, "AE", 25.2048, 55.2708},
    {"Тель-Авив", SearchCountry::Auto, "IL", 32.0853, 34.7818},
    {"Токио", SearchCountry::Auto, "JP", 35.6762, 139.6503},
    {"Сеул", SearchCountry::Auto, "KR", 37.5665, 126.9780},
    {"Бангкок", SearchCountry::Auto, "TH", 13.7563, 100.5018},
    {"Пекин", SearchCountry::Auto, "CN", 39.9042, 116.4074},
    {"Дели", SearchCountry::Auto, "IN", 28.6139, 77.2090},
    {"Торонто", SearchCountry::Auto, "CA", 43.6532, -79.3832},
    {"Сидней", SearchCountry::Auto, "AU", -33.8688, 151.2093}
};

SearchCountry IsoToSearchCountry(std::string_view iso) {
    if (iso == "RU") return SearchCountry::Russia;
    if (iso == "BY") return SearchCountry::Belarus;
    if (iso == "UA") return SearchCountry::Ukraine;
    if (iso == "KZ") return SearchCountry::Kazakhstan;
    if (iso == "UZ") return SearchCountry::Uzbekistan;
    if (iso == "AZ") return SearchCountry::Azerbaijan;
    if (iso == "AM") return SearchCountry::Armenia;
    if (iso == "GE") return SearchCountry::Georgia;
    if (iso == "KG") return SearchCountry::Kyrgyzstan;
    if (iso == "MD") return SearchCountry::Moldova;
    if (iso == "PL") return SearchCountry::Poland;
    if (iso == "DE") return SearchCountry::Germany;
    if (iso == "TR") return SearchCountry::Turkey;
    if (iso == "GB" || iso == "UK") return SearchCountry::UK;
    if (iso == "US") return SearchCountry::USA;
    return SearchCountry::Auto;
}

void ExtractGeoHintsFromOcr(
    const std::vector<std::string>& lines,
    SearchCountry cur_country,
    SearchCountry& detected_country_out,
    std::string& detected_city_out,
    std::vector<std::string>& phone_hints_out) {
    detected_country_out = cur_country;
    for (const auto& line : lines) {
        std::string low = utils::ToLowerAscii(line);
        if (detected_country_out == SearchCountry::Auto) {
            if (low.find(".by") != std::string::npos) detected_country_out = SearchCountry::Belarus;
            else if (low.find(".ua") != std::string::npos) detected_country_out = SearchCountry::Ukraine;
            else if (low.find(".kz") != std::string::npos) detected_country_out = SearchCountry::Kazakhstan;
            else if (low.find(".ru") != std::string::npos) detected_country_out = SearchCountry::Russia;
            else if (low.find(".pl") != std::string::npos) detected_country_out = SearchCountry::Poland;
            else if (low.find(".de") != std::string::npos) detected_country_out = SearchCountry::Germany;
        }

        for (size_t i = 0; i < line.size(); ++i) {
            if (line[i] != '+' && !std::isdigit(static_cast<unsigned char>(line[i]))) continue;
            size_t j = i;
            int digits = 0;
            while (j < line.size()) {
                unsigned char ch = static_cast<unsigned char>(line[j]);
                if (std::isdigit(ch)) {
                    ++digits;
                    ++j;
                } else if (ch == '+' || ch == '-' || ch == '(' || ch == ')' || ch == ' ') {
                    if (ch == '+' && j != i) break;
                    ++j;
                } else {
                    break;
                }
            }
            if (digits >= 9 && digits <= 13) {
                std::string cand = utils::Trim(line.substr(i, j - i));
                PhoneIntel pi = phone::AnalyzePhoneNumber(cand, detected_country_out);
                if (pi.valid_format && !pi.country_iso.empty() && pi.country_iso != "INTL") {
                    std::string hint = pi.normalized_e164 + " -> " + pi.country_name;
                    if (!pi.region.empty()) hint += " (" + pi.region + ")";
                    bool dup = false;
                    for (const auto& ex : phone_hints_out) {
                        if (ex == hint) { dup = true; break; }
                    }
                    if (!dup && phone_hints_out.size() < 6) {
                        phone_hints_out.push_back(hint);
                    }
                    if (detected_country_out == SearchCountry::Auto) {
                        detected_country_out = IsoToSearchCountry(pi.country_iso);
                    }
                    if (detected_city_out.empty() && !pi.region.empty() &&
                        pi.region.find("DEF") == std::string::npos &&
                        pi.region.find("Область") == std::string::npos) {
                        const size_t sp = pi.region.find(' ');
                        detected_city_out = (sp != std::string::npos && pi.region.find("и обл") != std::string::npos)
                            ? pi.region.substr(0, sp)
                            : pi.region;
                    }
                }
            }
            i = j;
        }
    }
}

std::vector<std::string> BuildSmartQueries(
    std::string_view manual_clue,
    const std::vector<std::string>& ocr_lines,
    std::string_view city_hint) {
    std::vector<std::string> queries;
    auto push_unique = [&](std::string_view s) {
        std::string clean = utils::SanitizeSingleLine(s, 110);
        if (clean.size() < 3) return;
        for (const auto& q : queries) {
            if (utils::ToLowerAscii(q) == utils::ToLowerAscii(clean)) return;
        }
        if (queries.size() < 3) queries.push_back(std::move(clean));
    };

    std::string m = utils::Trim(manual_clue);
    if (!m.empty()) {
        push_unique(m);
        return queries;
    }

    std::vector<std::string> useful_lines;
    for (const auto& ln : ocr_lines) {
        int alpha_num = 0;
        for (unsigned char c : ln) {
            if (std::isalnum(c) || c >= 0x80) ++alpha_num;
        }
        if (alpha_num >= 4) useful_lines.push_back(ln);
    }

    if (!useful_lines.empty()) {
        std::string top_joined;
        for (size_t i = 0; i < (std::min<size_t>)(useful_lines.size(), 3); ++i) {
            if (!top_joined.empty()) top_joined += " ";
            top_joined += useful_lines[i];
        }
        if (!city_hint.empty() && utils::ToLowerAscii(top_joined).find(utils::ToLowerAscii(city_hint)) == std::string::npos) {
            push_unique(top_joined + " " + std::string(city_hint));
        }
        push_unique(top_joined);
        if (useful_lines.size() >= 2) {
            std::string longest = *std::max_element(useful_lines.begin(), useful_lines.end(),
                [](const std::string& a, const std::string& b) { return a.size() < b.size(); });
            if (!city_hint.empty()) push_unique(longest + " " + std::string(city_hint));
            else push_unique(longest);
        }
    } else if (!city_hint.empty()) {
        push_unique(city_hint);
    }
    return queries;
}

}

SolarEphemeris ComputeSolarEphemerisUtc(int year, int month, int day, int hour, int minute, int second) {
    SolarEphemeris eph;
    int y = year;
    int m = month;
    if (m <= 2) {
        y -= 1;
        m += 12;
    }
    const int a = y / 100;
    const int b = 2 - a + (a / 4);
    const double day_frac = static_cast<double>(day) +
                            (static_cast<double>(hour) + static_cast<double>(minute) / 60.0 +
                             static_cast<double>(second) / 3600.0) /
                                24.0;
    eph.julian_day = std::floor(365.25 * (y + 4716)) +
                     std::floor(30.6001 * (m + 1)) +
                     day_frac + b - 1524.5;

    const double t = (eph.julian_day - 2451545.0) / 36525.0;
    const double l0 = WrapDeg360(280.46646 + t * (36000.76983 + t * 0.0003032));
    const double m_anom = 357.52911 + t * (35999.05029 - 0.0001537 * t);
    const double e = 0.016708634 - t * (0.000042037 + 0.0000001267 * t);
    const double mr = DegToRad(m_anom);

    const double c = std::sin(mr) * (1.914602 - t * (0.004817 + 0.000014 * t)) +
                     std::sin(2.0 * mr) * (0.019993 - 0.000101 * t) +
                     std::sin(3.0 * mr) * 0.000289;

    const double true_lon = l0 + c;
    const double omega = 125.04 - 1934.136 * t;
    const double app_lon = true_lon - 0.00569 - 0.00478 * std::sin(DegToRad(omega));

    const double eps0 = 23.0 + (26.0 + (21.448 - t * (46.815 + t * (0.00059 - t * 0.001813))) / 60.0) / 60.0;
    const double eps = eps0 + 0.00256 * std::cos(DegToRad(omega));

    const double sin_decl = std::sin(DegToRad(eps)) * std::sin(DegToRad(app_lon));
    eph.declination_deg = RadToDeg(std::asin(std::clamp(sin_decl, -1.0, 1.0)));

    const double tan_half_eps = std::tan(DegToRad(eps * 0.5));
    const double y_eot = tan_half_eps * tan_half_eps;
    const double l0r = DegToRad(l0);

    const double eot_rad = y_eot * std::sin(2.0 * l0r) -
                           2.0 * e * std::sin(mr) +
                           4.0 * e * y_eot * std::sin(mr) * std::cos(2.0 * l0r) -
                           0.5 * y_eot * y_eot * std::sin(4.0 * l0r) -
                           1.25 * e * e * std::sin(2.0 * mr);
    eph.eot_minutes = 4.0 * RadToDeg(eot_rad);

    const double utc_min = static_cast<double>(hour) * 60.0 +
                           static_cast<double>(minute) +
                           static_cast<double>(second) / 60.0;
    eph.subsolar_lat = eph.declination_deg;
    eph.subsolar_lon = WrapLon180((720.0 - utc_min - eph.eot_minutes) / 4.0);
    return eph;
}

void ComputeObserverSolar(
    const SolarEphemeris& eph,
    double lat_deg,
    double lon_deg,
    double& out_elevation_deg,
    double& out_azimuth_deg) {
    const double phi = DegToRad(lat_deg);
    const double phi_s = DegToRad(eph.subsolar_lat);
    const double d_lam = DegToRad(WrapLon180(eph.subsolar_lon - lon_deg));

    const double e_enu = std::cos(phi_s) * std::sin(d_lam);
    const double n_enu = std::cos(phi) * std::sin(phi_s) - std::sin(phi) * std::cos(phi_s) * std::cos(d_lam);
    const double u_enu = std::sin(phi) * std::sin(phi_s) + std::cos(phi) * std::cos(phi_s) * std::cos(d_lam);

    out_elevation_deg = RadToDeg(std::atan2(u_enu, std::hypot(e_enu, n_enu)));
    out_azimuth_deg = WrapDeg360(RadToDeg(std::atan2(e_enu, n_enu)));
}

bool SolveCoordFromSunAngles(
    const SolarEphemeris& eph,
    double target_elevation_deg,
    double target_sun_azimuth_deg,
    double& out_lat,
    double& out_lon) {
    if (target_elevation_deg <= 0.1 || target_elevation_deg >= 89.8) return false;

    double best_bearing = 0.0;
    double best_err = 999.0;

    for (int i = 0; i < 360; ++i) {
        double lat = 0.0, lon = 0.0;
        if (!PointOnIsoAltitude(eph, target_elevation_deg, static_cast<double>(i), lat, lon)) continue;
        double el = 0.0, az = 0.0;
        ComputeObserverSolar(eph, lat, lon, el, az);
        const double err = AngDiffDeg(az, target_sun_azimuth_deg);
        if (err < best_err) {
            best_err = err;
            best_bearing = static_cast<double>(i);
        }
    }

    double lo = best_bearing - 2.0;
    double hi = best_bearing + 2.0;
    for (int iter = 0; iter < 40; ++iter) {
        const double m1 = lo + (hi - lo) / 3.0;
        const double m2 = hi - (hi - lo) / 3.0;
        double lat1 = 0.0, lon1 = 0.0, lat2 = 0.0, lon2 = 0.0;
        double el1 = 0.0, az1 = 0.0, el2 = 0.0, az2 = 0.0;
        PointOnIsoAltitude(eph, target_elevation_deg, m1, lat1, lon1);
        PointOnIsoAltitude(eph, target_elevation_deg, m2, lat2, lon2);
        ComputeObserverSolar(eph, lat1, lon1, el1, az1);
        ComputeObserverSolar(eph, lat2, lon2, el2, az2);
        if (AngDiffDeg(az1, target_sun_azimuth_deg) < AngDiffDeg(az2, target_sun_azimuth_deg)) {
            hi = m2;
        } else {
            lo = m1;
        }
    }

    const double opt_bearing = 0.5 * (lo + hi);
    double lat = 0.0, lon = 0.0;
    if (!PointOnIsoAltitude(eph, target_elevation_deg, opt_bearing, lat, lon)) return false;

    double el_chk = 0.0, az_chk = 0.0;
    ComputeObserverSolar(eph, lat, lon, el_chk, az_chk);
    if (AngDiffDeg(az_chk, target_sun_azimuth_deg) > 0.75) return false;

    out_lat = lat;
    out_lon = lon;
    return true;
}

std::vector<GeoCoordinate> SampleSolarIsoAltitudeCurve(
    const SolarEphemeris& eph,
    double elevation_deg,
    int step_deg) {
    std::vector<GeoCoordinate> curve;
    if (elevation_deg <= 0.1 || elevation_deg >= 89.8) return curve;
    const int step = std::clamp(step_deg, 1, 30);
    for (int b = 0; b <= 360; b += step) {
        double lat = 0.0, lon = 0.0;
        if (!PointOnIsoAltitude(eph, elevation_deg, static_cast<double>(b), lat, lon)) continue;
        double el = 0.0, az = 0.0;
        ComputeObserverSolar(eph, lat, lon, el, az);
        GeoCoordinate c;
        c.lat = lat;
        c.lon = lon;
        c.azimuth_deg = az;
        c.label = FormatCoordPair(lat, lon);
        c.maps_url = BuildGoogleMapsUrl(lat, lon);
        curve.push_back(std::move(c));
    }
    return curve;
}

std::vector<GeoCoordinate> FilterCurveForCountry(
    const std::vector<GeoCoordinate>& curve,
    SearchCountry country,
    double utc_offset_hours,
    bool has_utc_offset) {
    std::vector<GeoCoordinate> out;
    CountryBBox box{};
    const bool has_box = GetCountryBBox(country, box);
    const double tz_center_lon = WrapLon180(utc_offset_hours * 15.0);

    for (const auto& pt : curve) {
        bool keep = false;
        if (has_box) {
            keep = (pt.lat >= box.min_lat && pt.lat <= box.max_lat &&
                    pt.lon >= box.min_lon && pt.lon <= box.max_lon);
        } else if (has_utc_offset) {
            double dlon = std::abs(pt.lon - tz_center_lon);
            if (dlon > 180.0) dlon = 360.0 - dlon;
            keep = (dlon <= 18.0 && std::abs(pt.lat) <= 72.0);
        } else {
            keep = (std::abs(pt.lat) <= 68.0);
        }
        if (!keep) continue;

        bool too_close = false;
        const double min_sep = has_box ? 65.0 : 500.0;
        for (const auto& ex : out) {
            if (HaversineKm(ex.lat, ex.lon, pt.lat, pt.lon) < min_sep) {
                too_close = true;
                break;
            }
        }
        if (!too_close) {
            out.push_back(pt);
            if (out.size() >= 8) break;
        }
    }
    return out;
}

std::vector<GeoCoordinate> MatchCitiesOnSolarArc(
    const SolarEphemeris& eph,
    double target_elevation_deg,
    SearchCountry country,
    double utc_offset_hours,
    bool has_utc_offset) {
    struct RankedCity {
        double err;
        GeoCoordinate coord;
    };
    std::vector<RankedCity> ranked;
    const double tz_lon = WrapLon180(utc_offset_hours * 15.0);

    for (const auto& c : kCityRefs) {
        if (country != SearchCountry::Auto && c.country != country) continue;
        if (country == SearchCountry::Auto && has_utc_offset) {
            double dl = std::abs(c.lon - tz_lon);
            if (dl > 180.0) dl = 360.0 - dl;
            if (dl > 28.0) continue;
        }
        double el = 0.0, az = 0.0;
        ComputeObserverSolar(eph, c.lat, c.lon, el, az);
        if (el <= 0.1) continue;
        const double err = std::abs(el - target_elevation_deg);
        if (err <= 7.5 || country != SearchCountry::Auto) {
            char lb[128];
            std::snprintf(lb, sizeof(lb), "%s (%s) | dEl=%.1f deg | SunAz=%.0f deg",
                          c.name, c.iso, err, az);
            GeoCoordinate gc;
            gc.lat = c.lat;
            gc.lon = c.lon;
            gc.azimuth_deg = az;
            gc.label = lb;
            gc.maps_url = BuildGoogleMapsUrl(c.lat, c.lon);
            ranked.push_back({err, std::move(gc)});
        }
    }

    std::sort(ranked.begin(), ranked.end(), [](const RankedCity& a, const RankedCity& b) {
        return a.err < b.err;
    });

    std::vector<GeoCoordinate> out;
    for (const auto& r : ranked) {
        if (r.err > 9.0 && !out.empty()) break;
        out.push_back(r.coord);
        if (out.size() >= 8) break;
    }
    return out;
}

std::string GetFileLastWriteExifFormat(std::string_view utf8_path) {
    std::string clean = utils::Trim(utf8_path);
    if (clean.empty()) return {};
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    std::wstring wpath = utils::Utf8ToWide(clean);
    if (!GetFileAttributesExW(wpath.c_str(), GetFileExInfoStandard, &fad)) return {};
    FILETIME ft_loc{};
    SYSTEMTIME st{};
    if (!FileTimeToLocalFileTime(&fad.ftLastWriteTime, &ft_loc)) return {};
    if (!FileTimeToSystemTime(&ft_loc, &st)) return {};
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d:%02d:%02d %02d:%02d:%02d",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

bool ParseExifTimestampToUtc(
    std::string_view dt_str,
    std::string_view offset_str,
    SearchCountry country_hint,
    int& year,
    int& month,
    int& day,
    int& utc_hour,
    int& utc_minute,
    int& utc_second,
    double& out_utc_offset_hours,
    bool& out_has_offset) {
    std::string clean = utils::Trim(dt_str);
    if (clean.size() < 16) return false;

    int y = 0, m = 0, d = 0, hh = 0, mm = 0, ss = 0;
    if (std::sscanf(clean.c_str(), "%d:%d:%d %d:%d:%d", &y, &m, &d, &hh, &mm, &ss) < 5 &&
        std::sscanf(clean.c_str(), "%d-%d-%d %d:%d:%d", &y, &m, &d, &hh, &mm, &ss) < 5 &&
        std::sscanf(clean.c_str(), "%d-%d-%dT%d:%d:%d", &y, &m, &d, &hh, &mm, &ss) < 5) {
        return false;
    }
    if (y < 1990 || y > 2100 || m < 1 || m > 12 || d < 1 || d > 31) return false;

    out_has_offset = ParseSignedOffsetHours(offset_str, out_utc_offset_hours);
    if (!out_has_offset) {
        bool cknown = false;
        double coff = DefaultCountryUtcOffset(country_hint, cknown);
        if (cknown) {
            out_utc_offset_hours = coff;
            out_has_offset = true;
        } else {
            out_utc_offset_hours = 0.0;
        }
    }

    std::tm t{};
    t.tm_year = y - 1900;
    t.tm_mon = m - 1;
    t.tm_mday = d;
    t.tm_hour = hh;
    t.tm_min = mm;
    t.tm_sec = ss;
    const long long epoch_local = static_cast<long long>(_mkgmtime(&t));
    if (epoch_local == -1) return false;

    const long long epoch_utc = epoch_local - static_cast<long long>(std::llround(out_utc_offset_hours * 3600.0));
    std::time_t ut = static_cast<std::time_t>(epoch_utc);
    std::tm tm_utc{};
    if (gmtime_s(&tm_utc, &ut) != 0) return false;

    year = tm_utc.tm_year + 1900;
    month = tm_utc.tm_mon + 1;
    day = tm_utc.tm_mday;
    utc_hour = tm_utc.tm_hour;
    utc_minute = tm_utc.tm_min;
    utc_second = tm_utc.tm_sec;
    return true;
}

void ComputeSolarModelOnly(
    const GeoIntRequest& req,
    SearchCountry country,
    double utc_offset_hint,
    bool has_utc_offset,
    GeoIntIntel& out) {
    out.solar_year = req.year;
    out.solar_month = req.month;
    out.solar_day = req.day;
    out.utc_hour = req.utc_hour;
    out.utc_minute = req.utc_minute;
    out.utc_second = req.utc_second;
    out.object_height_px = req.object_height_px;
    out.shadow_length_px = req.shadow_length_px;
    out.shadow_image_angle_deg = req.shadow_image_angle_deg;
    out.shadow_compass_deg = req.shadow_compass_deg;
    out.use_compass_azimuth = req.use_compass_azimuth;
    out.surface_tilt_factor = std::clamp(req.surface_tilt_factor, 0.25, 4.0);

    const SolarEphemeris eph = ComputeSolarEphemerisUtc(
        req.year, req.month, req.day, req.utc_hour, req.utc_minute, req.utc_second);
    out.solar_declination_deg = eph.declination_deg;
    out.subsolar_lat = eph.subsolar_lat;
    out.subsolar_lon = eph.subsolar_lon;

    double eff_h = 0.0;
    double eff_l = 0.0;
    if (req.has_manual_ratio && req.manual_height_val > 0.01 && req.manual_shadow_val > 0.01) {
        eff_h = req.manual_height_val;
        eff_l = req.manual_shadow_val;
    } else if (req.has_shadow_points && req.object_height_px > 1.0 && req.shadow_length_px > 1.0) {
        eff_h = req.object_height_px;
        eff_l = req.shadow_length_px;
    }

    out.shadow_measured = (eff_h > 0.0 && eff_l > 0.0);
    out.object_height_px = eff_h;
    out.shadow_length_px = eff_l;
    if (!out.shadow_measured) {
        out.solar_curve.clear();
        out.regional_candidates.clear();
        out.matched_cities.clear();
        if (!out.has_exif_gps) {
            out.has_solved_coord = false;
            out.confidence_note = "Для солнечного расчета укажите 3 точки тени или отношение H:L (либо текстовую/EXIF подсказку).";
        }
        return;
    }

    const double corrected_len = eff_l * out.surface_tilt_factor;
    out.solar_elevation_deg = RadToDeg(std::atan2(eff_h, corrected_len));
    out.solar_curve = SampleSolarIsoAltitudeCurve(eph, out.solar_elevation_deg, 2);

    double offset_for_filter = utc_offset_hint;
    bool has_offset_filter = has_utc_offset;
    if (!has_offset_filter) {
        offset_for_filter = DefaultCountryUtcOffset(country, has_offset_filter);
    }
    out.regional_candidates = FilterCurveForCountry(out.solar_curve, country, offset_for_filter, has_offset_filter);
    out.matched_cities = MatchCitiesOnSolarArc(eph, out.solar_elevation_deg, country, offset_for_filter, has_offset_filter);

    if (out.use_compass_azimuth) {
        const double sun_az = WrapDeg360(req.shadow_compass_deg + 180.0);
        out.solved_sun_azimuth_deg = sun_az;
        double slat = 0.0, slon = 0.0;
        if (SolveCoordFromSunAngles(eph, out.solar_elevation_deg, sun_az, slat, slon)) {
            out.has_solved_coord = true;
            out.solved_lat = slat;
            out.solved_lon = slon;
            out.confidence_note = "Солнечная тригонометрия (время UTC + высота тени + азимут)";
        } else {
            out.has_solved_coord = false;
            out.confidence_note = "Заданное сочетание высоты солнца, времени UTC и азимута геометрически недостижимо.";
        }
    } else if (!out.regional_candidates.empty()) {
        out.has_solved_coord = true;
        out.solved_lat = out.regional_candidates.front().lat;
        out.solved_lon = out.regional_candidates.front().lon;
        out.solved_sun_azimuth_deg = out.regional_candidates.front().azimuth_deg;
        out.confidence_note = "Дуга равных высот солнца (без точного азимута тени показана зона и ближайшие города)";
    } else if (!out.matched_cities.empty()) {
        out.has_solved_coord = true;
        out.solved_lat = out.matched_cities.front().lat;
        out.solved_lon = out.matched_cities.front().lon;
        out.solved_sun_azimuth_deg = out.matched_cities.front().azimuth_deg;
        out.confidence_note = "Наиболее подходящий город по высоте солнца и времени UTC";
    } else if (!out.has_exif_gps) {
        out.has_solved_coord = false;
        out.confidence_note = "Нет пересечения дуги равной высоты с выбранной страной/поясом для этого времени UTC.";
    }
}

void AnalyzeImageLighting(
    const image::LoadedImage& img,
    const image::CropRectNorm& region,
    GeoIntIntel& out) {
    if (img.width <= 0 || img.height <= 0 || img.rgba.empty()) return;

    float x0 = std::clamp((std::min)(region.x0, region.x1), 0.0f, 1.0f);
    float y0 = std::clamp(std::min(region.y0, region.y1), 0.0f, 1.0f);
    float x1 = std::clamp(std::max(region.x0, region.x1), 0.0f, 1.0f);
    float y1 = std::clamp(std::max(region.y0, region.y1), 0.0f, 1.0f);
    if ((x1 - x0) < 0.02f || (y1 - y0) < 0.02f) {
        x0 = 0.0f; y0 = 0.0f; x1 = 1.0f; y1 = 1.0f;
    }

    const int rx = std::clamp(static_cast<int>(x0 * img.width), 0, img.width - 1);
    const int ry = std::clamp(static_cast<int>(y0 * img.height), 0, img.height - 1);
    const int rw = (std::max)(1, (std::min)(img.width - rx, static_cast<int>((x1 - x0) * img.width)));
    const int rh = (std::max)(1, (std::min)(img.height - ry, static_cast<int>((y1 - y0) * img.height)));

    const int step_x = (std::max)(1, rw / 96);
    const int step_y = (std::max)(1, rh / 96);

    double sum_r = 0.0, sum_g = 0.0, sum_b = 0.0, sum_lum = 0.0;
    double wx = 0.0, wy = 0.0;
    size_t count = 0;

    for (int y = 0; y < rh; y += step_y) {
        const double ny = (static_cast<double>(y) / (std::max)(1, rh - 1)) * 2.0 - 1.0;
        for (int x = 0; x < rw; x += step_x) {
            const double nx = (static_cast<double>(x) / (std::max)(1, rw - 1)) * 2.0 - 1.0;
            const size_t idx = static_cast<size_t>((ry + y) * img.width + (rx + x)) * 4;
            const double r = img.rgba[idx + 0];
            const double g = img.rgba[idx + 1];
            const double b = img.rgba[idx + 2];
            const double lum = 0.299 * r + 0.587 * g + 0.114 * b;
            sum_r += r;
            sum_g += g;
            sum_b += b;
            sum_lum += lum;
            wx += nx * lum;
            wy += ny * lum;
            ++count;
        }
    }

    if (count == 0) return;

    const double mean_r = sum_r / count;
    const double mean_g = sum_g / count;
    const double mean_b = sum_b / count;
    const double mean_lum = sum_lum / count;
    out.scene_brightness_pct = std::clamp((mean_lum / 255.0) * 100.0, 0.0, 100.0);

    const double lin_r = std::pow(std::clamp(mean_r / 255.0, 0.0, 1.0), 2.2);
    const double lin_g = std::pow(std::clamp(mean_g / 255.0, 0.0, 1.0), 2.2);
    const double lin_b = std::pow(std::clamp(mean_b / 255.0, 0.0, 1.0), 2.2);

    const double X = 0.4124 * lin_r + 0.3576 * lin_g + 0.1805 * lin_b;
    const double Y = 0.2126 * lin_r + 0.7152 * lin_g + 0.0722 * lin_b;
    const double Z = 0.0193 * lin_r + 0.1192 * lin_g + 0.9505 * lin_b;
    const double xyz_sum = (std::max)(1e-5, X + Y + Z);
    const double xc = X / xyz_sum;
    const double yc = Y / xyz_sum;
    const double n = (xc - 0.3320) / (std::abs(0.1858 - yc) < 1e-4 ? 1e-4 : (0.1858 - yc));
    const double cct = 449.0 * n * n * n + 3525.0 * n * n + 6823.3 * n + 5520.33;
    out.color_temp_kelvin = std::clamp(cct, 2200.0, 9500.0);

    out.estimated_light_dir_deg = WrapDeg360(RadToDeg(std::atan2(-wx, wy)));

    if (out.color_temp_kelvin < 3700.0) {
        out.lighting_verdict = "Теплое искусственное освещение (помещение / вечерние лампы)";
    } else if (out.color_temp_kelvin < 4800.0) {
        out.lighting_verdict = "Смешанный свет / золотой час (окно + лампы)";
    } else if (out.scene_brightness_pct > 48.0) {
        out.lighting_verdict = "Яркий дневной солнечный свет (высокая пригодность для теней)";
    } else {
        out.lighting_verdict = "Рассеянный дневной или пасмурный свет";
    }
}

std::vector<std::string> ExtractVisibleTextWinOcr(
    const image::LoadedImage& img,
    const image::CropRectNorm& region,
    const std::atomic<bool>* cancel_flag) {
    std::vector<std::string> lines;
    if (img.rgba.empty() || img.width <= 0 || img.height <= 0) return lines;
    if (cancel_flag && cancel_flag->load()) return lines;

    std::vector<uint8_t> png = image::EncodeRgbaRegionToPng(img, region);
    if (png.empty()) return lines;

    std::error_code ec;
    const std::filesystem::path tmp_dir = std::filesystem::temp_directory_path(ec);
    if (ec) return lines;
    const std::filesystem::path tmp_png = tmp_dir / (
        "osint_geoint_ocr_" + std::to_string(GetCurrentProcessId()) + "_" +
        std::to_string(GetTickCount64()) + ".png");

    {
        std::ofstream ofs(tmp_png, std::ios::binary | std::ios::trunc);
        if (!ofs) return lines;
        ofs.write(reinterpret_cast<const char*>(png.data()), static_cast<std::streamsize>(png.size()));
        if (!ofs.good()) {
            std::filesystem::remove(tmp_png, ec);
            return lines;
        }
    }

    const std::string utf8_path = utils::WideToUtf8(tmp_png.wstring());
    const std::string b64_path = Base64EncodeBytes(
        reinterpret_cast<const uint8_t*>(utf8_path.data()),
        utf8_path.size());

    const std::string ps_code =
        "$ProgressPreference = 'SilentlyContinue'\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "Add-Type -AssemblyName System.Runtime.WindowsRuntime\n"
        "$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]\n"
        "$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]\n"
        "$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation.UniversalApiContract, ContentType=WindowsRuntime]\n"
        "function WaitOp($op, [Type]$t) {\n"
        "  $m = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.IsGenericMethod } | Select-Object -First 1\n"
        "  $task = $m.MakeGenericMethod($t).Invoke($null, @($op))\n"
        "  $task.Wait()\n"
        "  return $task.Result\n"
        "}\n"
        "$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + b64_path + "'))\n"
        "$file = WaitOp ([Windows.Storage.StorageFile]::GetFileFromPathAsync($p)) ([Windows.Storage.StorageFile])\n"
        "$stream = WaitOp ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])\n"
        "$dec = WaitOp ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])\n"
        "$sbmp = WaitOp ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])\n"
        "$eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()\n"
        "if ($eng -ne $null) {\n"
        "  $res = WaitOp ($eng.RecognizeAsync($sbmp)) ([Windows.Media.Ocr.OcrResult])\n"
        "  foreach ($ln in $res.Lines) { Write-Output $ln.Text }\n"
        "}\n";

    const std::string enc_ps = Base64EncodeUtf16Le(utils::Utf8ToWide(ps_code));
    const std::string raw_out = RunHiddenPowerShell(enc_ps, 8000);
    std::filesystem::remove(tmp_png, ec);

    size_t pos = 0;
    while (pos < raw_out.size()) {
        size_t nl = raw_out.find('\n', pos);
        if (nl == std::string::npos) nl = raw_out.size();
        std::string line = utils::SanitizeSingleLine(raw_out.substr(pos, nl - pos), 140);
        pos = nl + 1;
        if (line.size() < 2) continue;
        bool dup = false;
        for (const auto& ex : lines) {
            if (utils::ToLowerAscii(ex) == utils::ToLowerAscii(line)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            lines.push_back(std::move(line));
            if (lines.size() >= 15) break;
        }
    }
    return lines;
}

std::string BuildGoogleMapsUrl(double lat, double lon) {
    char buf[96];
    std::snprintf(buf, sizeof(buf), "https://www.google.com/maps?q=%.6f,%.6f", lat, lon);
    return std::string(buf);
}

std::string BuildYandexMapsUrl(double lat, double lon) {
    char buf[128];
    std::snprintf(buf, sizeof(buf), "https://yandex.ru/maps/?pt=%.6f%%2C%.6f&z=17&l=map", lon, lat);
    return std::string(buf);
}

std::string BuildStreetViewUrl(double lat, double lon) {
    char buf[128];
    std::snprintf(buf, sizeof(buf), "https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=%.6f,%.6f", lat, lon);
    return std::string(buf);
}

std::string BuildSunCalcUrl(double lat, double lon, int y, int m, int d, int local_h, int local_min) {
    char buf[160];
    std::snprintf(buf, sizeof(buf),
                  "https://www.suncalc.org/#/%.5f,%.5f,16/%04d.%02d.%02d/%02d:%02d/1/3",
                  lat, lon, y, std::clamp(m, 1, 12), std::clamp(d, 1, 31),
                  std::clamp(local_h, 0, 23), std::clamp(local_min, 0, 59));
    return std::string(buf);
}

double HaversineKm(double lat1, double lon1, double lat2, double lon2) {
    const double r = 6371.0;
    const double p1 = DegToRad(lat1);
    const double p2 = DegToRad(lat2);
    const double dp = DegToRad(lat2 - lat1);
    const double dl = DegToRad(lon2 - lon1);
    const double a = std::sin(dp * 0.5) * std::sin(dp * 0.5) +
                     std::cos(p1) * std::cos(p2) * std::sin(dl * 0.5) * std::sin(dl * 0.5);
    return 2.0 * r * std::atan2(std::sqrt(a), std::sqrt(std::max(0.0, 1.0 - a)));
}

void ParseNominatimSearchJson(
    std::string_view body,
    double ref_lat,
    double ref_lon,
    bool has_ref,
    std::vector<GeoPoiPlace>& out) {
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_array()) return;

    for (const auto& item : j) {
        if (!item.is_object()) continue;
        GeoPoiPlace poi;
        poi.name = jutil::GetStr(item, "name", 100);
        const std::string cat = jutil::GetStr(item, "category", 40);
        const std::string typ = jutil::GetStr(item, "type", 40);
        poi.category = cat.empty() ? typ : (typ.empty() ? cat : (cat + "/" + typ));
        poi.address = jutil::GetStr(item, "display_name", 220);
        if (poi.name.empty() && !poi.address.empty()) {
            const size_t comma = poi.address.find(',');
            poi.name = (comma != std::string::npos) ? poi.address.substr(0, comma) : poi.address;
        }
        const std::string slat = jutil::GetStr(item, "lat", 32);
        const std::string slon = jutil::GetStr(item, "lon", 32);
        if (!slat.empty() && !slon.empty()) {
            poi.lat = std::strtod(slat.c_str(), nullptr);
            poi.lon = std::strtod(slon.c_str(), nullptr);
        }
        AddUniquePoi(out, std::move(poi), ref_lat, ref_lon, has_ref);
    }
}

void ParseNominatimReverseJson(
    std::string_view body,
    double lat,
    double lon,
    std::string& address_out,
    std::vector<GeoPoiPlace>& pois_out) {
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_object()) return;

    address_out = jutil::GetStr(j, "display_name", 240);
    GeoPoiPlace poi;
    poi.name = jutil::GetStr(j, "name", 100);
    poi.address = address_out;
    poi.category = jutil::GetStr(j, "addresstype", 60);
    if (j.contains("address") && j["address"].is_object()) {
        const auto& addr = j["address"];
        poi.city = jutil::GetStr(addr, "city", 60);
        if (poi.city.empty()) poi.city = jutil::GetStr(addr, "town", 60);
        poi.country = jutil::GetStr(addr, "country", 60);
    }
    if (poi.name.empty()) poi.name = poi.city.empty() ? "Resolved Spot" : poi.city;
    poi.lat = lat;
    poi.lon = lon;
    AddUniquePoi(pois_out, std::move(poi), lat, lon, true);
}

void ParsePhotonJson(
    std::string_view body,
    double ref_lat,
    double ref_lon,
    bool has_ref,
    std::vector<GeoPoiPlace>& out) {
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_object() || !j.contains("features") || !j["features"].is_array()) return;

    for (const auto& f : j["features"]) {
        if (!f.is_object() || !f.contains("geometry") || !f.contains("properties")) continue;
        const auto& geom = f["geometry"];
        const auto& prop = f["properties"];
        if (!geom.is_object() || !geom.contains("coordinates") ||
            !geom["coordinates"].is_array() || geom["coordinates"].size() < 2) {
            continue;
        }
        const auto& coords = geom["coordinates"];
        if (!coords[0].is_number() || !coords[1].is_number()) continue;

        GeoPoiPlace poi;
        poi.lon = coords[0].get<double>();
        poi.lat = coords[1].get<double>();
        poi.name = jutil::GetStr(prop, "name", 100);
        const std::string key = jutil::GetStr(prop, "osm_key", 40);
        const std::string val = jutil::GetStr(prop, "osm_value", 40);
        poi.category = key.empty() ? val : (val.empty() ? key : (key + "/" + val));
        poi.city = jutil::GetStr(prop, "city", 60);
        poi.country = jutil::GetStr(prop, "country", 60);

        const std::string street = jutil::GetStr(prop, "street", 90);
        const std::string house = jutil::GetStr(prop, "housenumber", 24);
        std::string full;
        if (!street.empty()) {
            full = street;
            if (!house.empty()) full += ", " + house;
        }
        if (!poi.city.empty()) full += (full.empty() ? "" : ", ") + poi.city;
        if (!poi.country.empty()) full += (full.empty() ? "" : ", ") + poi.country;
        poi.address = full;
        if (poi.name.empty()) poi.name = street.empty() ? poi.city : street;

        AddUniquePoi(out, std::move(poi), ref_lat, ref_lon, has_ref);
    }
}

void ParseWikipediaGeoSearchJson(
    std::string_view body,
    double ref_lat,
    double ref_lon,
    bool has_ref,
    std::vector<GeoPoiPlace>& out) {
    auto j = nlohmann::json::parse(body, nullptr, false);
    if (!j.is_object() || !j.contains("query") || !j["query"].is_object()) return;
    const auto& q = j["query"];
    if (!q.contains("geosearch") || !q["geosearch"].is_array()) return;

    for (const auto& item : q["geosearch"]) {
        if (!item.is_object()) continue;
        GeoPoiPlace poi;
        poi.name = jutil::GetStr(item, "title", 110);
        poi.category = "wikipedia/landmark";
        poi.lat = jutil::GetDouble(item, "lat", 0.0);
        poi.lon = jutil::GetDouble(item, "lon", 0.0);
        const double dist_m = jutil::GetDouble(item, "dist", -1.0);
        if (dist_m >= 0.0) {
            char dbuf[64];
            std::snprintf(dbuf, sizeof(dbuf), "Ориентир (~%.0f м от точки)", dist_m);
            poi.address = dbuf;
        } else {
            poi.address = "Wikipedia GeoSearch";
        }
        AddUniquePoi(out, std::move(poi), ref_lat, ref_lon, has_ref);
    }
}

GeoIntIntel AnalyzeGeoLocation(
    const image::LoadedImage& img,
    const image::CropRectNorm& crop,
    const GeoIntRequest& req_in,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    GeoIntIntel out;
    out.file_path = img.file_path;
    out.file_name = img.file_name;
    out.width = img.width;
    out.height = img.height;

    ImageIntel meta;
    if (!img.file_path.empty()) {
        image::ExtractFileMetadataOnly(img.file_path, meta);
        out.file_timestamp = GetFileLastWriteExifFormat(img.file_path);
    }
    out.has_exif_gps = meta.has_gps;
    out.exif_lat = meta.gps_lat;
    out.exif_lon = meta.gps_lon;
    out.has_camera_bearing = meta.has_camera_direction;
    out.camera_bearing_deg = meta.camera_direction_deg;
    out.has_altitude = meta.has_gps_altitude;
    out.altitude_m = meta.gps_altitude_m;
    out.exif_datetime = meta.date_taken;
    out.exif_utc_offset = meta.offset_time;
    if (!meta.camera_make.empty() || !meta.camera_model.empty()) {
        out.camera_info = utils::Trim(meta.camera_make + " " + meta.camera_model);
    }

    GeoIntRequest req = req_in;
    double utc_offset_hours = 0.0;
    bool has_offset = false;
    if (ParseSignedOffsetHours(out.exif_utc_offset, utc_offset_hours)) {
        has_offset = true;
    }

    AnalyzeImageLighting(img, crop, out);

    if (cancel_flag && cancel_flag->load()) return out;

    if (req.run_ocr && !img.rgba.empty()) {
        out.ocr_lines = ExtractVisibleTextWinOcr(img, crop, cancel_flag);
    }

    std::vector<std::string> hint_sources = out.ocr_lines;
    if (!utils::Trim(req.text_clues).empty()) {
        hint_sources.push_back(utils::Trim(req.text_clues));
    }
    SearchCountry effective_country = settings.country;
    std::string ocr_city_hint;
    ExtractGeoHintsFromOcr(hint_sources, settings.country, effective_country, ocr_city_hint, out.extracted_phone_hints);

    ComputeSolarModelOnly(req, effective_country, utc_offset_hours, has_offset, out);

    if (out.has_exif_gps) {
        out.has_solved_coord = true;
        out.solved_lat = out.exif_lat;
        out.solved_lon = out.exif_lon;
        out.confidence_note = "Точные EXIF GPS координаты файла";
    }

    if (cancel_flag && cancel_flag->load()) return out;

    HttpRequestOptions opts;
    opts.timeout_ms = settings.timeout_ms;
    opts.user_agent = "OSINT-Search/2.0 (desktop-geoint)";
    opts.cancel_flag = cancel_flag;

    auto fetch_nearby_universal = [&](double lat, double lon) {
        char rev_url[256];
        std::snprintf(rev_url, sizeof(rev_url),
                      "https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=18&addressdetails=1&lat=%.6f&lon=%.6f&accept-language=ru",
                      lat, lon);
        HttpResponse r = HttpGet(rev_url, opts);
        if (r.ok && r.status_code == 200 && out.resolved_address.empty()) {
            ParseNominatimReverseJson(r.body, lat, lon, out.resolved_address, out.matched_places);
        }

        if (!(cancel_flag && cancel_flag->load())) {
            char ph_url[256];
            std::snprintf(ph_url, sizeof(ph_url),
                          "https://photon.komoot.io/reverse?lat=%.6f&lon=%.6f&limit=6",
                          lat, lon);
            HttpResponse rp = HttpGet(ph_url, opts);
            if (rp.ok && rp.status_code == 200) {
                ParsePhotonJson(rp.body, lat, lon, true, out.matched_places);
            }
        }

        if (!(cancel_flag && cancel_flag->load())) {
            char wk_url[256];
            std::snprintf(wk_url, sizeof(wk_url),
                          "https://ru.wikipedia.org/w/api.php?action=query&list=geosearch&gscoord=%.5f%%7C%.5f&gsradius=1200&gslimit=6&format=json",
                          lat, lon);
            HttpResponse rw = HttpGet(wk_url, opts);
            const size_t before_cnt = out.matched_places.size();
            if (rw.ok && rw.status_code == 200) {
                ParseWikipediaGeoSearchJson(rw.body, lat, lon, true, out.matched_places);
            }
            if (out.matched_places.size() == before_cnt && !(cancel_flag && cancel_flag->load())) {
                std::snprintf(wk_url, sizeof(wk_url),
                              "https://en.wikipedia.org/w/api.php?action=query&list=geosearch&gscoord=%.5f%%7C%.5f&gsradius=1200&gslimit=6&format=json",
                              lat, lon);
                HttpResponse rwe = HttpGet(wk_url, opts);
                if (rwe.ok && rwe.status_code == 200) {
                    ParseWikipediaGeoSearchJson(rwe.body, lat, lon, true, out.matched_places);
                }
            }
        }
    };

    if (out.has_exif_gps || (out.has_solved_coord && out.use_compass_azimuth)) {
        fetch_nearby_universal(out.solved_lat, out.solved_lon);
    }

    if (cancel_flag && cancel_flag->load()) return out;

    const std::vector<std::string> queries = BuildSmartQueries(req.text_clues, out.ocr_lines, ocr_city_hint);
    if (!queries.empty()) {
        out.query_used = queries.front();
        CountryBBox cbox{};
        const bool has_cbox = GetCountryBBox(effective_country, cbox);
        const double ref_lat = out.has_solved_coord ? out.solved_lat : (has_cbox ? cbox.center_lat : 0.0);
        const double ref_lon = out.has_solved_coord ? out.solved_lon : (has_cbox ? cbox.center_lon : 0.0);
        const bool has_ref = out.has_solved_coord || has_cbox;

        std::vector<GeoPoiPlace> text_places;
        const size_t q_cap = (std::min<size_t>)(queries.size(), 2);
        for (size_t qi = 0; qi < q_cap; ++qi) {
            if (cancel_flag && cancel_flag->load()) break;
            std::string nom_url =
                "https://nominatim.openstreetmap.org/search?format=jsonv2&limit=6&accept-language=ru&q=" +
                utils::UrlEncode(queries[qi]);
            if (has_cbox) {
                nom_url += "&countrycodes=" + std::string(cbox.iso);
            }
            HttpResponse rn = HttpGet(nom_url, opts);
            if (rn.ok && rn.status_code == 200) {
                ParseNominatimSearchJson(rn.body, ref_lat, ref_lon, has_ref, text_places);
            }

            if (!(cancel_flag && cancel_flag->load())) {
                std::string ph_q =
                    "https://photon.komoot.io/api/?q=" + utils::UrlEncode(queries[qi]) + "&limit=12";
                if (has_ref) {
                    char ll[96];
                    std::snprintf(ll, sizeof(ll), "&lat=%.5f&lon=%.5f", ref_lat, ref_lon);
                    ph_q += ll;
                }
                HttpResponse rp2 = HttpGet(ph_q, opts);
                if (rp2.ok && rp2.status_code == 200) {
                    ParsePhotonJson(rp2.body, ref_lat, ref_lon, has_ref, text_places);
                }
            }
            if (!text_places.empty()) break;
        }

        if (text_places.size() > 1) {
            auto score_place = [&](const GeoPoiPlace& p) -> int {
                int sc = 0;
                if (has_cbox && p.lat >= cbox.min_lat && p.lat <= cbox.max_lat &&
                    p.lon >= cbox.min_lon && p.lon <= cbox.max_lon) {
                    sc += 4;
                }
                if (!p.city.empty() && queries.front().find(p.city) != std::string::npos) {
                    sc += 2;
                }
                if (!p.address.empty() && !ocr_city_hint.empty() &&
                    p.address.find(ocr_city_hint) != std::string::npos) {
                    sc += 2;
                }
                return sc;
            };
            std::stable_sort(text_places.begin(), text_places.end(), [&](const GeoPoiPlace& a, const GeoPoiPlace& b) {
                const int sa = score_place(a);
                const int sb = score_place(b);
                if (sa != sb) return sa > sb;
                if (has_ref && a.distance_km >= 0.0 && b.distance_km >= 0.0) {
                    return a.distance_km < b.distance_km;
                }
                return false;
            });
        }

        for (auto& tp : text_places) {
            AddUniquePoi(out.matched_places, tp, ref_lat, ref_lon, has_ref);
        }

        if (!text_places.empty() && !out.has_exif_gps && !out.use_compass_azimuth) {
            out.has_solved_coord = true;
            out.solved_lat = text_places.front().lat;
            out.solved_lon = text_places.front().lon;
            out.resolved_address = text_places.front().address;
            out.confidence_note = out.shadow_measured
                ? "Совпадение по тексту/OCR в OpenStreetMap + проверка по солнечной дуге"
                : "Совпадение по текстовой подсказке / OCR в OpenStreetMap";
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    const bool has_visual_input = !img.rgba.empty() || !utils::Trim(req.image_url_input).empty();
    if (req.run_geointel && (has_visual_input || !utils::Trim(req.text_clues).empty())) {
        const auto mode = static_cast<geointel::EngineMode>(std::clamp(settings.geointel_mode, 0, 4));
        const bool key_ready = !geointel::EffectiveApiKey(settings).empty();
        const bool should_invoke =
            req.explicit_geointel_run ||
            (mode == geointel::EngineMode::AutoZeroApi && has_visual_input) ||
            (mode == geointel::EngineMode::NativeGemini && key_ready && has_visual_input) ||
            (mode == geointel::EngineMode::OpenAiCompatible && !utils::Trim(settings.geointel_endpoint).empty() && has_visual_input) ||
            (mode == geointel::EngineMode::ExternalGeoIntelWeb && !utils::Trim(settings.geointel_web_url).empty() && has_visual_input) ||
            (mode == geointel::EngineMode::ExternalGeoIntelCli && has_visual_input);

        if (should_invoke) {
            geointel::GeoIntelQuery gq;
            gq.image_url = req.image_url_input;
            gq.context_info = req.geointel_context;
            gq.location_guess = req.geointel_guess;
            if (gq.location_guess.empty() && !utils::Trim(req.text_clues).empty()) {
                gq.location_guess = utils::Trim(req.text_clues);
            }
            gq.use_crop = req.geointel_use_crop;

            std::string hints;
            if (!out.ocr_lines.empty()) {
                hints += "OCR text on photo: ";
                for (size_t i = 0; i < (std::min<size_t>)(out.ocr_lines.size(), 6); ++i) {
                    if (i > 0) hints += " | ";
                    hints += out.ocr_lines[i];
                }
                hints += ". ";
            }
            if (!out.extracted_phone_hints.empty()) {
                hints += "Phone/region clues: " + out.extracted_phone_hints.front() + ". ";
            }
            if (!out.exif_datetime.empty()) {
                hints += "EXIF timestamp: " + out.exif_datetime + " " + out.exif_utc_offset + ". ";
            }
            if (!out.camera_info.empty()) {
                hints += "Camera: " + out.camera_info + ". ";
            }
            if (out.shadow_measured) {
                char sb[96];
                std::snprintf(sb, sizeof(sb), "Measured solar elevation: %.1f deg. ", out.solar_elevation_deg);
                hints += sb;
            }
            if (!out.lighting_verdict.empty()) {
                hints += "Lighting: " + out.lighting_verdict + ". ";
            }
            gq.osint_hints = utils::Trim(hints);

            out.geointel = geointel::AnalyzeImageWithGeoIntel(img, crop, gq, settings, cancel_flag);

            if (out.geointel.ok && !out.geointel.locations.empty()) {
                const size_t verify_cap = (std::min<size_t>)(out.geointel.locations.size(), 2);
                for (size_t i = 0; i < verify_cap; ++i) {
                    auto& loc = out.geointel.locations[i];
                    if (!loc.has_coord || (cancel_flag && cancel_flag->load())) continue;
                    char rev_url[256];
                    std::snprintf(rev_url, sizeof(rev_url),
                                  "https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=16&addressdetails=1&lat=%.6f&lon=%.6f&accept-language=ru",
                                  loc.lat, loc.lon);
                    HttpResponse rr = HttpGet(rev_url, opts);
                    if (rr.ok && rr.status_code == 200) {
                        std::string ver_addr;
                        std::vector<GeoPoiPlace> dummy_pois;
                        ParseNominatimReverseJson(rr.body, loc.lat, loc.lon, ver_addr, dummy_pois);
                        if (!ver_addr.empty()) loc.osm_verified_address = ver_addr;
                    }
                }

                const auto& top = out.geointel.locations.front();
                std::string xcheck;
                if (out.has_exif_gps && top.has_coord) {
                    const double dk = HaversineKm(out.exif_lat, out.exif_lon, top.lat, top.lon);
                    char xb[128];
                    std::snprintf(xb, sizeof(xb), "Сверка с EXIF GPS: расстояние %.1f км (%s)",
                                  dk, dk < 5.0 ? "точное совпадение" : (dk < 50.0 ? "в пределах региона" : "расхождение"));
                    xcheck = xb;
                }
                if (out.shadow_measured && top.has_coord) {
                    const SolarEphemeris eph = ComputeSolarEphemerisUtc(
                        req.year, req.month, req.day, req.utc_hour, req.utc_minute, req.utc_second);
                    double pred_el = 0.0, pred_az = 0.0;
                    ComputeObserverSolar(eph, top.lat, top.lon, pred_el, pred_az);
                    const double diff = std::abs(pred_el - out.solar_elevation_deg);
                    char sb[140];
                    std::snprintf(sb, sizeof(sb), "Сверка с Солнцем: расчёт %.1f° vs тень %.1f° (Δ %.1f° — %s)",
                                  pred_el, out.solar_elevation_deg, diff, diff <= 10.0 ? "согласуется" : "проверить время/тень");
                    if (!xcheck.empty()) xcheck += " | ";
                    xcheck += sb;
                }
                out.geointel.cross_check_note = xcheck;

                for (const auto& loc : out.geointel.locations) {
                    if (!loc.has_coord) continue;
                    GeoPoiPlace gp;
                    gp.name = loc.city;
                    if (!loc.state.empty() && loc.state != loc.city) gp.name += ", " + loc.state;
                    gp.country = loc.country;
                    gp.city = loc.city;
                    gp.category = "GeoIntel [" + loc.confidence + "]";
                    gp.address = !loc.osm_verified_address.empty()
                        ? loc.osm_verified_address
                        : (loc.city + (loc.state.empty() ? "" : (", " + loc.state)) + ", " + loc.country);
                    gp.lat = loc.lat;
                    gp.lon = loc.lon;
                    AddUniquePoi(out.matched_places, std::move(gp),
                                 out.has_solved_coord ? out.solved_lat : top.lat,
                                 out.has_solved_coord ? out.solved_lon : top.lon,
                                 true);
                }

                if (!out.has_exif_gps && top.has_coord) {
                    out.has_solved_coord = true;
                    out.solved_lat = top.lat;
                    out.solved_lon = top.lon;
                    out.resolved_address = !top.osm_verified_address.empty()
                        ? top.osm_verified_address
                        : (top.city + (top.state.empty() ? "" : (", " + top.state)) + ", " + top.country);
                    out.confidence_note = "GeoIntel [" + top.confidence + "] — " + out.geointel.backend_used;
                    if (out.matched_places.size() <= out.geointel.locations.size() && !(cancel_flag && cancel_flag->load())) {
                        fetch_nearby_universal(top.lat, top.lon);
                    }
                }
            }
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    if (req.upload_crop_reverse && !img.rgba.empty()) {
        std::string up_err;
        out.uploaded_crop_url = image::UploadCropForSearch(img, crop, settings, cancel_flag, &up_err);
        if (!out.uploaded_crop_url.empty()) {
            const std::string enc = utils::UrlEncode(out.uploaded_crop_url);
            out.osint_links.emplace_back("Google Lens (Визуальный поиск места)", "https://lens.google.com/uploadbyurl?url=" + enc);
            out.osint_links.emplace_back("Yandex Images (Поиск локации)", "https://yandex.ru/images/search?rpt=imageview&url=" + enc);
            out.osint_links.emplace_back("Bing Visual Search", "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:" + enc);
            out.osint_links.emplace_back("TinEye Search", "https://tineye.com/search?url=" + enc);
        } else {
            out.upload_error = up_err;
        }
    }

    if (out.has_solved_coord) {
        int lh = req.utc_hour;
        if (has_offset) lh = (lh + static_cast<int>(std::llround(utc_offset_hours)) + 24) % 24;
        AppendCommonMapLinks(out.solved_lat, out.solved_lon, req.year, req.month, req.day, lh, req.utc_minute,
                             "", out.osint_links);
    }

    if (!out.query_used.empty()) {
        const std::string q_maps = utils::UrlEncode(out.query_used);
        out.osint_links.emplace_back("Google Maps Поиск", "https://www.google.com/maps/search/?api=1&query=" + q_maps);
        out.osint_links.emplace_back("Yandex Maps Поиск", "https://yandex.ru/maps/?text=" + q_maps);
        out.osint_links.emplace_back("2GIS Поиск", "https://2gis.ru/search/" + q_maps);
    }

    return out;
}

namespace {

std::string ToLowerUtf8(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (size_t i = 0; i < sv.size(); ++i) {
        const unsigned char b = static_cast<unsigned char>(sv[i]);
        if (b < 0x80) {
            out.push_back(static_cast<char>(std::tolower(b)));
            continue;
        }
        if (b == 0xD0 && i + 1 < sv.size()) {
            const unsigned char b2 = static_cast<unsigned char>(sv[i + 1]);
            if (b2 >= 0x90 && b2 <= 0x9F) {
                out.push_back(static_cast<char>(0xD0));
                out.push_back(static_cast<char>(b2 + 0x20));
                ++i;
                continue;
            }
            if (b2 >= 0xA0 && b2 <= 0xAF) {
                out.push_back(static_cast<char>(0xD1));
                out.push_back(static_cast<char>(b2 - 0x20));
                ++i;
                continue;
            }
            if (b2 == 0x81) {
                out.push_back(static_cast<char>(0xD1));
                out.push_back(static_cast<char>(0x91));
                ++i;
                continue;
            }
        }
        out.push_back(static_cast<char>(b));
    }
    return out;
}

struct CityAliasEntry {
    const char* canonical;
    const char* token;
    bool prefix_ok;
};

constexpr CityAliasEntry kCityAliases[] = {
    {"Москва", "москв", true}, {"Москва", "moscow", false},
    {"Санкт-Петербург", "санкт-петербург", true}, {"Санкт-Петербург", "петербург", true},
    {"Санкт-Петербург", "питер", false}, {"Санкт-Петербург", "saint petersburg", false},
    {"Санкт-Петербург", "st. petersburg", false}, {"Санкт-Петербург", "st petersburg", false},
    {"Новосибирск", "новосибирск", true}, {"Новосибирск", "novosibirsk", false},
    {"Екатеринбург", "екатеринбург", true}, {"Екатеринбург", "yekaterinburg", false}, {"Екатеринбург", "ekaterinburg", false},
    {"Казань", "казан", true}, {"Казань", "kazan", false},
    {"Нижний Новгород", "нижний новгород", false}, {"Нижний Новгород", "нижнем новгороде", false}, {"Нижний Новгород", "nizhny novgorod", false},
    {"Самара", "самар", true}, {"Самара", "samara", false},
    {"Краснодар", "краснодар", true}, {"Краснодар", "krasnodar", false},
    {"Сочи", "сочи", false}, {"Сочи", "sochi", false},
    {"Ростов-на-Дону", "ростов-на-дону", false}, {"Ростов-на-Дону", "ростове-на-дону", false}, {"Ростов-на-Дону", "rostov", false},
    {"Уфа", "уфа", false}, {"Уфа", "уфе", false}, {"Уфа", "ufa", false},
    {"Волгоград", "волгоград", true}, {"Волгоград", "volgograd", false},
    {"Красноярск", "красноярск", true}, {"Красноярск", "krasnoyarsk", false},
    {"Иркутск", "иркутск", true}, {"Иркутск", "irkutsk", false},
    {"Владивосток", "владивосток", true}, {"Владивосток", "vladivostok", false},
    {"Калининград", "калининград", true}, {"Калининград", "kaliningrad", false},
    {"Мурманск", "мурманск", true}, {"Мурманск", "murmansk", false},
    {"Минск", "минск", true}, {"Минск", "minsk", false},
    {"Брест", "брест", true}, {"Брест", "brest", false},
    {"Гродно", "гродн", true}, {"Гродно", "grodno", false},
    {"Гомель", "гомел", true}, {"Гомель", "gomel", false},
    {"Витебск", "витебск", true}, {"Витебск", "vitebsk", false},
    {"Могилёв", "могилев", true}, {"Могилёв", "могилёв", true}, {"Могилёв", "mogilev", false},
    {"Киев", "киев", true}, {"Киев", "kyiv", false}, {"Киев", "kiev", false},
    {"Львов", "львов", true}, {"Львов", "lviv", false},
    {"Одесса", "одесс", true}, {"Одесса", "odessa", false}, {"Одесса", "odesa", false},
    {"Харьков", "харьков", true}, {"Харьков", "kharkiv", false}, {"Харьков", "kharkov", false},
    {"Днепр", "днепр", true}, {"Днепр", "dnipro", false},
    {"Астана", "астан", true}, {"Астана", "astana", false},
    {"Алматы", "алмат", true}, {"Алматы", "almaty", false},
    {"Шымкент", "шымкент", true}, {"Шымкент", "shymkent", false},
    {"Ташкент", "ташкент", true}, {"Ташкент", "tashkent", false},
    {"Баку", "баку", false}, {"Баку", "baku", false},
    {"Ереван", "ереван", true}, {"Ереван", "yerevan", false},
    {"Тбилиси", "тбилис", true}, {"Тбилиси", "tbilisi", false},
    {"Бишкек", "бишкек", true}, {"Бишкек", "bishkek", false},
    {"Кишинёв", "кишинев", true}, {"Кишинёв", "кишинёв", true}, {"Кишинёв", "chisinau", false},
    {"Варшава", "варшав", true}, {"Варшава", "warsaw", false}, {"Варшава", "warszawa", false},
    {"Краков", "краков", true}, {"Краков", "krakow", false},
    {"Гданьск", "гданьск", true}, {"Гданьск", "gdansk", false},
    {"Берлин", "берлин", true}, {"Берлин", "berlin", false},
    {"Мюнхен", "мюнхен", true}, {"Мюнхен", "munich", false},
    {"Гамбург", "гамбург", true}, {"Гамбург", "hamburg", false},
    {"Франкфурт", "франкфурт", true}, {"Франкфурт", "frankfurt", false},
    {"Стамбул", "стамбул", true}, {"Стамбул", "istanbul", false},
    {"Анталья", "анталь", true}, {"Анталья", "antalya", false},
    {"Лондон", "лондон", true}, {"Лондон", "london", false},
    {"Нью-Йорк", "нью-йорк", true}, {"Нью-Йорк", "new york", false},
    {"Лос-Анджелес", "лос-анджелес", true}, {"Лос-Анджелес", "los angeles", false},
    {"Майами", "майами", false}, {"Майами", "miami", false},
    {"Париж", "париж", true}, {"Париж", "paris", false},
    {"Прага", "прага", false}, {"Прага", "праге", false}, {"Прага", "prague", false},
    {"Вена", "vienna", false}, {"Вена", "в вене", false},
    {"Рим", "rome", false},
    {"Мадрид", "мадрид", true}, {"Мадрид", "madrid", false},
    {"Стокгольм", "стокгольм", true}, {"Стокгольм", "stockholm", false},
    {"Хельсинки", "хельсинки", false}, {"Хельсинки", "helsinki", false},
    {"Рига", "рига", false}, {"Рига", "риге", false}, {"Рига", "riga", false},
    {"Вильнюс", "вильнюс", true}, {"Вильнюс", "vilnius", false},
    {"Дубай", "дубай", false}, {"Дубай", "дубае", false}, {"Дубай", "dubai", false},
    {"Тель-Авив", "тель-авив", true}, {"Тель-Авив", "tel aviv", false},
    {"Токио", "токио", false}, {"Токио", "tokyo", false},
    {"Сеул", "сеул", true}, {"Сеул", "seoul", false},
    {"Бангкок", "бангкок", true}, {"Бангкок", "bangkok", false},
    {"Торонто", "торонто", false}, {"Торонто", "toronto", false},
    {"Сидней", "сидней", true}, {"Сидней", "sydney", false}
};

bool IsWordBoundaryLeft(std::string_view s, size_t pos) {
    if (pos == 0) return true;
    const unsigned char c = static_cast<unsigned char>(s[pos - 1]);
    if (c < 0x80) {
        return !std::isalnum(c) && c != '_';
    }
    return false;
}

bool IsWordBoundaryRight(std::string_view s, size_t end_pos) {
    if (end_pos >= s.size()) return true;
    const unsigned char c = static_cast<unsigned char>(s[end_pos]);
    if (c < 0x80) {
        return !std::isalnum(c) && c != '_';
    }
    return false;
}

bool ContainsTokenWithBoundaries(std::string_view hay, std::string_view tok, bool prefix_ok) {
    size_t pos = 0;
    while ((pos = hay.find(tok, pos)) != std::string_view::npos) {
        if (IsWordBoundaryLeft(hay, pos)) {
            const size_t end_pos = pos + tok.size();
            if (prefix_ok) {
                size_t tail = end_pos;
                size_t utf8_chars = 0;
                while (tail < hay.size() && utf8_chars < 6) {
                    const unsigned char c = static_cast<unsigned char>(hay[tail]);
                    if (c < 0x80 && !std::isalnum(c)) break;
                    if (c < 0x80) ++tail;
                    else {
                        tail += (c >= 0xF0 ? 4 : (c >= 0xE0 ? 3 : 2));
                    }
                    ++utf8_chars;
                }
                if (utf8_chars <= 3) return true;
            } else if (IsWordBoundaryRight(hay, end_pos)) {
                return true;
            }
        }
        pos += tok.size();
    }
    return false;
}

}

std::vector<std::string> ExtractCityMentionsFromText(std::string_view text) {
    std::vector<std::string> found;
    if (text.empty()) return found;
    const std::string low = ToLowerUtf8(text);
    for (const auto& entry : kCityAliases) {
        if (ContainsTokenWithBoundaries(low, entry.token, entry.prefix_ok)) {
            bool dup = false;
            for (const auto& ex : found) {
                if (ex == entry.canonical) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                found.emplace_back(entry.canonical);
                if (found.size() >= 8) break;
            }
        }
    }
    return found;
}

bool FindOfflineCityCoordinates(std::string_view city_name, double& lat, double& lon, std::string& canonical_name) {
    const std::string trimmed = utils::Trim(city_name);
    if (trimmed.empty()) return false;
    const std::string low = ToLowerUtf8(trimmed);

    for (const auto& c : kCityRefs) {
        if (ToLowerUtf8(c.name) == low) {
            lat = c.lat;
            lon = c.lon;
            canonical_name = c.name;
            return true;
        }
    }
    for (const auto& al : kCityAliases) {
        if (low == al.token) {
            for (const auto& c : kCityRefs) {
                if (std::string_view(c.name) == al.canonical) {
                    lat = c.lat;
                    lon = c.lon;
                    canonical_name = c.name;
                    return true;
                }
            }
        }
    }
    auto mentions = ExtractCityMentionsFromText(trimmed);
    if (!mentions.empty()) {
        for (const auto& c : kCityRefs) {
            if (std::string_view(c.name) == mentions.front()) {
                lat = c.lat;
                lon = c.lon;
                canonical_name = c.name;
                return true;
            }
        }
    }
    return false;
}

bool ResolvePlaceNameOnline(
    std::string_view query,
    SearchCountry country,
    const AppSettings& settings,
    GeoCoordinate& out_coord,
    std::string& resolved_address,
    std::vector<GeoPoiPlace>& pois_out,
    const std::atomic<bool>* cancel_flag) {
    const std::string clean = utils::Trim(query);
    if (clean.empty()) return false;

    double clat = 0.0, clon = 0.0;
    std::string canon;
    if (FindOfflineCityCoordinates(clean, clat, clon, canon)) {
        out_coord.lat = clat;
        out_coord.lon = clon;
        out_coord.label = canon;
        out_coord.maps_url = BuildGoogleMapsUrl(clat, clon);
        resolved_address = canon;
    }

    if (cancel_flag && cancel_flag->load()) return !out_coord.label.empty();

    HttpRequestOptions opts;
    opts.timeout_ms = (std::min)(settings.timeout_ms, 5500);
    opts.user_agent = "OSINT-Search/2.0 (desktop-geoint)";
    opts.cancel_flag = cancel_flag;

    CountryBBox cbox{};
    const bool has_cbox = GetCountryBBox(country, cbox);
    std::string nom_url = "https://nominatim.openstreetmap.org/search?format=jsonv2&limit=5&accept-language=ru&q=" + utils::UrlEncode(clean);
    if (has_cbox) nom_url += "&countrycodes=" + std::string(cbox.iso);

    std::vector<GeoPoiPlace> places;
    HttpResponse rn = HttpGet(nom_url, opts);
    if (rn.ok && rn.status_code == 200) {
        ParseNominatimSearchJson(rn.body, cbox.center_lat, cbox.center_lon, has_cbox, places);
    }
    if (places.empty() && !(cancel_flag && cancel_flag->load())) {
        std::string ph_url = "https://photon.komoot.io/api/?q=" + utils::UrlEncode(clean) + "&limit=6";
        HttpResponse rp = HttpGet(ph_url, opts);
        if (rp.ok && rp.status_code == 200) {
            ParsePhotonJson(rp.body, cbox.center_lat, cbox.center_lon, has_cbox, places);
        }
    }

    if (!places.empty()) {
        out_coord.lat = places.front().lat;
        out_coord.lon = places.front().lon;
        out_coord.label = !places.front().city.empty() ? places.front().city : places.front().name;
        if (out_coord.label.empty()) out_coord.label = clean;
        out_coord.maps_url = places.front().maps_url;
        resolved_address = places.front().address.empty() ? out_coord.label : places.front().address;
        for (auto& pl : places) {
            AddUniquePoi(pois_out, std::move(pl), out_coord.lat, out_coord.lon, true);
        }
        return true;
    }

    return !out_coord.label.empty();
}

CitySocialResult SearchSocialsByCity(
    std::string_view city_input,
    std::string_view target_handle_hint,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    CitySocialResult res;
    res.city_query = utils::Trim(city_input);
    if (res.city_query.empty()) return res;

    GeoCoordinate coord;
    std::string addr;
    std::vector<GeoPoiPlace> pois;
    if (ResolvePlaceNameOnline(res.city_query, settings.country, settings, coord, addr, pois, cancel_flag)) {
        res.resolved_name = coord.label.empty() ? res.city_query : coord.label;
        res.country = !pois.empty() ? pois.front().country : "";
        res.lat = coord.lat;
        res.lon = coord.lon;
        res.has_coord = (std::abs(coord.lat) > 0.0001 || std::abs(coord.lon) > 0.0001);
        res.maps_url = coord.maps_url;
    } else {
        res.resolved_name = res.city_query;
    }

    if (cancel_flag && cancel_flag->load()) return res;

    HttpRequestOptions opts;
    opts.timeout_ms = (std::min)(settings.timeout_ms, 5500);
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    const std::string handle = utils::Trim(target_handle_hint);
    const std::string city_term = res.resolved_name.empty() ? res.city_query : res.resolved_name;
    const std::string q_combo = handle.empty() ? city_term : (handle + " " + city_term);

    std::string gh_body;
    std::string bsky_body;
    std::string mast_body;

    std::thread t_gh([&]() {
        std::string gh_q = handle.empty()
            ? ("location:" + city_term)
            : (handle + " location:" + city_term);
        HttpResponse r = HttpGet(
            "https://api.github.com/search/users?q=" + utils::UrlEncode(gh_q) + "&per_page=6",
            opts);
        if (r.ok && r.status_code == 200) {
            auto j = nlohmann::json::parse(r.body, nullptr, false);
            if (j.is_object() && j.contains("items") && j["items"].is_array() && j["items"].empty() && !handle.empty()) {
                HttpResponse r2 = HttpGet(
                    "https://api.github.com/search/users?q=" + utils::UrlEncode("location:" + city_term) + "&per_page=5",
                    opts);
                if (r2.ok && r2.status_code == 200) gh_body = std::move(r2.body);
            } else {
                gh_body = std::move(r.body);
            }
        }
    });
    std::thread t_bsky([&]() {
        HttpResponse r = HttpGet(
            "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=" + utils::UrlEncode(q_combo) + "&limit=5",
            opts);
        if (r.ok && r.status_code == 200) bsky_body = std::move(r.body);
    });
    std::thread t_mast([&]() {
        HttpResponse r = HttpGet(
            "https://mastodon.social/api/v2/search?q=" + utils::UrlEncode(q_combo) + "&type=accounts&limit=5",
            opts);
        if (r.ok && r.status_code == 200) mast_body = std::move(r.body);
    });

    if (t_gh.joinable()) t_gh.join();
    if (t_bsky.joinable()) t_bsky.join();
    if (t_mast.joinable()) t_mast.join();

    if (!gh_body.empty()) {
        auto j = nlohmann::json::parse(gh_body, nullptr, false);
        if (j.is_object() && j.contains("items") && j["items"].is_array()) {
            for (const auto& item : j["items"]) {
                if (!item.is_object()) continue;
                const std::string login = jutil::GetStr(item, "login", 64);
                const std::string url = jutil::GetStr(item, "html_url", 180);
                if (!login.empty()) {
                    res.github_users.push_back(login + " (" + url + ")");
                }
            }
        }
    }
    if (!bsky_body.empty()) {
        auto j = nlohmann::json::parse(bsky_body, nullptr, false);
        if (j.is_object() && j.contains("actors") && j["actors"].is_array()) {
            for (const auto& a : j["actors"]) {
                if (!a.is_object()) continue;
                const std::string h = jutil::GetStr(a, "handle", 80);
                const std::string dn = jutil::GetStr(a, "displayName", 80);
                if (!h.empty()) {
                    res.bluesky_users.push_back(dn.empty() ? h : (h + " [" + dn + "]"));
                }
            }
        }
    }
    if (!mast_body.empty()) {
        auto j = nlohmann::json::parse(mast_body, nullptr, false);
        if (j.is_object() && j.contains("accounts") && j["accounts"].is_array()) {
            for (const auto& a : j["accounts"]) {
                if (!a.is_object()) continue;
                const std::string acct = jutil::GetStr(a, "acct", 80);
                const std::string dn = jutil::GetStr(a, "display_name", 80);
                if (!acct.empty()) {
                    res.mastodon_users.push_back(dn.empty() ? acct : ("@" + acct + " [" + dn + "]"));
                }
            }
        }
    }

    const std::string ya_dom = utils::SearchCountryYandexDomain(settings.country);
    const std::string gl = utils::SearchCountryGoogleGl(settings.country);
    const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
    if (res.has_coord) {
        res.osint_links.emplace_back("Google Maps (" + city_term + ")", res.maps_url);
        res.osint_links.emplace_back("Yandex Maps (" + city_term + ")", BuildYandexMapsUrl(res.lat, res.lon));
    }
    res.osint_links.emplace_back(
        "GitHub Users (" + city_term + ")",
        "https://github.com/search?q=" + utils::UrlEncode("location:" + city_term) + "&type=users");
    res.osint_links.emplace_back(
        "VK Люди (" + city_term + ")",
        "https://vk.com/search?c[section]=people&c[q]=" + utils::UrlEncode(q_combo));
    res.osint_links.emplace_back(
        "Telegram: Поиск по городу",
        "https://www.google.com/search?q=" +
            utils::UrlEncode("site:t.me \"" + city_term + "\"" + (handle.empty() ? "" : (" \"" + handle + "\""))) + gl_param);
    res.osint_links.emplace_back(
        "Yandex: Соцсети + " + city_term,
        "https://" + ya_dom + "/search/?text=" +
            utils::UrlEncode("\"" + city_term + "\" " + (handle.empty() ? "(site:vk.com | site:t.me | site:ok.ru | site:instagram.com)" : ("(\"" + handle + "\" | \"@" + handle + "\")"))));

    return res;
}

}
