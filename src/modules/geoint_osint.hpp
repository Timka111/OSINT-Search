#pragma once

#include "core/types.hpp"
#include "modules/image_osint.hpp"

#include <atomic>
#include <string>
#include <string_view>
#include <vector>

namespace osint::geoint {

struct SolarEphemeris {
    double julian_day = 0.0;
    double declination_deg = 0.0;
    double eot_minutes = 0.0;
    double subsolar_lat = 0.0;
    double subsolar_lon = 0.0;
};

struct GeoIntRequest {
    int year = 2026;
    int month = 6;
    int day = 21;
    int utc_hour = 10;
    int utc_minute = 0;
    int utc_second = 0;

    bool has_shadow_points = false;
    double object_height_px = 0.0;
    double shadow_length_px = 0.0;
    double shadow_image_angle_deg = 0.0;
    double surface_tilt_factor = 1.0;

    bool use_compass_azimuth = false;
    double shadow_compass_deg = 0.0;

    bool has_manual_ratio = false;
    double manual_height_val = 1.0;
    double manual_shadow_val = 1.0;

    bool run_ocr = true;
    bool upload_crop_reverse = true;
    std::string text_clues;

    bool run_geointel = true;
    bool explicit_geointel_run = false;
    bool geointel_use_crop = false;
    std::string geointel_context;
    std::string geointel_guess;
    std::string image_url_input;
};

SolarEphemeris ComputeSolarEphemerisUtc(int year, int month, int day, int hour, int minute, int second);

void ComputeObserverSolar(
    const SolarEphemeris& eph,
    double lat_deg,
    double lon_deg,
    double& out_elevation_deg,
    double& out_azimuth_deg);

bool SolveCoordFromSunAngles(
    const SolarEphemeris& eph,
    double target_elevation_deg,
    double target_sun_azimuth_deg,
    double& out_lat,
    double& out_lon);

std::vector<GeoCoordinate> SampleSolarIsoAltitudeCurve(
    const SolarEphemeris& eph,
    double elevation_deg,
    int step_deg = 2);

std::vector<GeoCoordinate> FilterCurveForCountry(
    const std::vector<GeoCoordinate>& curve,
    SearchCountry country,
    double utc_offset_hours,
    bool has_utc_offset);

std::vector<GeoCoordinate> MatchCitiesOnSolarArc(
    const SolarEphemeris& eph,
    double target_elevation_deg,
    SearchCountry country,
    double utc_offset_hours,
    bool has_utc_offset);

std::string GetFileLastWriteExifFormat(std::string_view utf8_path);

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
    bool& out_has_offset);

void ComputeSolarModelOnly(
    const GeoIntRequest& req,
    SearchCountry country,
    double utc_offset_hint,
    bool has_utc_offset,
    GeoIntIntel& out);

void AnalyzeImageLighting(
    const image::LoadedImage& img,
    const image::CropRectNorm& region,
    GeoIntIntel& out);

std::vector<std::string> ExtractVisibleTextWinOcr(
    const image::LoadedImage& img,
    const image::CropRectNorm& region,
    const std::atomic<bool>* cancel_flag = nullptr);

std::string BuildGoogleMapsUrl(double lat, double lon);
std::string BuildYandexMapsUrl(double lat, double lon);
std::string BuildStreetViewUrl(double lat, double lon);
std::string BuildSunCalcUrl(double lat, double lon, int y, int m, int d, int local_h, int local_min);

double HaversineKm(double lat1, double lon1, double lat2, double lon2);

void ParseNominatimSearchJson(
    std::string_view body,
    double ref_lat,
    double ref_lon,
    bool has_ref,
    std::vector<GeoPoiPlace>& out);

void ParseNominatimReverseJson(
    std::string_view body,
    double lat,
    double lon,
    std::string& address_out,
    std::vector<GeoPoiPlace>& pois_out);

void ParsePhotonJson(
    std::string_view body,
    double ref_lat,
    double ref_lon,
    bool has_ref,
    std::vector<GeoPoiPlace>& out);

void ParseWikipediaGeoSearchJson(
    std::string_view body,
    double ref_lat,
    double ref_lon,
    bool has_ref,
    std::vector<GeoPoiPlace>& out);

GeoIntIntel AnalyzeGeoLocation(
    const image::LoadedImage& img,
    const image::CropRectNorm& crop,
    const GeoIntRequest& req,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

std::vector<std::string> ExtractCityMentionsFromText(std::string_view text);

bool FindOfflineCityCoordinates(std::string_view city_name, double& lat, double& lon, std::string& canonical_name);

bool ResolvePlaceNameOnline(
    std::string_view query,
    SearchCountry country,
    const AppSettings& settings,
    GeoCoordinate& out_coord,
    std::string& resolved_address,
    std::vector<GeoPoiPlace>& pois_out,
    const std::atomic<bool>* cancel_flag = nullptr);

CitySocialResult SearchSocialsByCity(
    std::string_view city_input,
    std::string_view target_handle_hint,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

}
