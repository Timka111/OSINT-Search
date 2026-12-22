#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace osint {

enum class TargetKind {
    Auto,
    Phone,
    Username,
    Email,
    DomainOrIp,
    Image,
    Telegram,
    GeoInt,
    FullName
};

enum class SearchCountry {
    Auto = 0,
    Russia,
    Belarus,
    Ukraine,
    Kazakhstan,
    Uzbekistan,
    Azerbaijan,
    Armenia,
    Georgia,
    Kyrgyzstan,
    Moldova,
    Poland,
    Germany,
    Turkey,
    UK,
    USA
};

enum class MatchStatus {
    Confirmed,
    Probable,
    NotFound,
    BlockedOrWaf,
    Error
};

enum class LogLevel {
    Sys,
    Info,
    Hit,
    Warn,
    Err
};

struct EmailBreachRecord {
    std::string source;
    std::string domain;
    std::string date;
    long long record_count = 0;
    std::string industry;
    std::string password_risk;
    std::string exposed_data;
    std::string details;
};

struct PhoneMessengerProbe {
    std::string messenger;
    std::string status;
    std::string public_title;
    std::string public_handle;
    std::string url;
    std::string details;
};

struct PhoneIntel {
    std::string raw_input;
    std::string normalized_e164;
    std::string international_format;
    std::string national_format;
    bool valid_format = false;
    bool is_possible = false;

    std::string country_code;
    std::string country_name;
    std::string country_iso;
    std::string region;
    std::string operator_name;
    std::string line_type;
    std::string timezone;
    std::string notes;

    bool breach_checked = false;
    int leakcheck_count = 0;
    std::vector<std::string> exposed_fields;
    std::vector<EmailBreachRecord> breaches;

    bool online_geo_checked = false;
    std::string online_operator;
    std::string online_region;
    std::string city;
    double lat = 0.0;
    double lon = 0.0;
    bool has_coord = false;

    std::vector<PhoneMessengerProbe> messenger_probes;
    std::vector<std::string> public_mentions;
    std::vector<std::string> public_orgs;
    std::vector<std::string> extracted_handles;
    std::vector<std::string> extracted_emails;

    std::vector<std::pair<std::string, std::string>> osint_links;
};

struct PlatformSpec {
    std::string name;
    std::string category;
    std::string profile_url_template;
    std::string api_url_template;
    std::string json_kind;
    std::vector<std::string> not_found_markers;
    std::vector<std::string> found_markers;
    bool enabled = true;
};

struct UsernameHit {
    std::string platform;
    std::string category;
    std::string profile_url;
    MatchStatus status = MatchStatus::NotFound;
    int http_code = 0;
    long long latency_ms = 0;

    std::string display_name;
    std::string bio;
    std::string location;
    std::string avatar_url;
    std::string extra_info;
    std::string error_detail;
    std::string website_url;
    std::string organization;
    std::string updated_at;
    std::vector<std::string> extracted_links;
    std::vector<std::string> extracted_emails;
    std::vector<std::string> extracted_handles;
};

struct EmailPgpKeyInfo {
    std::string keyserver;
    std::string key_id;
    std::string created_date;
    std::vector<std::string> uids;
};

struct EmailStealerEntry {
    std::string date_compromised;
    std::string computer_name;
    std::string operating_system;
    std::string ip;
    std::vector<std::string> antiviruses;
    int corporate_services = 0;
    int user_services = 0;
};

struct EmailIntel {
    std::string email;
    std::string local_part;
    std::string domain;
    std::string canonical_email;
    std::string domain_category;
    bool syntax_valid = false;
    bool is_disposable = false;
    bool is_role_account = false;
    std::string provider_hint;
    std::string inferred_name_hint;
    std::vector<std::string> candidate_usernames;

    std::string md5_hash;
    std::string canonical_md5;
    std::string sha256_hash;

    std::vector<std::string> domain_ipv4;
    std::vector<std::string> mx_records;
    std::string spf_record;
    std::string dmarc_record;
    std::vector<std::string> dkim_selectors;
    bool has_bimi = false;
    bool has_mta_sts = false;

    bool gravatar_found = false;
    std::string gravatar_url;
    std::string gravatar_username;
    std::string gravatar_name;
    std::string gravatar_bio;
    std::string gravatar_location;
    std::string gravatar_job;
    std::vector<std::pair<std::string, std::string>> gravatar_accounts;

    bool breach_checked = false;
    std::string risk_label;
    int risk_score = 0;
    int leakcheck_count = 0;
    std::vector<std::string> exposed_fields;
    std::vector<EmailBreachRecord> breaches;

    bool stealer_intel_checked = false;
    bool stealer_intel_found = false;
    std::string stealer_intel_summary;
    std::vector<EmailStealerEntry> stealer_entries;
    bool domain_stealer_checked = false;
    int domain_stealer_total = 0;
    int domain_stealer_employees = 0;
    int domain_stealer_users = 0;
    std::string domain_stealer_summary;

    bool pgp_vks_verified = false;
    bool proton_account_found = false;
    std::string proton_key_created;
    std::vector<EmailPgpKeyInfo> pgp_keys;

    std::vector<std::pair<std::string, std::string>> webfinger_links;
    std::vector<std::string> github_accounts;
    std::vector<std::string> github_commit_handles;
    std::vector<std::string> github_event_emails;
    std::vector<std::string> github_gists;
    std::vector<std::string> hn_mentions;
    std::string reputation_summary;
    std::vector<std::string> reputation_profiles;
    std::vector<std::pair<std::string, std::string>> osint_links;
};

struct NetworkIntel {
    std::string target;
    bool is_ip = false;
    bool resolved_ok = false;

    std::vector<std::string> ipv4_records;
    std::vector<std::string> ipv6_records;
    std::vector<std::string> mx_records;
    std::vector<std::string> ns_records;
    std::vector<std::string> txt_records;
    std::vector<std::string> subdomains;

    bool geo_ok = false;
    std::string geo_ip;
    std::string country;
    std::string country_code;
    std::string region;
    std::string city;
    std::string isp;
    std::string org;
    std::string asn;
    std::string timezone;
    std::string reverse_dns;
    double lat = 0.0;
    double lon = 0.0;
    bool is_proxy = false;
    bool is_hosting = false;
    bool is_mobile = false;

    std::string whois_server;
    std::string registrar;
    std::string creation_date;
    std::string expiry_date;
    std::string whois_raw;

    std::string rdap_name;
    std::string rdap_handle;
    std::string rdap_country;

    int http_status = 0;
    std::string http_server;
    std::string page_title;
    bool has_robots_txt = false;
    bool has_security_txt = false;
    std::vector<std::pair<std::string, std::string>> security_headers;
    std::vector<int> shodan_open_ports;
    std::vector<std::string> shodan_hostnames;
    std::vector<std::string> shodan_vulns;
    std::vector<std::string> shodan_tags;
    int otx_pulse_count = 0;
    std::string otx_summary;
    std::string ripe_prefix;
    std::string ripe_abuse_email;
    std::vector<std::string> urlscan_hits;
    int certspotter_count = 0;
    bool domain_stealer_checked = false;
    int domain_stealer_total = 0;
    int domain_stealer_employees = 0;
    int domain_stealer_users = 0;
    int domain_stealer_third_parties = 0;
    std::string domain_stealer_last_date;
    std::vector<std::string> domain_stealer_urls;
    std::vector<std::string> domain_stealer_families;
    std::vector<std::pair<std::string, std::string>> osint_links;
};

struct FragmentMatch {
    std::string file_path;
    std::string file_name;
    int match_x = 0;
    int match_y = 0;
    int match_w = 0;
    int match_h = 0;
    double similarity_pct = 0.0;
};

struct FaceCandidate {
    float x0 = 0.0f;
    float y0 = 0.0f;
    float x1 = 0.0f;
    float y1 = 0.0f;
    float confidence = 0.0f;
};

struct ImageIntel {
    std::string file_path;
    std::string file_name;
    int width = 0;
    int height = 0;
    size_t file_size_bytes = 0;
    bool is_cropped_region = false;
    int crop_x = 0;
    int crop_y = 0;
    int crop_w = 0;
    int crop_h = 0;

    std::string md5_hash;
    std::string sha256_hash;
    std::string dhash_hex;

    std::string camera_make;
    std::string camera_model;
    std::string software;
    std::string date_taken;
    std::string offset_time;
    std::string description;
    bool has_gps = false;
    double gps_lat = 0.0;
    double gps_lon = 0.0;
    bool has_gps_altitude = false;
    double gps_altitude_m = 0.0;
    bool has_camera_direction = false;
    double camera_direction_deg = 0.0;
    std::vector<std::pair<std::string, std::string>> extra_metadata;

    std::string uploaded_url;
    std::string face_search_url;
    std::string upload_error;
    bool has_face_crop = false;
    float face_crop_x0 = 0.0f;
    float face_crop_y0 = 0.0f;
    float face_crop_x1 = 0.0f;
    float face_crop_y1 = 0.0f;
    std::vector<FaceCandidate> face_candidates;
    std::vector<std::pair<std::string, std::string>> reverse_links;
    std::vector<FragmentMatch> local_matches;
};

struct GeoCoordinate {
    double lat = 0.0;
    double lon = 0.0;
    double azimuth_deg = 0.0;
    std::string label;
    std::string maps_url;
};

struct GeoPoiPlace {
    std::string name;
    std::string category;
    std::string address;
    std::string city;
    std::string country;
    double lat = 0.0;
    double lon = 0.0;
    double distance_km = -1.0;
    std::string maps_url;
    std::string yandex_url;
    std::string street_view_url;
};

struct GeoIntelLocation {
    std::string country;
    std::string state;
    std::string city;
    std::string confidence = "Medium";
    int confidence_pct = 65;
    double lat = 0.0;
    double lon = 0.0;
    bool has_coord = false;
    std::string explanation;
    std::string osm_verified_address;
    std::string maps_url;
    std::string yandex_url;
    std::string street_view_url;
};

struct GeoIntelAnalysis {
    bool attempted = false;
    bool ok = false;
    std::string backend_used;
    std::string model_used;
    std::string interpretation;
    std::vector<GeoIntelLocation> locations;
    std::string raw_json;
    std::string error_message;
    long long latency_ms = 0;
    std::string cross_check_note;
};

struct GeoIntIntel {
    std::string file_path;
    std::string file_name;
    int width = 0;
    int height = 0;

    bool has_exif_gps = false;
    double exif_lat = 0.0;
    double exif_lon = 0.0;
    bool has_camera_bearing = false;
    double camera_bearing_deg = 0.0;
    bool has_altitude = false;
    double altitude_m = 0.0;
    std::string exif_datetime;
    std::string exif_utc_offset;
    std::string file_timestamp;
    std::string camera_info;

    int solar_year = 2026;
    int solar_month = 6;
    int solar_day = 21;
    int utc_hour = 10;
    int utc_minute = 0;
    int utc_second = 0;

    bool shadow_measured = false;
    double object_height_px = 0.0;
    double shadow_length_px = 0.0;
    double shadow_image_angle_deg = 0.0;
    double shadow_compass_deg = 0.0;
    bool use_compass_azimuth = false;
    double surface_tilt_factor = 1.0;

    double solar_elevation_deg = 0.0;
    double solar_declination_deg = 0.0;
    double subsolar_lat = 0.0;
    double subsolar_lon = 0.0;

    bool has_solved_coord = false;
    double solved_lat = 0.0;
    double solved_lon = 0.0;
    double solved_sun_azimuth_deg = 0.0;
    std::string confidence_note;

    double scene_brightness_pct = 0.0;
    double color_temp_kelvin = 0.0;
    std::string lighting_verdict;
    double estimated_light_dir_deg = 0.0;

    std::vector<std::string> ocr_lines;
    std::vector<std::string> extracted_phone_hints;
    std::string query_used;
    std::string resolved_address;

    std::vector<GeoCoordinate> solar_curve;
    std::vector<GeoCoordinate> regional_candidates;
    std::vector<GeoCoordinate> matched_cities;
    std::vector<GeoPoiPlace> matched_places;

    std::string uploaded_crop_url;
    std::string upload_error;
    GeoIntelAnalysis geointel;
    std::vector<std::pair<std::string, std::string>> osint_links;
};

struct TelegramIntel {
    std::string username;
    std::string profile_url;
    std::string preview_url;
    bool exists = false;
    bool is_verified = false;
    std::string entity_type;
    std::string display_name;
    std::string extra_counter;
    std::string photos_counter;
    std::string videos_counter;
    std::string files_counter;
    std::string links_counter;
    std::string bio;
    std::string avatar_url;
    std::string action_label;
    std::string visibility_note;

    std::vector<std::string> extracted_phones;
    std::vector<std::string> extracted_emails;
    std::vector<std::string> extracted_mentions;
    std::vector<std::string> linked_chats;
    std::vector<std::string> forwarded_from;
    std::vector<std::string> invite_links;
    std::vector<std::string> mentioned_bots;
    std::vector<std::string> hashtags;
    std::vector<std::string> crypto_addresses;
    std::vector<std::string> extracted_locations;
    std::vector<std::string> extracted_names;
    std::vector<std::string> media_photo_urls;
    std::vector<std::string> external_domains;
    std::vector<std::string> extracted_urls;
    std::vector<std::string> extracted_orgs;
    std::vector<std::pair<std::string, std::string>> channel_relations;
    std::vector<std::string> recent_posts;
    std::vector<std::pair<std::string, std::string>> osint_links;
};

struct NameCandidate {
    std::string full_name;
    std::string first_name;
    std::string last_name;
    std::string middle_name;
    std::string source_label;
    std::string parent_key;
    int confidence_pct = 0;
    bool validated = false;
    std::string obtained_at;
    std::string match_basis;
    std::string entity_card_key;
};

struct RankedIdentityMatch {
    std::string full_name;
    std::string entity_kind;
    std::string source_name;
    std::string source_category;
    std::string identifier;
    std::string url;
    std::string organization;
    std::string location;
    std::string obtained_at;
    std::string match_basis;
    int similarity_pct = 0;
    int confidence_pct = 0;
    bool from_security_incident = false;
};

struct FullNameIntel {
    std::string query;
    std::string first_name;
    std::string last_name;
    std::string middle_name;
    std::string normalized_ru;
    std::string normalized_en;
    std::vector<std::string> translit_variants;
    std::vector<std::string> alternate_forms;
    std::vector<std::string> handle_variants;
    std::vector<std::string> email_variants;
    std::vector<std::string> github_matches;
    std::vector<std::string> social_matches;
    std::vector<std::string> registry_public_hits;
    std::vector<std::string> extracted_emails;
    std::vector<std::string> extracted_locations;
    std::vector<std::string> extracted_orgs;
    std::vector<RankedIdentityMatch> ranked_matches;
    std::vector<std::pair<std::string, std::string>> osint_links;
};

struct DataSourceTelemetry {
    std::string name;
    std::string category;
    std::string status;
    std::string last_updated;
    int records_found = 0;
    std::string origin;
    std::string reliability_info;
    int reliability_pct = 0;
    bool available = true;
};

struct BreachIncidentInfo {
    std::string source_name;
    std::string organization;
    std::string domain;
    std::string discovered_date;
    std::string incident_date;
    std::string categories;
    long long confirmed_records = 0;
    std::string verification_status;
    std::string reference_url;
    std::string summary;
};

struct DatasetRecord {
    std::string record_id;
    std::string dataset_name;
    std::string full_name;
    std::string phone;
    std::string email;
    std::string username;
    std::string telegram;
    std::string organization;
    std::string domain;
    std::string city;
    std::string role;
    std::string observed_date;
    std::string origin_label;
    int reliability_pct = 80;
    bool security_incident_flag = false;
};

struct ImportedDataset {
    int id = 0;
    std::string name;
    std::string format;
    std::string origin_path;
    std::string sha256_hash;
    std::string imported_at;
    std::string provenance;
    int reliability_pct = 85;
    bool is_synthetic = false;
    bool is_incident_marked = false;
    int raw_rows = 0;
    int normalized_rows = 0;
    int duplicate_rows = 0;
    int redacted_sensitive_cols = 0;
    std::vector<std::string> detected_columns;
    std::vector<DatasetRecord> records;
};

struct DatasetIntersectionStat {
    std::string dataset_a;
    std::string dataset_b;
    int shared_phones = 0;
    int shared_emails = 0;
    int shared_usernames = 0;
    int shared_names = 0;
    int shared_schema_fields = 0;
    std::vector<std::string> sample_shared_ids;
};

struct TimelineEvent {
    std::string date;
    std::string category;
    std::string title;
    std::string source;
    std::string entity_key;
    int confidence_pct = 80;
};

struct SourceContradiction {
    std::string topic;
    std::string value_a;
    std::string source_a;
    std::string value_b;
    std::string source_b;
    std::string severity;
};

struct GeoLocationClue {
    std::string place_name;
    std::string source_label;
    std::string parent_key;
    std::string relation;
    double lat = 0.0;
    double lon = 0.0;
    bool has_coord = false;
    std::string maps_url;
    std::string details;
};

struct CitySocialResult {
    std::string city_query;
    std::string resolved_name;
    std::string country;
    double lat = 0.0;
    double lon = 0.0;
    bool has_coord = false;
    std::string maps_url;
    std::vector<std::string> github_users;
    std::vector<std::string> bluesky_users;
    std::vector<std::string> mastodon_users;
    std::vector<std::string> correlated_notes;
    std::vector<std::pair<std::string, std::string>> osint_links;
};

struct CustomGraphNode {
    std::string key;
    std::string parent_key;
    std::string relation;
    std::string label;
    std::string sublabel;
    std::string url;
    std::string details;
    std::string image_path;
};

struct LogEntry {
    std::string timestamp;
    LogLevel level = LogLevel::Info;
    std::string module;
    std::string message;
};

struct GraphPivotLink {
    std::string from_key;
    std::string to_key;
    std::string relation;
    std::string relation_kind;
    std::string source_label;
    std::string obtained_at;
    std::string basis;
    int confidence_pct = 80;
};

struct ConfirmedIdentifier {
    std::string key;
    std::string kind;
    std::string value;
    std::string source;
    std::string url;
    std::string merge_reason;
    int confidence_pct = 85;
    bool bidirectional_proof = false;
};

struct HypotheticalMatch {
    std::string key;
    std::string kind;
    std::string value;
    std::string source;
    std::string url;
    std::string reason;
    int confidence_pct = 50;
};

struct CrossLinkProof {
    std::string from_label;
    std::string to_label;
    std::string from_url;
    std::string to_url;
    std::string proof_type;
    int confidence_pct = 92;
};

struct EntityMergeEvent {
    std::string timestamp;
    std::string identifier_key;
    std::string identifier_label;
    std::string action;
    std::string reason;
    int confidence_pct = 85;
    bool undone = false;
};

struct ResolvedEntity {
    std::string entity_id;
    std::string primary_label;
    std::string entity_kind;
    int overall_confidence_pct = 80;
    int total_sources_checked = 0;
    std::vector<ConfirmedIdentifier> confirmed_ids;
    std::vector<HypotheticalMatch> hypotheses;
    std::vector<CrossLinkProof> cross_proofs;
    std::vector<std::string> organizations;
    std::vector<std::string> locations;
    std::vector<std::string> websites;
    std::vector<EntityMergeEvent> merge_history;
};

struct ScanSession {
    int id = 0;
    std::string timestamp;
    std::string target;
    TargetKind kind = TargetKind::Auto;
    long long duration_ms = 0;

    bool has_phone = false;
    PhoneIntel phone;

    std::vector<UsernameHit> username_hits;
    bool username_exposure_checked = false;
    int username_leakcheck_count = 0;
    std::vector<std::string> username_exposed_fields;
    std::vector<EmailBreachRecord> username_breaches;
    bool username_stealer_found = false;
    std::string username_stealer_summary;
    std::vector<EmailStealerEntry> username_stealer_entries;

    bool has_email = false;
    EmailIntel email;

    bool has_network = false;
    NetworkIntel network;

    bool has_image = false;
    ImageIntel image;
    std::vector<ImageIntel> extra_images;

    bool has_telegram = false;
    TelegramIntel telegram;

    bool has_geoint = false;
    GeoIntIntel geoint;

    std::vector<GeoLocationClue> geo_clues;
    std::vector<NameCandidate> candidate_names;
    bool has_fullname = false;
    FullNameIntel fullname;
    bool has_city_social = false;
    CitySocialResult city_social;
    std::vector<CustomGraphNode> custom_nodes;

    std::vector<GraphPivotLink> pivot_links;
    std::vector<DatasetRecord> dataset_hits;
    std::vector<std::string> extracted_orgs;
    std::vector<DataSourceTelemetry> source_telemetry;
    std::vector<TimelineEvent> timeline;
    std::vector<SourceContradiction> contradictions;
    std::vector<std::pair<std::string, std::string>> entity_notes;
    ResolvedEntity resolved_entity;
    std::vector<std::string> unmerged_keys;
};

struct AppSettings {
    SearchCountry country = SearchCountry::Auto;
    int threads = 12;
    int timeout_ms = 6500;
    bool enable_matrix_bg = false;
    bool enable_scanlines = false;
    bool enable_online_geo = true;
    bool enable_whois = true;
    bool enable_crt_sh = true;
    bool enable_auto_chain = true;
    bool show_only_hits = false;
    bool enable_query_cache = true;
    bool enable_local_datasets = true;
    int geointel_mode = 4;
    std::string geointel_api_key;
    std::string geointel_model = "gemini-3-flash-preview";
    std::string geointel_endpoint = "https://generativelanguage.googleapis.com/v1beta/models";
    std::string geointel_web_url = "http://127.0.0.1:5000";
    std::string geointel_cli_path = "geointel";
    int geointel_timeout_sec = 90;
    std::string user_agent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
};

}
