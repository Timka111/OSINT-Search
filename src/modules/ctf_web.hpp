#pragma once

#include "core/types.hpp"

#include <atomic>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace osint::ctf_web {

struct WebRequestSpec {
    std::string method = "GET";
    std::string url;
    std::string raw_headers;
    std::string body;
    bool follow_redirects = true;
    int timeout_ms = 8000;
};

struct HeaderAuditItem {
    std::string header_name;
    std::string status;
    std::string value;
    std::string note;
    bool ok = false;
};

struct WebInspectorResult {
    bool ok = false;
    int status_code = 0;
    long long latency_ms = 0;
    std::string final_url;
    std::string error_message;
    std::map<std::string, std::string> response_headers;
    std::string response_body;

    std::string page_title;
    std::string server_banner;
    std::vector<std::string> technologies;
    std::vector<HeaderAuditItem> security_audit;
    std::vector<std::string> html_comments;
    std::vector<std::string> extracted_links;
    std::vector<std::string> extracted_forms;
    std::vector<std::string> extracted_scripts;
    std::vector<std::string> pattern_hits;
    std::string curl_command;
};

struct PublicMetaResult {
    bool ok = false;
    std::string base_url;
    int robots_status = 0;
    std::string robots_body;
    int sitemap_status = 0;
    std::string sitemap_body;
    int security_txt_status = 0;
    std::string security_txt_body;
    std::vector<std::string> disallowed_paths;
    std::vector<std::string> sitemap_urls;
};

struct JwtInspectResult {
    bool valid_structure = false;
    std::string error;
    std::string raw_header_b64;
    std::string raw_payload_b64;
    std::string raw_sig_b64;
    std::string header_json;
    std::string payload_json;
    std::string algorithm;
    std::string token_type;
    std::vector<std::pair<std::string, std::string>> claims_summary;
    std::vector<std::string> audit_notes;
    bool signature_checked = false;
    bool signature_valid = false;
};

std::string Base64UrlDecode(std::string_view input);
std::string Base64UrlEncode(const uint8_t* data, size_t len);
std::string ComputeHmacSha256Raw(std::string_view key, std::string_view message);

std::vector<std::pair<std::string, std::string>> ParseRawHeadersText(std::string_view raw);
std::string BuildCurlCommand(const WebRequestSpec& req);

WebInspectorResult ExecuteWebInspect(
    const WebRequestSpec& spec,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

PublicMetaResult FetchPublicWebMetadata(
    std::string_view raw_url,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

JwtInspectResult InspectJwtToken(
    std::string_view token,
    std::string_view verify_hs256_secret = "");

std::vector<std::pair<std::string, std::string>> ParseUrlQueryParams(std::string_view url);

}
