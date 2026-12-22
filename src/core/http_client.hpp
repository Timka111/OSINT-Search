#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace osint {

struct HttpResponse {
    bool ok = false;
    int status_code = 0;
    long long latency_ms = 0;
    std::string final_url;
    std::string body;
    std::map<std::string, std::string> headers;
    std::string error_message;
};

struct HttpRequestOptions {
    int timeout_ms = 6500;
    bool follow_redirects = true;
    size_t max_body_bytes = 512 * 1024;
    std::string user_agent;
    std::string accept = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8";
    const std::atomic<bool>* cancel_flag = nullptr;
};

HttpResponse HttpGet(
    std::string_view url,
    const HttpRequestOptions& opts = {},
    const std::vector<std::pair<std::string, std::string>>& extra_headers = {});

HttpResponse HttpRequest(
    std::string_view method,
    std::string_view url,
    std::string_view body = "",
    const std::vector<std::pair<std::string, std::string>>& extra_headers = {},
    const HttpRequestOptions& opts = {});

HttpResponse HttpPostJson(
    std::string_view url,
    std::string_view json_body,
    const std::vector<std::pair<std::string, std::string>>& extra_headers = {},
    const HttpRequestOptions& opts = {});

HttpResponse HttpPostMultipart(
    std::string_view url,
    const std::vector<std::pair<std::string, std::string>>& text_fields,
    std::string_view file_field_name,
    std::string_view file_name,
    std::string_view content_type,
    const std::vector<uint8_t>& file_bytes,
    const HttpRequestOptions& opts = {});

}
