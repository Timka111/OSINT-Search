#pragma once

#include <atomic>
#include <map>
#include <string>
#include <string_view>

namespace osint {

struct HttpResponse {
    bool ok = false;
    int status_code = 0;
    long long latency_ms = 0;
    std::string final_url;
    std::string body;
    std::map<std::string, std::string> headers; // lowercase header keys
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

HttpResponse HttpGet(std::string_view url, const HttpRequestOptions& opts = {});

} // namespace osint
