#include "core/http_client.hpp"
#include "core/crypto_utils.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <chrono>
#include <sstream>
#include <vector>

namespace osint {

namespace {

std::string WinHttpErrorString(DWORD err) {
    LPWSTR buf = nullptr;
    DWORD len = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
        GetModuleHandleW(L"winhttp.dll"),
        err,
        MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US),
        reinterpret_cast<LPWSTR>(&buf),
        0,
        nullptr);
    std::string msg;
    if (len > 0 && buf) {
        msg = utils::SanitizeSingleLine(utils::WideToUtf8(std::wstring_view(buf, len)), 120);
        LocalFree(buf);
    } else {
        msg = "WinHTTP error " + std::to_string(err);
    }
    return msg;
}

void ParseRawHeaders(std::wstring_view raw_headers, std::map<std::string, std::string>& out) {
    std::string utf8 = utils::WideToUtf8(raw_headers);
    std::istringstream iss(utf8);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t colon = line.find(':');
        if (colon != std::string::npos && colon > 0) {
            std::string key = utils::ToLowerAscii(utils::Trim(line.substr(0, colon)));
            std::string val = utils::Trim(line.substr(colon + 1));
            if (!key.empty()) {
                out[key] = val;
            }
        }
    }
}

HttpResponse ExecuteWinHttp(
    std::string_view url,
    const wchar_t* verb,
    const std::wstring& extra_headers,
    const void* post_data,
    DWORD post_size,
    const HttpRequestOptions& opts) {
    HttpResponse res;
    const auto t0 = std::chrono::steady_clock::now();
    res.final_url = std::string(url);

    if (opts.cancel_flag && opts.cancel_flag->load()) {
        res.error_message = "Cancelled";
        return res;
    }

    const std::wstring wurl = utils::Utf8ToWide(url);
    if (wurl.empty()) {
        res.error_message = "Empty or invalid URL";
        return res;
    }

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t scheme[32]{};
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszScheme = scheme;
    uc.dwSchemeLength = sizeof(scheme) / sizeof(wchar_t);
    uc.lpszHostName = host;
    uc.dwHostNameLength = sizeof(host) / sizeof(wchar_t);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = sizeof(path) / sizeof(wchar_t);

    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        res.error_message = "Invalid URL format";
        return res;
    }

    const std::wstring wua = utils::Utf8ToWide(
        opts.user_agent.empty() ? "OSINT-Search/2.0" : opts.user_agent);

    auto run_attempt = [&](DWORD access_type) -> HttpResponse {
        HttpResponse attempt;
        attempt.final_url = std::string(url);

        HINTERNET hSession = WinHttpOpen(
            wua.c_str(),
            access_type,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0);
        if (!hSession) {
            attempt.error_message = WinHttpErrorString(GetLastError());
            const auto t1 = std::chrono::steady_clock::now();
            attempt.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            return attempt;
        }

        HINTERNET hConnect = nullptr;
        HINTERNET hRequest = nullptr;
        auto cleanup = [&]() {
            if (hRequest) WinHttpCloseHandle(hRequest);
            if (hConnect) WinHttpCloseHandle(hConnect);
            if (hSession) WinHttpCloseHandle(hSession);
        };

        const int timeout = opts.timeout_ms > 500 ? opts.timeout_ms : 6000;
        const int resolve_timeout = std::clamp(timeout, 4000, 8000);
        const int connect_timeout = std::clamp(timeout, 4500, 9000);
        WinHttpSetTimeouts(hSession, resolve_timeout, connect_timeout, timeout, timeout);

        hConnect = WinHttpConnect(hSession, uc.lpszHostName, uc.nPort, 0);
        if (!hConnect) {
            attempt.error_message = WinHttpErrorString(GetLastError());
            const auto t1 = std::chrono::steady_clock::now();
            attempt.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            cleanup();
            return attempt;
        }

        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        const wchar_t* req_path = (uc.lpszUrlPath && uc.lpszUrlPath[0] != L'\0') ? uc.lpszUrlPath : L"/";
        hRequest = WinHttpOpenRequest(
            hConnect,
            verb,
            req_path,
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            flags);
        if (!hRequest) {
            attempt.error_message = WinHttpErrorString(GetLastError());
            const auto t1 = std::chrono::steady_clock::now();
            attempt.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            cleanup();
            return attempt;
        }

        DWORD redirect_policy = opts.follow_redirects
            ? WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS
            : WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

#ifdef WINHTTP_OPTION_DECOMPRESSION
        DWORD decomp = WINHTTP_DECOMPRESSION_FLAG_ALL;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_DECOMPRESSION, &decomp, sizeof(decomp));
#endif

        if (!WinHttpSendRequest(
                hRequest,
                extra_headers.c_str(),
                static_cast<DWORD>(extra_headers.size()),
                const_cast<void*>(post_data),
                post_size,
                post_size,
                0)) {
            attempt.error_message = WinHttpErrorString(GetLastError());
            const auto t1 = std::chrono::steady_clock::now();
            attempt.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            cleanup();
            return attempt;
        }

        if (!WinHttpReceiveResponse(hRequest, nullptr)) {
            attempt.error_message = WinHttpErrorString(GetLastError());
            const auto t1 = std::chrono::steady_clock::now();
            attempt.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            cleanup();
            return attempt;
        }

        DWORD status_code = 0;
        DWORD status_size = sizeof(status_code);
        if (WinHttpQueryHeaders(
                hRequest,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &status_code,
                &status_size,
                WINHTTP_NO_HEADER_INDEX)) {
            attempt.status_code = static_cast<int>(status_code);
        }

        DWORD final_url_bytes = 0;
        WinHttpQueryOption(hRequest, WINHTTP_OPTION_URL, nullptr, &final_url_bytes);
        if (final_url_bytes > 0) {
            std::wstring final_w(final_url_bytes / sizeof(wchar_t), L'\0');
            if (WinHttpQueryOption(hRequest, WINHTTP_OPTION_URL, final_w.data(), &final_url_bytes)) {
                while (!final_w.empty() && final_w.back() == L'\0') final_w.pop_back();
                attempt.final_url = utils::WideToUtf8(final_w);
            }
        }

        DWORD raw_hdr_bytes = 0;
        WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            WINHTTP_HEADER_NAME_BY_INDEX,
            nullptr,
            &raw_hdr_bytes,
            WINHTTP_NO_HEADER_INDEX);
        if (raw_hdr_bytes > 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            std::wstring raw_hdr(raw_hdr_bytes / sizeof(wchar_t), L'\0');
            if (WinHttpQueryHeaders(
                    hRequest,
                    WINHTTP_QUERY_RAW_HEADERS_CRLF,
                    WINHTTP_HEADER_NAME_BY_INDEX,
                    raw_hdr.data(),
                    &raw_hdr_bytes,
                    WINHTTP_NO_HEADER_INDEX)) {
                ParseRawHeaders(raw_hdr, attempt.headers);
            }
        }

        std::string body;
        std::vector<char> chunk(16384);
        DWORD available = 0;
        while (WinHttpQueryDataAvailable(hRequest, &available) && available > 0) {
            if (opts.cancel_flag && opts.cancel_flag->load()) {
                attempt.error_message = "Cancelled";
                const auto t1 = std::chrono::steady_clock::now();
                attempt.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
                cleanup();
                return attempt;
            }
            DWORD to_read = available > chunk.size() ? static_cast<DWORD>(chunk.size()) : available;
            DWORD read_bytes = 0;
            if (!WinHttpReadData(hRequest, chunk.data(), to_read, &read_bytes) || read_bytes == 0) {
                break;
            }
            if (body.size() + read_bytes > opts.max_body_bytes) {
                size_t take = opts.max_body_bytes > body.size() ? opts.max_body_bytes - body.size() : 0;
                body.append(chunk.data(), take);
                break;
            }
            body.append(chunk.data(), read_bytes);
        }

        attempt.body = std::move(body);
        attempt.ok = true;
        const auto t1 = std::chrono::steady_clock::now();
        attempt.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        cleanup();
        return attempt;
    };

    res = run_attempt(WINHTTP_ACCESS_TYPE_DEFAULT_PROXY);
    if (!res.ok && res.status_code == 0 && !(opts.cancel_flag && opts.cancel_flag->load())) {
        res = run_attempt(WINHTTP_ACCESS_TYPE_NO_PROXY);
    }
    return res;
}

}

HttpResponse HttpGet(
    std::string_view url,
    const HttpRequestOptions& opts,
    const std::vector<std::pair<std::string, std::string>>& extra_headers) {
    std::wstring headers =
        L"Accept: " + utils::Utf8ToWide(opts.accept) + L"\r\n"
        L"Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7\r\n";
    for (const auto& [k, v] : extra_headers) {
        if (!k.empty()) {
            headers += utils::Utf8ToWide(k) + L": " + utils::Utf8ToWide(v) + L"\r\n";
        }
    }
    return ExecuteWinHttp(url, L"GET", headers, WINHTTP_NO_REQUEST_DATA, 0, opts);
}

HttpResponse HttpRequest(
    std::string_view method,
    std::string_view url,
    std::string_view body,
    const std::vector<std::pair<std::string, std::string>>& extra_headers,
    const HttpRequestOptions& opts) {
    std::string verb_str = utils::Trim(method);
    if (verb_str.empty()) verb_str = "GET";
    for (char& c : verb_str) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    const std::wstring wverb = utils::Utf8ToWide(verb_str);

    bool has_accept = false;
    std::wstring headers;
    for (const auto& [k, v] : extra_headers) {
        std::string kt = utils::Trim(k);
        if (kt.empty()) continue;
        if (utils::ToLowerAscii(kt) == "accept") has_accept = true;
        headers += utils::Utf8ToWide(kt) + L": " + utils::Utf8ToWide(utils::Trim(v)) + L"\r\n";
    }
    if (!has_accept && !opts.accept.empty()) {
        headers += L"Accept: " + utils::Utf8ToWide(opts.accept) + L"\r\n";
    }

    const void* data_ptr = body.empty() ? WINHTTP_NO_REQUEST_DATA : body.data();
    const DWORD data_sz = static_cast<DWORD>(body.size());
    return ExecuteWinHttp(url, wverb.c_str(), headers, data_ptr, data_sz, opts);
}

HttpResponse HttpPostJson(
    std::string_view url,
    std::string_view json_body,
    const std::vector<std::pair<std::string, std::string>>& extra_headers,
    const HttpRequestOptions& opts) {
    std::wstring headers =
        L"Content-Type: application/json; charset=utf-8\r\n"
        L"Accept: application/json, text/plain, */*\r\n";
    for (const auto& [k, v] : extra_headers) {
        if (!k.empty()) {
            headers += utils::Utf8ToWide(k) + L": " + utils::Utf8ToWide(v) + L"\r\n";
        }
    }
    return ExecuteWinHttp(
        url,
        L"POST",
        headers,
        json_body.data(),
        static_cast<DWORD>(json_body.size()),
        opts);
}

HttpResponse HttpPostMultipart(
    std::string_view url,
    const std::vector<std::pair<std::string, std::string>>& text_fields,
    std::string_view file_field_name,
    std::string_view file_name,
    std::string_view content_type,
    const std::vector<uint8_t>& file_bytes,
    const HttpRequestOptions& opts) {
    const std::string boundary = "----OSINTSearchBoundary9F4C2A18";
    std::string payload;
    payload.reserve(file_bytes.size() + 1024);

    for (const auto& [k, v] : text_fields) {
        payload += "--" + boundary + "\r\n";
        payload += "Content-Disposition: form-data; name=\"" + k + "\"\r\n\r\n";
        payload += v + "\r\n";
    }

    payload += "--" + boundary + "\r\n";
    payload += "Content-Disposition: form-data; name=\"" + std::string(file_field_name) +
               "\"; filename=\"" + std::string(file_name) + "\"\r\n";
    payload += "Content-Type: " + std::string(content_type) + "\r\n\r\n";
    payload.append(reinterpret_cast<const char*>(file_bytes.data()), file_bytes.size());
    payload += "\r\n--" + boundary + "--\r\n";

    std::wstring headers =
        L"Content-Type: multipart/form-data; boundary=" + utils::Utf8ToWide(boundary) + L"\r\n"
        L"Accept: application/json, text/plain, */*\r\n";

    return ExecuteWinHttp(
        url,
        L"POST",
        headers,
        payload.data(),
        static_cast<DWORD>(payload.size()),
        opts);
}

}
