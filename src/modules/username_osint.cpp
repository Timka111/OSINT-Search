#include "modules/username_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"

#include <nlohmann/json.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <thread>

namespace osint::username {

namespace {

std::vector<PlatformSpec> BuiltinPlatforms() {
    return {
        // --- Dev & Security (JSON APIs + HTML) ---
        {"GitHub", "Dev", "https://github.com/{u}", "https://api.github.com/users/{u}", "github",
         {"Not Found", "\"status\": \"404\""}, {}, true},
        {"GitLab", "Dev", "https://gitlab.com/{u}", "https://gitlab.com/api/v4/users?username={u}", "gitlab",
         {}, {}, true},
        {"Codeberg", "Dev", "https://codeberg.org/{u}", "https://codeberg.org/api/v1/users/{u}", "codeberg",
         {"user does not exist"}, {}, true},
        {"Dev.to", "Dev", "https://dev.to/{u}", "https://dev.to/api/users/by_username?url={u}", "devto",
         {"Not Found"}, {}, true},
        {"HackerNews", "Dev", "https://news.ycombinator.com/user?id={u}", "https://hacker-news.firebaseio.com/v0/user/{u}.json", "hackernews",
         {}, {}, true},
        {"HuggingFace", "Dev", "https://huggingface.co/{u}", "https://huggingface.co/api/users/{u}/overview", "huggingface",
         {}, {}, true},
        {"DockerHub", "Dev", "https://hub.docker.com/u/{u}", "https://hub.docker.com/v2/users/{u}/", "dockerhub",
         {"not found"}, {}, true},
        {"Habr", "Dev", "https://habr.com/ru/users/{u}/", "", "",
         {"Страница не найдена", "Page not found", "404"}, {"tm-user-card"}, true},
        {"PyPI", "Dev", "https://pypi.org/user/{u}/", "", "",
         {"Page Not Found", "404"}, {"author-profile"}, true},
        {"Codeforces", "Dev", "https://codeforces.com/profile/{u}", "https://codeforces.com/api/user.info?handles={u}", "codeforces",
         {}, {}, true},
        {"LeetCode", "Dev", "https://leetcode.com/u/{u}/", "", "",
         {"Page Not Found", "404"}, {}, true},
        {"Kaggle", "Dev", "https://www.kaggle.com/{u}", "", "",
         {"We couldn't find that page"}, {}, true},
        {"SourceForge", "Dev", "https://sourceforge.net/u/{u}/profile/", "", "",
         {"Whoops, we can't find that page", "404"}, {}, true},
        {"Keybase", "Security", "https://keybase.io/{u}", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "keybase",
         {}, {}, true},

        // --- Social & Media ---
        {"Telegram", "Social", "https://t.me/{u}", "", "",
         {}, {"tgme_page_title"}, true},
        {"VK", "Social", "https://vk.com/{u}", "", "",
         {"404 Not Found", "Страница удалена", "не существует"}, {}, true},
        {"Bluesky", "Social", "https://bsky.app/profile/{u}.bsky.social",
         "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social", "bluesky",
         {"Profile not found"}, {}, true},
        {"Mastodon", "Social", "https://mastodon.social/@{u}",
         "https://mastodon.social/api/v1/accounts/lookup?acct={u}", "mastodon",
         {"Record not found"}, {}, true},
        {"Reddit", "Social", "https://www.reddit.com/user/{u}/",
         "https://www.reddit.com/user/{u}/about.json", "reddit",
         {"not found"}, {}, true},
        {"YouTube", "Media", "https://www.youtube.com/@{u}", "", "",
         {"This page isn't available", "404 Not Found"}, {}, true},
        {"Twitch", "Media", "https://m.twitch.tv/{u}", "", "",
         {"Sorry. Unless you've got a time machine"}, {}, true},
        {"Pikabu", "Social", "https://pikabu.ru/@{u}", "", "",
         {"Пользователь не найден", "Страница не найдена"}, {}, true},
        {"SoundCloud", "Media", "https://soundcloud.com/{u}", "", "",
         {"We can't find that user", "404"}, {}, true},
        {"Pinterest", "Media", "https://www.pinterest.com/{u}/", "", "",
         {"User not found", "Page not found"}, {}, true},
        {"Medium", "Media", "https://medium.com/@{u}", "", "",
         {"PAGE NOT FOUND", "404"}, {}, true},
        {"Linktree", "Social", "https://linktr.ee/{u}", "", "",
         {"The page you're looking for doesn't exist"}, {}, true},
        {"Gravatar", "Social", "https://en.gravatar.com/{u}", "https://en.gravatar.com/{u}.json", "gravatar",
         {"User not found"}, {}, true},
        {"Pastebin", "Dev", "https://pastebin.com/u/{u}", "", "",
         {"Not Found (#404)", "Unknown User"}, {}, true},
        {"Archive.org", "Media", "https://archive.org/details/@{u}", "", "",
         {"Item cannot be found", "404"}, {}, true},
        {"WordPress", "Media", "https://{u}.wordpress.com", "", "",
         {"doesn't exist", "Do you want to register"}, {}, true},

        // --- Gaming ---
        {"Steam", "Gaming", "https://steamcommunity.com/id/{u}", "", "",
         {"The specified profile could not be found", "Указанный профиль не может быть найден"}, {"actual_persona_name"}, true},
        {"Chess.com", "Gaming", "https://www.chess.com/member/{u}", "https://api.chess.com/pub/player/{u}", "chess",
         {"User not found"}, {}, true},
        {"Lichess", "Gaming", "https://lichess.org/@/{u}", "https://lichess.org/api/user/{u}", "lichess",
         {"No such user"}, {}, true},
        {"Speedrun.com", "Gaming", "https://www.speedrun.com/users/{u}", "https://www.speedrun.com/api/v1/users/{u}", "speedrun",
         {}, {}, true},
        {"Scratch", "Gaming", "https://scratch.mit.edu/users/{u}/", "https://api.scratch.mit.edu/users/{u}", "scratch",
         {}, {}, true},
    };
}

std::string SafeJsonStr(const nlohmann::json& j, const char* key) {
    if (!j.is_object() || !j.contains(key)) return {};
    const auto& v = j[key];
    if (v.is_string()) return utils::SanitizeSingleLine(v.get<std::string>(), 180);
    if (v.is_number_integer()) return std::to_string(v.get<long long>());
    if (v.is_number_float()) return std::to_string(v.get<double>());
    return {};
}

std::string FormatUnixTime(long long epoch) {
    if (epoch <= 0) return {};
    std::time_t tt = static_cast<std::time_t>(epoch);
    std::tm tm_utc{};
    gmtime_s(&tm_utc, &tt);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d", tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday);
    return std::string(buf);
}

void ParseJsonProfile(const PlatformSpec& spec, std::string_view body, UsernameHit& hit) {
    auto trimmed = utils::Trim(body);
    if (trimmed.empty() || trimmed == "null") {
        hit.status = MatchStatus::NotFound;
        return;
    }

    auto j = nlohmann::json::parse(trimmed, nullptr, false);
    if (j.is_discarded()) {
        hit.status = MatchStatus::Error;
        hit.error_detail = "Invalid JSON response";
        return;
    }

    const std::string& kind = spec.json_kind;
    if (kind == "github") {
        if (!j.contains("login")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "name");
        if (hit.display_name.empty()) hit.display_name = SafeJsonStr(j, "login");
        hit.bio = SafeJsonStr(j, "bio");
        hit.location = SafeJsonStr(j, "location");
        hit.avatar_url = SafeJsonStr(j, "avatar_url");
        hit.extra_info = "Repos: " + SafeJsonStr(j, "public_repos") +
                         " | Followers: " + SafeJsonStr(j, "followers") +
                         " | Created: " + SafeJsonStr(j, "created_at").substr(0, 10);
    } else if (kind == "gitlab") {
        if (!j.is_array() || j.empty()) { hit.status = MatchStatus::NotFound; return; }
        const auto& u = j[0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(u, "name");
        hit.avatar_url = SafeJsonStr(u, "avatar_url");
        hit.extra_info = "State: " + SafeJsonStr(u, "state") + " | ID: " + SafeJsonStr(u, "id");
    } else if (kind == "codeberg") {
        if (!j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "full_name");
        if (hit.display_name.empty()) hit.display_name = SafeJsonStr(j, "username");
        hit.bio = SafeJsonStr(j, "description");
        hit.location = SafeJsonStr(j, "location");
        hit.avatar_url = SafeJsonStr(j, "avatar_url");
        hit.extra_info = "Followers: " + SafeJsonStr(j, "followers_count");
    } else if (kind == "devto") {
        if (!j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "name");
        hit.bio = SafeJsonStr(j, "summary");
        hit.location = SafeJsonStr(j, "location");
        hit.avatar_url = SafeJsonStr(j, "profile_image");
        hit.extra_info = "Joined: " + SafeJsonStr(j, "joined_at");
    } else if (kind == "hackernews") {
        if (!j.is_object() || !j.contains("id")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "id");
        hit.bio = SafeJsonStr(j, "about");
        long long created = j.value("created", 0LL);
        hit.extra_info = "Karma: " + SafeJsonStr(j, "karma") + " | Created: " + FormatUnixTime(created);
    } else if (kind == "huggingface") {
        if (!j.is_object() || (!j.contains("user") && !j.contains("fullname") && !j.contains("numModels"))) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "fullname");
        if (hit.display_name.empty()) hit.display_name = SafeJsonStr(j, "user");
        hit.avatar_url = SafeJsonStr(j, "avatarUrl");
        hit.extra_info = "Models: " + SafeJsonStr(j, "numModels") +
                         " | Datasets: " + SafeJsonStr(j, "numDatasets") +
                         " | Followers: " + SafeJsonStr(j, "numFollowers");
    } else if (kind == "dockerhub") {
        if (!j.contains("username") && !j.contains("id")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "full_name");
        if (hit.display_name.empty()) hit.display_name = SafeJsonStr(j, "username");
        hit.location = SafeJsonStr(j, "location");
        hit.extra_info = "Joined: " + SafeJsonStr(j, "date_joined").substr(0, 10);
    } else if (kind == "codeforces") {
        if (SafeJsonStr(j, "status") != "OK" || !j.contains("result") || !j["result"].is_array() || j["result"].empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& u = j["result"][0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(u, "firstName") + " " + SafeJsonStr(u, "lastName");
        hit.display_name = utils::Trim(hit.display_name);
        if (hit.display_name.empty()) hit.display_name = SafeJsonStr(u, "handle");
        hit.location = SafeJsonStr(u, "city") + (j["result"][0].contains("country") ? (", " + SafeJsonStr(u, "country")) : "");
        hit.avatar_url = SafeJsonStr(u, "avatar");
        hit.extra_info = "Rating: " + SafeJsonStr(u, "rating") + " (" + SafeJsonStr(u, "rank") + ")";
    } else if (kind == "keybase") {
        if (!j.contains("them") || !j["them"].is_array() || j["them"].empty() || j["them"][0].is_null()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& t = j["them"][0];
        hit.status = MatchStatus::Confirmed;
        if (t.contains("profile") && t["profile"].is_object()) {
            hit.display_name = SafeJsonStr(t["profile"], "full_name");
            hit.bio = SafeJsonStr(t["profile"], "bio");
            hit.location = SafeJsonStr(t["profile"], "location");
        }
        hit.extra_info = "Keybase verified identity";
    } else if (kind == "bluesky") {
        if (!j.contains("handle")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "displayName");
        if (hit.display_name.empty()) hit.display_name = SafeJsonStr(j, "handle");
        hit.bio = SafeJsonStr(j, "description");
        hit.avatar_url = SafeJsonStr(j, "avatar");
        hit.extra_info = "Followers: " + SafeJsonStr(j, "followersCount") + " | Posts: " + SafeJsonStr(j, "postsCount");
    } else if (kind == "mastodon") {
        if (!j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "display_name");
        hit.avatar_url = SafeJsonStr(j, "avatar");
        hit.extra_info = "Followers: " + SafeJsonStr(j, "followers_count") + " | Statuses: " + SafeJsonStr(j, "statuses_count");
    } else if (kind == "reddit") {
        if (!j.contains("data") || !j["data"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& d = j["data"];
        if (d.value("is_suspended", false)) {
            hit.status = MatchStatus::Confirmed;
            hit.display_name = SafeJsonStr(d, "name");
            hit.extra_info = "Account suspended";
            return;
        }
        if (!d.contains("name")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(d, "name");
        if (d.contains("subreddit") && d["subreddit"].is_object()) {
            hit.bio = SafeJsonStr(d["subreddit"], "public_description");
        }
        hit.extra_info = "Karma: " + SafeJsonStr(d, "total_karma");
    } else if (kind == "gravatar") {
        if (!j.contains("entry") || !j["entry"].is_array() || j["entry"].empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& e = j["entry"][0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(e, "displayName");
        hit.bio = SafeJsonStr(e, "aboutMe");
        hit.location = SafeJsonStr(e, "currentLocation");
        hit.avatar_url = SafeJsonStr(e, "thumbnailUrl");
        hit.extra_info = "Gravatar profile found";
    } else if (kind == "chess") {
        if (!j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "name");
        if (hit.display_name.empty()) hit.display_name = SafeJsonStr(j, "username");
        hit.avatar_url = SafeJsonStr(j, "avatar");
        hit.extra_info = "Status: " + SafeJsonStr(j, "status") + " | Followers: " + SafeJsonStr(j, "followers");
    } else if (kind == "lichess") {
        if (!j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "username");
        if (j.contains("profile") && j["profile"].is_object()) {
            hit.bio = SafeJsonStr(j["profile"], "bio");
            hit.location = SafeJsonStr(j["profile"], "location");
        }
        hit.extra_info = "Lichess profile active";
    } else if (kind == "speedrun") {
        if (!j.contains("data") || !j["data"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& d = j["data"];
        hit.status = MatchStatus::Confirmed;
        if (d.contains("names") && d["names"].is_object()) {
            hit.display_name = SafeJsonStr(d["names"], "international");
        }
        hit.extra_info = "Role: " + SafeJsonStr(d, "role") + " | Signed up: " + SafeJsonStr(d, "signup").substr(0, 10);
    } else if (kind == "scratch") {
        if (!j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = SafeJsonStr(j, "username");
        if (j.contains("profile") && j["profile"].is_object()) {
            hit.bio = SafeJsonStr(j["profile"], "bio");
            hit.location = SafeJsonStr(j["profile"], "country");
        }
        hit.extra_info = "Joined: " + SafeJsonStr(j["history"], "joined").substr(0, 10);
    }
}

std::filesystem::path GetExeDirectory() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0) return std::filesystem::current_path();
    return std::filesystem::path(std::wstring(buf, n)).parent_path();
}

} // namespace

std::vector<PlatformSpec> LoadPlatforms() {
    std::vector<PlatformSpec> list = BuiltinPlatforms();

    // Optional override/extensions from config/platforms.json next to executable or cwd
    std::vector<std::filesystem::path> candidates = {
        GetExeDirectory() / L"config" / L"platforms.json",
        std::filesystem::current_path() / L"config" / L"platforms.json"
    };

    for (const auto& p : candidates) {
        std::error_code ec;
        if (!std::filesystem::exists(p, ec)) continue;
        std::ifstream ifs(p, std::ios::binary);
        if (!ifs) continue;
        auto j = nlohmann::json::parse(ifs, nullptr, false);
        if (!j.is_array()) continue;

        for (const auto& item : j) {
            if (!item.is_object() || !item.contains("name") || !item.contains("profile_url_template")) continue;
            PlatformSpec spec;
            spec.name = item.value("name", "");
            spec.category = item.value("category", "Custom");
            spec.profile_url_template = item.value("profile_url_template", "");
            spec.api_url_template = item.value("api_url_template", "");
            spec.json_kind = item.value("json_kind", "");
            spec.enabled = item.value("enabled", true);
            if (item.contains("not_found_markers") && item["not_found_markers"].is_array()) {
                for (const auto& m : item["not_found_markers"]) {
                    if (m.is_string()) spec.not_found_markers.push_back(m.get<std::string>());
                }
            }
            if (item.contains("found_markers") && item["found_markers"].is_array()) {
                for (const auto& m : item["found_markers"]) {
                    if (m.is_string()) spec.found_markers.push_back(m.get<std::string>());
                }
            }

            auto it = std::find_if(list.begin(), list.end(), [&](const PlatformSpec& x) {
                return utils::ToLowerAscii(x.name) == utils::ToLowerAscii(spec.name);
            });
            if (it != list.end()) {
                *it = std::move(spec);
            } else {
                list.push_back(std::move(spec));
            }
        }
        break;
    }

    return list;
}

UsernameHit EvaluatePlatformResponse(
    const PlatformSpec& spec,
    std::string_view username,
    int http_code,
    long long latency_ms,
    std::string_view final_url,
    std::string_view body,
    std::string_view error_msg) {
    UsernameHit hit;
    hit.platform = spec.name;
    hit.category = spec.category;
    hit.profile_url = utils::ReplaceAll(spec.profile_url_template, "{u}", username);
    hit.http_code = http_code;
    hit.latency_ms = latency_ms;
    hit.error_detail = std::string(error_msg);

    if (!error_msg.empty() && http_code == 0) {
        hit.status = MatchStatus::Error;
        return hit;
    }

    if (http_code == 404 || http_code == 410) {
        hit.status = MatchStatus::NotFound;
        return hit;
    }

    if (http_code == 403 || http_code == 429 || http_code == 503) {
        if (utils::ContainsInsensitive(body, "cf-browser-verification") ||
            utils::ContainsInsensitive(body, "Just a moment") ||
            utils::ContainsInsensitive(body, "rate limit") ||
            http_code == 429 || http_code == 403) {
            hit.status = MatchStatus::BlockedOrWaf;
            return hit;
        }
    }

    // JSON API path gives deterministic confirmation
    if (!spec.json_kind.empty() && http_code >= 200 && http_code < 300) {
        ParseJsonProfile(spec, body, hit);
        return hit;
    }

    if (http_code >= 400) {
        hit.status = MatchStatus::NotFound;
        return hit;
    }

    // Redirected to login or error page?
    if (utils::ContainsInsensitive(final_url, "/login") ||
        utils::ContainsInsensitive(final_url, "/signin") ||
        utils::ContainsInsensitive(final_url, "/404")) {
        hit.status = MatchStatus::NotFound;
        return hit;
    }

    // Check explicit absence markers
    for (const auto& marker : spec.not_found_markers) {
        if (!marker.empty() && utils::ContainsInsensitive(body, marker)) {
            hit.status = MatchStatus::NotFound;
            return hit;
        }
    }

    // Check explicit required presence markers (essential for sites like t.me that return 200 on missing handles)
    if (!spec.found_markers.empty()) {
        bool any_found = false;
        for (const auto& marker : spec.found_markers) {
            if (!marker.empty() && utils::ContainsInsensitive(body, marker)) {
                any_found = true;
                break;
            }
        }
        if (!any_found) {
            hit.status = MatchStatus::NotFound;
            return hit;
        }
    }

    // Extract OpenGraph / Title metadata
    std::string og_title = utils::ExtractMetaContent(body, "og:title");
    std::string og_desc = utils::ExtractMetaContent(body, "og:description");
    if (og_desc.empty()) og_desc = utils::ExtractMetaContent(body, "description");
    std::string title = utils::ExtractHtmlTitle(body);

    hit.display_name = !og_title.empty() ? og_title : title;
    hit.bio = og_desc;
    hit.avatar_url = utils::ExtractMetaContent(body, "og:image");

    // Heuristic guard against soft-404 pages
    if (utils::ContainsInsensitive(hit.display_name, "404") ||
        utils::ContainsInsensitive(hit.display_name, "Page Not Found") ||
        utils::ContainsInsensitive(hit.display_name, "Not Found")) {
        hit.status = MatchStatus::NotFound;
        return hit;
    }

    hit.status = (!spec.found_markers.empty() || utils::ContainsInsensitive(hit.display_name, username) || !og_title.empty())
        ? MatchStatus::Confirmed
        : MatchStatus::Probable;
    return hit;
}

std::vector<UsernameHit> HuntUsername(
    std::string_view raw_username,
    const std::vector<PlatformSpec>& platforms,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    HitCallback on_hit) {
    std::string clean = utils::Trim(raw_username);
    if (!clean.empty() && clean.front() == '@') {
        clean.erase(clean.begin());
    }

    std::vector<PlatformSpec> active;
    active.reserve(platforms.size());
    for (const auto& p : platforms) {
        if (p.enabled) active.push_back(p);
    }

    std::vector<UsernameHit> results(active.size());
    if (active.empty() || clean.empty()) return {};

    const std::string encoded_u = utils::UrlEncode(clean);
    const size_t total = active.size();
    const int worker_count = std::clamp(settings.threads, 1, 24);
    std::atomic<size_t> next_idx{0};
    std::atomic<size_t> completed{0};
    std::mutex cb_mutex;

    auto worker = [&]() {
        HttpRequestOptions req_opts;
        req_opts.timeout_ms = settings.timeout_ms;
        req_opts.user_agent = settings.user_agent;
        req_opts.cancel_flag = cancel_flag;

        while (true) {
            if (cancel_flag && cancel_flag->load()) break;
            const size_t idx = next_idx.fetch_add(1);
            if (idx >= total) break;

            const PlatformSpec& spec = active[idx];
            const std::string target_url = !spec.api_url_template.empty()
                ? utils::ReplaceAll(spec.api_url_template, "{u}", encoded_u)
                : utils::ReplaceAll(spec.profile_url_template, "{u}", encoded_u);

            HttpResponse resp = HttpGet(target_url, req_opts);
            if (!resp.ok && !(cancel_flag && cancel_flag->load())) {
                resp = HttpGet(target_url, req_opts);
            }
            UsernameHit hit = EvaluatePlatformResponse(
                spec,
                clean,
                resp.status_code,
                resp.latency_ms,
                resp.final_url,
                resp.body,
                resp.error_message);

            // If JSON API hit WAF/rate limit (403/429), optionally try fallback HTML profile page once
            if (hit.status == MatchStatus::BlockedOrWaf && !spec.api_url_template.empty() &&
                !(cancel_flag && cancel_flag->load())) {
                PlatformSpec html_fallback = spec;
                html_fallback.json_kind.clear();
                const std::string html_url = utils::ReplaceAll(spec.profile_url_template, "{u}", encoded_u);
                HttpResponse resp2 = HttpGet(html_url, req_opts);
                hit = EvaluatePlatformResponse(
                    html_fallback,
                    clean,
                    resp2.status_code,
                    resp.latency_ms + resp2.latency_ms,
                    resp2.final_url,
                    resp2.body,
                    resp2.error_message);
            }

            results[idx] = hit;
            const size_t done = completed.fetch_add(1) + 1;
            if (on_hit) {
                std::lock_guard<std::mutex> lock(cb_mutex);
                on_hit(hit, done, total);
            }
        }
    };

    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(worker_count));
    for (int i = 0; i < worker_count; ++i) {
        threads.emplace_back(worker);
    }
    for (auto& t : threads) {
        t.join();
    }

    results.erase(
        std::remove_if(results.begin(), results.end(), [](const UsernameHit& h) {
            return h.platform.empty();
        }),
        results.end());

    return results;
}

} // namespace osint::username
