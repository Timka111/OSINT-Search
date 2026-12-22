#include "modules/username_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"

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
        {"GitHub", "Dev", "https://github.com/{u}", "https://api.github.com/users/{u}", "github",
         {"Not Found", "\"status\": \"404\""}, {}, true},
        {"GitLab", "Dev", "https://gitlab.com/{u}", "https://gitlab.com/api/v4/users?username={u}", "gitlab",
         {}, {}, true},
        {"Codeberg", "Dev", "https://codeberg.org/{u}", "https://codeberg.org/api/v1/users/{u}", "codeberg",
         {"user does not exist"}, {}, true},
        {"Gitea.com", "Dev", "https://gitea.com/{u}", "https://gitea.com/api/v1/users/{u}", "codeberg",
         {}, {}, true},
        {"Dev.to", "Dev", "https://dev.to/{u}", "https://dev.to/api/users/by_username?url={u}", "devto",
         {"Not Found"}, {}, true},
        {"HackerNews", "Dev", "https://news.ycombinator.com/user?id={u}", "https://hacker-news.firebaseio.com/v0/user/{u}.json", "hackernews",
         {}, {}, true},
        {"HuggingFace", "Dev", "https://huggingface.co/{u}", "https://huggingface.co/api/users/{u}/overview", "huggingface",
         {}, {}, true},
        {"DockerHub", "Dev", "https://hub.docker.com/u/{u}", "https://hub.docker.com/v2/users/{u}/", "dockerhub",
         {"not found"}, {}, true},
        {"Crates.io", "Dev", "https://crates.io/users/{u}", "https://crates.io/api/v1/users/{u}", "crates",
         {}, {}, true},
        {"RubyGems", "Dev", "https://rubygems.org/profiles/{u}", "https://rubygems.org/api/v1/profiles/{u}.json", "rubygems",
         {}, {}, true},
        {"npm", "Dev", "https://www.npmjs.com/~{u}", "https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1", "npm",
         {}, {}, true},
        {"StackOverflow", "Dev", "https://stackoverflow.com/users?tab=users&search={u}", "https://api.stackexchange.com/2.3/users?inname={u}&site=stackoverflow", "stackexchange",
         {}, {}, true},
        {"Codeforces", "Dev", "https://codeforces.com/profile/{u}", "https://codeforces.com/api/user.info?handles={u}", "codeforces",
         {}, {}, true},
        {"Habr", "Dev", "https://habr.com/ru/users/{u}/", "", "",
         {"Страница не найдена", "Page not found", "404"}, {"tm-user-card"}, true},
        {"Habr Freelance", "Dev", "https://freelance.habr.com/freelancers/{u}", "", "",
         {"Страница не найдена", "404"}, {"user-data"}, true},
        {"PyPI", "Dev", "https://pypi.org/user/{u}/", "", "",
         {"Page Not Found", "404"}, {"author-profile"}, true},
        {"Bitbucket", "Dev", "https://bitbucket.org/{u}/", "", "",
         {"Repository not found", "Page not found", "404"}, {}, true},
        {"LeetCode", "Dev", "https://leetcode.com/u/{u}/", "", "",
         {"Page Not Found", "404"}, {}, true},
        {"Kaggle", "Dev", "https://www.kaggle.com/{u}", "", "",
         {"We couldn't find that page"}, {}, true},
        {"CodePen", "Dev", "https://codepen.io/{u}", "", "",
         {"404", "Page Not Found"}, {}, true},
        {"Replit", "Dev", "https://replit.com/@{u}", "", "",
         {"404", "Not Found"}, {}, true},
        {"SourceForge", "Dev", "https://sourceforge.net/u/{u}/profile/", "", "",
         {"Whoops, we can't find that page", "404"}, {}, true},
        {"Codewars", "Dev", "https://www.codewars.com/users/{u}", "https://www.codewars.com/api/v1/users/{u}", "codewars",
         {}, {}, true},
        {"Launchpad", "Dev", "https://launchpad.net/~{u}", "https://api.launchpad.net/1.0/~{u}", "launchpad",
         {}, {}, true},
        {"Trello", "Dev", "https://trello.com/u/{u}", "https://api.trello.com/1/members/{u}", "trello",
         {}, {}, true},
        {"Packagist", "Dev", "https://packagist.org/users/{u}/", "https://packagist.org/users/{u}/packages.json", "packagist",
         {}, {}, true},
        {"WordPress.org", "Dev", "https://profiles.wordpress.org/{u}/", "", "",
         {"That page cannot be found", "The page you were looking for could not be found", "404"}, {}, true},
        {"SourceHut", "Dev", "https://sr.ht/~{u}", "", "",
         {"404 Not Found", "not found"}, {}, true},
        {"NuGet", "Dev", "https://www.nuget.org/profiles/{u}", "", "",
         {"404", "Page Not Found", "User not found"}, {}, true},
        {"WakaTime", "Dev", "https://wakatime.com/@{u}", "", "",
         {"404", "Page Not Found", "User not found"}, {}, true},
        {"Wikipedia", "Dev", "https://en.wikipedia.org/wiki/User:{u}",
         "https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={u}&usprop=editcount|registration|groups&format=json", "wikipedia",
         {}, {}, true},
        {"Keybase", "Security", "https://keybase.io/{u}", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "keybase",
         {}, {}, true},
        {"Pastebin", "Security", "https://pastebin.com/u/{u}", "", "",
         {"Not Found (#404)", "Unknown User"}, {}, true},
        {"HackerOne", "Security", "https://hackerone.com/{u}", "", "",
         {"Page not found", "404"}, {}, true},
        {"Bugcrowd", "Security", "https://bugcrowd.com/{u}", "", "",
         {"404", "Not Found"}, {}, true},

        {"Telegram", "Social", "https://t.me/{u}", "", "",
         {}, {"tgme_page_title"}, true},
        {"VK", "Social", "https://vk.com/{u}", "", "",
         {"404 Not Found", "Страница удалена", "не существует"}, {}, true},
        {"OK.ru", "Social", "https://ok.ru/{u}", "", "",
         {"Страница не найдена", "404"}, {}, true},
        {"Bluesky", "Social", "https://bsky.app/profile/{u}.bsky.social",
         "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social", "bluesky",
         {"Profile not found"}, {}, true},
        {"Mastodon", "Social", "https://mastodon.social/@{u}",
         "https://mastodon.social/api/v1/accounts/lookup?acct={u}", "mastodon",
         {"Record not found"}, {}, true},
        {"Fosstodon", "Social", "https://fosstodon.org/@{u}",
         "https://fosstodon.org/api/v1/accounts/lookup?acct={u}", "mastodon",
         {"Record not found"}, {}, true},
        {"Reddit", "Social", "https://www.reddit.com/user/{u}/",
         "https://www.reddit.com/user/{u}/about.json", "reddit",
         {"not found"}, {}, true},
        {"Pikabu", "Social", "https://pikabu.ru/@{u}", "", "",
         {"Пользователь не найден", "Страница не найдена"}, {}, true},
        {"Linktree", "Social", "https://linktr.ee/{u}", "", "",
         {"The page you're looking for doesn't exist"}, {}, true},
        {"About.me", "Social", "https://about.me/{u}", "", "",
         {"404", "Page not found"}, {}, true},
        {"Gravatar", "Social", "https://en.gravatar.com/{u}", "https://en.gravatar.com/{u}.json", "gravatar",
         {"User not found"}, {}, true},
        {"Duolingo", "Social", "https://www.duolingo.com/profile/{u}",
         "https://www.duolingo.com/2017-06-30/users?username={u}", "duolingo",
         {}, {}, true},
        {"Lemmy.world", "Social", "https://lemmy.world/u/{u}",
         "https://lemmy.world/api/v3/user?username={u}", "lemmy",
         {}, {}, true},
        {"Drive2", "Social", "https://www.drive2.ru/users/{u}/", "", "",
         {"404", "Страница не найдена"}, {}, true},

        {"YouTube", "Media", "https://www.youtube.com/@{u}", "", "",
         {"This page isn't available", "404 Not Found"}, {}, true},
        {"Twitch", "Media", "https://www.twitch.tv/{u}", "https://api.ivr.fi/v2/twitch/user?login={u}", "twitch_ivr",
         {}, {}, true},
        {"Kick", "Media", "https://kick.com/{u}", "https://kick.com/api/v2/channels/{u}", "kick",
         {}, {}, true},
        {"Civitai", "Media", "https://civitai.com/user/{u}", "https://civitai.com/api/v1/creators?query={u}&limit=10", "civitai",
         {}, {}, true},
        {"Dailymotion", "Media", "https://www.dailymotion.com/{u}",
         "https://api.dailymotion.com/user/{u}?fields=screenname,username,description,avatar_240_url,followers_total,views_total", "dailymotion",
         {}, {}, true},
        {"TikTok", "Media", "https://www.tiktok.com/@{u}",
         "https://www.tiktok.com/oembed?url=https://www.tiktok.com/@{u}", "oembed",
         {}, {}, true},
        {"SoundCloud", "Media", "https://soundcloud.com/{u}",
         "https://soundcloud.com/oembed?format=json&url=https://soundcloud.com/{u}", "oembed",
         {"We can't find that user", "404"}, {}, true},
        {"Mixcloud", "Media", "https://www.mixcloud.com/{u}/", "https://api.mixcloud.com/{u}/", "mixcloud",
         {}, {}, true},
        {"Discogs", "Media", "https://www.discogs.com/user/{u}", "https://api.discogs.com/users/{u}", "discogs",
         {}, {}, true},
        {"Last.fm", "Media", "https://www.last.fm/user/{u}", "", "",
         {"Page Not Found", "User not found"}, {}, true},
        {"Bandcamp", "Media", "https://{u}.bandcamp.com", "", "",
         {"Sorry, that something isn't here", "404"}, {}, true},
        {"Vimeo", "Media", "https://vimeo.com/{u}",
         "https://vimeo.com/api/v2/{u}/info.json", "vimeo",
         {"Sorry, we couldn't find that page", "404"}, {}, true},
        {"Pinterest", "Media", "https://www.pinterest.com/{u}/", "", "",
         {"User not found", "Page not found"}, {}, true},
        {"Flickr", "Media", "https://www.flickr.com/people/{u}/", "", "",
         {"Page Not Found", "Oops!"}, {}, true},
        {"Unsplash", "Media", "https://unsplash.com/@{u}", "", "",
         {"Page not found", "404"}, {}, true},
        {"Behance", "Media", "https://www.behance.net/{u}", "", "",
         {"Oops! We can't find that page", "404"}, {}, true},
        {"Dribbble", "Media", "https://dribbble.com/{u}", "", "",
         {"Whoops, that page is gone", "404"}, {}, true},
        {"DeviantArt", "Media", "https://www.deviantart.com/{u}", "", "",
         {"DeviantArt: 404", "The page you are looking for"}, {}, true},
        {"Medium", "Media", "https://medium.com/@{u}", "", "",
         {"PAGE NOT FOUND", "404"}, {}, true},
        {"Substack", "Media", "https://{u}.substack.com", "", "",
         {"Not Found", "404"}, {}, true},
        {"Archive.org", "Media", "https://archive.org/details/@{u}", "", "",
         {"Item cannot be found", "404"}, {}, true},
        {"WordPress", "Media", "https://{u}.wordpress.com", "", "",
         {"doesn't exist", "Do you want to register"}, {}, true},
        {"Blogger", "Media", "https://{u}.blogspot.com", "", "",
         {"Blog not found", "404"}, {}, true},
        {"Letterboxd", "Media", "https://letterboxd.com/{u}/", "", "",
         {"Sorry, we can't find the page", "404"}, {}, true},
        {"Goodreads", "Media", "https://www.goodreads.com/{u}", "", "",
         {"Page not found", "404"}, {}, true},
        {"Wattpad", "Media", "https://www.wattpad.com/user/{u}", "", "",
         {"User not found", "404"}, {}, true},
        {"MyAnimeList", "Media", "https://myanimelist.net/profile/{u}", "", "",
         {"404 Not Found", "This page doesn't exist"}, {}, true},
        {"Freesound", "Media", "https://freesound.org/people/{u}/", "", "",
         {"404", "Page not found"}, {}, true},
        {"Thingiverse", "Media", "https://www.thingiverse.com/{u}", "", "",
         {"404", "Nothing found"}, {}, true},
        {"Patreon", "Media", "https://www.patreon.com/{u}", "", "",
         {"404", "Page not found"}, {}, true},
        {"BuyMeACoffee", "Media", "https://buymeacoffee.com/{u}", "", "",
         {"404", "Page Not Found"}, {}, true},
        {"Boosty", "Media", "https://boosty.to/{u}", "", "",
         {"Блог не найден", "404"}, {}, true},
        {"Itch.io", "Media", "https://{u}.itch.io", "", "",
         {"404", "couldn't find that page"}, {}, true},

        {"Steam", "Gaming", "https://steamcommunity.com/id/{u}",
         "https://steamcommunity.com/id/{u}?xml=1", "steam_xml",
         {"The specified profile could not be found", "Указанный профиль не может быть найден"}, {"actual_persona_name"}, true},
        {"Chess.com", "Gaming", "https://www.chess.com/member/{u}", "https://api.chess.com/pub/player/{u}", "chess",
         {"User not found"}, {}, true},
        {"Lichess", "Gaming", "https://lichess.org/@/{u}", "https://lichess.org/api/user/{u}", "lichess",
         {"No such user"}, {}, true},
        {"Monkeytype", "Gaming", "https://monkeytype.com/profile/{u}", "https://api.monkeytype.com/users/{u}/profile", "monkeytype",
         {}, {}, true},
        {"Speedrun.com", "Gaming", "https://www.speedrun.com/users/{u}", "https://www.speedrun.com/api/v1/users/{u}", "speedrun",
         {}, {}, true},
        {"Scratch", "Gaming", "https://scratch.mit.edu/users/{u}/", "https://api.scratch.mit.edu/users/{u}", "scratch",
         {}, {}, true},
        {"Modrinth", "Gaming", "https://modrinth.com/user/{u}", "https://api.modrinth.com/v2/user/{u}", "modrinth",
         {}, {}, true},
        {"Roblox", "Gaming", "https://www.roblox.com/search/users?keyword={u}",
         "https://users.roblox.com/v1/users/search?keyword={u}&limit=10", "roblox",
         {}, {}, true},
        {"NameMC", "Gaming", "https://namemc.com/profile/{u}", "", "",
         {"Profile not found", "404"}, {}, true},
        {"Keybase", "Identity", "https://keybase.io/{u}",
         "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "keybase",
         {}, {}, true},
        {"Gravatar", "Identity", "https://gravatar.com/{u}",
         "https://en.gravatar.com/{u}.json", "gravatar",
         {}, {}, true},
        {"PyPI", "Tech", "https://pypi.org/user/{u}/", "", "",
         {"404", "Not Found"}, {}, true},
        {"Medium", "Media", "https://medium.com/@{u}", "", "",
         {"404", "Page not found"}, {}, true},
        {"HackerOne", "Tech", "https://hackerone.com/{u}", "", "",
         {"404", "Page not found"}, {}, true},
    };
}

void ExtractCrossSignalsFromText(std::string_view text, UsernameHit& hit) {
    if (text.empty()) return;
    auto push_uniq = [](std::vector<std::string>& dst, std::string val, size_t cap) {
        val = utils::Trim(val);
        while (!val.empty() && (val.back() == '.' || val.back() == ',' || val.back() == ')' || val.back() == ';' || val.back() == '"')) {
            val.pop_back();
        }
        if (val.size() < 3) return;
        const std::string low = utils::ToLowerAscii(val);
        for (const auto& ex : dst) {
            if (utils::ToLowerAscii(ex) == low) return;
        }
        if (dst.size() < cap) dst.push_back(std::move(val));
    };

    size_t pos = 0;
    while (pos < text.size()) {
        size_t hp = text.find("http://", pos);
        size_t hsp = text.find("https://", pos);
        size_t u0 = (std::min)(hp, hsp);
        if (u0 == std::string_view::npos) break;
        size_t u1 = u0;
        while (u1 < text.size() && !std::isspace(static_cast<unsigned char>(text[u1])) &&
               text[u1] != '"' && text[u1] != '\'' && text[u1] != '<' && text[u1] != '>') {
            ++u1;
        }
        std::string url(text.substr(u0, u1 - u0));
        push_uniq(hit.extracted_links, url, 10);
        if (hit.website_url.empty()) hit.website_url = url;
        pos = u1;
    }

    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '@' && i > 0 && i + 3 < text.size()) {
            size_t l = i;
            while (l > 0 && (std::isalnum(static_cast<unsigned char>(text[l - 1])) ||
                             text[l - 1] == '.' || text[l - 1] == '_' || text[l - 1] == '-' || text[l - 1] == '+')) {
                --l;
            }
            size_t r = i + 1;
            bool has_dot = false;
            while (r < text.size() && (std::isalnum(static_cast<unsigned char>(text[r])) || text[r] == '.' || text[r] == '-')) {
                if (text[r] == '.') has_dot = true;
                ++r;
            }
            if (i - l >= 2 && r - (i + 1) >= 4 && has_dot) {
                push_uniq(hit.extracted_emails, std::string(text.substr(l, r - l)), 6);
                i = r;
                continue;
            }
        }
        if (text[i] == '@' && (i == 0 || std::isspace(static_cast<unsigned char>(text[i - 1])) || text[i - 1] == '(')) {
            size_t r = i + 1;
            while (r < text.size() && (std::isalnum(static_cast<unsigned char>(text[r])) || text[r] == '_')) ++r;
            if (r - (i + 1) >= 3 && r - (i + 1) <= 32) {
                push_uniq(hit.extracted_handles, std::string(text.substr(i + 1, r - i - 1)), 8);
                i = r;
            }
        }
    }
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

void ParseJsonProfile(const PlatformSpec& spec, std::string_view username, std::string_view body, UsernameHit& hit) {
    auto trimmed = utils::Trim(body);
    if (trimmed.empty() || trimmed == "null") {
        hit.status = MatchStatus::NotFound;
        return;
    }

    if (spec.json_kind == "steam_xml") {
        auto extract_tag = [&](std::string_view tag) -> std::string {
            const std::string open = "<" + std::string(tag) + ">";
            const std::string close = "</" + std::string(tag) + ">";
            const size_t p0 = trimmed.find(open);
            if (p0 == std::string_view::npos) return {};
            const size_t p1 = trimmed.find(close, p0 + open.size());
            if (p1 == std::string_view::npos) return {};
            std::string val(trimmed.substr(p0 + open.size(), p1 - p0 - open.size()));
            if (val.rfind("<![CDATA[", 0) == 0 && val.size() >= 12 && val.compare(val.size() - 3, 3, "]]>") == 0) {
                val = val.substr(9, val.size() - 12);
            }
            return utils::SanitizeSingleLine(utils::DecodeHtmlEntities(val), 220);
        };
        const std::string sid64 = extract_tag("steamID64");
        if (sid64.empty() || trimmed.find("<error>") != std::string_view::npos) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = extract_tag("steamID");
        const std::string real_name = extract_tag("realname");
        if (!real_name.empty() && hit.display_name != real_name) {
            hit.display_name += " (" + real_name + ")";
        }
        hit.location = extract_tag("location");
        hit.bio = extract_tag("summary");
        hit.avatar_url = extract_tag("avatarFull");
        const std::string since = extract_tag("memberSince");
        hit.extra_info = "SteamID64: " + sid64 + (since.empty() ? "" : (" | Since: " + since));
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
        if (!j.is_object() || !j.contains("login")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "login");
        hit.bio = jutil::GetStr(j, "bio");
        hit.location = jutil::GetStr(j, "location");
        hit.avatar_url = jutil::GetStr(j, "avatar_url");
        hit.organization = jutil::GetStr(j, "company");
        if (!hit.organization.empty() && hit.organization.front() == '@') hit.organization.erase(hit.organization.begin());
        hit.website_url = jutil::GetStr(j, "blog");
        if (!hit.website_url.empty() && hit.website_url.find("://") == std::string::npos && hit.website_url.find('.') != std::string::npos) {
            hit.website_url = "https://" + hit.website_url;
        }
        if (!hit.website_url.empty()) hit.extracted_links.push_back(hit.website_url);
        const std::string tw = jutil::GetStr(j, "twitter_username");
        if (!tw.empty()) {
            hit.extracted_handles.push_back(tw);
            hit.extracted_links.push_back("https://x.com/" + tw);
        }
        const std::string em = jutil::GetStr(j, "email");
        if (!em.empty() && em.find('@') != std::string::npos) {
            hit.extracted_emails.push_back(em);
        }
        hit.updated_at = jutil::GetStr(j, "updated_at").substr(0, 10);
        hit.extra_info = "Repos: " + jutil::GetStr(j, "public_repos") +
                         " | Followers: " + jutil::GetStr(j, "followers") +
                         " | Created: " + jutil::GetStr(j, "created_at").substr(0, 10);
        if (!hit.organization.empty()) hit.extra_info += " | Org: " + hit.organization;
        if (!tw.empty()) hit.extra_info += " | X/Twitter: @" + tw;
    } else if (kind == "gitlab") {
        if (!j.is_array() || j.empty() || !j[0].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& u = j[0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(u, "name");
        hit.avatar_url = jutil::GetStr(u, "avatar_url");
        hit.website_url = jutil::GetStr(u, "website_url");
        hit.organization = jutil::GetStr(u, "organization");
        hit.extra_info = "State: " + jutil::GetStr(u, "state") + " | ID: " + jutil::GetStr(u, "id");
    } else if (kind == "keybase") {
        if (!j.is_object() || !j.contains("them") || !j["them"].is_array() || j["them"].empty() || !j["them"][0].is_object()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& u = j["them"][0];
        if (!u.contains("basics") || !u["basics"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        if (u.contains("profile") && u["profile"].is_object()) {
            hit.display_name = jutil::GetStr(u["profile"], "full_name");
            hit.bio = jutil::GetStr(u["profile"], "bio");
            hit.location = jutil::GetStr(u["profile"], "location");
        }
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(u["basics"], "username");
        std::string proofs_txt;
        if (u.contains("proofs_summary") && u["proofs_summary"].is_object() &&
            u["proofs_summary"].contains("all") && u["proofs_summary"]["all"].is_array()) {
            for (const auto& pr : u["proofs_summary"]["all"]) {
                if (!pr.is_object()) continue;
                const std::string ptype = jutil::GetStr(pr, "proof_type");
                const std::string nametag = jutil::GetStr(pr, "nametag");
                const std::string surl = jutil::GetStr(pr, "service_url");
                if (!surl.empty()) hit.extracted_links.push_back(surl);
                if (!nametag.empty() && ptype != "dns" && ptype != "generic_web_site") {
                    hit.extracted_handles.push_back(nametag);
                }
                if (!ptype.empty() && !nametag.empty()) {
                    if (!proofs_txt.empty()) proofs_txt += ", ";
                    proofs_txt += ptype + ":" + nametag;
                }
            }
        }
        hit.extra_info = proofs_txt.empty() ? "Keybase verified profile" : ("Keybase Proofs: " + proofs_txt);
    } else if (kind == "gravatar") {
        if (!j.is_object() || !j.contains("entry") || !j["entry"].is_array() || j["entry"].empty() || !j["entry"][0].is_object()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& e = j["entry"][0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(e, "displayName");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(e, "preferredUsername");
        hit.bio = jutil::GetStr(e, "aboutMe");
        hit.location = jutil::GetStr(e, "currentLocation");
        hit.avatar_url = jutil::GetStr(e, "thumbnailUrl");
        if (e.contains("accounts") && e["accounts"].is_array()) {
            for (const auto& acc : e["accounts"]) {
                if (!acc.is_object()) continue;
                std::string au = jutil::GetStr(acc, "url");
                std::string un = jutil::GetStr(acc, "username");
                if (!au.empty()) hit.extracted_links.push_back(au);
                if (!un.empty()) hit.extracted_handles.push_back(un);
            }
        }
        if (e.contains("urls") && e["urls"].is_array()) {
            for (const auto& uo : e["urls"]) {
                if (!uo.is_object()) continue;
                std::string uv = jutil::GetStr(uo, "value");
                if (!uv.empty()) {
                    hit.extracted_links.push_back(uv);
                    if (hit.website_url.empty()) hit.website_url = uv;
                }
            }
        }
        hit.extra_info = "Gravatar linked accounts: " + std::to_string(hit.extracted_links.size());
    } else if (kind == "codeberg") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "full_name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        hit.bio = jutil::GetStr(j, "description");
        hit.location = jutil::GetStr(j, "location");
        hit.avatar_url = jutil::GetStr(j, "avatar_url");
        hit.extra_info = "Followers: " + jutil::GetStr(j, "followers_count");
    } else if (kind == "devto") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "name");
        hit.bio = jutil::GetStr(j, "summary");
        hit.location = jutil::GetStr(j, "location");
        hit.avatar_url = jutil::GetStr(j, "profile_image");
        hit.extra_info = "Joined: " + jutil::GetStr(j, "joined_at");
    } else if (kind == "hackernews") {
        if (!j.is_object() || !j.contains("id")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "id");
        hit.bio = jutil::GetStr(j, "about");
        long long created = jutil::GetInt(j, "created", 0);
        hit.extra_info = "Karma: " + jutil::GetStr(j, "karma") + " | Created: " + FormatUnixTime(created);
    } else if (kind == "huggingface") {
        if (!j.is_object() || (!j.contains("user") && !j.contains("fullname") && !j.contains("numModels"))) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "fullname");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "user");
        hit.avatar_url = jutil::GetStr(j, "avatarUrl");
        hit.extra_info = "Models: " + jutil::GetStr(j, "numModels") +
                         " | Datasets: " + jutil::GetStr(j, "numDatasets") +
                         " | Followers: " + jutil::GetStr(j, "numFollowers");
    } else if (kind == "dockerhub") {
        if (!j.is_object() || (!j.contains("username") && !j.contains("id"))) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "full_name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        hit.location = jutil::GetStr(j, "location");
        hit.extra_info = "Joined: " + jutil::GetStr(j, "date_joined").substr(0, 10);
    } else if (kind == "crates") {
        if (!j.is_object() || !j.contains("user") || !j["user"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& u = j["user"];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(u, "name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(u, "login");
        hit.avatar_url = jutil::GetStr(u, "avatar");
        hit.extra_info = "Crates.io ID: " + jutil::GetStr(u, "id");
    } else if (kind == "rubygems") {
        if (!j.is_object() || !j.contains("handle")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "handle");
        std::string pub_email = jutil::GetStr(j, "email");
        hit.extra_info = pub_email.empty() ? "RubyGems profile" : ("Public email: " + pub_email);
    } else if (kind == "npm") {
        if (!j.is_object() || !j.contains("objects") || !j["objects"].is_array() || j["objects"].empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = std::string(username);
        std::string pub_email;
        std::string pkg_name;
        if (j["objects"][0].is_object() && j["objects"][0].contains("package") && j["objects"][0]["package"].is_object()) {
            const auto& pkg = j["objects"][0]["package"];
            pkg_name = jutil::GetStr(pkg, "name");
            if (pkg.contains("publisher") && pkg["publisher"].is_object()) {
                std::string pub_user = jutil::GetStr(pkg["publisher"], "username");
                if (!pub_user.empty()) hit.display_name = pub_user;
                pub_email = jutil::GetStr(pkg["publisher"], "email");
            }
        }
        hit.extra_info = "npm packages: " + std::to_string(j["objects"].size());
        if (!pkg_name.empty()) hit.extra_info += " | pkg: " + pkg_name;
        if (!pub_email.empty()) {
            hit.extra_info += " | email: " + pub_email;
            hit.extracted_emails.push_back(pub_email);
        }
    } else if (kind == "stackexchange") {
        if (!j.is_object() || !j.contains("items") || !j["items"].is_array() || j["items"].empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        bool exact = false;
        for (const auto& item : j["items"]) {
            if (!item.is_object()) continue;
            std::string dn = jutil::GetStr(item, "display_name");
            if (utils::ToLowerAscii(dn) == utils::ToLowerAscii(username)) {
                hit.status = MatchStatus::Confirmed;
                hit.display_name = dn;
                hit.location = jutil::GetStr(item, "location");
                hit.avatar_url = jutil::GetStr(item, "profile_image");
                hit.profile_url = jutil::GetStr(item, "link");
                hit.extra_info = "Reputation: " + jutil::GetStr(item, "reputation");
                exact = true;
                break;
            }
        }
        if (!exact && j["items"][0].is_object()) {
            const auto& item = j["items"][0];
            hit.status = MatchStatus::Probable;
            hit.display_name = jutil::GetStr(item, "display_name");
            hit.profile_url = jutil::GetStr(item, "link");
            hit.extra_info = "Similar user | Rep: " + jutil::GetStr(item, "reputation");
        }
    } else if (kind == "codeforces") {
        if (!j.is_object() || jutil::GetStr(j, "status") != "OK" || !j.contains("result") || !j["result"].is_array() || j["result"].empty() || !j["result"][0].is_object()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& u = j["result"][0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = utils::Trim(jutil::GetStr(u, "firstName") + " " + jutil::GetStr(u, "lastName"));
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(u, "handle");
        hit.location = jutil::GetStr(u, "city");
        std::string country = jutil::GetStr(u, "country");
        if (!country.empty()) hit.location += (hit.location.empty() ? "" : ", ") + country;
        hit.avatar_url = jutil::GetStr(u, "avatar");
        hit.extra_info = "Rating: " + jutil::GetStr(u, "rating") + " (" + jutil::GetStr(u, "rank") + ")";
    } else if (kind == "keybase") {
        if (!j.is_object() || !j.contains("them") || !j["them"].is_array() || j["them"].empty() || !j["them"][0].is_object()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& t = j["them"][0];
        hit.status = MatchStatus::Confirmed;
        if (t.contains("profile") && t["profile"].is_object()) {
            hit.display_name = jutil::GetStr(t["profile"], "full_name");
            hit.bio = jutil::GetStr(t["profile"], "bio");
            hit.location = jutil::GetStr(t["profile"], "location");
        }
        hit.extra_info = "Keybase verified identity";
    } else if (kind == "bluesky") {
        if (!j.is_object() || !j.contains("handle")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "displayName");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "handle");
        hit.bio = jutil::GetStr(j, "description");
        hit.avatar_url = jutil::GetStr(j, "avatar");
        hit.extra_info = "Followers: " + jutil::GetStr(j, "followersCount") + " | Posts: " + jutil::GetStr(j, "postsCount");
    } else if (kind == "mastodon") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "display_name");
        hit.avatar_url = jutil::GetStr(j, "avatar");
        hit.extra_info = "Followers: " + jutil::GetStr(j, "followers_count") + " | Statuses: " + jutil::GetStr(j, "statuses_count");
    } else if (kind == "reddit") {
        if (!j.is_object() || !j.contains("data") || !j["data"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& d = j["data"];
        if (jutil::GetBool(d, "is_suspended", false)) {
            hit.status = MatchStatus::Confirmed;
            hit.display_name = jutil::GetStr(d, "name");
            hit.extra_info = "Account suspended";
            return;
        }
        if (!d.contains("name")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(d, "name");
        if (d.contains("subreddit") && d["subreddit"].is_object()) {
            hit.bio = jutil::GetStr(d["subreddit"], "public_description");
        }
        hit.extra_info = "Karma: " + jutil::GetStr(d, "total_karma");
    } else if (kind == "gravatar") {
        if (!j.is_object() || !j.contains("entry") || !j["entry"].is_array() || j["entry"].empty() || !j["entry"][0].is_object()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& e = j["entry"][0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(e, "displayName");
        hit.bio = jutil::GetStr(e, "aboutMe");
        hit.location = jutil::GetStr(e, "currentLocation");
        hit.avatar_url = jutil::GetStr(e, "thumbnailUrl");
        hit.extra_info = "Gravatar profile found";
    } else if (kind == "duolingo") {
        if (!j.is_object() || !j.contains("users") || !j["users"].is_array() || j["users"].empty() || !j["users"][0].is_object()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& u = j["users"][0];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(u, "name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(u, "username");
        hit.extra_info = "Streak: " + jutil::GetStr(u, "streak") + " | XP: " + jutil::GetStr(u, "totalXp");
    } else if (kind == "mixcloud") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "name");
        hit.bio = jutil::GetStr(j, "biog");
        hit.location = jutil::GetStr(j, "city");
        hit.extra_info = "Followers: " + jutil::GetStr(j, "follower_count");
    } else if (kind == "discogs") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        hit.location = jutil::GetStr(j, "location");
        hit.bio = jutil::GetStr(j, "profile");
        hit.extra_info = "Collection: " + jutil::GetStr(j, "num_collection");
    } else if (kind == "chess") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        hit.avatar_url = jutil::GetStr(j, "avatar");
        hit.extra_info = "Status: " + jutil::GetStr(j, "status") + " | Followers: " + jutil::GetStr(j, "followers");
    } else if (kind == "lichess") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "username");
        if (j.contains("profile") && j["profile"].is_object()) {
            hit.bio = jutil::GetStr(j["profile"], "bio");
            hit.location = jutil::GetStr(j["profile"], "location");
        }
        hit.extra_info = "Lichess profile active";
    } else if (kind == "speedrun") {
        if (!j.is_object() || !j.contains("data") || !j["data"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& d = j["data"];
        hit.status = MatchStatus::Confirmed;
        if (d.contains("names") && d["names"].is_object()) {
            hit.display_name = jutil::GetStr(d["names"], "international");
        }
        hit.extra_info = "Role: " + jutil::GetStr(d, "role") + " | Signed up: " + jutil::GetStr(d, "signup").substr(0, 10);
    } else if (kind == "scratch") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "username");
        if (j.contains("profile") && j["profile"].is_object()) {
            hit.bio = jutil::GetStr(j["profile"], "bio");
            hit.location = jutil::GetStr(j["profile"], "country");
        }
        if (j.contains("history") && j["history"].is_object()) {
            hit.extra_info = "Joined: " + jutil::GetStr(j["history"], "joined").substr(0, 10);
        }
    } else if (kind == "modrinth") {
        if (!j.is_object() || !j.contains("username")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        hit.bio = jutil::GetStr(j, "bio");
        hit.avatar_url = jutil::GetStr(j, "avatar_url");
        hit.extra_info = "Role: " + jutil::GetStr(j, "role") + " | Created: " + jutil::GetStr(j, "created").substr(0, 10);
    } else if (kind == "roblox") {
        if (!j.is_object() || !j.contains("data") || !j["data"].is_array() || j["data"].empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        for (const auto& item : j["data"]) {
            if (!item.is_object()) continue;
            std::string n = jutil::GetStr(item, "name");
            if (utils::ToLowerAscii(n) == utils::ToLowerAscii(username)) {
                hit.status = MatchStatus::Confirmed;
                hit.display_name = jutil::GetStr(item, "displayName");
                std::string uid = jutil::GetStr(item, "id");
                hit.profile_url = "https://www.roblox.com/users/" + uid + "/profile";
                hit.extra_info = "Roblox ID: " + uid;
                return;
            }
        }
        hit.status = MatchStatus::NotFound;
    } else if (kind == "codewars") {
        if (!j.is_object() || jutil::GetStr(j, "username").empty()) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        std::string rank_name;
        if (j.contains("ranks") && j["ranks"].is_object() &&
            j["ranks"].contains("overall") && j["ranks"]["overall"].is_object()) {
            rank_name = jutil::GetStr(j["ranks"]["overall"], "name");
        }
        hit.extra_info = "Honor: " + std::to_string(jutil::GetInt(j, "honor"));
        if (!rank_name.empty()) hit.extra_info += " | Rank: " + rank_name;
        std::string clan = jutil::GetStr(j, "clan");
        if (!clan.empty()) hit.extra_info += " | Clan: " + clan;
    } else if (kind == "kick") {
        if (!j.is_object() || !j.contains("id")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        if (j.contains("user") && j["user"].is_object()) {
            hit.display_name = jutil::GetStr(j["user"], "username");
            hit.bio = jutil::GetStr(j["user"], "bio");
            hit.avatar_url = jutil::GetStr(j["user"], "profile_pic", 260);
        }
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "slug");
        hit.extra_info = "Followers: " + std::to_string(jutil::GetInt(j, "followers_count"));
    } else if (kind == "monkeytype") {
        if (!j.is_object() || !j.contains("data") || !j["data"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& d = j["data"];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(d, "name");
        if (d.contains("details") && d["details"].is_object()) {
            hit.bio = jutil::GetStr(d["details"], "bio");
        }
        long long tests_done = 0;
        if (d.contains("typingStats") && d["typingStats"].is_object()) {
            tests_done = jutil::GetInt(d["typingStats"], "completedTests");
        }
        hit.extra_info = "XP: " + std::to_string(jutil::GetInt(d, "xp")) + " | Tests: " + std::to_string(tests_done);
    } else if (kind == "launchpad") {
        if (!j.is_object() || jutil::GetStr(j, "name").empty()) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "display_name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "name");
        hit.bio = jutil::GetStr(j, "description");
        hit.extra_info = "Karma: " + std::to_string(jutil::GetInt(j, "karma")) + " | Created: " + jutil::GetStr(j, "date_created").substr(0, 10);
    } else if (kind == "trello") {
        if (!j.is_object() || jutil::GetStr(j, "username").empty()) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "fullName");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        hit.bio = jutil::GetStr(j, "bio");
        std::string av = jutil::GetStr(j, "avatarUrl", 260);
        if (!av.empty() && av.find(".png") == std::string::npos) av += "/170.png";
        hit.avatar_url = av;
        hit.extra_info = "Trello ID: " + jutil::GetStr(j, "id");
    } else if (kind == "lemmy") {
        if (!j.is_object() || !j.contains("person_view") || !j["person_view"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& pv = j["person_view"];
        if (!pv.contains("person") || !pv["person"].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& p = pv["person"];
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(p, "display_name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(p, "name");
        hit.bio = jutil::GetStr(p, "bio");
        hit.avatar_url = jutil::GetStr(p, "avatar", 260);
        if (pv.contains("counts") && pv["counts"].is_object()) {
            hit.extra_info = "Posts: " + std::to_string(jutil::GetInt(pv["counts"], "post_count")) +
                             " | Comments: " + std::to_string(jutil::GetInt(pv["counts"], "comment_count"));
        }
    } else if (kind == "twitch_ivr") {
        if (!j.is_array() || j.empty() || !j[0].is_object()) { hit.status = MatchStatus::NotFound; return; }
        const auto& u = j[0];
        if (jutil::GetStr(u, "login").empty()) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(u, "displayName");
        hit.bio = jutil::GetStr(u, "description");
        hit.avatar_url = jutil::GetStr(u, "logo", 260);
        hit.extra_info = "Twitch ID: " + jutil::GetStr(u, "id") +
                         " | Followers: " + std::to_string(jutil::GetInt(u, "followers"));
    } else if (kind == "civitai") {
        if (!j.is_object() || !j.contains("items") || !j["items"].is_array() || j["items"].empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        for (const auto& item : j["items"]) {
            if (!item.is_object()) continue;
            std::string n = jutil::GetStr(item, "username");
            if (utils::ToLowerAscii(n) == utils::ToLowerAscii(username)) {
                hit.status = MatchStatus::Confirmed;
                hit.display_name = n;
                hit.avatar_url = jutil::GetStr(item, "image", 260);
                hit.extra_info = "Models: " + std::to_string(jutil::GetInt(item, "modelCount"));
                return;
            }
        }
        hit.status = MatchStatus::NotFound;
    } else if (kind == "packagist") {
        if (!j.is_object() || !j.contains("packages")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = std::string(username);
        if (j["packages"].is_object() || j["packages"].is_array()) {
            hit.extra_info = "Packages: " + std::to_string(j["packages"].size());
        }
    } else if (kind == "dailymotion") {
        if (!j.is_object() || j.contains("error") || jutil::GetStr(j, "username").empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "screenname");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "username");
        hit.bio = jutil::GetStr(j, "description");
        hit.avatar_url = jutil::GetStr(j, "avatar_240_url", 260);
        hit.extra_info = "Followers: " + std::to_string(jutil::GetInt(j, "followers_total")) +
                         " | Views: " + std::to_string(jutil::GetInt(j, "views_total"));
    } else if (kind == "oembed") {
        if (!j.is_object() || j.contains("error") ||
            (jutil::GetStr(j, "title").empty() && jutil::GetStr(j, "author_name").empty())) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "author_name");
        if (hit.display_name.empty()) hit.display_name = jutil::GetStr(j, "title");
        hit.bio = jutil::GetStr(j, "description");
        if (hit.bio.empty()) hit.bio = jutil::GetStr(j, "title");
        hit.avatar_url = jutil::GetStr(j, "thumbnail_url", 260);
        hit.extra_info = jutil::GetStr(j, "provider_name");
    } else if (kind == "vimeo") {
        if (!j.is_object() || !j.contains("id")) { hit.status = MatchStatus::NotFound; return; }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(j, "display_name");
        hit.bio = jutil::GetStr(j, "bio");
        hit.location = jutil::GetStr(j, "location");
        hit.avatar_url = jutil::GetStr(j, "portrait_large", 260);
        hit.extra_info = "Videos: " + std::to_string(jutil::GetInt(j, "total_videos_uploaded")) +
                         " | Created: " + jutil::GetStr(j, "created_on").substr(0, 10);
    } else if (kind == "wikipedia") {
        if (!j.is_object() || !j.contains("query") || !j["query"].is_object() ||
            !j["query"].contains("users") || !j["query"]["users"].is_array() || j["query"]["users"].empty()) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        const auto& u = j["query"]["users"][0];
        if (!u.is_object() || u.contains("missing") || !u.contains("userid")) {
            hit.status = MatchStatus::NotFound;
            return;
        }
        hit.status = MatchStatus::Confirmed;
        hit.display_name = jutil::GetStr(u, "name");
        hit.extra_info = "Edits: " + std::to_string(jutil::GetInt(u, "editcount")) +
                         " | Reg: " + jutil::GetStr(u, "registration").substr(0, 10);
    }

    if (hit.status == MatchStatus::Confirmed || hit.status == MatchStatus::Probable) {
        ExtractCrossSignalsFromText(hit.bio, hit);
        ExtractCrossSignalsFromText(hit.extra_info, hit);
    }
}

std::filesystem::path GetExeDirectory() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0) return std::filesystem::current_path();
    return std::filesystem::path(std::wstring(buf, n)).parent_path();
}

}

std::vector<PlatformSpec> LoadPlatforms() {
    std::vector<PlatformSpec> list = BuiltinPlatforms();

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
            spec.name = jutil::GetStr(item, "name", 80);
            spec.category = jutil::GetStr(item, "category", 40);
            if (spec.category.empty()) spec.category = "Custom";
            spec.profile_url_template = jutil::GetStr(item, "profile_url_template", 300);
            spec.api_url_template = jutil::GetStr(item, "api_url_template", 300);
            spec.json_kind = jutil::GetStr(item, "json_kind", 40);
            spec.enabled = jutil::GetBool(item, "enabled", true);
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

    if (!spec.json_kind.empty() && http_code >= 200 && http_code < 300) {
        ParseJsonProfile(spec, username, body, hit);
        return hit;
    }

    if (http_code >= 400) {
        hit.status = MatchStatus::NotFound;
        return hit;
    }

    if (utils::ContainsInsensitive(final_url, "/login") ||
        utils::ContainsInsensitive(final_url, "/signin") ||
        utils::ContainsInsensitive(final_url, "/404")) {
        hit.status = MatchStatus::NotFound;
        return hit;
    }

    for (const auto& marker : spec.not_found_markers) {
        if (!marker.empty() && utils::ContainsInsensitive(body, marker)) {
            hit.status = MatchStatus::NotFound;
            return hit;
        }
    }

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

    std::string og_title = utils::ExtractMetaContent(body, "og:title");
    std::string og_desc = utils::ExtractMetaContent(body, "og:description");
    if (og_desc.empty()) og_desc = utils::ExtractMetaContent(body, "description");
    std::string title = utils::ExtractHtmlTitle(body);

    hit.display_name = !og_title.empty() ? og_title : title;
    hit.bio = og_desc;
    hit.avatar_url = utils::ExtractMetaContent(body, "og:image");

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

}
