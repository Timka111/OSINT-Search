#include "modules/email_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "modules/domain_ip_osint.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <string>

namespace osint::email {

namespace {

bool IsValidEmailSyntax(std::string_view s, std::string& local_out, std::string& domain_out) {
    const size_t at = s.find('@');
    if (at == std::string_view::npos || at == 0 || at + 1 >= s.size()) return false;
    if (s.find('@', at + 1) != std::string_view::npos) return false;

    local_out = std::string(s.substr(0, at));
    domain_out = utils::ToLowerAscii(s.substr(at + 1));

    if (domain_out.find('.') == std::string::npos ||
        domain_out.front() == '.' || domain_out.back() == '.') {
        return false;
    }
    for (unsigned char c : s) {
        if (std::isspace(c) || c < 0x20) return false;
    }
    return true;
}

bool IsDisposableDomain(std::string_view domain) {
    static constexpr const char* kDisposable[] = {
        "10minutemail.com", "guerrillamail.com", "mailinator.com", "tempmail.com",
        "temp-mail.org", "yopmail.com", "throwawaymail.com", "getnada.com",
        "sharklasers.com", "trashmail.com", "dispostable.com", "maildrop.cc",
        "fakeinbox.com", "mohmal.com", "emailondeck.com", "mintemail.com",
        "burnermail.io", "tempail.com", "dropmail.me", "guerrillamailblock.com",
        "mytemp.email", "tmailor.com", "inboxes.com", "mailnesia.com"
    };
    for (const char* d : kDisposable) {
        if (domain == d) return true;
    }
    return false;
}

std::string InferMailProvider(std::string_view domain, const std::vector<std::string>& mx) {
    if (domain == "gmail.com" || domain == "googlemail.com") return "Google Gmail";
    if (domain == "yandex.ru" || domain == "ya.ru" || domain == "yandex.com") return "Яндекс Почта";
    if (domain == "mail.ru" || domain == "bk.ru" || domain == "list.ru" || domain == "inbox.ru") return "Mail.ru (VK)";
    if (domain == "rambler.ru" || domain == "lenta.ru" || domain == "autorambler.ru") return "Rambler";
    if (domain == "outlook.com" || domain == "hotmail.com" || domain == "live.com") return "Microsoft Outlook";
    if (domain == "icloud.com" || domain == "me.com") return "Apple iCloud";
    if (domain == "proton.me" || domain == "protonmail.com") return "Proton Mail";
    if (domain == "yahoo.com") return "Yahoo Mail";

    for (const auto& rec : mx) {
        if (utils::ContainsInsensitive(rec, "google.com") || utils::ContainsInsensitive(rec, "googlemail.com"))
            return "Google Workspace (Corporate)";
        if (utils::ContainsInsensitive(rec, "yandex.")) return "Яндекс 360 (Corporate)";
        if (utils::ContainsInsensitive(rec, "mail.ru")) return "VK WorkMail / Mail.ru";
        if (utils::ContainsInsensitive(rec, "outlook.com") || utils::ContainsInsensitive(rec, "protection.outlook"))
            return "Microsoft 365 (Corporate)";
        if (utils::ContainsInsensitive(rec, "protonmail")) return "Proton Mail Custom Domain";
        if (utils::ContainsInsensitive(rec, "zoho.")) return "Zoho Mail";
        if (utils::ContainsInsensitive(rec, "timeweb")) return "Timeweb Hosting Mail";
        if (utils::ContainsInsensitive(rec, "reg.ru")) return "Reg.ru Mail";
    }
    return mx.empty() ? "MX записи не обнаружены" : "Пользовательский / корпоративный почтовый сервер";
}

} // namespace

EmailIntel AnalyzeEmail(
    std::string_view raw_email,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    EmailIntel out;
    out.email = utils::ToLowerAscii(utils::Trim(raw_email));
    out.syntax_valid = IsValidEmailSyntax(out.email, out.local_part, out.domain);

    out.md5_hash = utils::ComputeMd5Hex(out.email);
    out.sha256_hash = utils::ComputeSha256Hex(out.email);

    if (!out.syntax_valid) {
        out.provider_hint = "Некорректный формат e-mail";
        return out;
    }

    out.is_disposable = IsDisposableDomain(out.domain);
    out.mx_records = network::QueryDnsMx(out.domain);
    out.provider_hint = InferMailProvider(out.domain, out.mx_records);

    // SPF & DMARC checks
    for (const auto& txt : network::QueryDnsTxt(out.domain)) {
        if (utils::ContainsInsensitive(txt, "v=spf1")) {
            out.spf_record = txt;
            break;
        }
    }
    for (const auto& txt : network::QueryDnsTxt("_dmarc." + out.domain)) {
        if (utils::ContainsInsensitive(txt, "v=dmarc1")) {
            out.dmarc_record = txt;
            break;
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    HttpRequestOptions req_opts;
    req_opts.timeout_ms = settings.timeout_ms;
    req_opts.user_agent = settings.user_agent;
    req_opts.cancel_flag = cancel_flag;

    // Gravatar public profile lookup via MD5 hash
    if (!out.md5_hash.empty()) {
        const std::string grav_json_url = "https://en.gravatar.com/" + out.md5_hash + ".json";
        HttpResponse gresp = HttpGet(grav_json_url, req_opts);
        if (gresp.ok && gresp.status_code == 200) {
            auto j = nlohmann::json::parse(gresp.body, nullptr, false);
            if (j.is_object() && j.contains("entry") && j["entry"].is_array() && !j["entry"].empty()) {
                const auto& e = j["entry"][0];
                out.gravatar_found = true;
                out.gravatar_url = e.value("profileUrl", "https://gravatar.com/" + out.md5_hash);
                out.gravatar_name = utils::SanitizeSingleLine(e.value("displayName", ""), 120);
                out.gravatar_bio = utils::SanitizeSingleLine(e.value("aboutMe", ""), 200);
                out.gravatar_location = utils::SanitizeSingleLine(e.value("currentLocation", ""), 120);
            }
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    // Passive GitHub public user search by email (unauthenticated official API)
    const std::string gh_url =
        "https://api.github.com/search/users?q=" + utils::UrlEncode(out.email + " in:email");
    HttpResponse gh = HttpGet(gh_url, req_opts);
    if (gh.ok && gh.status_code == 200) {
        auto j = nlohmann::json::parse(gh.body, nullptr, false);
        if (j.is_object() && j.contains("items") && j["items"].is_array()) {
            for (const auto& item : j["items"]) {
                if (item.is_object() && item.contains("login")) {
                    std::string login = item.value("login", "");
                    std::string html_url = item.value("html_url", "");
                    if (!login.empty()) {
                        out.github_accounts.push_back(login + " (" + html_url + ")");
                    }
                }
            }
        }
    }

    const std::string q_email = utils::UrlEncode("\"" + out.email + "\"");
    out.osint_links.emplace_back("Gravatar Avatar Check", "https://www.gravatar.com/avatar/" + out.md5_hash + "?d=404");
    out.osint_links.emplace_back("Google Dork", "https://www.google.com/search?q=" + q_email);
    out.osint_links.emplace_back("GitHub Code Search", "https://github.com/search?q=" + q_email + "&type=code");
    out.osint_links.emplace_back("DuckDuckGo Search", "https://duckduckgo.com/?q=" + q_email);

    return out;
}

} // namespace osint::email
