#include "modules/email_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"
#include "modules/domain_ip_osint.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <ctime>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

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
        "10minutemail.com", "10minutemail.net", "10minutemail.org", "10minemail.com",
        "1secmail.com", "1secmail.net", "1secmail.org", "esiix.com", "wwjmp.com",
        "guerrillamail.com", "guerrillamail.org", "guerrillamail.net", "guerrillamail.biz",
        "guerrillamail.de", "guerrillamailblock.com", "grr.la", "pokemail.net",
        "mailinator.com", "mailinator.net", "mailinator.org", "mailinator2.com",
        "tempmail.com", "temp-mail.org", "temp-mail.io", "temp-mail.ru",
        "tempmailo.com", "tempmailaddress.com", "mail.tm", "mail.gw",
        "yopmail.com", "yopmail.fr", "yopmail.net", "cool.fr.nf", "jetable.fr.nf",
        "throwawaymail.com", "getnada.com", "nada.email", "sharklasers.com",
        "trashmail.com", "trashmail.net", "trashmail.org", "trashmail.de",
        "dispostable.com", "maildrop.cc", "fakeinbox.com", "mohmal.com",
        "emailondeck.com", "mintemail.com", "burnermail.io", "tempail.com",
        "dropmail.me", "mytemp.email", "tmailor.com", "inboxes.com",
        "mailnesia.com", "spamgourmet.com", "mailcatch.com", "tempinbox.com",
        "mail-temporaire.fr", "crazymailing.com", "disposablemail.com", "harakirimail.com",
        "inboxkitten.com", "jetable.org", "koszmail.pl", "mailexpire.com",
        "mailforspam.com", "meltmail.com", "mvrht.net", "nowmymail.com",
        "oneoffmail.com", "proxymail.eu", "rcpt.at", "rejectmail.com",
        "rppkn.com", "safersignup.de", "spam4.me", "spamavert.com",
        "spambox.us", "spamfree24.org", "spamhole.com", "tempomail.fr",
        "thankyou2010.com", "wh4f.org", "zoemail.net", "moakt.com",
        "incognitomail.org", "anonymbox.com", "fakemail.net", "emailfake.com",
        "generator.email", "tmpmail.org", "tmpmail.net", "linshi-email.com",
        "getairmail.com", "teleworm.us", "jourrapide.com", "rhyta.com"
    };
    for (const char* d : kDisposable) {
        if (domain == d) return true;
    }
    return false;
}

bool IsFreeWebmailDomain(std::string_view d) {
    static constexpr const char* kFree[] = {
        "gmail.com", "googlemail.com",
        "yandex.ru", "ya.ru", "yandex.com", "yandex.by", "yandex.kz", "yandex.ua",
        "mail.ru", "bk.ru", "list.ru", "inbox.ru", "internet.ru", "xmail.ru", "vk.com",
        "rambler.ru", "lenta.ru", "autorambler.ru", "ro.ru", "myrambler.ru",
        "outlook.com", "hotmail.com", "live.com", "msn.com",
        "icloud.com", "me.com", "mac.com",
        "proton.me", "protonmail.com", "pm.me", "protonmail.ch",
        "tuta.com", "tutanota.com", "tuta.io",
        "yahoo.com", "aol.com", "gmx.com", "gmx.de", "web.de", "zoho.com", "fastmail.com",
        "tut.by", "mail.by", "open.by", "ukr.net", "i.ua", "meta.ua",
        "qq.com", "163.com", "126.com", "naver.com"
    };
    for (const char* dom : kFree) {
        if (d == dom) return true;
    }
    return false;
}

bool IsEduOrGovDomain(std::string_view d) {
    auto ends_with = [&](std::string_view suffix) {
        return d.size() >= suffix.size() &&
               d.compare(d.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    return ends_with(".edu") || ends_with(".gov") || ends_with(".mil") ||
           ends_with(".ac.uk") || ends_with(".gov.uk") ||
           ends_with(".edu.ru") || ends_with(".gov.ru") ||
           ends_with(".edu.by") || ends_with(".gov.by") ||
           ends_with(".edu.ua") || ends_with(".gov.ua");
}

std::string InferMailProvider(std::string_view domain, const std::vector<std::string>& mx) {
    if (domain == "gmail.com" || domain == "googlemail.com") return "Google Gmail";
    if (domain == "yandex.ru" || domain == "ya.ru" || domain == "yandex.com" ||
        domain == "yandex.by" || domain == "yandex.kz") return "Яндекс Почта";
    if (domain == "mail.ru" || domain == "bk.ru" || domain == "list.ru" ||
        domain == "inbox.ru" || domain == "internet.ru" || domain == "xmail.ru" ||
        domain == "vk.com") return "Mail.ru (VK)";
    if (domain == "rambler.ru" || domain == "lenta.ru" || domain == "autorambler.ru" ||
        domain == "ro.ru" || domain == "myrambler.ru") return "Rambler";
    if (domain == "outlook.com" || domain == "hotmail.com" || domain == "live.com" ||
        domain == "msn.com") return "Microsoft Outlook";
    if (domain == "icloud.com" || domain == "me.com" || domain == "mac.com") return "Apple iCloud";
    if (domain == "proton.me" || domain == "protonmail.com" || domain == "pm.me" ||
        domain == "protonmail.ch") return "Proton Mail";
    if (domain == "tuta.com" || domain == "tutanota.com" || domain == "tuta.io") return "Tuta Mail";
    if (domain == "tut.by" || domain == "mail.by" || domain == "open.by") return "Белорусский портал (BY)";
    if (domain == "ukr.net" || domain == "i.ua" || domain == "meta.ua") return "Украинский портал (UA)";
    if (domain == "yahoo.com") return "Yahoo Mail";
    if (domain == "gmx.com" || domain == "gmx.de" || domain == "web.de") return "GMX / Web.de";
    if (domain == "simplelogin.io" || domain == "simplelogin.com" || domain == "passinbox.com" ||
        domain == "anonaddy.me" || domain == "addy.io" || domain == "duck.com" ||
        domain == "mozmail.com") return "Почтовый алиас / Relay";

    for (const auto& rec : mx) {
        if (utils::ContainsInsensitive(rec, "google.com") || utils::ContainsInsensitive(rec, "googlemail.com"))
            return "Google Workspace (Corporate)";
        if (utils::ContainsInsensitive(rec, "yandex.")) return "Яндекс 360 (Corporate)";
        if (utils::ContainsInsensitive(rec, "mail.ru")) return "VK WorkMail / Mail.ru";
        if (utils::ContainsInsensitive(rec, "outlook.com") || utils::ContainsInsensitive(rec, "protection.outlook"))
            return "Microsoft 365 (Corporate)";
        if (utils::ContainsInsensitive(rec, "protonmail")) return "Proton Mail Custom Domain";
        if (utils::ContainsInsensitive(rec, "zoho.")) return "Zoho Mail";
        if (utils::ContainsInsensitive(rec, "fastmail")) return "Fastmail";
        if (utils::ContainsInsensitive(rec, "timeweb")) return "Timeweb Hosting Mail";
        if (utils::ContainsInsensitive(rec, "reg.ru")) return "Reg.ru Mail";
        if (utils::ContainsInsensitive(rec, "beget")) return "Beget Mail";
        if (utils::ContainsInsensitive(rec, "hoster.by")) return "Hoster.by (BY Corporate)";
        if (utils::ContainsInsensitive(rec, "mimecast")) return "Mimecast Security Gateway";
        if (utils::ContainsInsensitive(rec, "pphosted")) return "Proofpoint Enterprise Mail";
    }
    return mx.empty() ? "MX записи не обнаружены" : "Пользовательский / корпоративный почтовый сервер";
}

std::string BuildCanonicalEmail(std::string_view local, std::string_view domain) {
    std::string l(local);
    std::string d(domain);
    const size_t plus_pos = l.find('+');
    if (plus_pos != std::string::npos) {
        l = l.substr(0, plus_pos);
    }
    if (d == "googlemail.com") d = "gmail.com";
    if (d == "gmail.com") {
        l.erase(std::remove(l.begin(), l.end(), '.'), l.end());
    }
    return l + "@" + d;
}

bool IsRolePrefix(std::string_view local) {
    std::string base = utils::ToLowerAscii(local);
    const size_t plus_pos = base.find('+');
    if (plus_pos != std::string::npos) base = base.substr(0, plus_pos);

    static constexpr const char* kRoles[] = {
        "admin", "administrator", "info", "support", "help", "sales", "contact",
        "office", "hr", "jobs", "security", "abuse", "postmaster", "noreply",
        "no-reply", "hello", "team", "billing", "press", "media", "root",
        "webmaster", "mail", "feedback", "service", "order", "pr", "ceo"
    };
    for (const char* r : kRoles) {
        if (base == r) return true;
    }
    return false;
}

void AddUniqueString(std::vector<std::string>& vec, std::string_view val, size_t max_items = 64) {
    const std::string clean = utils::SanitizeSingleLine(val, 220);
    if (clean.empty()) return;
    for (const auto& existing : vec) {
        if (utils::ToLowerAscii(existing) == utils::ToLowerAscii(clean)) return;
    }
    if (vec.size() < max_items) vec.push_back(clean);
}

void AddUniquePair(std::vector<std::pair<std::string, std::string>>& vec,
                   std::string_view label,
                   std::string_view value) {
    const std::string cl = utils::SanitizeSingleLine(label, 80);
    const std::string cv = utils::Trim(value);
    if (cl.empty() || cv.empty()) return;
    for (const auto& p : vec) {
        if (p.second == cv) return;
    }
    vec.emplace_back(cl, cv);
}

void AddUniqueBreach(std::vector<EmailBreachRecord>& vec, const EmailBreachRecord& rec) {
    if (rec.source.empty()) return;
    const std::string key = utils::ToLowerAscii(rec.source);
    for (auto& existing : vec) {
        if (utils::ToLowerAscii(existing.source) == key) {
            if (existing.date.empty()) existing.date = rec.date;
            if (existing.exposed_data.empty()) existing.exposed_data = rec.exposed_data;
            if (existing.details.empty()) existing.details = rec.details;
            return;
        }
    }
    vec.push_back(rec);
}

void ExtractHandlesAndHints(std::string_view local, EmailIntel& out) {
    std::string base = utils::ToLowerAscii(local);
    const size_t plus_pos = base.find('+');
    if (plus_pos != std::string::npos) base = base.substr(0, plus_pos);

    auto valid_handle = [](std::string_view h) {
        if (h.size() < 2 || h.size() > 64) return false;
        for (unsigned char c : h) {
            if (!std::isalnum(c) && c != '.' && c != '_' && c != '-') return false;
        }
        return true;
    };

    if (valid_handle(local)) AddUniqueString(out.candidate_usernames, local, 8);
    if (valid_handle(base)) AddUniqueString(out.candidate_usernames, base, 8);

    std::string no_dots = base;
    no_dots.erase(std::remove(no_dots.begin(), no_dots.end(), '.'), no_dots.end());
    if (valid_handle(no_dots)) AddUniqueString(out.candidate_usernames, no_dots, 8);

    std::string no_sep = no_dots;
    no_sep.erase(std::remove(no_sep.begin(), no_sep.end(), '_'), no_sep.end());
    no_sep.erase(std::remove(no_sep.begin(), no_sep.end(), '-'), no_sep.end());
    if (valid_handle(no_sep)) AddUniqueString(out.candidate_usernames, no_sep, 8);

    std::string trimmed_digits = base;
    while (!trimmed_digits.empty() && std::isdigit(static_cast<unsigned char>(trimmed_digits.back()))) {
        trimmed_digits.pop_back();
    }
    while (!trimmed_digits.empty() &&
           (trimmed_digits.back() == '.' || trimmed_digits.back() == '_' || trimmed_digits.back() == '-')) {
        trimmed_digits.pop_back();
    }
    if (trimmed_digits.size() >= 3 && valid_handle(trimmed_digits)) {
        AddUniqueString(out.candidate_usernames, trimmed_digits, 8);
    }

    std::vector<std::string> name_words;
    std::string cur_alpha;
    std::string year_hint;
    std::string cur_digits;
    for (unsigned char c : base) {
        if (std::isalpha(c)) {
            cur_alpha.push_back(static_cast<char>(c));
        } else {
            if (cur_alpha.size() >= 2) {
                cur_alpha[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(cur_alpha[0])));
                name_words.push_back(cur_alpha);
            }
            cur_alpha.clear();
        }
        if (std::isdigit(c)) {
            cur_digits.push_back(static_cast<char>(c));
        } else {
            if (cur_digits.size() == 4) {
                const int y = std::atoi(cur_digits.c_str());
                if (y >= 1950 && y <= 2029) year_hint = cur_digits;
            }
            cur_digits.clear();
        }
    }
    if (cur_alpha.size() >= 2) {
        cur_alpha[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(cur_alpha[0])));
        name_words.push_back(cur_alpha);
    }
    if (cur_digits.size() == 4) {
        const int y = std::atoi(cur_digits.c_str());
        if (y >= 1950 && y <= 2029) year_hint = cur_digits;
    }

    if (!out.is_role_account && name_words.size() >= 2) {
        std::string hint = name_words[0] + " " + name_words[1];
        if (!year_hint.empty()) hint += " (год/суффикс: " + year_hint + ")";
        out.inferred_name_hint = hint;
    } else if (!year_hint.empty()) {
        out.inferred_name_hint = "Числовой маркер: " + year_hint;
    }
}

std::string UrlDecodeText(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            const int hi = hex_val(s[i + 1]);
            const int lo = hex_val(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        } else if (s[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string FormatUnixUtc(std::string_view ts_str) {
    if (ts_str.empty()) return {};
    long long ts = 0;
    try {
        ts = std::stoll(std::string(ts_str));
    } catch (...) {
        return {};
    }
    if (ts <= 0) return {};
    std::time_t tt = static_cast<std::time_t>(ts);
    std::tm tm_utc{};
    if (gmtime_s(&tm_utc, &tt) != 0) return {};
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d UTC",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min);
    return std::string(buf);
}

std::vector<std::string_view> SplitFields(std::string_view line, char sep) {
    std::vector<std::string_view> parts;
    size_t pos = 0;
    while (pos <= line.size()) {
        const size_t next = line.find(sep, pos);
        if (next == std::string_view::npos) {
            parts.push_back(line.substr(pos));
            break;
        }
        parts.push_back(line.substr(pos, next - pos));
        pos = next + 1;
    }
    return parts;
}

}

void ParseGravatarJson(std::string_view json_body, std::string_view hash_hex, EmailIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object() || !j.contains("entry") || !j["entry"].is_array() ||
        j["entry"].empty() || !j["entry"][0].is_object()) {
        return;
    }
    const auto& e = j["entry"][0];
    out.gravatar_found = true;
    out.gravatar_url = jutil::GetStr(e, "profileUrl", 200);
    if (out.gravatar_url.empty() && !hash_hex.empty()) {
        out.gravatar_url = "https://gravatar.com/" + std::string(hash_hex);
    }
    out.gravatar_username = jutil::GetStr(e, "preferredUsername", 80);
    out.gravatar_name = jutil::GetStr(e, "displayName", 120);
    if (out.gravatar_name.empty() && e.contains("name") && e["name"].is_object()) {
        out.gravatar_name = jutil::GetStr(e["name"], "formatted", 120);
    }
    out.gravatar_bio = jutil::GetStr(e, "aboutMe", 220);
    out.gravatar_location = jutil::GetStr(e, "currentLocation", 120);

    const std::string job = jutil::GetStr(e, "job_title", 80);
    const std::string comp = jutil::GetStr(e, "company", 80);
    if (!job.empty() && !comp.empty()) out.gravatar_job = job + " @ " + comp;
    else if (!job.empty()) out.gravatar_job = job;
    else if (!comp.empty()) out.gravatar_job = comp;

    if (!out.gravatar_username.empty()) {
        AddUniqueString(out.candidate_usernames, out.gravatar_username, 8);
    }

    if (e.contains("accounts") && e["accounts"].is_array()) {
        for (const auto& acc : e["accounts"]) {
            if (!acc.is_object()) continue;
            std::string net = jutil::GetStr(acc, "name", 60);
            if (net.empty()) net = jutil::GetStr(acc, "shortname", 60);
            if (net.empty()) net = jutil::GetStr(acc, "domain", 60);
            std::string uname = jutil::GetStr(acc, "username", 60);
            if (uname.empty()) uname = jutil::GetStr(acc, "display", 60);
            const std::string url = jutil::GetStr(acc, "url", 220);
            if (!url.empty()) {
                std::string label = net + (uname.empty() ? "" : (" (" + uname + ")"));
                AddUniquePair(out.gravatar_accounts, label, url);
            }
        }
    }
    if (e.contains("urls") && e["urls"].is_array()) {
        for (const auto& u : e["urls"]) {
            if (!u.is_object()) continue;
            std::string title = jutil::GetStr(u, "title", 60);
            const std::string val = jutil::GetStr(u, "value", 220);
            if (!val.empty()) {
                AddUniquePair(out.gravatar_accounts, title.empty() ? "Website" : title, val);
            }
        }
    }
}

void ParseXposedOrNotAnalyticsJson(std::string_view json_body, EmailIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object()) return;

    if (j.contains("BreachMetrics") && j["BreachMetrics"].is_object()) {
        out.breach_checked = true;
        const auto& bm = j["BreachMetrics"];
        if (bm.contains("risk") && bm["risk"].is_array() && !bm["risk"].empty() && bm["risk"][0].is_object()) {
            out.risk_label = jutil::GetStr(bm["risk"][0], "risk_label", 40);
            out.risk_score = static_cast<int>(jutil::GetInt(bm["risk"][0], "risk_score", 0));
        }
    }

    if (j.contains("ExposedBreaches") && j["ExposedBreaches"].is_object()) {
        out.breach_checked = true;
        const auto& eb = j["ExposedBreaches"];
        if (eb.contains("breaches_details") && eb["breaches_details"].is_array()) {
            for (const auto& b : eb["breaches_details"]) {
                if (!b.is_object()) continue;
                EmailBreachRecord rec;
                rec.source = jutil::GetStr(b, "breach", 90);
                const std::string bdom = jutil::GetStr(b, "domain", 90);
                if (!bdom.empty() && utils::ToLowerAscii(rec.source) != utils::ToLowerAscii(bdom)) {
                    rec.source += " (" + bdom + ")";
                }
                rec.date = jutil::GetStr(b, "xposed_date", 40);
                rec.exposed_data = jutil::GetStr(b, "xposed_data", 160);
                rec.details = jutil::GetStr(b, "details", 240);
                AddUniqueBreach(out.breaches, rec);
            }
        }
    }

    if (j.contains("ExposedPastes") && j["ExposedPastes"].is_object()) {
        const auto& ep = j["ExposedPastes"];
        if (ep.contains("pastes_details") && ep["pastes_details"].is_array()) {
            for (const auto& p : ep["pastes_details"]) {
                if (!p.is_object()) continue;
                EmailBreachRecord rec;
                std::string pid = jutil::GetStr(p, "pasteId", 80);
                if (pid.empty()) continue;
                rec.source = "Paste: " + pid;
                rec.date = jutil::GetStr(p, "xposed_date", 40);
                rec.exposed_data = "Public Paste Dump";
                AddUniqueBreach(out.breaches, rec);
            }
        }
    }
}

void ParseXposedOrNotCheckJson(std::string_view json_body, EmailIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object()) return;
    if (j.contains("Error")) {
        out.breach_checked = true;
        return;
    }
    if (j.contains("breaches") && j["breaches"].is_array()) {
        out.breach_checked = true;
        for (const auto& group : j["breaches"]) {
            if (!group.is_array()) continue;
            for (const auto& item : group) {
                if (!item.is_string()) continue;
                EmailBreachRecord rec;
                rec.source = utils::SanitizeSingleLine(item.get<std::string>(), 90);
                rec.exposed_data = "XposedOrNot Index";
                AddUniqueBreach(out.breaches, rec);
            }
        }
    }
}

void ParseLeakCheckJson(std::string_view json_body, EmailIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object()) return;
    if (!jutil::GetBool(j, "success", false)) return;

    out.breach_checked = true;
    out.leakcheck_count = static_cast<int>(jutil::GetInt(j, "found", 0));

    if (j.contains("fields") && j["fields"].is_array()) {
        for (const auto& f : j["fields"]) {
            if (f.is_string()) AddUniqueString(out.exposed_fields, f.get<std::string>(), 40);
        }
    }
    if (j.contains("sources") && j["sources"].is_array()) {
        for (const auto& s : j["sources"]) {
            if (!s.is_object()) continue;
            EmailBreachRecord rec;
            rec.source = jutil::GetStr(s, "name", 90);
            rec.date = jutil::GetStr(s, "date", 32);
            rec.exposed_data = "LeakCheck Index";
            AddUniqueBreach(out.breaches, rec);
        }
    }
}

void ParseHudsonRockJson(std::string_view json_body, EmailIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object()) return;

    out.stealer_intel_checked = true;
    const std::string msg = jutil::GetStr(j, "message", 220);
    if (j.contains("stealers") && j["stealers"].is_array() && !j["stealers"].empty()) {
        out.stealer_intel_found = true;
        for (const auto& st : j["stealers"]) {
            if (!st.is_object()) continue;
            EmailStealerEntry entry;
            entry.date_compromised = jutil::GetStr(st, "date_compromised", 40);
            if (entry.date_compromised.size() >= 10 && entry.date_compromised[10] == 'T') {
                entry.date_compromised = entry.date_compromised.substr(0, 10);
            }
            entry.computer_name = jutil::GetStr(st, "computer_name", 80);
            entry.operating_system = jutil::GetStr(st, "operating_system", 90);
            entry.ip = jutil::GetStr(st, "ip", 64);
            entry.corporate_services = static_cast<int>(jutil::GetInt(st, "total_corporate_services", 0));
            entry.user_services = static_cast<int>(jutil::GetInt(st, "total_user_services", 0));
            if (st.contains("antiviruses") && st["antiviruses"].is_array()) {
                for (const auto& av : st["antiviruses"]) {
                    if (av.is_string()) AddUniqueString(entry.antiviruses, av.get<std::string>(), 8);
                }
            }
            out.stealer_entries.push_back(std::move(entry));
            if (out.stealer_entries.size() >= 12) break;
        }
        out.stealer_intel_summary = "Обнаружены заражения стиллерами (" +
                                    std::to_string(out.stealer_entries.size()) + ")";
        if (!msg.empty()) out.stealer_intel_summary += " — " + msg;
    } else {
        out.stealer_intel_found = false;
        out.stealer_intel_summary = msg.empty() ? "В индексах стиллеров не обнаружен" : msg;
    }
}

void ParseHkpIndex(std::string_view body,
                   std::string_view keyserver_label,
                   std::string_view target_email,
                   EmailIntel& out,
                   bool is_proton) {
    if (body.empty()) return;

    struct RawKey {
        std::string key_id;
        std::string created_date;
        bool revoked = false;
        std::vector<std::string> uids;
    };

    std::vector<RawKey> parsed;
    RawKey current;
    bool in_key = false;

    size_t pos = 0;
    while (pos < body.size()) {
        size_t nl = body.find('\n', pos);
        if (nl == std::string_view::npos) nl = body.size();
        std::string_view line = body.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;

        if (line.rfind("pub:", 0) == 0) {
            if (in_key && !current.key_id.empty()) parsed.push_back(current);
            current = RawKey{};
            in_key = true;
            auto f = SplitFields(line, ':');
            if (f.size() > 1) {
                current.key_id = utils::SanitizeSingleLine(f[1], 48);
                if (current.key_id.size() > 16) {
                    current.key_id = current.key_id.substr(current.key_id.size() - 16);
                }
            }
            if (f.size() > 4) current.created_date = FormatUnixUtc(f[4]);
            if (f.size() > 6 && f[6].find('r') != std::string_view::npos) current.revoked = true;
        } else if (line.rfind("uid:", 0) == 0 && in_key) {
            auto f = SplitFields(line, ':');
            if (f.size() > 1 && !f[1].empty()) {
                const std::string decoded = utils::SanitizeSingleLine(UrlDecodeText(f[1]), 160);
                if (!decoded.empty()) current.uids.push_back(decoded);
            }
        }
    }
    if (in_key && !current.key_id.empty()) parsed.push_back(current);

    for (const auto& k : parsed) {
        if (k.revoked) continue;
        if (is_proton) {
            out.proton_account_found = true;
            if (out.proton_key_created.empty() && !k.created_date.empty()) {
                out.proton_key_created = k.created_date;
            }
        }

        EmailPgpKeyInfo info;
        info.keyserver = std::string(keyserver_label);
        info.key_id = k.key_id;
        info.created_date = k.created_date;

        const bool noisy_key = !is_proton && k.uids.size() > 20;
        for (const auto& uid : k.uids) {
            if (!noisy_key || target_email.empty() || utils::ContainsInsensitive(uid, target_email)) {
                AddUniqueString(info.uids, uid, 10);
            }
        }
        if (noisy_key && info.uids.empty() && !k.uids.empty()) {
            AddUniqueString(info.uids, k.uids.front(), 2);
        }

        bool dup = false;
        for (const auto& ex : out.pgp_keys) {
            if (ex.key_id == info.key_id && ex.keyserver == info.keyserver) {
                dup = true;
                break;
            }
        }
        if (!dup && out.pgp_keys.size() < 12) {
            out.pgp_keys.push_back(std::move(info));
        }
    }
}

void ParseWebFingerJson(std::string_view json_body, EmailIntel& out) {
    auto j = nlohmann::json::parse(json_body, nullptr, false);
    if (!j.is_object() || !j.contains("links") || !j["links"].is_array()) return;

    for (const auto& link : j["links"]) {
        if (!link.is_object()) continue;
        const std::string rel = jutil::GetStr(link, "rel", 120);
        const std::string href = jutil::GetStr(link, "href", 240);
        if (href.rfind("http://", 0) != 0 && href.rfind("https://", 0) != 0) continue;

        if (rel.find("profile-page") != std::string::npos || rel == "self" ||
            rel.find("avatar") != std::string::npos) {
            std::string label = "Profile";
            if (rel == "self") label = "ActivityPub Actor";
            else if (rel.find("avatar") != std::string::npos) label = "WebFinger Avatar";
            AddUniquePair(out.webfinger_links, label, href);
        }
    }
}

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

    out.canonical_email = BuildCanonicalEmail(out.local_part, out.domain);
    out.canonical_md5 = (out.canonical_email != out.email)
                            ? utils::ComputeMd5Hex(out.canonical_email)
                            : out.md5_hash;
    out.is_disposable = IsDisposableDomain(out.domain);
    out.is_role_account = IsRolePrefix(out.local_part);
    ExtractHandlesAndHints(out.local_part, out);

    const network::DnsBundle dns = network::QueryDnsAll(out.domain);
    out.domain_ipv4 = dns.a;
    out.mx_records = dns.mx;
    out.provider_hint = InferMailProvider(out.domain, out.mx_records);

    if (out.is_disposable) {
        out.domain_category = "Одноразовый / Временный сервис";
    } else if (IsFreeWebmailDomain(out.domain)) {
        out.domain_category = "Публичный почтовый провайдер";
    } else if (IsEduOrGovDomain(out.domain)) {
        out.domain_category = "Академический / Государственный домен";
    } else {
        out.domain_category = "Корпоративный / Собственный домен";
    }

    for (const auto& txt : dns.txt) {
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
    for (const auto& txt : network::QueryDnsTxt("default._bimi." + out.domain)) {
        if (utils::ContainsInsensitive(txt, "v=bimi1")) {
            out.has_bimi = true;
            break;
        }
    }
    for (const auto& txt : network::QueryDnsTxt("_mta-sts." + out.domain)) {
        if (utils::ContainsInsensitive(txt, "v=stsv1")) {
            out.has_mta_sts = true;
            break;
        }
    }

    static constexpr const char* kDkimSelectors[] = {
        "google", "selector1", "selector2", "mail", "dkim", "s1", "s2", "k1",
        "k2", "default", "yandex", "mailru", "protonmail", "protonmail2", "zoho",
        "amazonses", "sendgrid"
    };
    for (const char* sel : kDkimSelectors) {
        if (cancel_flag && cancel_flag->load()) return out;
        auto recs = network::QueryDnsTxt(std::string(sel) + "._domainkey." + out.domain);
        if (!recs.empty()) {
            out.dkim_selectors.push_back(std::string(sel) + "._domainkey");
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    HttpRequestOptions req_opts;
    req_opts.timeout_ms = settings.timeout_ms;
    req_opts.user_agent = settings.user_agent;
    req_opts.cancel_flag = cancel_flag;

    HttpRequestOptions short_opts = req_opts;
    short_opts.timeout_ms = std::min(settings.timeout_ms, 3000);

    HttpRequestOptions fast_opts = req_opts;
    fast_opts.timeout_ms = std::min(settings.timeout_ms, 2500);

    std::string grav_body;
    std::string grav_hash_used = out.md5_hash;
    std::string gh_body;
    std::string hr_body;
    std::string xon_analytics_body;
    std::string xon_check_body;
    std::string leakcheck_body;
    bool vks_ok = false;
    std::string ubuntu_hkp_body;
    std::string proton_hkp_body;
    std::string webfinger_body;

    bool mx_has_proton = false;
    for (const auto& mx : out.mx_records) {
        if (utils::ContainsInsensitive(mx, "protonmail")) {
            mx_has_proton = true;
            break;
        }
    }
    const bool check_proton =
        (out.domain == "proton.me" || out.domain == "protonmail.com" ||
         out.domain == "pm.me" || out.domain == "protonmail.ch" ||
         mx_has_proton);
    const bool check_webfinger = (!IsFreeWebmailDomain(out.domain) && !out.is_disposable);

    std::vector<std::thread> workers;
    workers.emplace_back([&]() {
        if (out.md5_hash.empty()) return;
        HttpResponse r = HttpGet("https://en.gravatar.com/" + out.md5_hash + ".json", req_opts);
        if (r.ok && r.status_code == 200) {
            grav_body = std::move(r.body);
            return;
        }
        if (out.canonical_md5 != out.md5_hash && !(cancel_flag && cancel_flag->load())) {
            HttpResponse r2 = HttpGet("https://en.gravatar.com/" + out.canonical_md5 + ".json", req_opts);
            if (r2.ok && r2.status_code == 200) {
                grav_body = std::move(r2.body);
                grav_hash_used = out.canonical_md5;
            }
        }
    });
    workers.emplace_back([&]() {
        const std::string gh_url =
            "https://api.github.com/search/users?q=" + utils::UrlEncode(out.email + " in:email");
        HttpResponse r = HttpGet(gh_url, req_opts);
        if (r.ok && r.status_code == 200) gh_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        const std::string hr_url =
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=" +
            utils::UrlEncode(out.email);
        HttpResponse r = HttpGet(hr_url, req_opts);
        if (r.ok && r.status_code == 200) hr_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        const std::string xa_url =
            "https://api.xposedornot.com/v1/breach-analytics?email=" + utils::UrlEncode(out.email);
        HttpResponse r = HttpGet(xa_url, req_opts);
        if (r.ok && r.status_code == 200) {
            xon_analytics_body = std::move(r.body);
        } else if (!(cancel_flag && cancel_flag->load())) {
            HttpResponse r2 = HttpGet(
                "https://api.xposedornot.com/v1/check-email/" + utils::UrlEncode(out.email), short_opts);
            if (r2.ok && (r2.status_code == 200 || r2.status_code == 404)) {
                xon_check_body = std::move(r2.body);
            }
        }
    });
    workers.emplace_back([&]() {
        const std::string lc_url =
            "https://leakcheck.io/api/public?check=" + utils::UrlEncode(out.email);
        HttpResponse r = HttpGet(lc_url, req_opts);
        if (r.ok && r.status_code == 200) leakcheck_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet(
            "https://keys.openpgp.org/vks/v1/by-email/" + utils::UrlEncode(out.email), short_opts);
        vks_ok = (r.ok && r.status_code == 200 && r.body.find("PGP PUBLIC KEY") != std::string::npos);
    });
    workers.emplace_back([&]() {
        HttpResponse r2 = HttpGet(
            "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=" +
                utils::UrlEncode(out.email),
            short_opts);
        if (r2.ok && r2.status_code == 200) ubuntu_hkp_body = std::move(r2.body);
    });
    if (check_proton) {
        workers.emplace_back([&]() {
            HttpResponse r = HttpGet(
                "https://api.protonmail.ch/pks/lookup?op=index&search=" + utils::UrlEncode(out.email),
                fast_opts);
            if (r.ok && r.status_code == 200) proton_hkp_body = std::move(r.body);
        });
    }
    if (check_webfinger) {
        workers.emplace_back([&]() {
            const std::string wf_url =
                "https://" + out.domain + "/.well-known/webfinger?resource=acct:" +
                utils::UrlEncode(out.email);
            HttpResponse r = HttpGet(wf_url, fast_opts);
            if (r.ok && r.status_code == 200) webfinger_body = std::move(r.body);
        });
    }

    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    if (!grav_body.empty()) ParseGravatarJson(grav_body, grav_hash_used, out);

    if (!gh_body.empty()) {
        auto j = nlohmann::json::parse(gh_body, nullptr, false);
        if (j.is_object() && j.contains("items") && j["items"].is_array()) {
            for (const auto& item : j["items"]) {
                if (!item.is_object()) continue;
                const std::string login = jutil::GetStr(item, "login", 80);
                const std::string html_url = jutil::GetStr(item, "html_url", 180);
                if (!login.empty()) {
                    out.github_accounts.push_back(login + " (" + html_url + ")");
                    AddUniqueString(out.candidate_usernames, login, 8);
                }
            }
        }
    }

    if (!hr_body.empty()) ParseHudsonRockJson(hr_body, out);
    if (!xon_analytics_body.empty()) ParseXposedOrNotAnalyticsJson(xon_analytics_body, out);
    if (!xon_check_body.empty()) ParseXposedOrNotCheckJson(xon_check_body, out);
    if (!leakcheck_body.empty()) ParseLeakCheckJson(leakcheck_body, out);

    out.pgp_vks_verified = vks_ok;
    if (!proton_hkp_body.empty()) {
        ParseHkpIndex(proton_hkp_body, "Proton HKP", out.email, out, true);
    }
    if (!ubuntu_hkp_body.empty()) {
        ParseHkpIndex(ubuntu_hkp_body, "Ubuntu Keyserver", out.email, out, false);
    }
    if (!webfinger_body.empty()) ParseWebFingerJson(webfinger_body, out);

    const std::string q_email = utils::UrlEncode("\"" + out.email + "\"");
    const std::string q_canon = utils::UrlEncode("\"" + out.canonical_email + "\"");
    const std::string gl = utils::SearchCountryGoogleGl(settings.country);
    const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
    const std::string ya_dom = utils::SearchCountryYandexDomain(settings.country);

    std::string social_sites = "(site:vk.com OR site:t.me OR site:ok.ru OR site:habr.com OR site:github.com OR site:linkedin.com)";
    if (settings.country == SearchCountry::Belarus) {
        social_sites = "(site:kufar.by OR site:onliner.by OR site:rabota.by OR site:vk.com OR site:t.me OR site:linkedin.com)";
    } else if (settings.country == SearchCountry::Ukraine) {
        social_sites = "(site:olx.ua OR site:work.ua OR site:rabota.ua OR site:dou.ua OR site:t.me OR site:linkedin.com)";
    } else if (settings.country == SearchCountry::Kazakhstan) {
        social_sites = "(site:olx.kz OR site:hh.kz OR site:kolesa.kz OR site:vk.com OR site:t.me OR site:linkedin.com)";
    }

    out.osint_links.emplace_back("Gravatar Avatar Check", "https://www.gravatar.com/avatar/" + grav_hash_used + "?d=404");
    out.osint_links.emplace_back("Google Dork", "https://www.google.com/search?q=" + q_email + gl_param);
    if (out.canonical_email != out.email) {
        out.osint_links.emplace_back("Google Canonical", "https://www.google.com/search?q=" + q_canon + gl_param);
    }
    out.osint_links.emplace_back("Yandex (" + ya_dom + ")", "https://" + ya_dom + "/search/?text=" + q_email);
    out.osint_links.emplace_back("Google: Соцсети/Форумы", "https://www.google.com/search?q=" + q_email + "+" + utils::UrlEncode(social_sites) + gl_param);
    out.osint_links.emplace_back("Google: Документы (PDF/XLS)", "https://www.google.com/search?q=" + q_email + "+" + utils::UrlEncode("(filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:txt)") + gl_param);
    out.osint_links.emplace_back("GitHub Code & Commits", "https://github.com/search?q=" + q_email + "&type=commits");
    out.osint_links.emplace_back("Paste Sites Dork", "https://www.google.com/search?q=" + q_email + "+" + utils::UrlEncode("(site:pastebin.com OR site:gist.github.com OR site:rentry.co)"));
    out.osint_links.emplace_back("DuckDuckGo Search", "https://duckduckgo.com/?q=" + q_email);
    out.osint_links.emplace_back("HaveIBeenPwned", "https://haveibeenpwned.com/unifiedsearch/" + utils::UrlEncode(out.email));
    out.osint_links.emplace_back("Epieos Lookup", "https://epieos.com/?q=" + utils::UrlEncode(out.email) + "&t=email");
    out.osint_links.emplace_back("Keys.OpenPGP.org", "https://keys.openpgp.org/search?q=" + utils::UrlEncode(out.email));
    out.osint_links.emplace_back("Ubuntu PGP Index", "https://keyserver.ubuntu.com/pks/lookup?search=" + utils::UrlEncode(out.email) + "&fingerprint=on&op=index");

    return out;
}

}
