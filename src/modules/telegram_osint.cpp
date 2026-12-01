#include "modules/telegram_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <string>
#include <vector>

namespace osint::telegram {

namespace {

std::string StripHtmlTags(std::string_view html) {
    std::string out;
    out.reserve(html.size());
    bool in_tag = false;
    for (size_t i = 0; i < html.size(); ++i) {
        char c = html[i];
        if (c == '<') {
            if (i + 3 < html.size() &&
                (html[i + 1] == 'b' || html[i + 1] == 'B') &&
                (html[i + 2] == 'r' || html[i + 2] == 'R')) {
                out.push_back(' ');
            }
            in_tag = true;
            continue;
        }
        if (c == '>') {
            in_tag = false;
            continue;
        }
        if (!in_tag) {
            out.push_back(c);
        }
    }
    return utils::DecodeHtmlEntities(out);
}

std::string ExtractByClass(std::string_view html, std::string_view class_name, size_t max_len = 400) {
    size_t pos = 0;
    while ((pos = html.find(class_name, pos)) != std::string_view::npos) {
        size_t tag_start = html.rfind('<', pos);
        size_t tag_end = html.find('>', pos);
        if (tag_start == std::string_view::npos || tag_end == std::string_view::npos) break;

        size_t space = html.find_first_of(" \t\r\n>", tag_start + 1);
        std::string_view tag_name = (space != std::string_view::npos && space > tag_start + 1)
            ? html.substr(tag_start + 1, space - tag_start - 1)
            : std::string_view{};

        if (!tag_name.empty()) {
            std::string close_tag = "</" + std::string(tag_name) + ">";
            size_t close_pos = html.find(close_tag, tag_end + 1);
            if (close_pos != std::string_view::npos) {
                std::string inner = StripHtmlTags(html.substr(tag_end + 1, close_pos - tag_end - 1));
                return utils::SanitizeSingleLine(inner, max_len);
            }
        }
        pos = tag_end + 1;
    }
    return {};
}

std::vector<std::string> ExtractPosts(std::string_view channel_html, size_t max_posts = 20) {
    std::vector<std::string> posts;
    const std::string_view marker = "tgme_widget_message_text";
    size_t pos = 0;
    while (posts.size() < max_posts && (pos = channel_html.find(marker, pos)) != std::string_view::npos) {
        size_t gt = channel_html.find('>', pos);
        if (gt == std::string_view::npos) break;

        int depth = 1;
        size_t scan = gt + 1;
        while (scan < channel_html.size() && depth > 0) {
            size_t next_open = channel_html.find("<div", scan);
            size_t next_close = channel_html.find("</div>", scan);
            if (next_close == std::string_view::npos) break;
            if (next_open != std::string_view::npos && next_open < next_close) {
                ++depth;
                scan = next_open + 4;
            } else {
                --depth;
                if (depth == 0) {
                    std::string clean = utils::SanitizeSingleLine(
                        StripHtmlTags(channel_html.substr(gt + 1, next_close - gt - 1)), 280);
                    if (!clean.empty()) posts.push_back(std::move(clean));
                }
                scan = next_close + 6;
            }
        }
        pos = scan;
    }
    return posts;
}

void ExtractPhonesFromText(std::string_view text, std::set<std::string>& out) {
    for (size_t i = 0; i < text.size(); ++i) {
        char c = text[i];
        bool starts_plus = (c == '+');
        bool starts_eight = (c == '8' && (i == 0 || !std::isdigit(static_cast<unsigned char>(text[i - 1]))));
        if (!starts_plus && !starts_eight) continue;
        if (starts_eight && i + 1 < text.size() && text[i + 1] != '9' && text[i + 1] != '(' && text[i + 1] != ' ' && text[i + 1] != '-') {
            continue;
        }

        size_t j = i;
        std::string raw;
        std::string digits;
        bool valid_run = true;
        while (j < text.size() && raw.size() < 26) {
            unsigned char ch = static_cast<unsigned char>(text[j]);
            if (std::isdigit(ch)) {
                raw.push_back(static_cast<char>(ch));
                digits.push_back(static_cast<char>(ch));
            } else if ((ch == '+' && j == i) || ch == ' ' || ch == '-' || ch == '(' || ch == ')') {
                raw.push_back(static_cast<char>(ch));
            } else {
                break;
            }
            ++j;
        }

        if (digits.size() >= 10 && digits.size() <= 15 && valid_run) {
            if (j < text.size() && std::isdigit(static_cast<unsigned char>(text[j]))) continue;
            if (starts_plus || (digits.size() == 11 && digits[0] == '8' && digits[1] == '9')) {
                out.insert(utils::Trim(raw));
                i = j > 0 ? j - 1 : i;
            }
        }
    }
}

void ExtractEmailsFromText(std::string_view text, std::set<std::string>& out) {
    auto is_email_char = [](unsigned char c) {
        return std::isalnum(c) || c == '.' || c == '_' || c == '-' || c == '+';
    };
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '@') continue;
        size_t l = i;
        while (l > 0 && is_email_char(static_cast<unsigned char>(text[l - 1]))) --l;
        size_t r = i + 1;
        while (r < text.size() && is_email_char(static_cast<unsigned char>(text[r]))) ++r;

        if (l < i && r > i + 3) {
            std::string cand(text.substr(l, r - l));
            size_t at = cand.find('@');
            std::string dom = cand.substr(at + 1);
            if (dom.find('.') != std::string::npos && dom.front() != '.' && dom.back() != '.') {
                out.insert(utils::ToLowerAscii(cand));
            }
        }
    }
}

void ExtractMentionsAndUrls(std::string_view text, std::string_view self_user, std::set<std::string>& mentions, std::set<std::string>& urls) {
    auto is_user_char = [](unsigned char c) {
        return std::isalnum(c) || c == '_';
    };
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '@' && (i == 0 || !is_user_char(static_cast<unsigned char>(text[i - 1])))) {
            size_t r = i + 1;
            while (r < text.size() && is_user_char(static_cast<unsigned char>(text[r]))) ++r;
            if (r - (i + 1) >= 4 && r - (i + 1) <= 32) {
                std::string m = std::string(text.substr(i + 1, r - i - 1));
                if (utils::ToLowerAscii(m) != utils::ToLowerAscii(self_user)) {
                    mentions.insert("@" + m);
                }
            }
        }
        if ((i + 8 < text.size() && text.compare(i, 8, "https://") == 0) ||
            (i + 7 < text.size() && text.compare(i, 7, "http://") == 0)) {
            size_t r = i;
            while (r < text.size() && !std::isspace(static_cast<unsigned char>(text[r])) &&
                   text[r] != '"' && text[r] != '\'' && text[r] != '<' && text[r] != '>') {
                ++r;
            }
            std::string u(text.substr(i, r - i));
            while (!u.empty() && (u.back() == '.' || u.back() == ',' || u.back() == ')')) u.pop_back();
            if (u.size() > 10) urls.insert(std::move(u));
            i = r > 0 ? r - 1 : i;
        }
    }
}

}

std::string NormalizeTelegramUsername(std::string_view raw_input) {
    std::string s = utils::Trim(raw_input);
    std::string low = utils::ToLowerAscii(s);
    for (std::string_view pref : {"https://t.me/s/", "http://t.me/s/", "https://t.me/", "http://t.me/", "t.me/s/", "t.me/", "https://telegram.me/", "telegram.me/"}) {
        if (low.rfind(pref, 0) == 0) {
            s = s.substr(pref.size());
            break;
        }
    }
    if (!s.empty() && s.front() == '@') s.erase(s.begin());
    size_t cut = s.find_first_of("/?# ");
    if (cut != std::string::npos) s = s.substr(0, cut);
    return utils::Trim(s);
}

TelegramIntel ParseTelegramHtml(
    std::string_view username,
    std::string_view profile_html,
    std::string_view channel_html,
    SearchCountry country) {
    TelegramIntel out;
    out.username = std::string(username);
    out.profile_url = "https://t.me/" + out.username;
    out.preview_url = "https://t.me/s/" + out.username;

    if (out.username.empty()) return out;

    const std::string title = ExtractByClass(profile_html, "tgme_page_title", 140);
    const std::string extra = ExtractByClass(profile_html, "tgme_page_extra", 120);
    const std::string desc = ExtractByClass(profile_html, "tgme_page_description", 400);
    const std::string action = ExtractByClass(profile_html, "tgme_action_button_new", 80);

    if (title.empty()) {
        out.exists = false;
        out.entity_type = "Не найден";
    } else {
        out.exists = true;
        out.display_name = title;
        out.extra_counter = extra;
        out.bio = desc;
        out.action_label = action;
        out.avatar_url = utils::ExtractMetaContent(profile_html, "og:image");

        if (utils::ContainsInsensitive(extra, "subscribers")) {
            out.entity_type = "Публичный канал";
        } else if (utils::ContainsInsensitive(extra, "members")) {
            out.entity_type = "Публичная группа";
        } else if (utils::ContainsInsensitive(action, "Start") || utils::ToLowerAscii(out.username).ends_with("bot")) {
            out.entity_type = "Telegram-бот";
        } else {
            out.entity_type = "Личный аккаунт";
        }
    }

    if (!channel_html.empty()) {
        out.recent_posts = ExtractPosts(channel_html, 20);
        if (out.bio.empty()) {
            out.bio = ExtractByClass(channel_html, "tgme_channel_info_description", 400);
        }
    }

    std::set<std::string> phones;
    std::set<std::string> emails;
    std::set<std::string> mentions;
    std::set<std::string> urls;

    auto scan_blob = [&](std::string_view blob) {
        if (blob.empty()) return;
        ExtractPhonesFromText(blob, phones);
        ExtractEmailsFromText(blob, emails);
        ExtractMentionsAndUrls(blob, out.username, mentions, urls);
    };

    scan_blob(out.display_name);
    scan_blob(out.bio);
    for (const auto& post : out.recent_posts) {
        scan_blob(post);
    }

    out.extracted_phones.assign(phones.begin(), phones.end());
    out.extracted_emails.assign(emails.begin(), emails.end());
    out.extracted_mentions.assign(mentions.begin(), mentions.end());
    out.extracted_urls.assign(urls.begin(), urls.end());

    const std::string at_handle = "@" + out.username;
    const std::string tme_handle = "t.me/" + out.username;

    std::string ya_phone_mask = "(\"+7\" | \"89\" | whatsapp | viber | тел | phone)";
    std::string ya_sites_mask = "(site:avito.ru | site:hh.ru | site:habr.com | site:vk.com | site:ok.ru)";
    if (country == SearchCountry::Belarus) {
        ya_phone_mask = "(\"+375\" | \"8029\" | \"8033\" | \"8044\" | viber | тел)";
        ya_sites_mask = "(site:kufar.by | site:onliner.by | site:rabota.by | site:vk.com)";
    } else if (country == SearchCountry::Ukraine) {
        ya_phone_mask = "(\"+380\" | \"067\" | \"050\" | \"093\" | viber | тел)";
        ya_sites_mask = "(site:olx.ua | site:work.ua | site:rabota.ua | site:prom.ua)";
    } else if (country == SearchCountry::Kazakhstan) {
        ya_phone_mask = "(\"+77\" | \"8701\" | \"8707\" | whatsapp | тел)";
        ya_sites_mask = "(site:olx.kz | site:kolesa.kz | site:hh.kz)";
    } else if (country == SearchCountry::Uzbekistan) {
        ya_phone_mask = "(\"+998\" | \"90\" | \"99\" | telegram | тел)";
        ya_sites_mask = "(site:olx.uz | site:hh.uz)";
    }

    const std::string gl = utils::SearchCountryGoogleGl(country);
    const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
    const std::string ya_dom = utils::SearchCountryYandexDomain(country);

    out.osint_links.emplace_back("Открыть t.me/" + out.username, out.profile_url);
    out.osint_links.emplace_back("Google (Все упоминания ника)",
                                 "https://www.google.com/search?q=" +
                                 utils::UrlEncode("\"" + at_handle + "\" OR \"" + tme_handle + "\" OR (" + out.username + " telegram)") + gl_param);
    out.osint_links.emplace_back("Yandex (" + ya_dom + "): Ник в сети",
                                 "https://" + ya_dom + "/search/?text=" +
                                 utils::UrlEncode("\"" + at_handle + "\" | \"" + tme_handle + "\" | (" + out.username + " telegram)"));
    out.osint_links.emplace_back("Bing Search",
                                 "https://www.bing.com/search?q=" + utils::UrlEncode("\"" + at_handle + "\" OR \"" + tme_handle + "\""));
    out.osint_links.emplace_back("DuckDuckGo Search",
                                 "https://duckduckgo.com/?q=" + utils::UrlEncode("\"" + at_handle + "\" OR \"" + tme_handle + "\""));
    out.osint_links.emplace_back("Yandex: Соцсети и Доски",
                                 "https://" + ya_dom + "/search/?text=" +
                                 utils::UrlEncode("(\"" + at_handle + "\" | \"" + tme_handle + "\" | \"" + out.username + "\") " + ya_sites_mask));
    out.osint_links.emplace_back("Yandex: Ник + Контакт/Тел",
                                 "https://" + ya_dom + "/search/?text=" +
                                 utils::UrlEncode("(\"" + at_handle + "\" | \"" + tme_handle + "\") " + ya_phone_mask));
    out.osint_links.emplace_back("TGStat", "https://tgstat.ru/channel/@" + out.username);
    out.osint_links.emplace_back("Telemetr", "https://telemetr.me/@" + out.username);

    return out;
}

TelegramIntel AnalyzeTelegramProfile(
    std::string_view raw_input,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    const std::string user = NormalizeTelegramUsername(raw_input);
    if (user.empty()) {
        return TelegramIntel{};
    }

    HttpRequestOptions opts;
    opts.timeout_ms = settings.timeout_ms;
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    HttpResponse prof_resp = HttpGet("https://t.me/" + utils::UrlEncode(user), opts);
    std::string chan_body;
    if (!(cancel_flag && cancel_flag->load())) {
        if (utils::ContainsInsensitive(prof_resp.body, "tgme_page_extra") &&
            (utils::ContainsInsensitive(prof_resp.body, "subscribers") ||
             utils::ContainsInsensitive(prof_resp.body, "Preview channel"))) {
            HttpResponse ch_resp = HttpGet("https://t.me/s/" + utils::UrlEncode(user), opts);
            if (ch_resp.ok && ch_resp.status_code == 200) {
                chan_body = std::move(ch_resp.body);
            }
        }
    }

    return ParseTelegramHtml(user, prof_resp.body, chan_body, settings.country);
}

}
