#include "modules/name_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"
#include "modules/dataset_intel.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <string>
#include <thread>
#include <vector>

namespace osint::names {

namespace {

std::string ToLowerUtf8(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (size_t i = 0; i < sv.size(); ++i) {
        const unsigned char b = static_cast<unsigned char>(sv[i]);
        if (b < 0x80) {
            out.push_back(static_cast<char>(std::tolower(b)));
            continue;
        }
        if (b == 0xD0 && i + 1 < sv.size()) {
            const unsigned char b2 = static_cast<unsigned char>(sv[i + 1]);
            if (b2 >= 0x90 && b2 <= 0x9F) {
                out.push_back(static_cast<char>(0xD0));
                out.push_back(static_cast<char>(b2 + 0x20));
                ++i;
                continue;
            }
            if (b2 >= 0xA0 && b2 <= 0xAF) {
                out.push_back(static_cast<char>(0xD1));
                out.push_back(static_cast<char>(b2 - 0x20));
                ++i;
                continue;
            }
            if (b2 == 0x81) {
                out.push_back(static_cast<char>(0xD1));
                out.push_back(static_cast<char>(0x91));
                ++i;
                continue;
            }
        }
        out.push_back(static_cast<char>(b));
    }
    return out;
}

std::string FoldYoUtf8(std::string_view low) {
    std::string out;
    out.reserve(low.size());
    for (size_t i = 0; i < low.size(); ++i) {
        const unsigned char b = static_cast<unsigned char>(low[i]);
        if (b == 0xD1 && i + 1 < low.size() && static_cast<unsigned char>(low[i + 1]) == 0x91) {
            out.push_back(static_cast<char>(0xD0));
            out.push_back(static_cast<char>(0xB5));
            ++i;
            continue;
        }
        out.push_back(static_cast<char>(b));
    }
    return out;
}

std::string TitleCaseToken(std::string_view sv) {
    if (sv.empty()) return {};
    std::string out = ToLowerUtf8(sv);
    const unsigned char b0 = static_cast<unsigned char>(out[0]);
    if (b0 < 0x80) {
        out[0] = static_cast<char>(std::toupper(b0));
    } else if (out.size() >= 2) {
        const unsigned char b1 = static_cast<unsigned char>(out[1]);
        if (b0 == 0xD0 && b1 >= 0xB0 && b1 <= 0xBF) {
            out[1] = static_cast<char>(b1 - 0x20);
        } else if (b0 == 0xD1 && b1 >= 0x80 && b1 <= 0x8F) {
            out[0] = static_cast<char>(0xD0);
            out[1] = static_cast<char>(b1 + 0x20);
        } else if (b0 == 0xD1 && b1 == 0x91) {
            out[0] = static_cast<char>(0xD0);
            out[1] = static_cast<char>(0x81);
        }
    }
    return out;
}

bool ContainsCyrillic(std::string_view sv) {
    for (unsigned char b : sv) {
        if (b == 0xD0 || b == 0xD1) return true;
    }
    return false;
}

bool EndsWith(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::vector<uint32_t> DecodeUtf8Codepoints(std::string_view s) {
    std::vector<uint32_t> cps;
    cps.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        const unsigned char b = static_cast<unsigned char>(s[i]);
        if (b < 0x80) {
            cps.push_back(b);
            ++i;
        } else if ((b & 0xE0) == 0xC0 && i + 1 < s.size()) {
            uint32_t cp = ((b & 0x1F) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3F);
            cps.push_back(cp);
            i += 2;
        } else if ((b & 0xF0) == 0xE0 && i + 2 < s.size()) {
            uint32_t cp = ((b & 0x0F) << 12) |
                          ((static_cast<unsigned char>(s[i + 1]) & 0x3F) << 6) |
                          (static_cast<unsigned char>(s[i + 2]) & 0x3F);
            cps.push_back(cp);
            i += 3;
        } else {
            cps.push_back(b);
            ++i;
        }
    }
    return cps;
}

bool IsBlacklistedWord(std::string_view low) {
    static constexpr const char* kStop[] = {
        "support", "admin", "administrator", "info", "noreply", "mailer", "postmaster",
        "webmaster", "hostmaster", "billing", "sales", "help", "service", "services",
        "team", "official", "news", "channel", "shop", "store", "market", "club",
        "group", "chat", "bot", "casino", "bet", "crypto", "btc", "ton", "usdt",
        "finance", "invest", "media", "agency", "studio", "project", "press", "office",
        "company", "corp", "inc", "llc", "ltd", "gmbh", "ooo", "zao", "oao", "test",
        "demo", "user", "guest", "null", "none", "unknown", "deleted", "private",
        "anonymous", "security", "root", "sysadmin", "dev", "developer", "manager",
        "contact", "feedback", "abuse", "order", "promo", "vip", "live", "online",
        "telegram", "whatsapp", "viber", "instagram", "vkontakte", "youtube", "tiktok",
        "github", "gitlab", "google", "yandex", "mail", "gmail", "proton", "moscow",
        "minsk", "kiev", "kyiv", "almaty", "astana", "warsaw", "berlin", "london",
        "dubai", "istanbul", "russia", "belarus", "ukraine", "kazakhstan",
        "поддержка", "админ", "администратор", "инфо", "новости", "канал", "магазин",
        "чат", "бот", "официальный", "официально", "сервис", "команда", "клуб",
        "группа", "проект", "компания", "агентство", "студия", "медиа", "крипто",
        "инвест", "доставка", "офис", "реклама", "заказ", "заказы", "менеджер",
        "директор", "купить", "продам", "работа", "вакансия", "тест", "пользователь",
        "удален", "удалён", "аноним", "связь", "контакт", "контакты", "помощь",
        "россия", "беларусь", "украина", "казахстан", "москва", "минск", "киев",
        "санкт-петербург", "петербург", "питер", "алматы", "астана", "варшава", "дубай",
        "digital", "labs", "global", "capital", "world", "blog", "radio", "music",
        "video", "photo", "games", "gaming", "sport", "auto", "moto", "home", "house",
        "realty", "travel", "food", "coffee", "bar", "app", "pro", "top", "best",
        "real", "true", "free", "new", "old", "big", "dark", "red", "blue", "black",
        "white", "gold", "silver", "cyber", "hack", "hacker", "ghost", "shadow",
        "wolf", "fox", "cat", "dog", "bear", "dragon", "king", "queen", "lord",
        "master", "gamer", "coder", "ninja", "guru", "star", "fire", "ice", "storm",
        "moon", "sun", "sky", "wiki", "botnet", "cloud", "server", "network", "system",
        "software", "design", "art", "film", "movie", "book", "books", "tech", "code",
        "блог", "радио", "музыка", "видео", "фото", "игры", "спорт", "авто", "дом",
        "недвижимость", "еда", "кофе", "бар", "лучший", "новый", "старый", "черный",
        "белый", "красный", "синий", "кибер", "волк", "лис", "кот", "король", "мастер",
        "дизайн", "искусство", "кино", "книги", "техника", "код", "система", "облако"
    };
    for (const char* w : kStop) {
        if (low == w) return true;
    }
    return false;
}

static constexpr const char* kFirstNames[] = {
    "александр", "александра", "алексей", "алена", "алёна", "алина", "алиса",
    "алла", "анастасия", "анатолий", "ангелина", "андрей", "анна", "антон",
    "аркадий", "арсен", "арсений", "артем", "артём", "артур", "богдан",
    "борис", "вадим", "валентин", "валентина", "валерий", "валерия", "василий",
    "вера", "вероника", "виктор", "виктория", "виталий", "влад", "владимир",
    "владислав", "вячеслав", "галина", "геннадий", "георгий", "герман", "глеб",
    "григорий", "давид", "дамир", "даниил", "данил", "данила", "дарья", "денис",
    "диана", "дмитрий", "ева", "евгений", "евгения", "егор", "екатерина", "елена",
    "елизавета", "жанна", "захар", "зинаида", "иван", "игорь", "илья", "инна",
    "ирина", "карина", "кира", "кирилл", "константин", "кристина", "ксения",
    "лариса", "лев", "леонид", "лидия", "любовь", "людмила", "макар", "максим",
    "марат", "маргарита", "марина", "мария", "марк", "матвей", "милана", "михаил",
    "надежда", "наталья", "наталия", "никита", "николай", "нина", "оксана", "олег",
    "олеся", "ольга", "павел", "петр", "пётр", "полина", "роман", "ростислав",
    "руслан", "рустам", "савелий", "светлана", "святослав", "семен", "семён",
    "сергей", "софия", "софья", "станислав", "степан", "таисия", "тамара",
    "татьяна", "тимофей", "тимур", "ульяна", "федор", "фёдор", "филипп",
    "эдуард", "юлия", "юрий", "яна", "ярослав",
    "саша", "дима", "леша", "лёша", "вова", "женя", "миша", "сережа", "серёжа",
    "паша", "ваня", "коля", "катя", "настя", "маша", "лена", "даша", "аня", "оля",
    "таня", "наташа", "юра", "макс",
    "alexander", "alexandra", "alexey", "aleksey", "alex", "alena", "alina", "alisa",
    "alla", "anastasia", "anatoly", "angelina", "andrey", "andrei", "andrew", "anna",
    "anton", "arkady", "arsen", "arseniy", "artem", "artyom", "artur", "arthur",
    "bogdan", "boris", "vadim", "valentin", "valentina", "valery", "valeria", "vasily",
    "vera", "veronika", "viktor", "victor", "viktoria", "victoria", "vitaly", "vitaliy",
    "vlad", "vladimir", "vladislav", "vyacheslav", "galina", "gennady", "georgy",
    "george", "gleb", "grigory", "gregory", "david", "damir", "daniil", "danil",
    "daniel", "daria", "darya", "denis", "dennis", "diana", "dmitry", "dmitriy", "dima",
    "eva", "evgeny", "evgeniy", "evgenia", "egor", "ekaterina", "elena", "elizaveta",
    "zhanna", "zakhar", "ivan", "igor", "ilya", "inna", "irina", "karina", "kira",
    "kirill", "konstantin", "kristina", "ksenia", "larisa", "lev", "leonid", "leo",
    "lyudmila", "maksim", "maxim", "max", "marat", "margarita", "marina", "maria",
    "mary", "mark", "matvey", "matthew", "mikhail", "michael", "mike", "nadezhda",
    "natalia", "natalya", "nikita", "nikolay", "nikolai", "nick", "nicholas", "nina",
    "oksana", "oleg", "olesya", "olga", "pavel", "paul", "petr", "peter", "polina",
    "roman", "rostislav", "ruslan", "rustam", "svetlana", "semyon", "sergey", "sergei",
    "sofia", "sophia", "stanislav", "stepan", "stephen", "steven", "tamara", "tatiana",
    "tatyana", "timofey", "timur", "ulyana", "fedor", "philip", "eduard", "edward",
    "julia", "yulia", "yuri", "yuriy", "yana", "yaroslav", "john", "james", "robert",
    "william", "richard", "thomas", "charles", "christopher", "sarah", "emily", "emma",
    "olivia", "hannah", "kate", "katherine", "sam", "samuel", "ben", "benjamin", "linus",
    "sasha", "misha", "pasha", "vanya", "kolya", "katya", "nastya", "masha", "lena", "dasha"
};

bool IsKnownFirstName(std::string_view low) {
    const std::string folded = FoldYoUtf8(low);
    for (const char* n : kFirstNames) {
        if (low == n || folded == n) return true;
    }
    return false;
}

bool HasPatronymicSuffix(std::string_view low) {
    static constexpr const char* kPat[] = {
        "ович", "евич", "овна", "евна", "ична", "инична",
        "ovich", "evich", "ovna", "evna"
    };
    if (low.size() < 7) return false;
    for (const char* p : kPat) {
        if (EndsWith(low, p)) return true;
    }
    return false;
}

bool HasSurnameSuffix(std::string_view low) {
    static constexpr const char* kSur[] = {
        "ов", "ова", "ев", "ева", "ёв", "ёва", "ин", "ина", "ский", "ская",
        "цкий", "цкая", "енко", "чук", "юк", "швили", "идзе", "овский", "овская",
        "ович", "евич",
        "ov", "ova", "ev", "eva", "in", "ina", "sky", "skiy", "skaya", "enko", "chuk", "yuk", "son", "man", "berg", "stein"
    };
    if (low.size() < 5) return false;
    for (const char* s : kSur) {
        if (EndsWith(low, s)) return true;
    }
    return false;
}

bool IsValidWordToken(std::string_view tok) {
    if (tok.size() < 2 || tok.size() > 36) return false;
    int hyphens = 0;
    for (unsigned char b : tok) {
        if (b < 0x80) {
            if (b == '-') {
                ++hyphens;
                if (hyphens > 1) return false;
                continue;
            }
            if (!std::isalpha(b)) return false;
        }
    }
    if (tok.front() == '-' || tok.back() == '-') return false;
    return true;
}

std::vector<std::string> SplitCleanWords(std::string_view s) {
    std::vector<std::string> words;
    size_t pos = 0;
    while (pos < s.size()) {
        while (pos < s.size() && (std::isspace(static_cast<unsigned char>(s[pos])) ||
                                  s[pos] == ',' || s[pos] == ';' || s[pos] == '|' || s[pos] == '/' || s[pos] == '.')) {
            ++pos;
        }
        if (pos >= s.size()) break;
        size_t end = pos;
        while (end < s.size() && !std::isspace(static_cast<unsigned char>(s[end])) &&
               s[end] != ',' && s[end] != ';' && s[end] != '|' && s[end] != '/' && s[end] != '.') {
            ++end;
        }
        std::string_view raw_tok = s.substr(pos, end - pos);
        while (!raw_tok.empty() &&
               (raw_tok.front() == '"' || raw_tok.front() == '\'' || raw_tok.front() == '(' ||
                raw_tok.front() == '[')) {
            raw_tok.remove_prefix(1);
        }
        while (!raw_tok.empty() &&
               (raw_tok.back() == '"' || raw_tok.back() == '\'' || raw_tok.back() == ')' ||
                raw_tok.back() == ']' || raw_tok.back() == ':' || raw_tok.back() == '!')) {
            raw_tok.remove_suffix(1);
        }
        if (!raw_tok.empty()) words.emplace_back(raw_tok);
        pos = end;
    }
    return words;
}

void PushUniqStr(std::vector<std::string>& dst, std::string val, size_t cap) {
    val = utils::SanitizeSingleLine(val, 180);
    if (val.empty()) return;
    const std::string low = ToLowerUtf8(val);
    for (const auto& ex : dst) {
        if (ToLowerUtf8(ex) == low) return;
    }
    if (dst.size() < cap) dst.push_back(std::move(val));
}

struct NameAliasGroup {
    const char* canonical_ru;
    const char* canonical_en;
    const char* aliases[6];
};

static constexpr NameAliasGroup kAliasGroups[] = {
    {"александр", "alexander", {"саша", "шура", "alex", "sasha", "aleksandr", "alexandr"}},
    {"алексей", "alexey", {"леша", "лёша", "aleksey", "aleksei", "alexei", "lesha"}},
    {"дмитрий", "dmitry", {"дима", "митя", "dmitriy", "dmitrii", "dima", "mitya"}},
    {"владимир", "vladimir", {"вова", "володя", "vova", "vlad", nullptr, nullptr}},
    {"евгений", "evgeny", {"женя", "evgeniy", "evgenii", "eugene", "zhenya", nullptr}},
    {"михаил", "mikhail", {"миша", "michael", "mike", "misha", nullptr, nullptr}},
    {"сергей", "sergey", {"сережа", "серёжа", "sergei", "sergej", "serezha", nullptr}},
    {"павел", "pavel", {"паша", "paul", "pasha", nullptr, nullptr, nullptr}},
    {"иван", "ivan", {"ваня", "vanya", "john", nullptr, nullptr, nullptr}},
    {"николай", "nikolay", {"коля", "nikolai", "nick", "nicholas", "kolya", nullptr}},
    {"максим", "maxim", {"макс", "maksim", "max", nullptr, nullptr, nullptr}},
    {"артем", "artem", {"артём", "artyom", "artiom", nullptr, nullptr, nullptr}},
    {"андрей", "andrey", {"andrei", "andrew", nullptr, nullptr, nullptr, nullptr}},
    {"виктор", "viktor", {"victor", "витя", nullptr, nullptr, nullptr, nullptr}},
    {"юрий", "yury", {"юра", "yuri", "yuriy", "yura", nullptr, nullptr}},
    {"петр", "petr", {"пётр", "петя", "peter", "pyotr", nullptr, nullptr}},
    {"екатерина", "ekaterina", {"катя", "katya", "kate", "katherine", nullptr, nullptr}},
    {"анастасия", "anastasia", {"настя", "nastya", "anastasiya", nullptr, nullptr, nullptr}},
    {"мария", "maria", {"маша", "masha", "mary", nullptr, nullptr, nullptr}},
    {"елена", "elena", {"лена", "lena", "helen", nullptr, nullptr, nullptr}},
    {"дарья", "daria", {"даша", "darya", "dasha", nullptr, nullptr, nullptr}},
    {"анна", "anna", {"аня", "anya", "anne", nullptr, nullptr, nullptr}},
    {"ольга", "olga", {"оля", "olya", nullptr, nullptr, nullptr, nullptr}},
    {"татьяна", "tatiana", {"таня", "tatyana", "tanya", nullptr, nullptr, nullptr}},
    {"наталья", "natalia", {"наталия", "наташа", "natalya", "natasha", nullptr, nullptr}},
    {"кирилл", "kirill", {"киря", "cyril", "kiril", nullptr, nullptr, nullptr}},
    {"константин", "konstantin", {"костя", "kostya", "constantin", nullptr, nullptr, nullptr}},
    {"виталий", "vitaly", {"виталик", "vitaliy", "vitalii", nullptr, nullptr, nullptr}},
    {"денис", "denis", {"dennis", nullptr, nullptr, nullptr, nullptr, nullptr}},
    {"роман", "roman", {"рома", "roma", nullptr, nullptr, nullptr, nullptr}}
};

std::string CanonicalGivenName(std::string_view low_tok) {
    const std::string folded = FoldYoUtf8(low_tok);
    for (const auto& g : kAliasGroups) {
        if (folded == g.canonical_ru || folded == g.canonical_en) return g.canonical_en;
        for (const char* a : g.aliases) {
            if (a && (folded == a || low_tok == a)) return g.canonical_en;
        }
    }
    return {};
}

std::string NormalizeTokenLatin(std::string_view raw) {
    std::string low = FoldYoUtf8(ToLowerUtf8(raw));
    while (!low.empty() && low.back() == '.') low.pop_back();
    if (ContainsCyrillic(low)) {
        low = utils::ToLowerAscii(TransliterateCyrillicToLatin(low));
    }
    std::string out;
    out.reserve(low.size());
    for (unsigned char c : low) {
        if (std::isalpha(c)) out.push_back(static_cast<char>(c));
    }
    return out;
}

int TokenSimilarityPct(std::string_view a_raw, std::string_view b_raw, bool* used_alias, bool* used_typo, bool* used_initial) {
    const std::string a_low = FoldYoUtf8(ToLowerUtf8(a_raw));
    const std::string b_low = FoldYoUtf8(ToLowerUtf8(b_raw));
    const std::string a = NormalizeTokenLatin(a_low);
    const std::string b = NormalizeTokenLatin(b_low);
    if (a.empty() || b.empty()) return 0;
    if (a == b) return 100;

    if ((a.size() == 1 && b.size() >= 2 && b[0] == a[0]) ||
        (b.size() == 1 && a.size() >= 2 && a[0] == b[0])) {
        if (used_initial) *used_initial = true;
        return 84;
    }

    const std::string ca = CanonicalGivenName(a_low);
    const std::string cb = CanonicalGivenName(b_low);
    if (!ca.empty() && ca == cb) {
        if (used_alias) *used_alias = true;
        return 92;
    }
    const std::string ca2 = CanonicalGivenName(a);
    const std::string cb2 = CanonicalGivenName(b);
    if (!ca2.empty() && ca2 == cb2) {
        if (used_alias) *used_alias = true;
        return 92;
    }

    if ((a.size() >= 4 && b.size() >= 4) &&
        ((a + "a" == b) || (b + "a" == a))) {
        return 90;
    }

    if (a.size() >= 4 && b.size() >= 4 && (b.rfind(a, 0) == 0 || a.rfind(b, 0) == 0)) {
        const double ratio = static_cast<double>(std::min(a.size(), b.size())) /
                             static_cast<double>(std::max(a.size(), b.size()));
        return static_cast<int>(std::lround(72.0 + 22.0 * ratio));
    }

    const int dist = ComputeDamerauLevenshtein(a, b);
    const int max_len = static_cast<int>(std::max(a.size(), b.size()));
    if (dist <= 1 && max_len >= 4) {
        if (used_typo) *used_typo = true;
        return std::clamp(92 - dist * 10, 74, 90);
    }
    if (dist == 2 && max_len >= 6) {
        if (used_typo) *used_typo = true;
        return 74;
    }
    return 0;
}

void PushRankedMatch(std::vector<RankedIdentityMatch>& list, RankedIdentityMatch item) {
    if (item.full_name.empty() && item.identifier.empty()) return;
    const std::string key = ToLowerUtf8(item.source_name + "|" + item.identifier + "|" + item.full_name);
    for (auto& ex : list) {
        if (ToLowerUtf8(ex.source_name + "|" + ex.identifier + "|" + ex.full_name) == key) {
            if (item.similarity_pct > ex.similarity_pct) ex.similarity_pct = item.similarity_pct;
            if (item.confidence_pct > ex.confidence_pct) ex.confidence_pct = item.confidence_pct;
            if (ex.organization.empty()) ex.organization = item.organization;
            if (ex.location.empty()) ex.location = item.location;
            return;
        }
    }
    if (list.size() < 60) list.push_back(std::move(item));
}

}

std::string TransliterateCyrillicToLatin(std::string_view utf8_text) {
    std::string out;
    out.reserve(utf8_text.size() * 2);
    for (size_t i = 0; i < utf8_text.size(); ++i) {
        const unsigned char b = static_cast<unsigned char>(utf8_text[i]);
        if (b < 0x80) {
            out.push_back(static_cast<char>(b));
            continue;
        }
        if ((b == 0xD0 || b == 0xD1) && i + 1 < utf8_text.size()) {
            const unsigned char b2 = static_cast<unsigned char>(utf8_text[i + 1]);
            uint16_t code = 0;
            if (b == 0xD0 && b2 >= 0x90 && b2 <= 0xBF) code = 0x0410 + (b2 - 0x90);
            else if (b == 0xD1 && b2 >= 0x80 && b2 <= 0x8F) code = 0x0440 + (b2 - 0x80);
            else if (b == 0xD0 && b2 == 0x81) code = 0x0401;
            else if (b == 0xD1 && b2 == 0x91) code = 0x0451;
            else if (b == 0xD0 && b2 == 0x86) code = 0x0406;
            else if (b == 0xD1 && b2 == 0x96) code = 0x0456;
            else if (b == 0xD0 && b2 == 0x87) code = 0x0407;
            else if (b == 0xD1 && b2 == 0x97) code = 0x0457;
            else if (b == 0xD0 && b2 == 0x84) code = 0x0404;
            else if (b == 0xD1 && b2 == 0x94) code = 0x0454;

            if (code != 0) {
                ++i;
                const bool upper = (code >= 0x0410 && code <= 0x042F) || code == 0x0401 || code == 0x0406 || code == 0x0407 || code == 0x0404;
                uint16_t lc = code;
                if (code >= 0x0410 && code <= 0x042F) lc = code + 0x20;
                else if (code == 0x0401) lc = 0x0451;
                else if (code == 0x0406) lc = 0x0456;
                else if (code == 0x0407) lc = 0x0457;
                else if (code == 0x0404) lc = 0x0454;

                std::string rep;
                switch (lc) {
                    case 0x0430: rep = "a"; break;
                    case 0x0431: rep = "b"; break;
                    case 0x0432: rep = "v"; break;
                    case 0x0433: rep = "g"; break;
                    case 0x0434: rep = "d"; break;
                    case 0x0435: rep = "e"; break;
                    case 0x0451: rep = "e"; break;
                    case 0x0436: rep = "zh"; break;
                    case 0x0437: rep = "z"; break;
                    case 0x0438: rep = "i"; break;
                    case 0x0456: rep = "i"; break;
                    case 0x0457: rep = "yi"; break;
                    case 0x0454: rep = "ye"; break;
                    case 0x0439: rep = "y"; break;
                    case 0x043A: rep = "k"; break;
                    case 0x043B: rep = "l"; break;
                    case 0x043C: rep = "m"; break;
                    case 0x043D: rep = "n"; break;
                    case 0x043E: rep = "o"; break;
                    case 0x043F: rep = "p"; break;
                    case 0x0440: rep = "r"; break;
                    case 0x0441: rep = "s"; break;
                    case 0x0442: rep = "t"; break;
                    case 0x0443: rep = "u"; break;
                    case 0x0444: rep = "f"; break;
                    case 0x0445: rep = "kh"; break;
                    case 0x0446: rep = "ts"; break;
                    case 0x0447: rep = "ch"; break;
                    case 0x0448: rep = "sh"; break;
                    case 0x0449: rep = "shch"; break;
                    case 0x044A: rep = ""; break;
                    case 0x044B: rep = "y"; break;
                    case 0x044C: rep = ""; break;
                    case 0x044D: rep = "e"; break;
                    case 0x044E: rep = "yu"; break;
                    case 0x044F: rep = "ya"; break;
                    default: rep = ""; break;
                }
                if (upper && !rep.empty()) {
                    rep[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(rep[0])));
                }
                out += rep;
                continue;
            }
        }
    }
    return out;
}

std::string TransliterateLatinToCyrillic(std::string_view latin_text) {
    if (ContainsCyrillic(latin_text)) return std::string(latin_text);
    const std::string low = utils::ToLowerAscii(latin_text);
    std::string out;
    out.reserve(low.size() * 2);
    for (size_t i = 0; i < low.size();) {
        auto match2 = [&](const char* pat, const char* cyr) -> bool {
            const size_t len = std::char_traits<char>::length(pat);
            if (i + len <= low.size() && low.compare(i, len, pat) == 0) {
                out += cyr;
                i += len;
                return true;
            }
            return false;
        };
        if (match2("shch", "щ")) continue;
        if (match2("zh", "ж")) continue;
        if (match2("kh", "х")) continue;
        if (match2("ts", "ц")) continue;
        if (match2("ch", "ч")) continue;
        if (match2("sh", "ш")) continue;
        if (match2("yu", "ю")) continue;
        if (match2("ya", "я")) continue;
        if (match2("yo", "ё")) continue;
        if (match2("ye", "е")) continue;
        if (match2("ks", "кс")) continue;

        const char c = low[i++];
        switch (c) {
            case 'a': out += "а"; break;
            case 'b': out += "б"; break;
            case 'c': out += "к"; break;
            case 'd': out += "д"; break;
            case 'e': out += "е"; break;
            case 'f': out += "ф"; break;
            case 'g': out += "г"; break;
            case 'h': out += "х"; break;
            case 'i': out += "и"; break;
            case 'j': out += "й"; break;
            case 'k': out += "к"; break;
            case 'l': out += "л"; break;
            case 'm': out += "м"; break;
            case 'n': out += "н"; break;
            case 'o': out += "о"; break;
            case 'p': out += "п"; break;
            case 'q': out += "к"; break;
            case 'r': out += "р"; break;
            case 's': out += "с"; break;
            case 't': out += "т"; break;
            case 'u': out += "у"; break;
            case 'v': out += "в"; break;
            case 'w': out += "в"; break;
            case 'x': out += "кс"; break;
            case 'y': out += "й"; break;
            case 'z': out += "з"; break;
            default: out.push_back(c); break;
        }
    }
    auto toks = SplitCleanWords(out);
    std::string res;
    for (size_t i = 0; i < toks.size(); ++i) {
        if (i > 0) res += " ";
        res += TitleCaseToken(toks[i]);
    }
    return res;
}

std::vector<std::string> GenerateTransliterationVariants(std::string_view utf8_name) {
    std::vector<std::string> out;
    const std::string base = ContainsCyrillic(utf8_name)
        ? TransliterateCyrillicToLatin(utf8_name)
        : std::string(utils::Trim(utf8_name));
    if (base.empty()) return out;

    PushUniqStr(out, base, 10);

    auto add_rep = [&](std::string src, std::string_view from, std::string_view to) {
        std::string r = utils::ReplaceAll(src, from, to);
        if (r != src) PushUniqStr(out, std::move(r), 10);
    };

    add_rep(base, "iy", "y");
    add_rep(base, "iy", "ii");
    add_rep(base, "ey", "ei");
    add_rep(base, "ey", "ej");
    add_rep(base, "ks", "x");
    add_rep(base, "kh", "h");
    add_rep(base, "ya", "ia");
    add_rep(base, "yu", "iu");
    add_rep(base, "ts", "c");
    add_rep(base, "Ev", "Yev");
    add_rep(base, "ev", "yev");
    add_rep(base, "y", "i");

    if (!ContainsCyrillic(utf8_name)) {
        std::string cyr = TransliterateLatinToCyrillic(base);
        if (!cyr.empty()) PushUniqStr(out, std::move(cyr), 10);
    }
    return out;
}

std::vector<std::string> ExpandAlternateGivenNames(std::string_view first_name) {
    std::vector<std::string> out;
    if (first_name.empty()) return out;
    const std::string low = FoldYoUtf8(ToLowerUtf8(first_name));
    const std::string canon = CanonicalGivenName(low);
    if (canon.empty()) return out;
    for (const auto& g : kAliasGroups) {
        if (canon == g.canonical_en) {
            PushUniqStr(out, TitleCaseToken(g.canonical_ru), 8);
            PushUniqStr(out, TitleCaseToken(g.canonical_en), 8);
            for (const char* a : g.aliases) {
                if (a) PushUniqStr(out, TitleCaseToken(a), 8);
            }
            break;
        }
    }
    return out;
}

int ComputeDamerauLevenshtein(std::string_view a, std::string_view b) {
    const auto ca = DecodeUtf8Codepoints(a);
    const auto cb = DecodeUtf8Codepoints(b);
    const size_t n = ca.size();
    const size_t m = cb.size();
    if (n == 0) return static_cast<int>(m);
    if (m == 0) return static_cast<int>(n);
    if (n > 64 || m > 64) return 64;

    std::vector<std::vector<int>> dp(n + 1, std::vector<int>(m + 1, 0));
    for (size_t i = 0; i <= n; ++i) dp[i][0] = static_cast<int>(i);
    for (size_t j = 0; j <= m; ++j) dp[0][j] = static_cast<int>(j);

    for (size_t i = 1; i <= n; ++i) {
        for (size_t j = 1; j <= m; ++j) {
            const int cost = (ca[i - 1] == cb[j - 1]) ? 0 : 1;
            int best = (std::min)({
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost
            });
            if (i > 1 && j > 1 && ca[i - 1] == cb[j - 2] && ca[i - 2] == cb[j - 1]) {
                best = (std::min)(best, dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    return dp[n][m];
}

int ComputeFioMatchScore(
    std::string_view query_fio,
    std::string_view candidate_fio,
    std::string* out_basis) {
    auto q_toks = SplitCleanWords(query_fio);
    auto c_toks = SplitCleanWords(candidate_fio);
    if (q_toks.empty() || c_toks.empty()) return 0;

    std::vector<std::string> q_exp;
    for (const auto& t : q_toks) {
        if (t.find('.') != std::string::npos && t.size() <= 5) {
            size_t p = 0;
            while (p < t.size()) {
                size_t dot = t.find('.', p);
                if (dot == std::string::npos) {
                    if (p < t.size()) q_exp.push_back(t.substr(p));
                    break;
                }
                if (dot > p) q_exp.push_back(t.substr(p, dot - p));
                p = dot + 1;
            }
        } else {
            q_exp.push_back(t);
        }
    }
    if (q_exp.empty()) return 0;

    std::vector<bool> used_c(c_toks.size(), false);
    int sum_score = 0;
    int matched = 0;
    bool any_alias = false;
    bool any_typo = false;
    bool any_initial = false;

    for (const auto& qt : q_exp) {
        int best_s = 0;
        size_t best_j = c_toks.size();
        bool b_alias = false, b_typo = false, b_init = false;
        for (size_t j = 0; j < c_toks.size(); ++j) {
            if (used_c[j]) continue;
            bool ta = false, tt = false, ti = false;
            const int sc = TokenSimilarityPct(qt, c_toks[j], &ta, &tt, &ti);
            if (sc > best_s) {
                best_s = sc;
                best_j = j;
                b_alias = ta;
                b_typo = tt;
                b_init = ti;
            }
        }
        if (best_j < c_toks.size() && best_s >= 70) {
            used_c[best_j] = true;
            sum_score += best_s;
            ++matched;
            if (b_alias) any_alias = true;
            if (b_typo) any_typo = true;
            if (b_init) any_initial = true;
        }
    }

    if (matched == 0) return 0;

    const double q_cov = static_cast<double>(matched) / static_cast<double>(q_exp.size());
    if (q_exp.size() >= 2 && matched == 1) {
        if (out_basis) *out_basis = "Частичное совпадение 1 из " + std::to_string(q_exp.size()) + " токенов";
        return std::clamp(static_cast<int>(std::lround((sum_score / 1.0) * 0.56)), 0, 56);
    }

    int avg = sum_score / matched;
    if (q_exp.size() == 1 && c_toks.size() >= 2) {
        avg = (std::min)(avg, 86);
        if (out_basis) {
            *out_basis = any_typo ? "Частичное совпадение с опечаткой" : "Частичное совпадение по части ФИО";
        }
        return avg;
    }

    int final_score = static_cast<int>(std::lround(static_cast<double>(avg) * (0.75 + 0.25 * q_cov)));
    if (q_exp.size() == 3 && matched == 3 && !any_typo && !any_initial) {
        final_score = (std::min)(100, final_score + 4);
    }
    if (out_basis) {
        if (final_score >= 96 && !any_alias && !any_typo && !any_initial) {
            *out_basis = "Точное совпадение ФИО / транслитерации";
        } else if (any_typo) {
            *out_basis = "Нечеткое совпадение с учетом опечатки";
        } else if (any_alias) {
            *out_basis = "Альтернативная / уменьшительная форма имени";
        } else if (any_initial) {
            *out_basis = "Совпадение по фамилии и инициалам";
        } else if (matched < static_cast<int>(c_toks.size())) {
            *out_basis = "Совпадение по частичному ФИО";
        } else {
            *out_basis = "Нормализованное совпадение ФИО";
        }
    }
    return std::clamp(final_score, 0, 100);
}

std::string StripEmojiAndDecorations(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size();) {
        const unsigned char b = static_cast<unsigned char>(raw[i]);
        if (b < 0x80) {
            if (b == '|' || b == '/' || b == '\\' || b == '~' || b == '*' || b == '#') {
                out.push_back(' ');
            } else {
                out.push_back(static_cast<char>(b));
            }
            ++i;
        } else if ((b == 0xD0 || b == 0xD1) && i + 1 < raw.size()) {
            out.push_back(static_cast<char>(b));
            out.push_back(raw[i + 1]);
            i += 2;
        } else if ((b & 0xE0) == 0xC0 && i + 1 < raw.size()) {
            out.push_back(static_cast<char>(b));
            out.push_back(raw[i + 1]);
            i += 2;
        } else if ((b & 0xF0) == 0xE0 && i + 2 < raw.size()) {
            out.push_back(' ');
            i += 3;
        } else if ((b & 0xF8) == 0xF0 && i + 3 < raw.size()) {
            out.push_back(' ');
            i += 4;
        } else {
            ++i;
        }
    }
    return utils::Trim(out);
}

bool ValidateHumanName(
    std::string_view raw_text,
    NameCandidate& out_candidate,
    bool allow_single_part,
    bool from_structured_profile) {
    out_candidate = NameCandidate{};
    std::string raw_head = utils::Trim(raw_text);
    for (std::string_view sep : {"|", " / ", " - ", " — ", " – ", " • ", "<", "(", "["}) {
        const size_t sp = raw_head.find(sep);
        if (sp != std::string::npos && sp > 2) {
            raw_head = utils::Trim(raw_head.substr(0, sp));
        }
    }
    std::string cleaned = StripEmojiAndDecorations(raw_head);
    if (cleaned.empty() || cleaned.size() > 76) return false;

    std::vector<std::string> tokens = SplitCleanWords(cleaned);
    if (allow_single_part && tokens.size() == 1) {
        if (!IsValidWordToken(tokens[0])) return false;
        const std::string low = ToLowerUtf8(tokens[0]);
        if (IsBlacklistedWord(low)) return false;
        if (IsKnownFirstName(low) || HasSurnameSuffix(low) || HasPatronymicSuffix(low)) {
            out_candidate.full_name = TitleCaseToken(tokens[0]);
            if (IsKnownFirstName(low)) out_candidate.first_name = out_candidate.full_name;
            else out_candidate.last_name = out_candidate.full_name;
            out_candidate.confidence_pct = 68;
            out_candidate.validated = true;
            out_candidate.obtained_at = utils::NowTimestamp();
            return true;
        }
        return false;
    }

    if (tokens.size() < 2 || tokens.size() > 3) return false;

    for (const auto& t : tokens) {
        if (!IsValidWordToken(t)) return false;
        const std::string low = ToLowerUtf8(t);
        if (IsBlacklistedWord(low)) return false;
    }

    int score = 0;
    std::string first_n, last_n, mid_n;

    if (tokens.size() == 3) {
        const std::string l0 = ToLowerUtf8(tokens[0]);
        const std::string l1 = ToLowerUtf8(tokens[1]);
        const std::string l2 = ToLowerUtf8(tokens[2]);
        if (HasPatronymicSuffix(l2) && IsKnownFirstName(l1)) {
            last_n = TitleCaseToken(tokens[0]);
            first_n = TitleCaseToken(tokens[1]);
            mid_n = TitleCaseToken(tokens[2]);
            score = 94;
        } else if (HasPatronymicSuffix(l2) && !IsBlacklistedWord(l1)) {
            last_n = TitleCaseToken(tokens[0]);
            first_n = TitleCaseToken(tokens[1]);
            mid_n = TitleCaseToken(tokens[2]);
            score = 86;
        } else if (IsKnownFirstName(l0) && !IsBlacklistedWord(l2)) {
            first_n = TitleCaseToken(tokens[0]);
            mid_n = TitleCaseToken(tokens[1]);
            last_n = TitleCaseToken(tokens[2]);
            score = 82;
        } else if (from_structured_profile && tokens[0].size() >= 2 && tokens[1].size() >= 2 && tokens[2].size() >= 2) {
            first_n = TitleCaseToken(tokens[0]);
            mid_n = TitleCaseToken(tokens[1]);
            last_n = TitleCaseToken(tokens[2]);
            score = 76;
        } else {
            return false;
        }
    } else {
        const std::string l0 = ToLowerUtf8(tokens[0]);
        const std::string l1 = ToLowerUtf8(tokens[1]);
        const bool fn0 = IsKnownFirstName(l0);
        const bool fn1 = IsKnownFirstName(l1);
        const bool sur0 = HasSurnameSuffix(l0);
        const bool sur1 = HasSurnameSuffix(l1);

        if (fn0 && sur1) {
            first_n = TitleCaseToken(tokens[0]);
            last_n = TitleCaseToken(tokens[1]);
            score = 92;
        } else if (fn1 && sur0) {
            last_n = TitleCaseToken(tokens[0]);
            first_n = TitleCaseToken(tokens[1]);
            score = 90;
        } else if (fn0 && !fn1 && tokens[1].size() >= 3) {
            first_n = TitleCaseToken(tokens[0]);
            last_n = TitleCaseToken(tokens[1]);
            score = 80;
        } else if (fn1 && !fn0 && tokens[0].size() >= 3) {
            last_n = TitleCaseToken(tokens[0]);
            first_n = TitleCaseToken(tokens[1]);
            score = 78;
        } else if (fn0 && fn1) {
            first_n = TitleCaseToken(tokens[0]);
            last_n = TitleCaseToken(tokens[1]);
            score = 75;
        } else if (from_structured_profile && tokens[0].size() >= 3 && tokens[1].size() >= 3) {
            const bool same_script = (ContainsCyrillic(tokens[0]) == ContainsCyrillic(tokens[1]));
            if (!same_script) return false;
            first_n = TitleCaseToken(tokens[0]);
            last_n = TitleCaseToken(tokens[1]);
            score = (sur1 || sur0) ? 84 : 76;
        } else {
            return false;
        }
    }

    out_candidate.first_name = first_n;
    out_candidate.last_name = last_n;
    out_candidate.middle_name = mid_n;
    if (!mid_n.empty()) {
        out_candidate.full_name = last_n + " " + first_n + " " + mid_n;
    } else {
        out_candidate.full_name = first_n + " " + last_n;
    }
    out_candidate.confidence_pct = score;
    out_candidate.validated = (score >= 68);
    out_candidate.obtained_at = utils::NowTimestamp();
    return out_candidate.validated;
}

std::vector<NameCandidate> ExtractValidNamesFromText(
    std::string_view text,
    std::string_view source_label,
    std::string_view parent_key,
    int base_confidence) {
    std::vector<NameCandidate> res;
    if (text.empty()) return res;

    const std::string ts = utils::NowTimestamp();
    auto tokens = SplitCleanWords(text);
    for (size_t i = 0; i < tokens.size(); ++i) {
        if (i + 2 < tokens.size()) {
            NameCandidate c3;
            const std::string p3 = tokens[i] + " " + tokens[i + 1] + " " + tokens[i + 2];
            if (ValidateHumanName(p3, c3)) {
                c3.source_label = std::string(source_label);
                c3.parent_key = std::string(parent_key);
                c3.obtained_at = ts;
                c3.match_basis = "Извлечено из текста (" + std::string(source_label) + ")";
                c3.confidence_pct = (std::min)(95, (c3.confidence_pct + base_confidence) / 2 + 12);
                MergeCandidateName(res, std::move(c3));
                i += 2;
                continue;
            }
        }
        if (i + 1 < tokens.size()) {
            NameCandidate c2;
            const std::string p2 = tokens[i] + " " + tokens[i + 1];
            if (ValidateHumanName(p2, c2)) {
                c2.source_label = std::string(source_label);
                c2.parent_key = std::string(parent_key);
                c2.obtained_at = ts;
                c2.match_basis = "Извлечено из текста (" + std::string(source_label) + ")";
                c2.confidence_pct = (std::min)(92, (c2.confidence_pct + base_confidence) / 2);
                MergeCandidateName(res, std::move(c2));
                ++i;
            }
        }
    }
    return res;
}

std::vector<NameCandidate> InferValidNamesFromHandle(
    std::string_view handle,
    std::string_view source_label,
    std::string_view parent_key) {
    std::vector<NameCandidate> res;
    std::string raw = utils::Trim(handle);
    if (!raw.empty() && raw.front() == '@') raw.erase(raw.begin());
    const size_t plus = raw.find('+');
    if (plus != std::string::npos) raw.resize(plus);
    while (!raw.empty() && std::isdigit(static_cast<unsigned char>(raw.back()))) raw.pop_back();
    if (raw.size() < 4) return res;

    const std::string ts = utils::NowTimestamp();

    std::vector<std::string> camel_parts;
    {
        std::string cur;
        for (size_t i = 0; i < raw.size(); ++i) {
            const unsigned char c = static_cast<unsigned char>(raw[i]);
            if (c == '.' || c == '_' || c == '-') {
                if (!cur.empty()) {
                    camel_parts.push_back(utils::ToLowerAscii(cur));
                    cur.clear();
                }
            } else if (std::isalpha(c)) {
                if (!cur.empty() && std::isupper(c) && std::islower(static_cast<unsigned char>(raw[i - 1]))) {
                    camel_parts.push_back(utils::ToLowerAscii(cur));
                    cur.clear();
                }
                cur.push_back(static_cast<char>(c));
            }
        }
        if (!cur.empty()) camel_parts.push_back(utils::ToLowerAscii(cur));
    }

    if (camel_parts.size() == 2) {
        if (!IsBlacklistedWord(camel_parts[0]) && !IsBlacklistedWord(camel_parts[1])) {
            NameCandidate cand;
            if (ValidateHumanName(camel_parts[0] + " " + camel_parts[1], cand)) {
                cand.source_label = std::string(source_label);
                cand.parent_key = std::string(parent_key);
                cand.obtained_at = ts;
                cand.match_basis = "Разбор идентификатора (" + camel_parts[0] + " + " + camel_parts[1] + ")";
                cand.confidence_pct = (std::min)(78, cand.confidence_pct);
                MergeCandidateName(res, std::move(cand));
                return res;
            }
            if (camel_parts[0].size() == 1 && camel_parts[1].size() >= 5 && HasSurnameSuffix(camel_parts[1])) {
                NameCandidate ic;
                ic.first_name = TitleCaseToken(camel_parts[0]) + ".";
                ic.last_name = TitleCaseToken(camel_parts[1]);
                ic.full_name = ic.last_name + " " + ic.first_name;
                ic.source_label = std::string(source_label);
                ic.parent_key = std::string(parent_key);
                ic.obtained_at = ts;
                ic.match_basis = "Инициал + фамилия в идентификаторе";
                ic.confidence_pct = 66;
                ic.validated = true;
                MergeCandidateName(res, std::move(ic));
                return res;
            }
            if (camel_parts[1].size() == 1 && camel_parts[0].size() >= 5 && HasSurnameSuffix(camel_parts[0])) {
                NameCandidate ic;
                ic.first_name = TitleCaseToken(camel_parts[1]) + ".";
                ic.last_name = TitleCaseToken(camel_parts[0]);
                ic.full_name = ic.last_name + " " + ic.first_name;
                ic.source_label = std::string(source_label);
                ic.parent_key = std::string(parent_key);
                ic.obtained_at = ts;
                ic.match_basis = "Фамилия + инициал в идентификаторе";
                ic.confidence_pct = 66;
                ic.validated = true;
                MergeCandidateName(res, std::move(ic));
                return res;
            }
        }
    } else if (camel_parts.size() == 3) {
        if (!IsBlacklistedWord(camel_parts[0]) && !IsBlacklistedWord(camel_parts[2]) && camel_parts[1].size() == 1) {
            NameCandidate cand;
            if (ValidateHumanName(camel_parts[0] + " " + camel_parts[2], cand)) {
                cand.source_label = std::string(source_label);
                cand.parent_key = std::string(parent_key);
                cand.obtained_at = ts;
                cand.match_basis = "Разбор идентификатора (имя + инициал + фамилия)";
                cand.confidence_pct = (std::min)(76, cand.confidence_pct);
                MergeCandidateName(res, std::move(cand));
                return res;
            }
        }
    }

    std::string alpha_only;
    for (unsigned char c : raw) {
        if (std::isalpha(c)) alpha_only.push_back(static_cast<char>(std::tolower(c)));
    }
    if (alpha_only.size() >= 7 && alpha_only.size() <= 24) {
        for (const char* fn : kFirstNames) {
            const std::string_view fsv(fn);
            if (fsv.size() < 4 || ContainsCyrillic(fsv)) continue;
            if (alpha_only.rfind(fsv, 0) == 0 && alpha_only.size() > fsv.size() + 3) {
                const std::string rest = alpha_only.substr(fsv.size());
                if (!IsBlacklistedWord(rest) && (HasSurnameSuffix(rest) || rest.size() >= 4)) {
                    NameCandidate cand;
                    if (ValidateHumanName(std::string(fsv) + " " + rest, cand)) {
                        cand.source_label = std::string(source_label);
                        cand.parent_key = std::string(parent_key);
                        cand.obtained_at = ts;
                        cand.match_basis = "Слитный идентификатор (" + std::string(fsv) + "+" + rest + ")";
                        cand.confidence_pct = HasSurnameSuffix(rest) ? 76 : 68;
                        MergeCandidateName(res, std::move(cand));
                        break;
                    }
                }
            }
            if (EndsWith(alpha_only, fsv) && alpha_only.size() > fsv.size() + 3) {
                const std::string pref = alpha_only.substr(0, alpha_only.size() - fsv.size());
                if (!IsBlacklistedWord(pref) && HasSurnameSuffix(pref)) {
                    NameCandidate cand;
                    if (ValidateHumanName(pref + " " + std::string(fsv), cand)) {
                        cand.source_label = std::string(source_label);
                        cand.parent_key = std::string(parent_key);
                        cand.obtained_at = ts;
                        cand.match_basis = "Слитный идентификатор (" + pref + "+" + std::string(fsv) + ")";
                        cand.confidence_pct = 74;
                        MergeCandidateName(res, std::move(cand));
                        break;
                    }
                }
            }
        }
    }
    if (res.empty() && alpha_only.size() >= 5 && alpha_only.size() <= 18 &&
        !IsBlacklistedWord(alpha_only) && HasSurnameSuffix(alpha_only)) {
        NameCandidate sc;
        sc.last_name = TitleCaseToken(alpha_only);
        sc.full_name = sc.last_name + " (" + TransliterateLatinToCyrillic(sc.last_name) + ")";
        sc.source_label = std::string(source_label);
        sc.parent_key = std::string(parent_key);
        sc.obtained_at = ts;
        sc.match_basis = "Фамилия в никнейме / логине";
        sc.confidence_pct = 62;
        sc.validated = true;
        MergeCandidateName(res, std::move(sc));
    }
    return res;
}

bool InferValidNameFromEmailLocalPart(
    std::string_view local_part,
    NameCandidate& out_candidate) {
    auto list = InferValidNamesFromHandle(local_part, "Логин E-mail (вывод)", "");
    if (list.empty()) return false;
    out_candidate = std::move(list.front());
    return true;
}

void MergeCandidateName(std::vector<NameCandidate>& dest, NameCandidate cand) {
    if (cand.full_name.empty() || !cand.validated) return;
    if (cand.obtained_at.empty()) cand.obtained_at = utils::NowTimestamp();
    const std::string key_a = NormalizeTokenLatin(cand.first_name) + " " + NormalizeTokenLatin(cand.last_name);
    const std::string key_b = NormalizeTokenLatin(cand.last_name) + " " + NormalizeTokenLatin(cand.first_name);
    for (auto& ex : dest) {
        const std::string ex_key = NormalizeTokenLatin(ex.first_name) + " " + NormalizeTokenLatin(ex.last_name);
        if (!key_a.empty() && (ex_key == key_a || ex_key == key_b)) {
            if (cand.full_name.size() > ex.full_name.size()) {
                ex.full_name = cand.full_name;
                ex.middle_name = cand.middle_name;
            }
            if (ex.source_label.find(cand.source_label) == std::string::npos && !cand.source_label.empty()) {
                ex.source_label += " + " + cand.source_label;
                ex.confidence_pct = (std::min)(99, (std::max)(ex.confidence_pct, cand.confidence_pct) + 10);
                if (!cand.match_basis.empty() && ex.match_basis.find(cand.match_basis) == std::string::npos) {
                    ex.match_basis += (ex.match_basis.empty() ? "" : "; ") + cand.match_basis;
                }
            } else {
                ex.confidence_pct = (std::max)(ex.confidence_pct, cand.confidence_pct);
            }
            return;
        }
    }
    if (dest.size() < 24) dest.push_back(std::move(cand));
}

FullNameIntel AnalyzeFullName(
    std::string_view raw_name,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    FullNameIntel out;
    out.query = utils::SanitizeSingleLine(raw_name, 100);
    if (out.query.empty()) return out;

    const std::string now_ts = utils::NowTimestamp();
    auto words = SplitCleanWords(out.query);
    if (words.empty()) return out;

    std::vector<std::string> clean_words;
    for (const auto& w : words) {
        clean_words.push_back(TitleCaseToken(w));
    }

    if (clean_words.size() == 1) {
        const std::string l0 = ToLowerUtf8(clean_words[0]);
        if (IsKnownFirstName(l0)) out.first_name = clean_words[0];
        else out.last_name = clean_words[0];
    } else if (clean_words.size() == 2) {
        const std::string l0 = ToLowerUtf8(clean_words[0]);
        const std::string l1 = ToLowerUtf8(clean_words[1]);
        if (IsKnownFirstName(l1) && !IsKnownFirstName(l0)) {
            out.last_name = clean_words[0];
            out.first_name = clean_words[1];
        } else if (HasSurnameSuffix(l0) && !HasSurnameSuffix(l1)) {
            out.last_name = clean_words[0];
            out.first_name = clean_words[1];
        } else {
            out.first_name = clean_words[0];
            out.last_name = clean_words[1];
        }
    } else {
        out.last_name = clean_words[0];
        out.first_name = clean_words[1];
        out.middle_name = clean_words[2];
    }

    out.normalized_ru = out.middle_name.empty()
        ? utils::Trim(out.first_name + " " + out.last_name)
        : (out.last_name + " " + out.first_name + " " + out.middle_name);
    if (!ContainsCyrillic(out.normalized_ru)) {
        out.normalized_en = out.normalized_ru;
        out.normalized_ru = TransliterateLatinToCyrillic(out.normalized_en);
    } else {
        const std::string en_fn = TransliterateCyrillicToLatin(out.first_name);
        const std::string en_ln = TransliterateCyrillicToLatin(out.last_name);
        out.normalized_en = utils::Trim(en_fn + " " + en_ln);
    }

    out.translit_variants = GenerateTransliterationVariants(out.query);
    if (!out.first_name.empty()) {
        for (const auto& alt : ExpandAlternateGivenNames(out.first_name)) {
            std::string full_alt = out.last_name.empty() ? alt : (alt + " " + out.last_name);
            PushUniqStr(out.alternate_forms, std::move(full_alt), 10);
        }
    }

    const std::string fn_low = utils::ToLowerAscii(ContainsCyrillic(out.first_name) ? TransliterateCyrillicToLatin(out.first_name) : out.first_name);
    const std::string ln_low = utils::ToLowerAscii(ContainsCyrillic(out.last_name) ? TransliterateCyrillicToLatin(out.last_name) : out.last_name);
    if (!fn_low.empty() && !ln_low.empty()) {
        PushUniqStr(out.handle_variants, fn_low + "." + ln_low, 14);
        PushUniqStr(out.handle_variants, fn_low + "_" + ln_low, 14);
        PushUniqStr(out.handle_variants, fn_low + ln_low, 14);
        PushUniqStr(out.handle_variants, std::string(1, fn_low[0]) + "." + ln_low, 14);
        PushUniqStr(out.handle_variants, std::string(1, fn_low[0]) + ln_low, 14);
        PushUniqStr(out.handle_variants, ln_low + "." + fn_low, 14);
        PushUniqStr(out.handle_variants, ln_low + "_" + fn_low, 14);
        PushUniqStr(out.handle_variants, ln_low + fn_low, 14);
        PushUniqStr(out.handle_variants, ln_low + "." + std::string(1, fn_low[0]), 14);

        PushUniqStr(out.email_variants, fn_low + "." + ln_low + "@gmail.com", 10);
        PushUniqStr(out.email_variants, fn_low + "." + ln_low + "@mail.ru", 10);
        PushUniqStr(out.email_variants, fn_low + "." + ln_low + "@yandex.ru", 10);
        PushUniqStr(out.email_variants, std::string(1, fn_low[0]) + "." + ln_low + "@gmail.com", 10);
        PushUniqStr(out.email_variants, ln_low + "." + fn_low + "@mail.ru", 10);
    } else if (!ln_low.empty() || !fn_low.empty()) {
        const std::string tok = !ln_low.empty() ? ln_low : fn_low;
        PushUniqStr(out.handle_variants, tok, 6);
    }

    if (settings.enable_local_datasets) {
        auto ds_matches = datasets::SearchDatasetsByFio(out.query, 58);
        for (auto& m : ds_matches) {
            if (!m.organization.empty()) PushUniqStr(out.extracted_orgs, m.organization, 12);
            if (!m.location.empty()) PushUniqStr(out.extracted_locations, m.location, 10);
            PushRankedMatch(out.ranked_matches, std::move(m));
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    HttpRequestOptions opts;
    opts.timeout_ms = (std::min)(settings.timeout_ms, 5500);
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    HttpRequestOptions wiki_opts = opts;
    wiki_opts.user_agent = "OSINT-Search/2.5 (desktop-recon)";

    const std::string q_en = out.normalized_en.empty() ? out.query : out.normalized_en;
    const std::string q_short_ru = (!out.first_name.empty() && !out.last_name.empty())
        ? (out.first_name + " " + out.last_name)
        : (out.normalized_ru.empty() ? q_en : out.normalized_ru);
    const std::string q_primary = out.normalized_ru.empty() ? q_en : out.normalized_ru;
    const bool has_cyr = ContainsCyrillic(q_short_ru) || ContainsCyrillic(out.query);
    std::string q_alt_en;
    for (const auto& tv : out.translit_variants) {
        if (!tv.empty() && utils::ToLowerAscii(tv) != utils::ToLowerAscii(q_en)) {
            q_alt_en = tv;
            break;
        }
    }

    std::string gh_body_en;
    std::string gh_body_ru;
    std::string gh_commit_en;
    std::string gh_commit_ru;
    std::string habr_body_ru;
    std::string habr_body_en;
    std::string bsky_body_en;
    std::string bsky_body_ru;
    std::string mast_body_en;
    std::string mast_body_ru;
    std::string so_body_en;
    std::string so_body_ru;
    std::string openalex_body;
    std::string openlib_body;
    std::string hn_body;
    std::string orcid_body;
    std::string wiki_body;
    std::string wikidata_body;
    std::string crossref_body;
    std::string npm_body;

    struct TgProbeRes {
        std::string handle;
        std::string title;
        std::string desc;
        std::string url;
    };
    std::vector<TgProbeRes> tg_probes(std::min<size_t>(out.handle_variants.size(), 4));

    std::vector<std::thread> workers;
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://api.github.com/search/users?q=" + utils::UrlEncode(q_en + " in:name") + "&per_page=5", opts);
        if (r.ok && r.status_code == 200) gh_body_en = std::move(r.body);
    });
    if (has_cyr || !q_alt_en.empty()) {
        workers.emplace_back([&]() {
            const std::string q2 = has_cyr ? q_short_ru : q_alt_en;
            HttpResponse r = HttpGet("https://api.github.com/search/users?q=" + utils::UrlEncode(q2 + " in:name") + "&per_page=4", opts);
            if (r.ok && r.status_code == 200) gh_body_ru = std::move(r.body);
        });
    }
    workers.emplace_back([&]() {
        HttpRequestOptions c_opts = opts;
        c_opts.accept = "application/vnd.github+json";
        HttpResponse r = HttpGet(
            "https://api.github.com/search/commits?q=" + utils::UrlEncode("author-name:\"" + q_en + "\"") + "&per_page=4",
            c_opts);
        if (r.ok && r.status_code == 200) gh_commit_en = std::move(r.body);
    });
    if (has_cyr) {
        workers.emplace_back([&]() {
            HttpRequestOptions c_opts = opts;
            c_opts.accept = "application/vnd.github+json";
            HttpResponse r = HttpGet(
                "https://api.github.com/search/commits?q=" + utils::UrlEncode("author-name:\"" + q_short_ru + "\"") + "&per_page=4",
                c_opts);
            if (r.ok && r.status_code == 200) gh_commit_ru = std::move(r.body);
        });
    }
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://habr.com/kek/v2/users/search?q=" + utils::UrlEncode(q_short_ru) + "&page=1", opts);
        if (r.ok && r.status_code == 200) habr_body_ru = std::move(r.body);
    });
    if (utils::ToLowerAscii(q_en) != utils::ToLowerAscii(q_short_ru)) {
        workers.emplace_back([&]() {
            HttpResponse r = HttpGet("https://habr.com/kek/v2/users/search?q=" + utils::UrlEncode(q_en) + "&page=1", opts);
            if (r.ok && r.status_code == 200) habr_body_en = std::move(r.body);
        });
    }
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=" + utils::UrlEncode(q_en) + "&limit=5", opts);
        if (r.ok && r.status_code == 200) bsky_body_en = std::move(r.body);
    });
    if (has_cyr) {
        workers.emplace_back([&]() {
            HttpResponse r = HttpGet("https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=" + utils::UrlEncode(q_short_ru) + "&limit=5", opts);
            if (r.ok && r.status_code == 200) bsky_body_ru = std::move(r.body);
        });
    }
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://mastodon.social/api/v2/search?q=" + utils::UrlEncode(q_en) + "&type=accounts&limit=5", opts);
        if (r.ok && r.status_code == 200) mast_body_en = std::move(r.body);
    });
    if (has_cyr) {
        workers.emplace_back([&]() {
            HttpResponse r = HttpGet("https://mastodon.social/api/v2/search?q=" + utils::UrlEncode(q_short_ru) + "&type=accounts&limit=5", opts);
            if (r.ok && r.status_code == 200) mast_body_ru = std::move(r.body);
        });
    }
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname=" + utils::UrlEncode(q_en) + "&site=stackoverflow&pagesize=4", opts);
        if (r.ok && r.status_code == 200) so_body_en = std::move(r.body);
    });
    if (has_cyr) {
        workers.emplace_back([&]() {
            HttpResponse r = HttpGet("https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname=" + utils::UrlEncode(q_short_ru) + "&site=ru.stackoverflow&pagesize=5", opts);
            if (r.ok && r.status_code == 200) so_body_ru = std::move(r.body);
        });
    }
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://api.openalex.org/authors?search=" + utils::UrlEncode(q_en) + "&per-page=5", wiki_opts);
        if (r.ok && r.status_code == 200) openalex_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://openlibrary.org/search/authors.json?q=" + utils::UrlEncode(q_en) + "&limit=4", wiki_opts);
        if (r.ok && r.status_code == 200) openlib_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://hn.algolia.com/api/v1/search?query=" + utils::UrlEncode("\"" + q_en + "\"") + "&hitsPerPage=4", opts);
        if (r.ok && r.status_code == 200) hn_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpRequestOptions o_opts = opts;
        o_opts.accept = "application/json";
        HttpResponse r = HttpGet("https://pub.orcid.org/v3.0/search/?q=" + utils::UrlEncode(q_en) + "&rows=4", o_opts);
        if (r.ok && r.status_code == 200) orcid_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        const std::string wk_host = has_cyr ? "ru.wikipedia.org" : "en.wikipedia.org";
        HttpResponse r = HttpGet(
            "https://" + wk_host + "/w/api.php?action=query&list=search&srsearch=" + utils::UrlEncode(q_short_ru) + "&format=json&srlimit=4",
            wiki_opts);
        if (r.ok && r.status_code == 200) wiki_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        const std::string lang = has_cyr ? "ru" : "en";
        const std::string wd_q = has_cyr ? q_short_ru : q_en;
        HttpResponse r = HttpGet(
            "https://www.wikidata.org/w/api.php?action=wbsearchentities&search=" + utils::UrlEncode(wd_q) +
            "&language=" + lang + "&format=json&limit=4",
            wiki_opts);
        if (r.ok && r.status_code == 200) wikidata_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet(
            "https://api.crossref.org/works?query.author=" + utils::UrlEncode(q_en) + "&rows=3",
            wiki_opts);
        if (r.ok && r.status_code == 200) crossref_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet(
            "https://registry.npmjs.org/-/v1/search?text=" + utils::UrlEncode(q_en) + "&size=3",
            opts);
        if (r.ok && r.status_code == 200) npm_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpRequestOptions tg_opts = opts;
        tg_opts.timeout_ms = (std::min)(settings.timeout_ms, 3500);
        for (size_t hi = 0; hi < tg_probes.size(); ++hi) {
            if (cancel_flag && cancel_flag->load()) break;
            std::string h = out.handle_variants[hi];
            std::string clean_h;
            for (char ch : h) {
                if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '_') clean_h.push_back(ch);
            }
            if (clean_h.size() < 5) continue;
            const std::string url = "https://t.me/" + clean_h;
            HttpResponse tr = HttpGet(url, tg_opts);
            if (!tr.ok || tr.status_code != 200) continue;
            const std::string ttl = utils::ExtractMetaContent(tr.body, "og:title");
            const std::string desc = utils::ExtractMetaContent(tr.body, "og:description");
            if (ttl.empty() || utils::ContainsInsensitive(ttl, "Telegram: Contact @" + clean_h) ||
                utils::ContainsInsensitive(ttl, "Telegram Messenger")) {
                continue;
            }
            tg_probes[hi] = {clean_h, utils::SanitizeSingleLine(ttl, 90), utils::SanitizeSingleLine(desc, 140), url};
        }
    });

    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    auto score_vs_query = [&](std::string_view cand, std::string& basis) -> int {
        if (cand.empty()) return 0;
        int best = ComputeFioMatchScore(out.query, cand, &basis);
        auto try_q = [&](std::string_view qv) {
            if (qv.empty()) return;
            std::string b2;
            const int s2 = ComputeFioMatchScore(qv, cand, &b2);
            if (s2 > best) {
                best = s2;
                basis = b2;
            }
        };
        try_q(q_short_ru);
        try_q(q_en);
        try_q(q_alt_en);
        return best;
    };

    std::vector<std::string> gh_logins;
    auto collect_gh_logins = [&](const std::string& body) {
        if (body.empty()) return;
        auto j = nlohmann::json::parse(body, nullptr, false);
        if (!j.is_object() || !j.contains("items") || !j["items"].is_array()) return;
        for (const auto& item : j["items"]) {
            if (!item.is_object()) continue;
            const std::string login = jutil::GetStr(item, "login", 64);
            const std::string url = jutil::GetStr(item, "html_url", 180);
            if (login.empty()) continue;
            PushUniqStr(out.github_matches, login + " (" + url + ")", 8);
            bool exists = false;
            for (const auto& ex : gh_logins) {
                if (utils::ToLowerAscii(ex) == utils::ToLowerAscii(login)) exists = true;
            }
            if (!exists && gh_logins.size() < 4) gh_logins.push_back(login);
        }
    };
    collect_gh_logins(gh_body_en);
    collect_gh_logins(gh_body_ru);

    if (!gh_logins.empty() && !(cancel_flag && cancel_flag->load())) {
        std::vector<std::string> prof_bodies(gh_logins.size());
        std::vector<std::string> ev_bodies(std::min<size_t>(gh_logins.size(), 2));
        std::vector<std::thread> gworkers;
        for (size_t i = 0; i < gh_logins.size(); ++i) {
            gworkers.emplace_back([&, i]() {
                HttpResponse rp = HttpGet("https://api.github.com/users/" + utils::UrlEncode(gh_logins[i]), opts);
                if (rp.ok && rp.status_code == 200) prof_bodies[i] = std::move(rp.body);
            });
        }
        for (size_t i = 0; i < ev_bodies.size(); ++i) {
            gworkers.emplace_back([&, i]() {
                HttpResponse re = HttpGet("https://api.github.com/users/" + utils::UrlEncode(gh_logins[i]) + "/events/public?per_page=8", opts);
                if (re.ok && re.status_code == 200) ev_bodies[i] = std::move(re.body);
            });
        }
        for (auto& gw : gworkers) {
            if (gw.joinable()) gw.join();
        }
        for (size_t i = 0; i < gh_logins.size(); ++i) {
            const std::string& login = gh_logins[i];
            const std::string url = "https://github.com/" + login;
            std::string nm, loc, em, comp, bio;
            if (!prof_bodies[i].empty()) {
                auto jp = nlohmann::json::parse(prof_bodies[i], nullptr, false);
                if (jp.is_object()) {
                    nm = jutil::GetStr(jp, "name", 90);
                    loc = jutil::GetStr(jp, "location", 80);
                    em = jutil::GetStr(jp, "email", 100);
                    comp = jutil::GetStr(jp, "company", 80);
                    bio = jutil::GetStr(jp, "bio", 140);
                }
            }
            if (!loc.empty()) PushUniqStr(out.extracted_locations, loc, 10);
            if (!em.empty() && em.find('@') != std::string::npos) PushUniqStr(out.extracted_emails, em, 12);
            if (!comp.empty()) PushUniqStr(out.extracted_orgs, comp, 12);
            std::string basis;
            int sim = score_vs_query(nm.empty() ? login : nm, basis);
            if (sim < 45) {
                std::string b2;
                int s2 = score_vs_query(login, b2);
                if (s2 > sim) { sim = s2; basis = b2; }
            }
            if (sim >= 45 || !nm.empty()) {
                PushRankedMatch(out.ranked_matches, {
                    nm.empty() ? ("@" + login) : nm, "Профиль GitHub", "GitHub Profile API", "Официальный API",
                    "@" + login + (em.empty() ? "" : (" | " + em)), url, comp, loc, now_ts,
                    basis.empty() ? "Поиск GitHub (in:name)" : basis, (std::max)(sim, 50), (std::min)(96, (std::max)(sim, 58)), false
                });
            }
        }
        for (size_t i = 0; i < ev_bodies.size(); ++i) {
            if (ev_bodies[i].empty()) continue;
            auto je = nlohmann::json::parse(ev_bodies[i], nullptr, false);
            if (!je.is_array()) continue;
            for (const auto& ev : je) {
                if (!ev.is_object() || !ev.contains("payload") || !ev["payload"].is_object()) continue;
                const auto& pl = ev["payload"];
                if (!pl.contains("commits") || !pl["commits"].is_array()) continue;
                for (const auto& cm : pl["commits"]) {
                    if (!cm.is_object() || !cm.contains("author") || !cm["author"].is_object()) continue;
                    const std::string aem = utils::ToLowerAscii(jutil::GetStr(cm["author"], "email", 120));
                    if (!aem.empty() && aem.find('@') != std::string::npos && !utils::ContainsInsensitive(aem, "noreply")) {
                        PushUniqStr(out.extracted_emails, aem, 12);
                    }
                }
            }
        }
    }

    auto parse_gh_commits = [&](const std::string& body) {
        if (body.empty()) return;
        auto jc = nlohmann::json::parse(body, nullptr, false);
        if (!jc.is_object() || !jc.contains("items") || !jc["items"].is_array()) return;
        for (const auto& item : jc["items"]) {
            if (!item.is_object() || !item.contains("commit") || !item["commit"].is_object()) continue;
            const auto& cobj = item["commit"];
            if (!cobj.contains("author") || !cobj["author"].is_object()) continue;
            const std::string aname = jutil::GetStr(cobj["author"], "name", 80);
            const std::string aem = utils::ToLowerAscii(jutil::GetStr(cobj["author"], "email", 120));
            std::string login;
            std::string html_url = jutil::GetStr(item, "html_url", 180);
            if (item.contains("author") && item["author"].is_object()) {
                login = jutil::GetStr(item["author"], "login", 64);
            }
            std::string repo;
            if (item.contains("repository") && item["repository"].is_object()) {
                repo = jutil::GetStr(item["repository"], "full_name", 100);
            }
            if (!aem.empty() && aem.find('@') != std::string::npos && !utils::ContainsInsensitive(aem, "noreply")) {
                PushUniqStr(out.extracted_emails, aem, 12);
            }
            if (!aname.empty()) {
                std::string basis;
                const int sim = score_vs_query(aname, basis);
                if (sim >= 50) {
                    PushRankedMatch(out.ranked_matches, {
                        aname, "Автор коммита GitHub", "GitHub Commits API", "Официальный API",
                        !login.empty() ? ("@" + login + (aem.empty() ? "" : (" | " + aem))) : aem, html_url, repo, "", now_ts,
                        basis.empty() ? "Автор публичного коммита" : basis, sim, (std::min)(95, sim), false
                    });
                }
            }
        }
    };
    parse_gh_commits(gh_commit_en);
    parse_gh_commits(gh_commit_ru);

    auto parse_habr = [&](const std::string& body) {
        if (body.empty()) return;
        auto j = nlohmann::json::parse(body, nullptr, false);
        if (!j.is_object() || !j.contains("userRefs") || !j["userRefs"].is_object()) return;
        int added = 0;
        for (const auto& [alias_key, u] : j["userRefs"].items()) {
            if (!u.is_object() || added >= 8) continue;
            const std::string alias = jutil::GetStr(u, "alias", 64);
            const std::string fn = jutil::GetStr(u, "fullname", 90);
            const std::string spec = jutil::GetStr(u, "speciality", 90);
            const std::string url = "https://habr.com/ru/users/" + (alias.empty() ? alias_key : alias) + "/";
            const std::string disp = fn.empty() ? alias : fn;
            std::string basis;
            int sim = score_vs_query(disp, basis);
            if (sim < 45 && !alias.empty()) {
                std::string b2;
                int s2 = score_vs_query(alias, b2);
                if (s2 > sim) { sim = s2; basis = b2; }
            }
            if (sim >= 48) {
                PushUniqStr(out.social_matches, "Habr: " + disp + " (@" + alias + ")" + (spec.empty() ? "" : (" — " + spec)), 16);
                PushRankedMatch(out.ranked_matches, {
                    disp, "Профиль Habr", "Habr Users API", "IT-сообщество СНГ",
                    "@" + alias, url, spec, "", now_ts,
                    basis.empty() ? "Совпадение в каталоге Habr" : basis, sim, (std::min)(93, sim), false
                });
                ++added;
            }
        }
    };
    parse_habr(habr_body_ru);
    parse_habr(habr_body_en);

    auto parse_bsky = [&](const std::string& body) {
        if (body.empty()) return;
        auto j = nlohmann::json::parse(body, nullptr, false);
        if (!j.is_object() || !j.contains("actors") || !j["actors"].is_array()) return;
        for (const auto& a : j["actors"]) {
            if (!a.is_object()) continue;
            const std::string h = jutil::GetStr(a, "handle", 80);
            const std::string dn = jutil::GetStr(a, "displayName", 80);
            if (h.empty()) continue;
            std::string basis;
            int sim = score_vs_query(dn.empty() ? h : dn, basis);
            if (sim >= 46) {
                PushUniqStr(out.social_matches, "Bluesky: " + (dn.empty() ? h : dn) + " (@" + h + ")", 16);
                PushRankedMatch(out.ranked_matches, {
                    dn.empty() ? h : dn, "Публичный аккаунт", "Bluesky API", "Социальная сеть",
                    "@" + h, "https://bsky.app/profile/" + h, "", "", now_ts,
                    basis.empty() ? "Поиск Bluesky" : basis, sim, (std::min)(90, sim), false
                });
            }
        }
    };
    parse_bsky(bsky_body_ru);
    parse_bsky(bsky_body_en);

    auto parse_mast = [&](const std::string& body) {
        if (body.empty()) return;
        auto j = nlohmann::json::parse(body, nullptr, false);
        if (!j.is_object() || !j.contains("accounts") || !j["accounts"].is_array()) return;
        for (const auto& a : j["accounts"]) {
            if (!a.is_object()) continue;
            const std::string acct = jutil::GetStr(a, "acct", 80);
            const std::string dn = jutil::GetStr(a, "display_name", 80);
            const std::string url = jutil::GetStr(a, "url", 180);
            if (acct.empty()) continue;
            std::string basis;
            int sim = score_vs_query(dn.empty() ? acct : dn, basis);
            if (sim >= 46) {
                PushUniqStr(out.social_matches, "Mastodon: " + (dn.empty() ? acct : dn) + " (@" + acct + ")", 16);
                PushRankedMatch(out.ranked_matches, {
                    dn.empty() ? acct : dn, "Публичный аккаунт", "Mastodon API", "Социальная сеть",
                    "@" + acct, url, "", "", now_ts,
                    basis.empty() ? "Поиск Mastodon" : basis, sim, (std::min)(88, sim), false
                });
            }
        }
    };
    parse_mast(mast_body_ru);
    parse_mast(mast_body_en);

    auto parse_so = [&](const std::string& body, const char* label) {
        if (body.empty()) return;
        auto j = nlohmann::json::parse(body, nullptr, false);
        if (!j.is_object() || !j.contains("items") || !j["items"].is_array()) return;
        for (const auto& it : j["items"]) {
            if (!it.is_object()) continue;
            const std::string dn = jutil::GetStr(it, "display_name", 80);
            const std::string loc = jutil::GetStr(it, "location", 80);
            const std::string lnk = jutil::GetStr(it, "link", 180);
            if (dn.empty()) continue;
            std::string basis;
            int sim = score_vs_query(dn, basis);
            if (sim >= 48) {
                PushUniqStr(out.social_matches, std::string(label) + ": " + dn + (loc.empty() ? "" : (" [" + loc + "]")) + " | " + lnk, 16);
                PushRankedMatch(out.ranked_matches, {
                    dn, "Профиль разработчика", label, "Официальный API",
                    dn, lnk, "", loc, now_ts,
                    basis.empty() ? "Совпадение в StackOverflow" : basis, sim, (std::min)(90, sim), false
                });
                if (!loc.empty()) PushUniqStr(out.extracted_locations, loc, 10);
            }
        }
    };
    parse_so(so_body_ru, "StackOverflow RU");
    parse_so(so_body_en, "StackOverflow");

    for (const auto& tp : tg_probes) {
        if (tp.handle.empty() || tp.title.empty()) continue;
        std::string basis;
        int sim = score_vs_query(tp.title, basis);
        if (sim >= 52) {
            PushUniqStr(out.social_matches, "Telegram: " + tp.title + " (@" + tp.handle + ")", 16);
            PushRankedMatch(out.ranked_matches, {
                tp.title, "Публичный Telegram", "Telegram Handle Check", "Мессенджер",
                "@" + tp.handle, tp.url, tp.desc, "", now_ts,
                basis.empty() ? "Прямая проверка никнейма t.me" : basis, sim, (std::min)(92, sim), false
            });
        }
    }

    if (!openalex_body.empty()) {
        auto j = nlohmann::json::parse(openalex_body, nullptr, false);
        if (j.is_object() && j.contains("results") && j["results"].is_array()) {
            for (const auto& a : j["results"]) {
                if (!a.is_object()) continue;
                const std::string dn = jutil::GetStr(a, "display_name", 90);
                const std::string orcid = jutil::GetStr(a, "orcid", 120);
                const std::string oaid = jutil::GetStr(a, "id", 120);
                std::string inst, cc;
                if (a.contains("last_known_institutions") && a["last_known_institutions"].is_array() &&
                    !a["last_known_institutions"].empty() && a["last_known_institutions"][0].is_object()) {
                    inst = jutil::GetStr(a["last_known_institutions"][0], "display_name", 100);
                    cc = jutil::GetStr(a["last_known_institutions"][0], "country_code", 12);
                }
                if (!inst.empty()) PushUniqStr(out.extracted_orgs, inst, 12);
                if (!dn.empty()) {
                    std::string basis;
                    const int sim = score_vs_query(dn, basis);
                    if (sim >= 50) {
                        PushUniqStr(out.registry_public_hits, "OpenAlex: " + dn + (inst.empty() ? "" : (" [" + inst + (cc.empty() ? "" : (", " + cc)) + "]")), 16);
                        PushRankedMatch(out.ranked_matches, {
                            dn, "Автор / Специалист", "OpenAlex Registry", "Открытый каталог",
                            orcid.empty() ? oaid : orcid, orcid.empty() ? oaid : orcid, inst, cc, now_ts,
                            basis.empty() ? "Открытый каталог OpenAlex" : basis, sim, (std::min)(92, sim), false
                        });
                    }
                }
            }
        }
    }

    if (!openlib_body.empty()) {
        auto j = nlohmann::json::parse(openlib_body, nullptr, false);
        if (j.is_object() && j.contains("docs") && j["docs"].is_array()) {
            for (const auto& d : j["docs"]) {
                if (!d.is_object()) continue;
                const std::string nm = jutil::GetStr(d, "name", 90);
                const std::string key = jutil::GetStr(d, "key", 48);
                const std::string work = jutil::GetStr(d, "top_work", 90);
                const std::string bdate = jutil::GetStr(d, "birth_date", 32);
                if (!nm.empty()) {
                    std::string basis;
                    const int sim = score_vs_query(nm, basis);
                    if (sim >= 52) {
                        std::string det = work + (bdate.empty() ? "" : (" | " + bdate));
                        PushUniqStr(out.registry_public_hits, "OpenLibrary: " + nm + (det.empty() ? "" : (" — " + det)), 16);
                        PushRankedMatch(out.ranked_matches, {
                            nm, "Автор (OpenLibrary)", "OpenLibrary API", "Открытый справочник",
                            key, key.empty() ? "" : ("https://openlibrary.org/authors/" + key), det, "", now_ts,
                            basis.empty() ? "Каталог OpenLibrary" : basis, sim, (std::min)(88, sim), false
                        });
                    }
                }
            }
        }
    }

    if (!hn_body.empty()) {
        auto j = nlohmann::json::parse(hn_body, nullptr, false);
        if (j.is_object() && j.contains("hits") && j["hits"].is_array()) {
            for (const auto& h : j["hits"]) {
                if (!h.is_object()) continue;
                const std::string ttl = jutil::GetStr(h, "title", 100);
                const std::string auth = jutil::GetStr(h, "author", 60);
                if (!ttl.empty()) PushUniqStr(out.registry_public_hits, "HackerNews: " + ttl + " (by " + auth + ")", 16);
            }
        }
    }
    if (!orcid_body.empty()) {
        auto j = nlohmann::json::parse(orcid_body, nullptr, false);
        if (j.is_object() && j.contains("result") && j["result"].is_array()) {
            for (const auto& r : j["result"]) {
                if (!r.is_object() || !r.contains("orcid-identifier") || !r["orcid-identifier"].is_object()) continue;
                const std::string uri = jutil::GetStr(r["orcid-identifier"], "uri", 120);
                if (!uri.empty()) {
                    PushUniqStr(out.registry_public_hits, "ORCID: " + uri, 16);
                    PushRankedMatch(out.ranked_matches, {
                        q_en, "Публичный идентификатор", "ORCID Registry", "Публичный реестр",
                        uri, uri, "", "", now_ts, "Запись реестра ORCID", 72, 80, false
                    });
                }
            }
        }
    }
    if (!wikidata_body.empty()) {
        auto j = nlohmann::json::parse(wikidata_body, nullptr, false);
        if (j.is_object() && j.contains("search") && j["search"].is_array()) {
            for (const auto& s : j["search"]) {
                if (!s.is_object()) continue;
                const std::string qid = jutil::GetStr(s, "id", 32);
                const std::string lbl = jutil::GetStr(s, "label", 90);
                const std::string desc = jutil::GetStr(s, "description", 120);
                const std::string uri = "https://www.wikidata.org/wiki/" + qid;
                if (!lbl.empty()) {
                    std::string basis;
                    const int sim = score_vs_query(lbl, basis);
                    if (sim >= 50) {
                        PushUniqStr(out.registry_public_hits, "Wikidata [" + qid + "]: " + lbl + (desc.empty() ? "" : (" — " + desc)), 16);
                        PushRankedMatch(out.ranked_matches, {
                            lbl, "Публичная запись", "Wikidata API", "Открытый справочник",
                            qid, uri, desc, "", now_ts,
                            basis.empty() ? "Справочник Wikidata" : basis, sim, (std::min)(94, sim), false
                        });
                    }
                }
            }
        }
    }
    if (!crossref_body.empty()) {
        auto j = nlohmann::json::parse(crossref_body, nullptr, false);
        if (j.is_object() && j.contains("message") && j["message"].is_object() &&
            j["message"].contains("items") && j["message"]["items"].is_array()) {
            for (const auto& item : j["message"]["items"]) {
                if (!item.is_object()) continue;
                std::string title;
                if (item.contains("title") && item["title"].is_array() && !item["title"].empty() && item["title"][0].is_string()) {
                    title = utils::SanitizeSingleLine(item["title"][0].get<std::string>(), 90);
                }
                const std::string doi = jutil::GetStr(item, "DOI", 100);
                std::string affil;
                std::string matched_author;
                if (item.contains("author") && item["author"].is_array()) {
                    for (const auto& a : item["author"]) {
                        if (!a.is_object()) continue;
                        const std::string an = utils::Trim(jutil::GetStr(a, "given", 40) + " " + jutil::GetStr(a, "family", 40));
                        std::string mb;
                        if (!an.empty() && score_vs_query(an, mb) >= 62) {
                            matched_author = an;
                            if (a.contains("affiliation") && a["affiliation"].is_array() && !a["affiliation"].empty() && a["affiliation"][0].is_object()) {
                                affil = jutil::GetStr(a["affiliation"][0], "name", 90);
                                if (!affil.empty()) PushUniqStr(out.extracted_orgs, affil, 12);
                            }
                            break;
                        }
                    }
                }
                if (!title.empty() && !matched_author.empty()) {
                    PushUniqStr(out.registry_public_hits, "Crossref DOI: " + title + (affil.empty() ? "" : (" [" + affil + "]")), 16);
                    std::string basis;
                    const int sim = score_vs_query(matched_author, basis);
                    PushRankedMatch(out.ranked_matches, {
                        matched_author, "Автор публикации", "Crossref API", "Публичный каталог",
                        doi, doi.empty() ? "" : ("https://doi.org/" + doi), affil, "", now_ts,
                        basis.empty() ? "Каталог публикаций Crossref" : basis, sim, (std::min)(90, sim), false
                    });
                }
            }
        }
    }
    if (!npm_body.empty()) {
        auto j = nlohmann::json::parse(npm_body, nullptr, false);
        if (j.is_object() && j.contains("objects") && j["objects"].is_array()) {
            for (const auto& obj : j["objects"]) {
                if (!obj.is_object() || !obj.contains("package") || !obj["package"].is_object()) continue;
                const auto& pkg = obj["package"];
                if (pkg.contains("publisher") && pkg["publisher"].is_object()) {
                    const std::string u = jutil::GetStr(pkg["publisher"], "username", 64);
                    const std::string em = utils::ToLowerAscii(jutil::GetStr(pkg["publisher"], "email", 100));
                    std::string mb;
                    const int sim = score_vs_query(u, mb);
                    if (!u.empty() && sim >= 55) {
                        if (!em.empty() && em.find('@') != std::string::npos) PushUniqStr(out.extracted_emails, em, 12);
                        PushUniqStr(out.social_matches, "npm: @" + u + (em.empty() ? "" : (" (" + em + ")")), 16);
                    }
                }
            }
        }
    }
    if (!wiki_body.empty()) {
        auto j = nlohmann::json::parse(wiki_body, nullptr, false);
        if (j.is_object() && j.contains("query") && j["query"].is_object() &&
            j["query"].contains("search") && j["query"]["search"].is_array()) {
            for (const auto& s : j["query"]["search"]) {
                if (!s.is_object()) continue;
                const std::string ttl = jutil::GetStr(s, "title", 100);
                if (!ttl.empty()) {
                    std::string basis;
                    const int sim = score_vs_query(ttl, basis);
                    if (sim >= 52) {
                        const std::string wk_host = has_cyr ? "ru.wikipedia.org" : "en.wikipedia.org";
                        PushUniqStr(out.registry_public_hits, "Wikipedia: " + ttl, 16);
                        PushRankedMatch(out.ranked_matches, {
                            ttl, "Справочная запись", "Wikipedia API", "Открытый справочник",
                            ttl, "https://" + wk_host + "/wiki/" + utils::UrlEncode(ttl), "", "", now_ts,
                            basis.empty() ? "Статья Wikipedia" : basis, sim, (std::min)(90, sim), false
                        });
                    }
                }
            }
        }
    }

    std::sort(out.ranked_matches.begin(), out.ranked_matches.end(), [](const RankedIdentityMatch& a, const RankedIdentityMatch& b) {
        if (a.similarity_pct != b.similarity_pct) return a.similarity_pct > b.similarity_pct;
        return a.confidence_pct > b.confidence_pct;
    });

    const std::string ya_dom = utils::SearchCountryYandexDomain(settings.country);
    const std::string gl = utils::SearchCountryGoogleGl(settings.country);
    const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
    const std::string q_exact = utils::UrlEncode("\"" + q_primary + "\"" + (out.normalized_en.empty() ? "" : (" OR \"" + out.normalized_en + "\"")));
    const std::string q_ya = utils::UrlEncode("\"" + q_primary + "\"" + (out.normalized_en.empty() ? "" : (" | \"" + out.normalized_en + "\"")));

    out.osint_links.emplace_back("Google (ФИО)", "https://www.google.com/search?q=" + q_exact + gl_param);
    out.osint_links.emplace_back("Yandex (" + ya_dom + ")", "https://" + ya_dom + "/search/?text=" + q_ya);
    out.osint_links.emplace_back("VK (Люди)", "https://vk.com/search?c[section]=people&c[q]=" + utils::UrlEncode(q_primary));
    out.osint_links.emplace_back("OK.ru (Люди)", "https://ok.ru/search/profiles/" + utils::UrlEncode(q_primary));
    out.osint_links.emplace_back("Telegram (Упоминания)", "https://www.google.com/search?q=" + utils::UrlEncode("site:t.me \"" + q_primary + "\"") + gl_param);
    out.osint_links.emplace_back("GitHub Users", "https://github.com/search?q=" + utils::UrlEncode(q_en) + "&type=users");
    out.osint_links.emplace_back("DuckDuckGo", "https://duckduckgo.com/?q=" + q_exact);
    if (settings.country == SearchCountry::Belarus) {
        out.osint_links.emplace_back("BY Реестры (Yandex)", "https://yandex.by/search/?text=" + utils::UrlEncode("\"" + q_primary + "\" (site:kartoteka.by | site:egr.gov.by | site:rabota.by)"));
    } else if (settings.country == SearchCountry::Ukraine) {
        out.osint_links.emplace_back("UA Реестры (Google)", "https://www.google.com/search?gl=ua&q=" + utils::UrlEncode("\"" + q_primary + "\" (site:youcontrol.com.ua OR site:opendatabot.ua)"));
    } else if (settings.country == SearchCountry::Kazakhstan) {
        out.osint_links.emplace_back("KZ Реестры (Yandex)", "https://yandex.kz/search/?text=" + utils::UrlEncode("\"" + q_primary + "\" (site:adata.kz | site:hh.kz)"));
    } else {
        out.osint_links.emplace_back("RU Реестры / ИП / Суды", "https://yandex.ru/search/?text=" + utils::UrlEncode("\"" + q_primary + "\" (site:rusprofile.ru | site:sudact.ru | site:fedresurs.ru | site:fssp.gov.ru)"));
    }

    return out;
}

}
