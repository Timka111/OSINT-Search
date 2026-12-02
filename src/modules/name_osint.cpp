#include "modules/name_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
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
        "санкт-петербург", "петербург", "питер", "алматы", "астана", "варшава", "дубай"
    };
    for (const char* w : kStop) {
        if (low == w) return true;
    }
    return false;
}

bool IsKnownFirstName(std::string_view low) {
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
        "alexander", "alexandra", "alexey", "aleksey", "alex", "alena", "alina", "alisa",
        "alla", "anastasia", "anatoly", "angelina", "andrey", "andrei", "andrew", "anna",
        "anton", "arkady", "arsen", "arseniy", "artem", "artyom", "artur", "arthur",
        "bogdan", "boris", "vadim", "valentin", "valentina", "valery", "valeria", "vasily",
        "vera", "veronika", "viktor", "victor", "viktoria", "victoria", "vitaly", "vitaliy",
        "vlad", "vladimir", "vladislav", "vyacheslav", "galina", "gennady", "georgy",
        "george", "gleb", "grigory", "gregory", "david", "damir", "daniil", "danil",
        "daniel", "daria", "darya", "denis", "dennis", "diana", "dmitry", "dmitriy",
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
        "olivia", "hannah", "kate", "katherine", "sam", "samuel", "ben", "benjamin", "linus"
    };
    for (const char* n : kFirstNames) {
        if (low == n) return true;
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
        "ov", "ova", "ev", "eva", "in", "ina", "sky", "skiy", "skaya", "enko", "chuk", "yuk"
    };
    if (low.size() < 5) return false;
    for (const char* s : kSur) {
        if (EndsWith(low, s)) return true;
    }
    return false;
}

bool IsValidWordToken(std::string_view tok) {
    if (tok.size() < 2 || tok.size() > 32) return false;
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
                                  s[pos] == ',' || s[pos] == ';' || s[pos] == '|' || s[pos] == '/')) {
            ++pos;
        }
        if (pos >= s.size()) break;
        size_t end = pos;
        while (end < s.size() && !std::isspace(static_cast<unsigned char>(s[end])) &&
               s[end] != ',' && s[end] != ';' && s[end] != '|' && s[end] != '/') {
            ++end;
        }
        std::string_view raw_tok = s.substr(pos, end - pos);
        while (!raw_tok.empty() &&
               (raw_tok.front() == '"' || raw_tok.front() == '\'' || raw_tok.front() == '(' ||
                raw_tok.front() == '[' || raw_tok.front() == '.')) {
            raw_tok.remove_prefix(1);
        }
        while (!raw_tok.empty() &&
               (raw_tok.back() == '"' || raw_tok.back() == '\'' || raw_tok.back() == ')' ||
                raw_tok.back() == ']' || raw_tok.back() == '.' || raw_tok.back() == ':' || raw_tok.back() == '!')) {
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

bool ValidateHumanName(std::string_view raw_text, NameCandidate& out_candidate) {
    out_candidate = NameCandidate{};
    std::string cleaned = utils::Trim(raw_text);
    const size_t lt = cleaned.find('<');
    if (lt != std::string::npos) cleaned = utils::Trim(cleaned.substr(0, lt));
    const size_t par = cleaned.find('(');
    if (par != std::string::npos && par > 2) cleaned = utils::Trim(cleaned.substr(0, par));
    if (cleaned.empty() || cleaned.size() > 72) return false;

    std::vector<std::string> tokens = SplitCleanWords(cleaned);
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
            score = 92;
        } else if (HasPatronymicSuffix(l2) && !IsBlacklistedWord(l1)) {
            last_n = TitleCaseToken(tokens[0]);
            first_n = TitleCaseToken(tokens[1]);
            mid_n = TitleCaseToken(tokens[2]);
            score = 84;
        } else if (IsKnownFirstName(l0) && !IsBlacklistedWord(l2)) {
            first_n = TitleCaseToken(tokens[0]);
            mid_n = TitleCaseToken(tokens[1]);
            last_n = TitleCaseToken(tokens[2]);
            score = 80;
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
            score = 78;
        } else if (fn1 && !fn0 && tokens[0].size() >= 3) {
            last_n = TitleCaseToken(tokens[0]);
            first_n = TitleCaseToken(tokens[1]);
            score = 76;
        } else if (fn0 && fn1) {
            first_n = TitleCaseToken(tokens[0]);
            last_n = TitleCaseToken(tokens[1]);
            score = 74;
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
    out_candidate.validated = (score >= 70);
    return out_candidate.validated;
}

std::vector<NameCandidate> ExtractValidNamesFromText(
    std::string_view text,
    std::string_view source_label,
    std::string_view parent_key,
    int base_confidence) {
    std::vector<NameCandidate> res;
    if (text.empty()) return res;

    auto tokens = SplitCleanWords(text);
    for (size_t i = 0; i < tokens.size(); ++i) {
        if (i + 2 < tokens.size()) {
            NameCandidate c3;
            const std::string p3 = tokens[i] + " " + tokens[i + 1] + " " + tokens[i + 2];
            if (ValidateHumanName(p3, c3)) {
                c3.source_label = std::string(source_label);
                c3.parent_key = std::string(parent_key);
                c3.confidence_pct = std::min(95, (c3.confidence_pct + base_confidence) / 2 + 12);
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
                c2.confidence_pct = std::min(92, (c2.confidence_pct + base_confidence) / 2);
                MergeCandidateName(res, std::move(c2));
                ++i;
            }
        }
    }
    return res;
}

bool InferValidNameFromEmailLocalPart(
    std::string_view local_part,
    NameCandidate& out_candidate) {
    out_candidate = NameCandidate{};
    std::string s = utils::ToLowerAscii(local_part);
    const size_t plus = s.find('+');
    if (plus != std::string::npos) s.resize(plus);
    while (!s.empty() && std::isdigit(static_cast<unsigned char>(s.back()))) s.pop_back();
    if (s.size() < 4) return false;

    std::vector<std::string> parts;
    std::string cur;
    for (unsigned char c : s) {
        if (c == '.' || c == '_' || c == '-') {
            if (!cur.empty()) {
                parts.push_back(cur);
                cur.clear();
            }
        } else if (std::isalpha(c)) {
            cur.push_back(static_cast<char>(c));
        } else {
            return false;
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    if (parts.size() != 2) return false;
    if (IsBlacklistedWord(parts[0]) || IsBlacklistedWord(parts[1])) return false;

    const bool f0 = IsKnownFirstName(parts[0]);
    const bool f1 = IsKnownFirstName(parts[1]);
    if (!f0 && !f1) return false;
    if (parts[0].size() < 2 || parts[1].size() < 2) return false;

    std::string joined = parts[0] + " " + parts[1];
    if (!ValidateHumanName(joined, out_candidate)) return false;
    out_candidate.confidence_pct = std::min(78, out_candidate.confidence_pct);
    return true;
}

void MergeCandidateName(std::vector<NameCandidate>& dest, NameCandidate cand) {
    if (cand.full_name.empty() || !cand.validated) return;
    const std::string key_a = ToLowerUtf8(cand.first_name + " " + cand.last_name);
    const std::string key_b = ToLowerUtf8(cand.last_name + " " + cand.first_name);
    for (auto& ex : dest) {
        const std::string ex_key = ToLowerUtf8(ex.first_name + " " + ex.last_name);
        if (ex_key == key_a || ex_key == key_b) {
            if (cand.full_name.size() > ex.full_name.size()) {
                ex.full_name = cand.full_name;
                ex.middle_name = cand.middle_name;
            }
            if (ex.source_label.find(cand.source_label) == std::string::npos && !cand.source_label.empty()) {
                ex.source_label += " + " + cand.source_label;
                ex.confidence_pct = std::min(99, std::max(ex.confidence_pct, cand.confidence_pct) + 10);
            } else {
                ex.confidence_pct = std::max(ex.confidence_pct, cand.confidence_pct);
            }
            return;
        }
    }
    if (dest.size() < 16) dest.push_back(std::move(cand));
}

FullNameIntel AnalyzeFullName(
    std::string_view raw_name,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    FullNameIntel out;
    out.query = utils::SanitizeSingleLine(raw_name, 100);
    if (out.query.empty()) return out;

    auto words = SplitCleanWords(out.query);
    if (words.empty()) return out;

    std::vector<std::string> clean_words;
    for (const auto& w : words) {
        clean_words.push_back(TitleCaseToken(w));
    }

    if (clean_words.size() == 1) {
        out.first_name = clean_words[0];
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
        out.normalized_ru.clear();
    } else {
        std::string en_fn = TransliterateCyrillicToLatin(out.first_name);
        std::string en_ln = TransliterateCyrillicToLatin(out.last_name);
        out.normalized_en = utils::Trim(en_fn + " " + en_ln);
    }

    const std::string fn_low = utils::ToLowerAscii(ContainsCyrillic(out.first_name) ? TransliterateCyrillicToLatin(out.first_name) : out.first_name);
    const std::string ln_low = utils::ToLowerAscii(ContainsCyrillic(out.last_name) ? TransliterateCyrillicToLatin(out.last_name) : out.last_name);
    if (!fn_low.empty() && !ln_low.empty()) {
        PushUniqStr(out.handle_variants, fn_low + "." + ln_low, 12);
        PushUniqStr(out.handle_variants, fn_low + "_" + ln_low, 12);
        PushUniqStr(out.handle_variants, fn_low + ln_low, 12);
        PushUniqStr(out.handle_variants, std::string(1, fn_low[0]) + "." + ln_low, 12);
        PushUniqStr(out.handle_variants, std::string(1, fn_low[0]) + ln_low, 12);
        PushUniqStr(out.handle_variants, ln_low + "." + fn_low, 12);
        PushUniqStr(out.handle_variants, ln_low + "_" + fn_low, 12);
        PushUniqStr(out.handle_variants, ln_low + fn_low, 12);
        PushUniqStr(out.handle_variants, ln_low + "." + std::string(1, fn_low[0]), 12);

        PushUniqStr(out.email_variants, fn_low + "." + ln_low + "@gmail.com", 10);
        PushUniqStr(out.email_variants, fn_low + "." + ln_low + "@mail.ru", 10);
        PushUniqStr(out.email_variants, fn_low + "." + ln_low + "@yandex.ru", 10);
        PushUniqStr(out.email_variants, std::string(1, fn_low[0]) + "." + ln_low + "@gmail.com", 10);
        PushUniqStr(out.email_variants, ln_low + "." + fn_low + "@mail.ru", 10);
    }

    if (cancel_flag && cancel_flag->load()) return out;

    HttpRequestOptions opts;
    opts.timeout_ms = std::min(settings.timeout_ms, 5500);
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    HttpRequestOptions wiki_opts = opts;
    wiki_opts.user_agent = "OSINT-Search/2.0 (desktop-recon)";

    const std::string q_en = out.normalized_en.empty() ? out.query : out.normalized_en;
    const std::string q_primary = out.normalized_ru.empty() ? q_en : out.normalized_ru;

    std::string gh_body;
    std::string bsky_body;
    std::string mast_body;
    std::string so_body;
    std::string dm_body;
    std::string hn_body;
    std::string orcid_body;
    std::string wiki_body;

    std::vector<std::thread> workers;
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://api.github.com/search/users?q=" + utils::UrlEncode(q_en) + "&per_page=5", opts);
        if (r.ok && r.status_code == 200) gh_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q=" + utils::UrlEncode(q_en) + "&limit=5", opts);
        if (r.ok && r.status_code == 200) bsky_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://mastodon.social/api/v2/search?q=" + utils::UrlEncode(q_en) + "&type=accounts&limit=5", opts);
        if (r.ok && r.status_code == 200) mast_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://api.stackexchange.com/2.3/users?order=desc&sort=reputation&inname=" + utils::UrlEncode(q_en) + "&site=stackoverflow&pagesize=4", opts);
        if (r.ok && r.status_code == 200) so_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://api.dailymotion.com/users?search=" + utils::UrlEncode(q_en) + "&limit=4", opts);
        if (r.ok && r.status_code == 200) dm_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpResponse r = HttpGet("https://hn.algolia.com/api/v1/search?query=" + utils::UrlEncode(q_en) + "&hitsPerPage=4", opts);
        if (r.ok && r.status_code == 200) hn_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        HttpRequestOptions o_opts = opts;
        o_opts.accept = "application/json";
        HttpResponse r = HttpGet("https://pub.orcid.org/v3.0/search/?q=" + utils::UrlEncode(q_en) + "&rows=4", o_opts);
        if (r.ok && r.status_code == 200) orcid_body = std::move(r.body);
    });
    workers.emplace_back([&]() {
        const std::string wk_host = ContainsCyrillic(q_primary) ? "ru.wikipedia.org" : "en.wikipedia.org";
        HttpResponse r = HttpGet(
            "https://" + wk_host + "/w/api.php?action=query&list=search&srsearch=" + utils::UrlEncode(q_primary) + "&format=json&srlimit=3",
            wiki_opts);
        if (r.ok && r.status_code == 200) wiki_body = std::move(r.body);
    });

    for (auto& w : workers) {
        if (w.joinable()) w.join();
    }

    std::string top_gh_login;
    if (!gh_body.empty()) {
        auto j = nlohmann::json::parse(gh_body, nullptr, false);
        if (j.is_object() && j.contains("items") && j["items"].is_array()) {
            for (const auto& item : j["items"]) {
                if (!item.is_object()) continue;
                const std::string login = jutil::GetStr(item, "login", 64);
                const std::string url = jutil::GetStr(item, "html_url", 180);
                if (!login.empty()) {
                    if (top_gh_login.empty()) top_gh_login = login;
                    PushUniqStr(out.github_matches, login + " (" + url + ")", 6);
                }
            }
        }
    }

    if (!top_gh_login.empty() && !(cancel_flag && cancel_flag->load())) {
        HttpResponse rp = HttpGet("https://api.github.com/users/" + utils::UrlEncode(top_gh_login), opts);
        if (rp.ok && rp.status_code == 200) {
            auto jp = nlohmann::json::parse(rp.body, nullptr, false);
            if (jp.is_object()) {
                const std::string loc = jutil::GetStr(jp, "location", 80);
                const std::string em = jutil::GetStr(jp, "email", 100);
                if (!loc.empty()) PushUniqStr(out.extracted_locations, loc, 6);
                if (!em.empty()) PushUniqStr(out.extracted_emails, em, 8);
            }
        }
        if (!(cancel_flag && cancel_flag->load())) {
            HttpResponse rr = HttpGet(
                "https://api.github.com/users/" + utils::UrlEncode(top_gh_login) +
                "/repos?type=owner&sort=pushed&per_page=2", opts);
            if (rr.ok && rr.status_code == 200) {
                auto jr = nlohmann::json::parse(rr.body, nullptr, false);
                if (jr.is_array()) {
                    for (const auto& repo : jr) {
                        if (!repo.is_object() || jutil::GetBool(repo, "fork", false)) continue;
                        const std::string full_name = jutil::GetStr(repo, "full_name", 120);
                        if (full_name.empty()) continue;
                        HttpResponse rc = HttpGet(
                            "https://api.github.com/repos/" + full_name +
                            "/commits?author=" + utils::UrlEncode(top_gh_login) + "&per_page=4", opts);
                        if (rc.ok && rc.status_code == 200) {
                            auto jcm = nlohmann::json::parse(rc.body, nullptr, false);
                            if (jcm.is_array()) {
                                for (const auto& cm : jcm) {
                                    if (!cm.is_object() || !cm.contains("commit") || !cm["commit"].is_object()) continue;
                                    const auto& cobj = cm["commit"];
                                    if (!cobj.contains("author") || !cobj["author"].is_object()) continue;
                                    const std::string aem = utils::ToLowerAscii(jutil::GetStr(cobj["author"], "email", 120));
                                    if (!aem.empty() && aem.find('@') != std::string::npos &&
                                        !utils::ContainsInsensitive(aem, "noreply")) {
                                        PushUniqStr(out.extracted_emails, aem, 8);
                                    }
                                }
                            }
                        }
                        if (out.extracted_emails.size() >= 6) break;
                    }
                }
            }
        }
    }

    if (!bsky_body.empty()) {
        auto j = nlohmann::json::parse(bsky_body, nullptr, false);
        if (j.is_object() && j.contains("actors") && j["actors"].is_array()) {
            for (const auto& a : j["actors"]) {
                if (!a.is_object()) continue;
                const std::string h = jutil::GetStr(a, "handle", 80);
                const std::string dn = jutil::GetStr(a, "displayName", 80);
                if (!h.empty()) PushUniqStr(out.social_matches, "Bluesky: " + dn + " (@" + h + ")", 12);
            }
        }
    }
    if (!mast_body.empty()) {
        auto j = nlohmann::json::parse(mast_body, nullptr, false);
        if (j.is_object() && j.contains("accounts") && j["accounts"].is_array()) {
            for (const auto& a : j["accounts"]) {
                if (!a.is_object()) continue;
                const std::string acct = jutil::GetStr(a, "acct", 80);
                const std::string dn = jutil::GetStr(a, "display_name", 80);
                if (!acct.empty()) PushUniqStr(out.social_matches, "Mastodon: " + dn + " (@" + acct + ")", 12);
            }
        }
    }
    if (!so_body.empty()) {
        auto j = nlohmann::json::parse(so_body, nullptr, false);
        if (j.is_object() && j.contains("items") && j["items"].is_array()) {
            for (const auto& it : j["items"]) {
                if (!it.is_object()) continue;
                const std::string dn = jutil::GetStr(it, "display_name", 80);
                const std::string loc = jutil::GetStr(it, "location", 80);
                const std::string lnk = jutil::GetStr(it, "link", 180);
                if (!dn.empty()) {
                    PushUniqStr(out.social_matches, "StackOverflow: " + dn + (loc.empty() ? "" : (" [" + loc + "]")) + " | " + lnk, 12);
                }
                if (!loc.empty()) PushUniqStr(out.extracted_locations, loc, 6);
            }
        }
    }
    if (!dm_body.empty()) {
        auto j = nlohmann::json::parse(dm_body, nullptr, false);
        if (j.is_object() && j.contains("list") && j["list"].is_array()) {
            for (const auto& u : j["list"]) {
                if (!u.is_object()) continue;
                const std::string sn = jutil::GetStr(u, "screenname", 80);
                const std::string id = jutil::GetStr(u, "id", 32);
                if (!sn.empty()) PushUniqStr(out.social_matches, "Dailymotion: " + sn + " (dailymotion.com/" + id + ")", 12);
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
                if (!ttl.empty()) PushUniqStr(out.registry_public_hits, "HackerNews: " + ttl + " (by " + auth + ")", 10);
            }
        }
    }
    if (!orcid_body.empty()) {
        auto j = nlohmann::json::parse(orcid_body, nullptr, false);
        if (j.is_object() && j.contains("result") && j["result"].is_array()) {
            for (const auto& r : j["result"]) {
                if (!r.is_object() || !r.contains("orcid-identifier") || !r["orcid-identifier"].is_object()) continue;
                const std::string uri = jutil::GetStr(r["orcid-identifier"], "uri", 120);
                if (!uri.empty()) PushUniqStr(out.registry_public_hits, "ORCID: " + uri, 10);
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
                if (!ttl.empty()) PushUniqStr(out.registry_public_hits, "Wikipedia: " + ttl, 10);
            }
        }
    }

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
