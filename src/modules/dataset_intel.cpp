#include "modules/dataset_intel.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"
#include "modules/email_osint.hpp"
#include "modules/name_osint.hpp"
#include "modules/phone_osint.hpp"

#include <nlohmann/json.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commdlg.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <unordered_map>

namespace osint::datasets {

namespace {

std::mutex g_ds_mtx;
std::vector<ImportedDataset> g_datasets;
int g_next_ds_id = 1;
bool g_demo_initialized = false;

std::mutex g_inc_mtx;
std::vector<BreachIncidentInfo> g_incident_cache;
bool g_incident_online_loaded = false;

struct CachedSessionEntry {
    ScanSession session;
    std::chrono::steady_clock::time_point saved_at;
};

std::mutex g_cache_mtx;
std::unordered_map<std::string, CachedSessionEntry> g_session_cache;

std::string NormalizeHandle(std::string_view raw) {
    std::string s = utils::ToLowerAscii(utils::Trim(raw));
    if (!s.empty() && s.front() == '@') s.erase(s.begin());
    const size_t tme = s.find("t.me/");
    if (tme != std::string::npos) s = s.substr(tme + 5);
    const size_t q = s.find('?');
    if (q != std::string::npos) s.resize(q);
    return utils::Trim(s);
}

std::string NormalizePhoneKey(std::string_view raw) {
    std::string d = utils::DigitsOnly(raw);
    if (d.size() == 11 && d.front() == '8') d[0] = '7';
    if (d.size() < 7) return {};
    return "+" + d;
}

bool IsSensitiveResidentialColumn(std::string_view col_low) {
    static constexpr const char* kRedacted[] = {
        "home_address", "street", "apartment", "flat", "house", "passport",
        "ssn", "national_id", "residence", "dom_adres", "улица", "квартира",
        "прописка", "паспорт", "домашний", "адрес_проживания"
    };
    for (const char* w : kRedacted) {
        if (col_low.find(w) != std::string_view::npos) return true;
    }
    return false;
}

enum class FieldRole {
    Unknown,
    Redacted,
    FullName,
    FirstName,
    LastName,
    MiddleName,
    Phone,
    Email,
    Username,
    Telegram,
    Organization,
    Domain,
    City,
    Role,
    Date,
    RecordId
};

FieldRole DetectColumnRole(std::string_view col_name) {
    std::string low = utils::ToLowerAscii(utils::Trim(col_name));
    if (IsSensitiveResidentialColumn(low)) return FieldRole::Redacted;
    if (low == "id" || low == "record_id" || low == "uid" || low == "user_id") return FieldRole::RecordId;
    if (low.find("fio") != std::string::npos || low.find("full_name") != std::string::npos ||
        low.find("fullname") != std::string::npos || low == "name" ||
        low.find("фио") != std::string::npos || low.find("имя_фамилия") != std::string::npos) return FieldRole::FullName;
    if (low == "first_name" || low == "firstname" || low == "given_name" || low == "имя") return FieldRole::FirstName;
    if (low == "last_name" || low == "lastname" || low == "surname" || low == "фамилия") return FieldRole::LastName;
    if (low == "middle_name" || low == "patronymic" || low == "отчество") return FieldRole::MiddleName;
    if (low.find("phone") != std::string::npos || low.find("tel") != std::string::npos ||
        low.find("mobile") != std::string::npos || low.find("тел") != std::string::npos ||
        low.find("номер") != std::string::npos) return FieldRole::Phone;
    if (low.find("mail") != std::string::npos || low.find("почт") != std::string::npos) return FieldRole::Email;
    if (low.find("telegram") != std::string::npos || low == "tg" || low.find("tg_") != std::string::npos) return FieldRole::Telegram;
    if (low.find("user") != std::string::npos || low.find("nick") != std::string::npos ||
        low.find("login") != std::string::npos || low.find("handle") != std::string::npos ||
        low.find("ник") != std::string::npos) return FieldRole::Username;
    if (low.find("org") != std::string::npos || low.find("company") != std::string::npos ||
        low.find("work") != std::string::npos || low.find("компан") != std::string::npos ||
        low.find("организ") != std::string::npos) return FieldRole::Organization;
    if (low.find("domain") != std::string::npos || low.find("site") != std::string::npos ||
        low.find("web") != std::string::npos || low.find("url") != std::string::npos) return FieldRole::Domain;
    if (low.find("city") != std::string::npos || low.find("region") != std::string::npos ||
        low.find("location") != std::string::npos || low.find("город") != std::string::npos ||
        low.find("регион") != std::string::npos) return FieldRole::City;
    if (low.find("role") != std::string::npos || low.find("title") != std::string::npos ||
        low.find("position") != std::string::npos || low.find("должн") != std::string::npos) return FieldRole::Role;
    if (low.find("date") != std::string::npos || low.find("updated") != std::string::npos ||
        low.find("created") != std::string::npos || low.find("дата") != std::string::npos) return FieldRole::Date;
    return FieldRole::Unknown;
}

void AssignFieldByValueHeuristic(std::string_view raw_val, DatasetRecord& rec) {
    const std::string val = utils::SanitizeSingleLine(raw_val, 140);
    if (val.empty()) return;
    if (rec.email.empty() && val.find('@') != std::string::npos && val.find('.') != std::string::npos && val.find(' ') == std::string::npos) {
        rec.email = utils::ToLowerAscii(val);
        return;
    }
    if (rec.telegram.empty() && (!val.empty() && (val.front() == '@' || utils::ContainsInsensitive(val, "t.me/")))) {
        rec.telegram = NormalizeHandle(val);
        return;
    }
    if (rec.phone.empty()) {
        const std::string d = utils::DigitsOnly(val);
        if (d.size() >= 10 && d.size() <= 15 && val.find('.') == std::string::npos) {
            rec.phone = NormalizePhoneKey(val);
            return;
        }
    }
    if (rec.full_name.empty()) {
        NameCandidate nc;
        if (names::ValidateHumanName(val, nc)) {
            rec.full_name = nc.full_name;
            return;
        }
    }
    if (rec.domain.empty() && val.find('.') != std::string::npos && val.find(' ') == std::string::npos && val.find('@') == std::string::npos) {
        rec.domain = utils::ToLowerAscii(val);
    }
}

std::vector<std::string> SplitCsvLine(std::string_view line, char delim) {
    std::vector<std::string> cols;
    std::string cur;
    bool in_quotes = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (c == '"') {
            if (in_quotes && i + 1 < line.size() && line[i + 1] == '"') {
                cur.push_back('"');
                ++i;
            } else {
                in_quotes = !in_quotes;
            }
        } else if (c == delim && !in_quotes) {
            cols.push_back(utils::Trim(cur));
            cur.clear();
        } else if (c != '\r') {
            cur.push_back(c);
        }
    }
    cols.push_back(utils::Trim(cur));
    return cols;
}

char DetectDelimiter(std::string_view first_line) {
    int c_comma = 0, c_semi = 0, c_tab = 0, c_pipe = 0;
    for (char c : first_line) {
        if (c == ',') ++c_comma;
        else if (c == ';') ++c_semi;
        else if (c == '\t') ++c_tab;
        else if (c == '|') ++c_pipe;
    }
    if (c_semi >= c_comma && c_semi >= c_tab && c_semi >= c_pipe && c_semi > 0) return ';';
    if (c_tab >= c_comma && c_tab >= c_pipe && c_tab > 0) return '\t';
    if (c_pipe >= c_comma && c_pipe > 0) return '|';
    return ',';
}

void ApplyColumnValue(FieldRole role, std::string_view raw_val, DatasetRecord& rec,
                      std::string& fn, std::string& ln, std::string& mn) {
    const std::string val = utils::SanitizeSingleLine(raw_val, 160);
    if (val.empty() || val == "NULL" || val == "null" || val == "-") return;
    switch (role) {
        case FieldRole::Redacted: break;
        case FieldRole::RecordId: rec.record_id = val; break;
        case FieldRole::FullName: rec.full_name = val; break;
        case FieldRole::FirstName: fn = val; break;
        case FieldRole::LastName: ln = val; break;
        case FieldRole::MiddleName: mn = val; break;
        case FieldRole::Phone: rec.phone = NormalizePhoneKey(val); break;
        case FieldRole::Email: rec.email = utils::ToLowerAscii(val); break;
        case FieldRole::Username: rec.username = NormalizeHandle(val); break;
        case FieldRole::Telegram: rec.telegram = NormalizeHandle(val); break;
        case FieldRole::Organization: rec.organization = val; break;
        case FieldRole::Domain: rec.domain = utils::ToLowerAscii(val); break;
        case FieldRole::City: rec.city = val; break;
        case FieldRole::Role: rec.role = val; break;
        case FieldRole::Date: rec.observed_date = val; break;
        case FieldRole::Unknown: AssignFieldByValueHeuristic(val, rec); break;
    }
}

void FinalizeRecord(DatasetRecord& rec, const std::string& fn, const std::string& ln, const std::string& mn,
                    const std::string& ds_name, const std::string& origin, int rel_pct, bool is_inc, int idx) {
    if (rec.full_name.empty() && (!fn.empty() || !ln.empty())) {
        std::string built;
        if (!ln.empty()) built += ln;
        if (!fn.empty()) built += (built.empty() ? "" : " ") + fn;
        if (!mn.empty()) built += (built.empty() ? "" : " ") + mn;
        rec.full_name = utils::Trim(built);
    }
    if (rec.record_id.empty()) {
        rec.record_id = "R" + std::to_string(idx);
    }
    if (rec.username.empty() && !rec.telegram.empty()) {
        rec.username = rec.telegram;
    }
    rec.dataset_name = ds_name;
    rec.origin_label = origin;
    rec.reliability_pct = rel_pct;
    rec.security_incident_flag = is_inc;
}

std::string RecordDedupKey(const DatasetRecord& r) {
    return utils::ToLowerAscii(r.full_name) + "|" + r.phone + "|" + r.email + "|" + r.username + "|" + r.telegram;
}

void ParseCsvOrTxt(std::string_view content, ImportedDataset& ds) {
    std::istringstream iss{std::string(content)};
    std::string line;
    std::vector<std::string> lines;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!utils::Trim(line).empty()) lines.push_back(line);
    }
    if (lines.empty()) return;

    const char delim = DetectDelimiter(lines[0]);
    const auto header = SplitCsvLine(lines[0], delim);
    std::vector<FieldRole> roles;
    bool has_header = false;
    for (const auto& col : header) {
        FieldRole r = DetectColumnRole(col);
        if (r == FieldRole::Redacted) ++ds.redacted_sensitive_cols;
        if (r != FieldRole::Unknown) has_header = true;
        roles.push_back(r);
    }
    if (has_header) {
        for (size_t i = 0; i < header.size(); ++i) {
            if (roles[i] != FieldRole::Redacted) ds.detected_columns.push_back(header[i]);
        }
    } else {
        for (size_t i = 0; i < header.size(); ++i) {
            ds.detected_columns.push_back("col_" + std::to_string(i + 1));
        }
    }

    std::set<std::string> seen;
    const size_t start_row = has_header ? 1 : 0;
    for (size_t row = start_row; row < lines.size(); ++row) {
        ++ds.raw_rows;
        const auto cells = SplitCsvLine(lines[row], delim);
        DatasetRecord rec;
        std::string fn, ln, mn;
        for (size_t c = 0; c < cells.size(); ++c) {
            FieldRole r = (has_header && c < roles.size()) ? roles[c] : FieldRole::Unknown;
            ApplyColumnValue(r, cells[c], rec, fn, ln, mn);
        }
        FinalizeRecord(rec, fn, ln, mn, ds.name, ds.provenance, ds.reliability_pct, ds.is_incident_marked, ds.raw_rows);
        if (rec.full_name.empty() && rec.phone.empty() && rec.email.empty() && rec.username.empty() && rec.telegram.empty()) {
            continue;
        }
        const std::string dk = RecordDedupKey(rec);
        if (!seen.insert(dk).second) {
            ++ds.duplicate_rows;
            continue;
        }
        ds.records.push_back(std::move(rec));
    }
    ds.normalized_rows = static_cast<int>(ds.records.size());
}

void ParseJsonDataset(std::string_view content, ImportedDataset& ds) {
    auto j = nlohmann::json::parse(content, nullptr, false);
    const nlohmann::json* arr = nullptr;
    if (j.is_array()) {
        arr = &j;
    } else if (j.is_object()) {
        for (const char* k : {"records", "data", "items", "users", "rows"}) {
            if (j.contains(k) && j[k].is_array()) {
                arr = &j[k];
                break;
            }
        }
    }
    if (!arr) return;

    std::set<std::string> col_names;
    std::set<std::string> seen;
    for (const auto& item : *arr) {
        if (!item.is_object()) continue;
        ++ds.raw_rows;
        DatasetRecord rec;
        std::string fn, ln, mn;
        for (auto it = item.begin(); it != item.end(); ++it) {
            const FieldRole r = DetectColumnRole(it.key());
            if (r == FieldRole::Redacted) {
                if (ds.raw_rows == 1) ++ds.redacted_sensitive_cols;
                continue;
            }
            col_names.insert(it.key());
            std::string val;
            if (it.value().is_string()) val = it.value().get<std::string>();
            else if (it.value().is_number_integer()) val = std::to_string(it.value().get<long long>());
            ApplyColumnValue(r, val, rec, fn, ln, mn);
        }
        FinalizeRecord(rec, fn, ln, mn, ds.name, ds.provenance, ds.reliability_pct, ds.is_incident_marked, ds.raw_rows);
        if (rec.full_name.empty() && rec.phone.empty() && rec.email.empty() && rec.username.empty() && rec.telegram.empty()) {
            continue;
        }
        if (!seen.insert(RecordDedupKey(rec)).second) {
            ++ds.duplicate_rows;
            continue;
        }
        ds.records.push_back(std::move(rec));
    }
    ds.detected_columns.assign(col_names.begin(), col_names.end());
    ds.normalized_rows = static_cast<int>(ds.records.size());
}

void ParseSqlDataset(std::string_view content, ImportedDataset& ds) {
    std::istringstream iss{std::string(content)};
    std::string line;
    std::set<std::string> seen;
    std::set<std::string> col_set;

    while (std::getline(iss, line)) {
        const std::string low = utils::ToLowerAscii(line);
        const size_t ins = low.find("insert into");
        const size_t val_pos = low.find("values");
        if (ins == std::string::npos || val_pos == std::string::npos || val_pos < ins) continue;

        std::vector<FieldRole> col_roles;
        const size_t col_lp = line.find('(', ins);
        const size_t col_rp = (col_lp != std::string::npos && col_lp < val_pos) ? line.find(')', col_lp) : std::string::npos;
        if (col_lp != std::string::npos && col_rp != std::string::npos && col_rp < val_pos) {
            auto raw_cols = SplitCsvLine(line.substr(col_lp + 1, col_rp - col_lp - 1), ',');
            for (auto c : raw_cols) {
                std::string clean_c;
                for (char ch : c) {
                    if (ch != '`' && ch != '"' && ch != '[' && ch != ']') clean_c.push_back(ch);
                }
                clean_c = utils::Trim(clean_c);
                FieldRole r = DetectColumnRole(clean_c);
                if (r == FieldRole::Redacted) ++ds.redacted_sensitive_cols;
                else if (!clean_c.empty()) col_set.insert(clean_c);
                col_roles.push_back(r);
            }
        }

        size_t scan = val_pos + 6;
        while (scan < line.size()) {
            const size_t lp = line.find('(', scan);
            if (lp == std::string::npos) break;
            size_t rp = lp + 1;
            bool in_sq = false;
            while (rp < line.size()) {
                if (line[rp] == '\'' && (rp == 0 || line[rp - 1] != '\\')) in_sq = !in_sq;
                else if (line[rp] == ')' && !in_sq) break;
                ++rp;
            }
            if (rp >= line.size()) break;

            ++ds.raw_rows;
            std::string tuple_str = line.substr(lp + 1, rp - lp - 1);
            std::vector<std::string> vals;
            std::string cur;
            bool sq = false;
            for (size_t i = 0; i < tuple_str.size(); ++i) {
                char c = tuple_str[i];
                if (c == '\'') {
                    if (sq && i + 1 < tuple_str.size() && tuple_str[i + 1] == '\'') {
                        cur.push_back('\'');
                        ++i;
                    } else {
                        sq = !sq;
                    }
                } else if (c == ',' && !sq) {
                    vals.push_back(utils::Trim(cur));
                    cur.clear();
                } else {
                    cur.push_back(c);
                }
            }
            vals.push_back(utils::Trim(cur));

            DatasetRecord rec;
            std::string fn, ln, mn;
            for (size_t c = 0; c < vals.size(); ++c) {
                FieldRole r = (c < col_roles.size()) ? col_roles[c] : FieldRole::Unknown;
                ApplyColumnValue(r, vals[c], rec, fn, ln, mn);
            }
            FinalizeRecord(rec, fn, ln, mn, ds.name, ds.provenance, ds.reliability_pct, ds.is_incident_marked, ds.raw_rows);
            if (!rec.full_name.empty() || !rec.phone.empty() || !rec.email.empty() || !rec.username.empty() || !rec.telegram.empty()) {
                if (!seen.insert(RecordDedupKey(rec)).second) ++ds.duplicate_rows;
                else ds.records.push_back(std::move(rec));
            }
            scan = rp + 1;
        }
    }
    ds.detected_columns.assign(col_set.begin(), col_set.end());
    ds.normalized_rows = static_cast<int>(ds.records.size());
}

std::vector<BreachIncidentInfo> BuiltinPublicIncidents() {
    return {
        {"1Win", "1Win", "1win.com", "2024-11-02", "2024-11-02", "Email, Phones, Passwords (SHA-256), IP, Geo", 96000000, "Публично подтверждено (HIBP / СМИ)", "https://haveibeenpwned.com/PwnedWebsites", "Крупный инцидент букмекерской платформы 1Win с публикацией агрегированной статистики в каталогах ИБ."},
        {"CDEK", "СДЭК", "cdek.ru", "2022-02-28", "2022-02-20", "ФИО, Телефоны, Email, Пункты выдачи", 19000000, "Подтверждено в открытых отчетах ИБ", "https://haveibeenpwned.com/PwnedWebsites", "Публично задокументированный инцидент логистического оператора."},
        {"Yandex Food", "Яндекс Еда", "eda.yandex.ru", "2022-03-01", "2022-02-28", "Имена, Телефоны, Email, Комментарии заказов", 6800000, "Официально подтверждено компанией", "https://haveibeenpwned.com/PwnedWebsites", "Официальное уведомление о компрометации базы заказов сервиса доставки."},
        {"Canva", "Canva Pty Ltd", "canva.com", "2019-05-24", "2019-05-24", "Email, Имена, Username, Города, Пароли (bcrypt)", 137000000, "Официально подтверждено (HIBP)", "https://haveibeenpwned.com/PwnedWebsites#Canva", "Подтвержденная компрометация пользовательских профилей дизайн-платформы."},
        {"LinkedIn", "LinkedIn Corp", "linkedin.com", "2021-06-22", "2021-04-01", "Публичные профили, Организации, Должности, Email", 700000000, "Скрапинг публичных данных", "https://haveibeenpwned.com/PwnedWebsites#LinkedIn", "Массовый агрегированный сбор публичных карточек профилей."},
        {"Adobe", "Adobe Inc.", "adobe.com", "2013-10-04", "2013-10-01", "Email, Username, Подсказки паролей, 3DES-хеши", 152445165, "Официально подтверждено (HIBP)", "https://haveibeenpwned.com/PwnedWebsites#Adobe", "Исторический инцидент безопасности учетных записей Adobe."},
        {"VK.com (2012/2016)", "VK", "vk.com", "2016-06-05", "2012-01-01", "Email, Телефоны, Имена, Пароли", 100000000, "Архивный инцидент (HIBP)", "https://haveibeenpwned.com/PwnedWebsites#VK", "Архивная база учетных записей 2011-2013 гг."},
        {"Gravatar (2020)", "Automattic / Gravatar", "gravatar.com", "2021-10-01", "2020-10-01", "MD5 Email, Имена, Username", 114000000, "Скрапинг публичного API", "https://haveibeenpwned.com/PwnedWebsites#Gravatar", "Массовый обход открытых JSON-профилей Gravatar."},
        {"Deezer", "Deezer SA", "deezer.com", "2022-11-06", "2019-04-22", "Email, Имена, Города, Даты рождения", 229000000, "Официально подтверждено (HIBP)", "https://haveibeenpwned.com/PwnedWebsites#Deezer", "Утечка данных через стороннего партнера музыкального сервиса."},
        {"Trello (2024)", "Atlassian / Trello", "trello.com", "2024-01-16", "2024-01-01", "Email, Username, Имена публичных профилей", 15115516, "Подтверждено (HIBP)", "https://haveibeenpwned.com/PwnedWebsites#Trello", "Сопоставление публичных профилей Trello через открытый REST API."}
    };
}

}

bool LoadSyntheticDemoDataset() {
    const std::string csv_org =
        "id,full_name,phone,email,username,telegram,organization,domain,city,role,date\n"
        "SYN-001,Иванов Алексей Сергеевич,+79165550111,a.ivanov@nordtech-demo.ru,alex_ivanov,alex_ivanov,НордТех Системы,nordtech-demo.ru,Москва,Руководитель разработки,2026-04-12\n"
        "SYN-002,Петрова Екатерина Дмитриевна,+79165550112,e.petrova@nordtech-demo.ru,katya_p,katya_petrova,НордТех Системы,nordtech-demo.ru,Москва,Ведущий аналитик,2026-05-03\n"
        "SYN-003,Смирнов Дмитрий Олегович,+79265550113,d.smirnov@baltic-cloud.by,dima_smirnov,dmitry_smirnov,БалтикКлауд,baltic-cloud.by,Минск,Архитектор ИБ,2026-06-18\n"
        "SYN-004,Волков Павел Андреевич,+375295550114,p.volkov@baltic-cloud.by,pavelvolkov,pavel_volkov,БалтикКлауд,baltic-cloud.by,Минск,Инженер данных,2026-06-20\n"
        "SYN-005,Соколова Анастасия Игоревна,+79165550115,a.sokolova@vectorgroup-demo.ru,nastya_sok,anastasia_sok,Вектор Групп,vectorgroup-demo.ru,Санкт-Петербург,Менеджер проектов,2026-07-01\n"
        "SYN-006,Иванов Александр Сергеевич,+79165550111,sasha.ivanov@mail-demo.ru,sasha_iv,alex_ivanov,Вектор Групп,vectorgroup-demo.ru,Москва,Консультант,2026-08-14\n"
        "SYN-007,Козлов Максим Викторович,+77015550117,m.kozlov@steppe-data.kz,max_kozlov,maxkozlov_kz,СтепьДата,steppe-data.kz,Алматы,DevOps инженер,2026-09-09\n"
        "SYN-008,Морозова Ольга Николаевна,+79165550118,o.morozova@nordtech-demo.ru,olga_m,olga_morozova,НордТех Системы,nordtech-demo.ru,Санкт-Петербург,Директор по ИБ,2026-10-02\n"
        "SYN-009,Иванов Алексей Сергеевич,+79165550111,a.ivanov@nordtech-demo.ru,alex_ivanov,alex_ivanov,НордТех Системы,nordtech-demo.ru,Москва,Руководитель разработки,2026-04-12\n";

    const std::string json_inc = R"([
        {"id":"INC-101","full_name":"Alexey Ivanov","phone":"+79165550111","email":"a.ivanov@nordtech-demo.ru","username":"alex_ivanov","organization":"OpenAtlas Project","domain":"openatlas-demo.org","city":"Москва","role":"Maintainer","date":"2026-09-21"},
        {"id":"INC-102","full_name":"Dmitry Smirnov","phone":"+79265550113","email":"d.smirnov@baltic-cloud.by","username":"dima_smirnov","telegram":"dmitry_smirnov","organization":"OpenAtlas Project","domain":"openatlas-demo.org","city":"Минск","role":"Contributor","date":"2026-09-25"},
        {"id":"INC-103","full_name":"Pavel Volkov","phone":"+375295550114","email":"p.volkov@baltic-cloud.by","username":"pavelvolkov","organization":"БалтикКлауд","domain":"baltic-cloud.by","city":"Гродно","role":"Developer","date":"2026-10-15"},
        {"id":"INC-104","full_name":"Ekaterina Petrova","phone":"+79165550112","email":"e.petrova@nordtech-demo.ru","username":"katya_p","organization":"НордТех Системы","domain":"nordtech-demo.ru","city":"Москва","role":"Security Analyst","date":"2026-11-01"}
    ])";

    bool ok1 = ImportDatasetFromContent(
        "Корпоративный каталог (Синтетический Demo)",
        "csv",
        csv_org,
        "synthetic://corporate_directory_demo.csv",
        true,
        false,
        nullptr);
    bool ok2 = ImportDatasetFromContent(
        "Тестовый журнал инцидента ИБ (Синтетический Demo)",
        "json",
        json_inc,
        "synthetic://security_incident_demo.json",
        true,
        true,
        nullptr);
    return ok1 && ok2;
}

void EnsureSyntheticDemoDatasetLoaded() {
    bool need_load = false;
    {
        std::lock_guard<std::mutex> lock(g_ds_mtx);
        if (!g_demo_initialized && g_datasets.empty()) {
            g_demo_initialized = true;
            need_load = true;
        }
    }
    if (need_load) {
        LoadSyntheticDemoDataset();
    }
}

void ClearAllDatasets() {
    std::lock_guard<std::mutex> lock(g_ds_mtx);
    g_datasets.clear();
    g_demo_initialized = true;
}

bool RemoveDatasetById(int dataset_id) {
    std::lock_guard<std::mutex> lock(g_ds_mtx);
    auto it = std::remove_if(g_datasets.begin(), g_datasets.end(), [&](const ImportedDataset& d) {
        return d.id == dataset_id;
    });
    if (it == g_datasets.end()) return false;
    g_datasets.erase(it, g_datasets.end());
    return true;
}

bool ImportDatasetFromContent(
    std::string_view dataset_name,
    std::string_view format_ext,
    std::string_view content,
    std::string_view origin_path,
    bool is_synthetic,
    bool mark_as_security_incident,
    std::string* err_out) {
    if (content.empty()) {
        if (err_out) *err_out = "Пустое содержимое набора данных";
        return false;
    }

    ImportedDataset ds;
    ds.name = utils::SanitizeSingleLine(dataset_name, 100);
    ds.format = utils::ToLowerAscii(format_ext);
    if (!ds.format.empty() && ds.format.front() == '.') ds.format.erase(ds.format.begin());
    ds.origin_path = std::string(origin_path);
    ds.sha256_hash = utils::ComputeSha256Hex(content);
    ds.imported_at = utils::NowTimestamp();
    ds.is_synthetic = is_synthetic;
    ds.is_incident_marked = mark_as_security_incident;
    ds.provenance = is_synthetic
        ? "Синтетическая тестовая база"
        : (mark_as_security_incident ? "Импортированный набор (Инцидент ИБ)" : "Авторизованный пользовательский набор");
    ds.reliability_pct = is_synthetic ? 75 : (mark_as_security_incident ? 70 : 88);

    if (ds.format == "json") {
        ParseJsonDataset(content, ds);
    } else if (ds.format == "sql") {
        ParseSqlDataset(content, ds);
    } else {
        ParseCsvOrTxt(content, ds);
    }

    if (ds.records.empty()) {
        if (err_out) *err_out = "Не удалось распознать валидные записи в файле (" + ds.format + ")";
        return false;
    }

    std::lock_guard<std::mutex> lock(g_ds_mtx);
    for (const auto& ex : g_datasets) {
        if (ex.sha256_hash == ds.sha256_hash && ex.name == ds.name) {
            return true;
        }
    }
    ds.id = g_next_ds_id++;
    g_datasets.push_back(std::move(ds));
    return true;
}

bool ImportDatasetFromFile(
    std::string_view utf8_path,
    bool mark_as_security_incident,
    std::string* err_out) {
    const std::string clean = utils::Trim(utf8_path);
    std::filesystem::path p(utils::Utf8ToWide(clean));
    std::error_code ec;
    if (!std::filesystem::exists(p, ec) || std::filesystem::is_directory(p, ec)) {
        if (err_out) *err_out = "Файл набора данных не найден";
        return false;
    }
    const auto fsize = std::filesystem::file_size(p, ec);
    if (fsize == 0 || fsize > 32 * 1024 * 1024) {
        if (err_out) *err_out = "Размер файла должен быть от 1 байта до 32 МБ";
        return false;
    }
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        if (err_out) *err_out = "Не удалось открыть файл для чтения";
        return false;
    }
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const std::string fname = utils::WideToUtf8(p.filename().wstring());
    std::string ext = utils::ToLowerAscii(utils::WideToUtf8(p.extension().wstring()));
    if (!ext.empty() && ext.front() == '.') ext.erase(ext.begin());
    if (ext.empty()) ext = "txt";

    return ImportDatasetFromContent(fname, ext, content, clean, false, mark_as_security_incident, err_out);
}

std::string PromptOpenDatasetFile(HWND owner) {
    wchar_t file_buf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter =
        L"Datasets (*.csv;*.json;*.sql;*.txt)\0*.csv;*.json;*.sql;*.txt\0"
        L"All Files (*.*)\0*.*\0\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return {};
    return utils::WideToUtf8(file_buf);
}

std::vector<ImportedDataset> ListImportedDatasets() {
    EnsureSyntheticDemoDatasetLoaded();
    std::lock_guard<std::mutex> lock(g_ds_mtx);
    return g_datasets;
}

std::vector<DatasetIntersectionStat> ComputeDatasetIntersections() {
    auto list = ListImportedDatasets();
    std::vector<DatasetIntersectionStat> stats;
    for (size_t i = 0; i < list.size(); ++i) {
        for (size_t j = i + 1; j < list.size(); ++j) {
            const auto& a = list[i];
            const auto& b = list[j];
            std::set<std::string> ph_a, em_a, u_a, nm_a, col_a;
            for (const auto& c : a.detected_columns) col_a.insert(utils::ToLowerAscii(c));
            for (const auto& r : a.records) {
                if (!r.phone.empty()) ph_a.insert(r.phone);
                if (!r.email.empty()) em_a.insert(r.email);
                if (!r.username.empty()) u_a.insert(r.username);
                if (!r.full_name.empty()) nm_a.insert(utils::ToLowerAscii(names::TransliterateCyrillicToLatin(r.full_name)));
            }

            DatasetIntersectionStat st;
            st.dataset_a = a.name;
            st.dataset_b = b.name;
            for (const auto& c : b.detected_columns) {
                if (col_a.count(utils::ToLowerAscii(c))) ++st.shared_schema_fields;
            }
            std::set<std::string> hit_ph, hit_em, hit_u, hit_nm;
            for (const auto& r : b.records) {
                if (!r.phone.empty() && ph_a.count(r.phone) && hit_ph.insert(r.phone).second) {
                    ++st.shared_phones;
                    if (st.sample_shared_ids.size() < 8) st.sample_shared_ids.push_back(r.phone);
                }
                if (!r.email.empty() && em_a.count(r.email) && hit_em.insert(r.email).second) {
                    ++st.shared_emails;
                    if (st.sample_shared_ids.size() < 8) st.sample_shared_ids.push_back(r.email);
                }
                if (!r.username.empty() && u_a.count(r.username) && hit_u.insert(r.username).second) {
                    ++st.shared_usernames;
                    if (st.sample_shared_ids.size() < 8) st.sample_shared_ids.push_back("@" + r.username);
                }
                const std::string nl = utils::ToLowerAscii(names::TransliterateCyrillicToLatin(r.full_name));
                if (!nl.empty() && nm_a.count(nl) && hit_nm.insert(nl).second) {
                    ++st.shared_names;
                }
            }
            stats.push_back(std::move(st));
        }
    }
    return stats;
}

std::vector<std::pair<std::string, int>> FindRepeatedIdentifiers(size_t limit) {
    auto list = ListImportedDatasets();
    std::unordered_map<std::string, int> counts;
    for (const auto& ds : list) {
        for (const auto& r : ds.records) {
            if (!r.phone.empty()) ++counts["phone:" + r.phone];
            if (!r.email.empty()) ++counts["email:" + r.email];
            if (!r.username.empty()) ++counts["user:@" + r.username];
            if (!r.telegram.empty() && r.telegram != r.username) ++counts["tg:@" + r.telegram];
        }
    }
    std::vector<std::pair<std::string, int>> out;
    for (const auto& [k, v] : counts) {
        if (v >= 2) out.emplace_back(k, v);
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return a.first < b.first;
    });
    if (out.size() > limit) out.resize(limit);
    return out;
}

std::vector<RankedIdentityMatch> SearchDatasetsByFio(
    std::string_view fio_query,
    int min_similarity_pct) {
    auto list = ListImportedDatasets();
    std::vector<RankedIdentityMatch> out;
    if (fio_query.empty()) return out;

    for (const auto& ds : list) {
        for (const auto& r : ds.records) {
            if (r.full_name.empty()) continue;
            std::string basis;
            const int sim = names::ComputeFioMatchScore(fio_query, r.full_name, &basis);
            if (sim < min_similarity_pct) continue;
            RankedIdentityMatch m;
            m.full_name = r.full_name;
            m.entity_kind = ds.is_synthetic ? "Синтетическая запись" : "Запись набора данных";
            m.source_name = ds.name;
            m.source_category = ds.is_incident_marked ? "Инцидент ИБ (Набор)" : (ds.is_synthetic ? "Демо-база" : "Пользовательский набор");
            if (!r.phone.empty()) m.identifier = r.phone;
            else if (!r.email.empty()) m.identifier = r.email;
            else if (!r.username.empty()) m.identifier = "@" + r.username;
            else m.identifier = r.record_id;
            m.organization = r.organization;
            m.location = r.city;
            m.obtained_at = r.observed_date.empty() ? ds.imported_at : r.observed_date;
            m.match_basis = basis + " (" + r.origin_label + ")";
            m.similarity_pct = sim;
            m.confidence_pct = std::clamp((sim + r.reliability_pct) / 2, 40, 98);
            m.from_security_incident = r.security_incident_flag;
            out.push_back(std::move(m));
        }
    }
    std::sort(out.begin(), out.end(), [](const RankedIdentityMatch& a, const RankedIdentityMatch& b) {
        if (a.similarity_pct != b.similarity_pct) return a.similarity_pct > b.similarity_pct;
        return a.confidence_pct > b.confidence_pct;
    });
    if (out.size() > 40) out.resize(40);
    return out;
}

std::vector<DatasetRecord> SearchDatasetsByIdentifier(
    std::string_view raw_identifier,
    TargetKind kind_hint) {
    auto list = ListImportedDatasets();
    std::vector<DatasetRecord> hits;
    const std::string clean = utils::Trim(raw_identifier);
    if (clean.empty()) return hits;

    const std::string low = utils::ToLowerAscii(clean);
    const std::string norm_phone = NormalizePhoneKey(clean);
    const std::string norm_handle = NormalizeHandle(clean);

    for (const auto& ds : list) {
        for (const auto& r : ds.records) {
            bool match = false;
            if (!norm_phone.empty() && !r.phone.empty() && r.phone == norm_phone) {
                match = true;
            } else if (low.find('@') != std::string::npos && low.find('.') != std::string::npos && r.email == low) {
                match = true;
            } else if (!norm_handle.empty() &&
                       ((!r.username.empty() && r.username == norm_handle) ||
                        (!r.telegram.empty() && r.telegram == norm_handle))) {
                match = true;
            } else if (!r.domain.empty() && r.domain == low) {
                match = true;
            } else if (!r.record_id.empty() && utils::ToLowerAscii(r.record_id) == low) {
                match = true;
            } else if (kind_hint == TargetKind::FullName && !r.full_name.empty() &&
                       names::ComputeFioMatchScore(clean, r.full_name) >= 65) {
                match = true;
            }
            if (match) {
                hits.push_back(r);
                if (hits.size() >= 50) return hits;
            }
        }
    }
    return hits;
}

std::vector<NameCandidate> ExtractCandidateNamesForIdentifier(
    std::string_view raw_identifier,
    TargetKind kind_hint,
    std::string_view parent_key) {
    std::vector<NameCandidate> out;
    auto recs = SearchDatasetsByIdentifier(raw_identifier, kind_hint);
    for (const auto& r : recs) {
        if (r.full_name.empty()) continue;
        NameCandidate nc;
        if (!names::ValidateHumanName(r.full_name, nc, true)) {
            nc.full_name = r.full_name;
            nc.validated = true;
        }
        nc.source_label = r.dataset_name + (r.security_incident_flag ? " [ИБ]" : "");
        nc.parent_key = std::string(parent_key);
        nc.obtained_at = r.observed_date.empty() ? utils::NowTimestamp() : r.observed_date;
        nc.match_basis = "Совпадение идентификатора в наборе: " + r.origin_label;
        nc.confidence_pct = std::clamp(r.reliability_pct, 55, 94);
        names::MergeCandidateName(out, std::move(nc));
    }
    return out;
}

std::vector<BreachIncidentInfo> SearchKnownBreachIncidents(
    std::string_view filter_query,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    size_t max_results) {
    bool need_fetch = false;
    {
        std::lock_guard<std::mutex> lock(g_inc_mtx);
        if (g_incident_cache.empty()) {
            g_incident_cache = BuiltinPublicIncidents();
        }
        if (!g_incident_online_loaded) {
            need_fetch = true;
        }
    }

    if (need_fetch && !(cancel_flag && cancel_flag->load())) {
        HttpRequestOptions opts;
        opts.timeout_ms = (std::min)(settings.timeout_ms, 5500);
        opts.max_body_bytes = 8 * 1024 * 1024;
        opts.user_agent = settings.user_agent;
        opts.cancel_flag = cancel_flag;

        HttpResponse r = HttpGet("https://haveibeenpwned.com/api/v3/breaches", opts);
        if (r.ok && r.status_code == 200) {
            auto j = nlohmann::json::parse(r.body, nullptr, false);
            if (j.is_array()) {
                std::vector<BreachIncidentInfo> online_list;
                online_list.reserve(j.size());
                for (const auto& item : j) {
                    if (!item.is_object()) continue;
                    BreachIncidentInfo bi;
                    bi.source_name = jutil::GetStr(item, "Title", 90);
                    if (bi.source_name.empty()) bi.source_name = jutil::GetStr(item, "Name", 90);
                    bi.organization = bi.source_name;
                    bi.domain = jutil::GetStr(item, "Domain", 90);
                    bi.incident_date = jutil::GetStr(item, "BreachDate", 24);
                    bi.discovered_date = jutil::GetStr(item, "AddedDate", 10);
                    bi.confirmed_records = jutil::GetInt(item, "PwnCount", 0);
                    const bool verified = jutil::GetBool(item, "IsVerified", false);
                    bi.verification_status = verified ? "Подтверждено (HIBP)" : "Неподтвержденный отчет";
                    bi.reference_url = "https://haveibeenpwned.com/PwnedWebsites#" + jutil::GetStr(item, "Name", 60);
                    if (item.contains("DataClasses") && item["DataClasses"].is_array()) {
                        for (size_t i = 0; i < (std::min<size_t>)(item["DataClasses"].size(), 8); ++i) {
                            if (item["DataClasses"][i].is_string()) {
                                if (!bi.categories.empty()) bi.categories += ", ";
                                bi.categories += item["DataClasses"][i].get<std::string>();
                            }
                        }
                    }
                    bi.summary = email::StripHtmlTags(jutil::GetStr(item, "Description", 800), 320);
                    if (!bi.source_name.empty()) online_list.push_back(std::move(bi));
                }
                if (!online_list.empty()) {
                    std::sort(online_list.begin(), online_list.end(), [](const BreachIncidentInfo& a, const BreachIncidentInfo& b) {
                        if (a.incident_date != b.incident_date) return a.incident_date > b.incident_date;
                        return a.confirmed_records > b.confirmed_records;
                    });
                    std::lock_guard<std::mutex> lock(g_inc_mtx);
                    g_incident_cache = std::move(online_list);
                    g_incident_online_loaded = true;
                }
            }
        }
    }

    std::vector<BreachIncidentInfo> copy;
    {
        std::lock_guard<std::mutex> lock(g_inc_mtx);
        copy = g_incident_cache;
    }

    const std::string q = utils::Trim(filter_query);
    std::vector<BreachIncidentInfo> filtered;
    for (const auto& bi : copy) {
        if (!q.empty()) {
            const bool hit = utils::ContainsInsensitive(bi.source_name, q) ||
                             utils::ContainsInsensitive(bi.organization, q) ||
                             utils::ContainsInsensitive(bi.domain, q) ||
                             utils::ContainsInsensitive(bi.categories, q) ||
                             utils::ContainsInsensitive(bi.summary, q);
            if (!hit) continue;
        }
        filtered.push_back(bi);
        if (filtered.size() >= max_results) break;
    }
    return filtered;
}

std::vector<DataSourceTelemetry> BuildModularSourceRegistry(const ScanSession& s, size_t platform_count) {
    const std::string ts = s.timestamp.empty() ? utils::NowTimestamp() : s.timestamp;
    auto ds_list = ListImportedDatasets();
    int total_ds_recs = 0;
    for (const auto& d : ds_list) total_ds_recs += d.normalized_rows;

    int user_confirmed = 0;
    for (const auto& h : s.username_hits) {
        if (h.status == MatchStatus::Confirmed || h.status == MatchStatus::Probable) ++user_confirmed;
    }

    std::vector<DataSourceTelemetry> reg;
    reg.push_back({"Открытые справочники (Wikidata / Wikipedia)", "Публичные справочники",
                   s.has_fullname ? "Опрошен" : "Готов", ts,
                   static_cast<int>(s.fullname.registry_public_hits.size()),
                   "Wikimedia REST API", "Высокая (публичная энциклопедия)", 90, true});
    reg.push_back({"Публичные реестры и каталоги (ORCID / Crossref)", "Гос./открытые реестры",
                   s.has_fullname ? "Опрошен" : "Готов", ts,
                   static_cast<int>(s.fullname.extracted_orgs.size()),
                   "ORCID v3 / Crossref API", "Высокая (подтвержденные идентификаторы)", 92, true});
    reg.push_back({"Публичные профили соцсетей (" + std::to_string(platform_count) + " источников)", "Социальные сети",
                   !s.username_hits.empty() ? "Опрошен" : "Готов", ts, user_confirmed,
                   "Публичные HTTP/JSON API", "Средняя-высокая (открытые профили)", 82, true});
    reg.push_back({"Telegram Public Preview (t.me / t.me/s)", "Telegram (открытый)",
                   s.has_telegram ? (s.telegram.exists ? "Найден" : "Не найден") : "Готов", ts,
                   s.has_telegram ? static_cast<int>(s.telegram.recent_posts.size() + s.telegram.linked_chats.size()) : 0,
                   "t.me публичный HTML", "Высокая для открытых каналов/био", 85, true});
    reg.push_back({"GitHub / npm / Dev APIs (Users + Commits)", "Официальные API",
                   (s.has_email || s.has_fullname) ? "Опрошен" : "Готов", ts,
                   static_cast<int>(s.email.github_accounts.size() + s.email.github_event_emails.size() + s.fullname.github_matches.size()),
                   "api.github.com / registry.npmjs.org", "Высокая (метаданные репозиториев)", 91, true});
    reg.push_back({"Телефонная нумерация (DEF/ABC + htmlweb.ru)", "Публичные справочники",
                   s.has_phone ? (s.phone.online_geo_checked ? "Онлайн OK" : "Офлайн OK") : "Готов", ts,
                   s.has_phone ? 1 : 0,
                   "ITU/DEF таблицы + htmlweb.ru", "Высокая (оператор/регион)", 88, true});
    reg.push_back({"Сетевая разведка (DNS / WHOIS / RDAP / CT / Shodan / OTX)", "Корпоративные и сетевые данные",
                   s.has_network ? "Опрошен" : "Готов", ts,
                   s.has_network ? static_cast<int>(s.network.subdomains.size() + s.network.ipv4_records.size()) : 0,
                   "WinDNS / Port 43 / CertSpotter / Shodan / RIPEstat", "Высокая (инфраструктурные записи)", 94, true});
    reg.push_back({"Мониторинг утечек (HIBP / XposedOrNot / LeakCheck / Cavalier)", "Мониторинг инцидентов ИБ",
                   (s.email.breach_checked || s.phone.breach_checked || s.username_exposure_checked) ? "Опрошен" : "Готов", ts,
                   static_cast<int>(s.email.breaches.size() + s.phone.breaches.size() + s.username_breaches.size()),
                   "Агрегированные каталоги инцидентов", "Подтвержденные метаданные инцидентов", 86, true});
    reg.push_back({"OpenStreetMap (Nominatim / Photon) & GEOINT", "Публичные веб-данные",
                   (s.has_geoint || !s.geo_clues.empty()) ? "Опрошен" : "Готов", ts,
                   static_cast<int>(s.geo_clues.size() + s.geoint.matched_places.size()),
                   "OSM API + Солнечная модель", "Высокая для EXIF/OSM", 89, true});
    reg.push_back({"Локальные и синтетические наборы данных (" + std::to_string(ds_list.size()) + " баз)", "Пользовательские / Demo базы",
                   !ds_list.empty() ? "Активно" : "Не загружено", ts,
                   !s.dataset_hits.empty() ? static_cast<int>(s.dataset_hits.size()) : total_ds_recs,
                   "CSV / JSON / SQL / TXT (SHA-256)", "Зависит от источника набора", 82, !ds_list.empty()});
    return reg;
}

bool TryGetCachedSession(TargetKind kind, std::string_view target, ScanSession& out_session) {
    const std::string key = std::to_string(static_cast<int>(kind)) + "|" + utils::ToLowerAscii(utils::Trim(target));
    std::lock_guard<std::mutex> lock(g_cache_mtx);
    auto it = g_session_cache.find(key);
    if (it == g_session_cache.end()) return false;
    const auto age = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - it->second.saved_at).count();
    if (age > 600) {
        g_session_cache.erase(it);
        return false;
    }
    out_session = it->second.session;
    return true;
}

void StoreCachedSession(const ScanSession& session) {
    if (session.target.empty()) return;
    const std::string key = std::to_string(static_cast<int>(session.kind)) + "|" + utils::ToLowerAscii(utils::Trim(session.target));
    std::lock_guard<std::mutex> lock(g_cache_mtx);
    if (g_session_cache.size() >= 48) {
        g_session_cache.erase(g_session_cache.begin());
    }
    g_session_cache[key] = {session, std::chrono::steady_clock::now()};
}

void ClearSessionCache() {
    std::lock_guard<std::mutex> lock(g_cache_mtx);
    g_session_cache.clear();
}

size_t GetCachedSessionCount() {
    std::lock_guard<std::mutex> lock(g_cache_mtx);
    return g_session_cache.size();
}

}
