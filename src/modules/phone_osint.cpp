#include "modules/phone_osint.hpp"
#include "core/crypto_utils.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <string>
#include <vector>

namespace osint::phone {

namespace {

struct CountryPrefix {
    const char* code;
    const char* iso;
    const char* name_ru;
    const char* tz;
    int min_len;
    int max_len;
};

constexpr CountryPrefix kCountries[] = {
    {"1", "US/CA", "США / Канада", "UTC-5 .. UTC-8", 11, 11},
    {"7", "RU", "Россия", "UTC+2 .. UTC+12", 11, 11},
    {"20", "EG", "Египет", "UTC+2", 12, 12},
    {"27", "ZA", "ЮАР", "UTC+2", 11, 11},
    {"30", "GR", "Греция", "UTC+2", 12, 12},
    {"31", "NL", "Нидерланды", "UTC+1", 11, 11},
    {"32", "BE", "Бельгия", "UTC+1", 10, 11},
    {"33", "FR", "Франция", "UTC+1", 11, 11},
    {"34", "ES", "Испания", "UTC+1", 11, 11},
    {"36", "HU", "Венгрия", "UTC+1", 11, 11},
    {"39", "IT", "Италия", "UTC+1", 11, 13},
    {"40", "RO", "Румыния", "UTC+2", 11, 11},
    {"41", "CH", "Швейцария", "UTC+1", 11, 11},
    {"43", "AT", "Австрия", "UTC+1", 11, 13},
    {"44", "GB", "Великобритания", "UTC+0", 12, 12},
    {"45", "DK", "Дания", "UTC+1", 10, 10},
    {"46", "SE", "Швеция", "UTC+1", 11, 12},
    {"47", "NO", "Норвегия", "UTC+1", 10, 10},
    {"48", "PL", "Польша", "UTC+1", 11, 11},
    {"49", "DE", "Германия", "UTC+1", 12, 13},
    {"51", "PE", "Перу", "UTC-5", 11, 11},
    {"52", "MX", "Мексика", "UTC-6", 12, 12},
    {"53", "CU", "Куба", "UTC-5", 10, 10},
    {"54", "AR", "Аргентина", "UTC-3", 12, 13},
    {"55", "BR", "Бразилия", "UTC-3", 12, 13},
    {"56", "CL", "Чили", "UTC-4", 11, 11},
    {"57", "CO", "Колумбия", "UTC-5", 12, 12},
    {"58", "VE", "Венесуэла", "UTC-4", 12, 12},
    {"60", "MY", "Малайзия", "UTC+8", 11, 12},
    {"61", "AU", "Австралия", "UTC+8 .. UTC+10", 11, 11},
    {"62", "ID", "Индонезия", "UTC+7 .. UTC+9", 11, 13},
    {"63", "PH", "Филиппины", "UTC+8", 12, 12},
    {"64", "NZ", "Новая Зеландия", "UTC+12", 10, 11},
    {"65", "SG", "Сингапур", "UTC+8", 10, 10},
    {"66", "TH", "Таиланд", "UTC+7", 11, 11},
    {"81", "JP", "Япония", "UTC+9", 12, 12},
    {"82", "KR", "Южная Корея", "UTC+9", 11, 12},
    {"84", "VN", "Вьетнам", "UTC+7", 11, 12},
    {"86", "CN", "Китай", "UTC+8", 13, 13},
    {"90", "TR", "Турция", "UTC+3", 12, 12},
    {"91", "IN", "Индия", "UTC+5:30", 12, 12},
    {"92", "PK", "Пакистан", "UTC+5", 12, 12},
    {"93", "AF", "Афганистан", "UTC+4:30", 11, 11},
    {"94", "LK", "Шри-Ланка", "UTC+5:30", 11, 11},
    {"95", "MM", "Мьянма", "UTC+6:30", 10, 12},
    {"98", "IR", "Иран", "UTC+3:30", 12, 12},
    {"212", "MA", "Марокко", "UTC+1", 12, 12},
    {"213", "DZ", "Алжир", "UTC+1", 12, 12},
    {"216", "TN", "Тунис", "UTC+1", 11, 11},
    {"218", "LY", "Ливия", "UTC+2", 12, 12},
    {"220", "GM", "Гамбия", "UTC+0", 10, 10},
    {"221", "SN", "Сенегал", "UTC+0", 12, 12},
    {"233", "GH", "Гана", "UTC+0", 12, 12},
    {"234", "NG", "Нигерия", "UTC+1", 13, 13},
    {"237", "CM", "Камерун", "UTC+1", 12, 12},
    {"251", "ET", "Эфиопия", "UTC+3", 12, 12},
    {"254", "KE", "Кения", "UTC+3", 12, 12},
    {"255", "TZ", "Танзания", "UTC+3", 12, 12},
    {"256", "UG", "Уганда", "UTC+3", 12, 12},
    {"260", "ZM", "Замбия", "UTC+2", 12, 12},
    {"263", "ZW", "Зимбабве", "UTC+2", 12, 12},
    {"351", "PT", "Португалия", "UTC+0", 12, 12},
    {"352", "LU", "Люксембург", "UTC+1", 11, 12},
    {"353", "IE", "Ирландия", "UTC+0", 12, 12},
    {"354", "IS", "Исландия", "UTC+0", 10, 10},
    {"355", "AL", "Албания", "UTC+1", 12, 12},
    {"356", "MT", "Мальта", "UTC+1", 11, 11},
    {"357", "CY", "Кипр", "UTC+2", 11, 11},
    {"358", "FI", "Финляндия", "UTC+2", 11, 12},
    {"359", "BG", "Болгария", "UTC+2", 12, 12},
    {"370", "LT", "Литва", "UTC+2", 11, 11},
    {"371", "LV", "Латвия", "UTC+2", 11, 11},
    {"372", "EE", "Эстония", "UTC+2", 10, 11},
    {"373", "MD", "Молдова", "UTC+2", 11, 11},
    {"374", "AM", "Армения", "UTC+4", 11, 11},
    {"375", "BY", "Беларусь", "UTC+3", 12, 12},
    {"376", "AD", "Андорра", "UTC+1", 9, 12},
    {"377", "MC", "Монако", "UTC+1", 11, 11},
    {"380", "UA", "Украина", "UTC+2", 12, 12},
    {"381", "RS", "Сербия", "UTC+1", 11, 12},
    {"382", "ME", "Черногория", "UTC+1", 11, 12},
    {"385", "HR", "Хорватия", "UTC+1", 11, 12},
    {"386", "SI", "Словения", "UTC+1", 11, 11},
    {"387", "BA", "Босния и Герцеговина", "UTC+1", 11, 11},
    {"389", "MK", "Северная Македония", "UTC+1", 11, 11},
    {"420", "CZ", "Чехия", "UTC+1", 12, 12},
    {"421", "SK", "Словакия", "UTC+1", 12, 12},
    {"423", "LI", "Лихтенштейн", "UTC+1", 10, 12},
    {"502", "GT", "Гватемала", "UTC-6", 11, 11},
    {"503", "SV", "Сальвадор", "UTC-6", 11, 11},
    {"504", "HN", "Гондурас", "UTC-6", 11, 11},
    {"506", "CR", "Коста-Рика", "UTC-6", 11, 11},
    {"507", "PA", "Панама", "UTC-5", 11, 11},
    {"591", "BO", "Боливия", "UTC-4", 11, 11},
    {"593", "EC", "Эквадор", "UTC-5", 12, 12},
    {"595", "PY", "Парагвай", "UTC-4", 12, 12},
    {"598", "UY", "Уругвай", "UTC-3", 11, 11},
    {"852", "HK", "Гонконг", "UTC+8", 11, 11},
    {"853", "MO", "Макао", "UTC+8", 11, 11},
    {"855", "KH", "Камбоджа", "UTC+7", 11, 12},
    {"856", "LA", "Лаос", "UTC+7", 12, 13},
    {"880", "BD", "Бангладеш", "UTC+6", 13, 13},
    {"886", "TW", "Тайвань", "UTC+8", 12, 12},
    {"960", "MV", "Мальдивы", "UTC+5", 10, 10},
    {"961", "LB", "Ливан", "UTC+2", 11, 11},
    {"962", "JO", "Иордания", "UTC+3", 12, 12},
    {"963", "SY", "Сирия", "UTC+3", 12, 12},
    {"964", "IQ", "Ирак", "UTC+3", 13, 13},
    {"965", "KW", "Кувейт", "UTC+3", 11, 11},
    {"966", "SA", "Саудовская Аравия", "UTC+3", 12, 12},
    {"967", "YE", "Йемен", "UTC+3", 12, 12},
    {"968", "OM", "Оман", "UTC+4", 11, 11},
    {"970", "PS", "Палестина", "UTC+2", 12, 12},
    {"971", "AE", "ОАЭ", "UTC+4", 12, 12},
    {"972", "IL", "Израиль", "UTC+2", 12, 12},
    {"973", "BH", "Бахрейн", "UTC+3", 11, 11},
    {"974", "QA", "Катар", "UTC+3", 11, 11},
    {"975", "BT", "Бутан", "UTC+6", 11, 11},
    {"976", "MN", "Монголия", "UTC+8", 11, 11},
    {"977", "NP", "Непал", "UTC+5:45", 13, 13},
    {"992", "TJ", "Таджикистан", "UTC+5", 12, 12},
    {"993", "TM", "Туркменистан", "UTC+5", 11, 11},
    {"994", "AZ", "Азербайджан", "UTC+4", 12, 12},
    {"995", "GE", "Грузия", "UTC+4", 12, 12},
    {"996", "KG", "Кыргызстан", "UTC+6", 12, 12},
    {"998", "UZ", "Узбекистан", "UTC+5", 12, 12},
};

struct PrefixRule {
    const char* prefix;
    const char* op;
    const char* region;
    const char* type;
    const char* tz;
};

constexpr PrefixRule kRuRules[] = {
    {"800", "Бесплатная линия 8-800", "Россия (федеральный)", "Toll-Free", "UTC+3 (МСК)"},
    {"804", "Бесплатная линия 8-804", "Россия (федеральный)", "Toll-Free", "UTC+3 (МСК)"},
    {"809", "Платная инфолиния", "Россия (федеральный)", "Premium-Rate", "UTC+3 (МСК)"},

    {"910", "МТС", "Москва / ЦФО", "Mobile", "UTC+3"},
    {"911", "МТС", "Санкт-Петербург / СЗФО", "Mobile", "UTC+3"},
    {"912", "МТС", "Урал (Екатеринбург / Пермь / Тюмень)", "Mobile", "UTC+5"},
    {"913", "МТС", "Сибирь (Новосибирск / Красноярск / Омск)", "Mobile", "UTC+7"},
    {"914", "МТС", "Дальний Восток (Владивосток / Хабаровск)", "Mobile", "UTC+10"},
    {"915", "МТС", "Москва и МО / ЦФО", "Mobile", "UTC+3"},
    {"916", "МТС", "Москва и Московская область", "Mobile", "UTC+3"},
    {"917", "МТС", "Поволжье / Москва и МО", "Mobile", "UTC+3 .. UTC+4"},
    {"918", "МТС", "ЮФО / Краснодар / Ростов / Кавказ", "Mobile", "UTC+3"},
    {"919", "МТС", "ЦФО / Поволжье / Урал / Юг", "Mobile", "UTC+3 .. UTC+5"},
    {"980", "МТС", "ЦФО / Регионы РФ", "Mobile", "UTC+3"},
    {"981", "МТС", "Санкт-Петербург / СЗФО", "Mobile", "UTC+3"},
    {"982", "МТС", "Урал (Свердловск / ХМАО / Тюмень)", "Mobile", "UTC+5"},
    {"983", "МТС", "Сибирь", "Mobile", "UTC+7"},
    {"984", "МТС", "Дальний Восток", "Mobile", "UTC+10"},
    {"985", "МТС", "Москва и Московская область", "Mobile", "UTC+3"},
    {"986", "МТС", "Поволжье / Москва", "Mobile", "UTC+3 .. UTC+4"},
    {"987", "МТС", "Поволжье (Татарстан / Башкортостан / Самара)", "Mobile", "UTC+3 .. UTC+5"},
    {"988", "МТС", "ЮФО / Северный Кавказ", "Mobile", "UTC+3"},
    {"989", "МТС", "Москва / ЮФО / Регионы РФ", "Mobile", "UTC+3"},

    {"920", "МегаФон", "ЦФО (Воронеж / Нижний Новгород / Тверь)", "Mobile", "UTC+3"},
    {"921", "МегаФон", "Санкт-Петербург и СЗФО", "Mobile", "UTC+3"},
    {"922", "МегаФон", "Урал (Екатеринбург / Челябинск / ХМАО)", "Mobile", "UTC+5"},
    {"923", "МегаФон", "Сибирь (Новосибирск / Красноярск)", "Mobile", "UTC+7"},
    {"924", "МегаФон", "Дальний Восток", "Mobile", "UTC+9 .. UTC+11"},
    {"925", "МегаФон", "Москва и Московская область", "Mobile", "UTC+3"},
    {"926", "МегаФон", "Москва и Московская область", "Mobile", "UTC+3"},
    {"927", "МегаФон", "Поволжье (Казань / Самара / Уфа)", "Mobile", "UTC+3 .. UTC+5"},
    {"928", "МегаФон", "ЮФО / Северный Кавказ", "Mobile", "UTC+3"},
    {"929", "МегаФон", "Москва / ЦФО / Регионы РФ", "Mobile", "UTC+3"},
    {"930", "МегаФон", "ЦФО (Рязань / Тула / Владимир)", "Mobile", "UTC+3"},
    {"931", "МегаФон", "Санкт-Петербург и ЛО", "Mobile", "UTC+3"},
    {"932", "МегаФон", "Урал", "Mobile", "UTC+5"},
    {"933", "МегаФон / MVNO", "Сибирь / Федеральный", "Mobile", "UTC+7"},
    {"934", "МегаФон", "Дальний Восток / ЦФО", "Mobile", "UTC+3 .. UTC+10"},
    {"936", "МегаФон / Йота", "Москва / Регионы РФ", "Mobile", "UTC+3"},
    {"937", "МегаФон", "Поволжье (Татарстан / Саратов / Волгоград)", "Mobile", "UTC+3 .. UTC+4"},
    {"938", "МегаФон", "Краснодарский край / Кавказ", "Mobile", "UTC+3"},
    {"939", "МегаФон", "Татарстан / Москва / Урал", "Mobile", "UTC+3 .. UTC+5"},

    {"903", "Билайн", "Москва / ЦФО / Регионы РФ", "Mobile", "UTC+3"},
    {"905", "Билайн", "Москва / Регионы РФ", "Mobile", "UTC+3"},
    {"906", "Билайн", "Москва / Поволжье / Юг / Регионы РФ", "Mobile", "UTC+3"},
    {"909", "Билайн", "Москва / Регионы РФ", "Mobile", "UTC+3"},
    {"960", "Билайн", "ЦФО / Юг / Поволжье", "Mobile", "UTC+3"},
    {"961", "Билайн", "ЮФО / Сибирь / ЦФО", "Mobile", "UTC+3 .. UTC+7"},
    {"962", "Билайн", "Москва / Дальний Восток / Регионы", "Mobile", "UTC+3 .. UTC+10"},
    {"963", "Билайн", "Москва / Урал / Кавказ", "Mobile", "UTC+3 .. UTC+5"},
    {"964", "Билайн", "Москва / Сибирь / Юг", "Mobile", "UTC+3 .. UTC+7"},
    {"965", "Билайн", "Москва / СЗФО / Башкортостан", "Mobile", "UTC+3 .. UTC+5"},
    {"966", "Билайн", "Москва / МО / Регионы РФ", "Mobile", "UTC+3"},
    {"967", "Билайн", "Москва / ЮФО / Поволжье", "Mobile", "UTC+3"},
    {"968", "Билайн", "Москва / ЯНАО / Сибирь", "Mobile", "UTC+3 .. UTC+5"},
    {"969", "Билайн", "Москва и область / Регионы", "Mobile", "UTC+3"},

    {"900", "t2 (Tele2)", "Регионы РФ (СЗФО / Юг / Поволжье / Урал)", "Mobile", "UTC+3 .. UTC+5"},
    {"901", "t2 (Tele2) / СберМобайл", "Москва / Регионы РФ", "Mobile", "UTC+3"},
    {"902", "t2 (Tele2) / Мотив", "Урал / Поволжье / Дальний Восток", "Mobile", "UTC+5"},
    {"904", "t2 (Tele2) / Мотив", "СЗФО / Сибирь / Урал / Поволжье", "Mobile", "UTC+3 .. UTC+7"},
    {"908", "t2 (Tele2) / Мотив", "Сибирь / Урал / Поволжье", "Mobile", "UTC+5 .. UTC+7"},
    {"950", "t2 (Tele2) / Мотив", "СПб / Сибирь / Урал", "Mobile", "UTC+3 .. UTC+7"},
    {"951", "t2 (Tele2)", "Сибирь / Юг / Урал", "Mobile", "UTC+3 .. UTC+7"},
    {"952", "t2 (Tele2)", "Санкт-Петербург / Юг / Сибирь", "Mobile", "UTC+3 .. UTC+7"},
    {"953", "t2 (Tele2)", "СЗФО / ЦФО / Сибирь", "Mobile", "UTC+3 .. UTC+7"},
    {"954", "Globalstar / Спутниковая связь", "Федеральный РФ", "Satellite", "UTC+3"},
    {"955", "Ростелеком / Спецсети", "Федеральный РФ", "Mobile", "UTC+3"},
    {"956", "Ростелеком / Спецсвязь", "Федеральный РФ", "Mobile", "UTC+3"},
    {"958", "MVNO (Т-Мобайл / ВТБ / СберМобайл / Ростелеком)", "Федеральный РФ", "Mobile / MVNO", "UTC+3"},
    {"970", "Дата-каналы / Телематика", "Федеральный РФ", "M2M / Data", "UTC+3"},
    {"971", "Дата-каналы / Телематика", "Федеральный РФ", "M2M / Data", "UTC+3"},
    {"977", "t2 (Tele2)", "Москва и Московская область", "Mobile", "UTC+3"},
    {"978", "МТС / Волна / Win Mobile", "Республика Крым и Севастополь", "Mobile", "UTC+3"},
    {"979", "Крымтелеком / Миранда", "Республика Крым", "Mobile", "UTC+3"},
    {"991", "t2 (Tele2) / Ростелеком / Волна", "Регионы РФ", "Mobile", "UTC+3"},
    {"992", "t2 (Tele2) / СберМобайл", "Регионы РФ", "Mobile", "UTC+3 .. UTC+5"},
    {"993", "t2 (Tele2) / Т-Мобайл", "Москва / Регионы РФ", "Mobile", "UTC+3"},
    {"994", "t2 (Tele2) / Газпромбанк Мобайл", "Регионы РФ", "Mobile", "UTC+3"},
    {"995", "Т-Мобайл / Yota / t2", "Москва / Федеральный РФ", "Mobile / MVNO", "UTC+3"},
    {"996", "Yota / t2 / СберМобайл", "Москва / Регионы РФ", "Mobile / MVNO", "UTC+3"},
    {"997", "ВТБ Мобайл / Корпоративные MVNO", "Федеральный РФ", "Mobile / MVNO", "UTC+3"},
    {"998", "Региональные MVNO", "Федеральный РФ", "Mobile / MVNO", "UTC+3"},
    {"999", "Yota (Скартел)", "Москва / Федеральный РФ", "Mobile", "UTC+3"},

    {"301", "Ростелеком", "Улан-Удэ / Бурятия", "Fixed-Line", "UTC+8"},
    {"302", "Ростелеком", "Чита / Забайкальский край", "Fixed-Line", "UTC+9"},
    {"341", "Ростелеком", "Ижевск / Удмуртия", "Fixed-Line", "UTC+4"},
    {"342", "Ростелеком", "Пермь / Пермский край", "Fixed-Line", "UTC+5"},
    {"343", "Ростелеком", "Екатеринбург / Свердловская обл.", "Fixed-Line", "UTC+5"},
    {"345", "Ростелеком", "Тюмень и область", "Fixed-Line", "UTC+5"},
    {"346", "Ростелеком", "ХМАО-Югра", "Fixed-Line", "UTC+5"},
    {"347", "Башинформсвязь", "Уфа / Башкортостан", "Fixed-Line", "UTC+5"},
    {"349", "Ростелеком", "ЯНАО (Салехард / Новый Уренгой)", "Fixed-Line", "UTC+5"},
    {"351", "Ростелеком", "Челябинск и область", "Fixed-Line", "UTC+5"},
    {"352", "Ростелеком", "Курган и область", "Fixed-Line", "UTC+5"},
    {"353", "Ростелеком", "Оренбург и область", "Fixed-Line", "UTC+5"},
    {"365", "Крымтелеком", "Симферополь / Крым", "Fixed-Line", "UTC+3"},
    {"381", "Ростелеком", "Омск и область", "Fixed-Line", "UTC+6"},
    {"382", "Ростелеком", "Томск и область", "Fixed-Line", "UTC+7"},
    {"383", "Ростелеком", "Новосибирск и область", "Fixed-Line", "UTC+7"},
    {"384", "Ростелеком", "Кемерово / Новокузнецк / Кузбасс", "Fixed-Line", "UTC+7"},
    {"385", "Ростелеком", "Барнаул / Алтайский край", "Fixed-Line", "UTC+7"},
    {"390", "Ростелеком", "Абакан / Хакасия", "Fixed-Line", "UTC+7"},
    {"391", "Ростелеком", "Красноярск и край", "Fixed-Line", "UTC+7"},
    {"395", "Ростелеком", "Иркутск и область", "Fixed-Line", "UTC+8"},
    {"401", "Ростелеком", "Калининград и область", "Fixed-Line", "UTC+2"},
    {"411", "Ростелеком", "Якутск / Саха (Якутия)", "Fixed-Line", "UTC+9"},
    {"413", "Ростелеком", "Магадан", "Fixed-Line", "UTC+11"},
    {"415", "Ростелеком", "Петропавловск-Камчатский", "Fixed-Line", "UTC+12"},
    {"416", "Ростелеком", "Благовещенск / Амурская обл.", "Fixed-Line", "UTC+9"},
    {"421", "Ростелеком", "Хабаровск и край", "Fixed-Line", "UTC+10"},
    {"423", "Ростелеком", "Владивосток / Приморский край", "Fixed-Line", "UTC+10"},
    {"424", "Ростелеком", "Южно-Сахалинск", "Fixed-Line", "UTC+11"},
    {"471", "Ростелеком", "Курск и область", "Fixed-Line", "UTC+3"},
    {"472", "Ростелеком", "Белгород и область", "Fixed-Line", "UTC+3"},
    {"473", "Ростелеком", "Воронеж и область", "Fixed-Line", "UTC+3"},
    {"474", "Ростелеком", "Липецк и область", "Fixed-Line", "UTC+3"},
    {"475", "Ростелеком", "Тамбов и область", "Fixed-Line", "UTC+3"},
    {"481", "Ростелеком", "Смоленск и область", "Fixed-Line", "UTC+3"},
    {"482", "Ростелеком", "Тверь и область", "Fixed-Line", "UTC+3"},
    {"483", "Ростелеком", "Брянск и область", "Fixed-Line", "UTC+3"},
    {"484", "Ростелеком", "Калуга и область", "Fixed-Line", "UTC+3"},
    {"485", "Ростелеком", "Ярославль и область", "Fixed-Line", "UTC+3"},
    {"486", "Ростелеком", "Орёл и область", "Fixed-Line", "UTC+3"},
    {"487", "Ростелеком", "Тула и область", "Fixed-Line", "UTC+3"},
    {"491", "Ростелеком", "Рязань и область", "Fixed-Line", "UTC+3"},
    {"492", "Ростелеком", "Владимир и область", "Fixed-Line", "UTC+3"},
    {"493", "Ростелеком", "Иваново и область", "Fixed-Line", "UTC+3"},
    {"494", "Ростелеком", "Кострома и область", "Fixed-Line", "UTC+3"},
    {"495", "МГТС / Фиксированная связь", "Москва", "Fixed-Line", "UTC+3"},
    {"496", "Ростелеком / Фиксированная связь", "Московская область", "Fixed-Line", "UTC+3"},
    {"498", "Ростелеком / Фиксированная связь", "Московская область", "Fixed-Line", "UTC+3"},
    {"499", "МГТС / Фиксированная связь", "Москва", "Fixed-Line", "UTC+3"},
    {"811", "Ростелеком", "Псков и область", "Fixed-Line", "UTC+3"},
    {"812", "Ростелеком / Фиксированная связь", "Санкт-Петербург", "Fixed-Line", "UTC+3"},
    {"813", "Ростелеком / Фиксированная связь", "Ленинградская область", "Fixed-Line", "UTC+3"},
    {"814", "Ростелеком", "Петрозаводск / Карелия", "Fixed-Line", "UTC+3"},
    {"815", "Ростелеком", "Мурманск и область", "Fixed-Line", "UTC+3"},
    {"816", "Ростелеком", "Великий Новгород", "Fixed-Line", "UTC+3"},
    {"817", "Ростелеком", "Вологда и область", "Fixed-Line", "UTC+3"},
    {"818", "Ростелеком", "Архангельск и область", "Fixed-Line", "UTC+3"},
    {"820", "Ростелеком", "Череповец", "Fixed-Line", "UTC+3"},
    {"821", "Ростелеком", "Сыктывкар / Коми", "Fixed-Line", "UTC+3"},
    {"831", "Ростелеком", "Нижний Новгород и область", "Fixed-Line", "UTC+3"},
    {"833", "Ростелеком", "Киров и область", "Fixed-Line", "UTC+3"},
    {"834", "Ростелеком", "Саранск / Мордовия", "Fixed-Line", "UTC+3"},
    {"835", "Ростелеком", "Чебоксары / Чувашия", "Fixed-Line", "UTC+3"},
    {"836", "Ростелеком", "Йошкар-Ола / Марий Эл", "Fixed-Line", "UTC+3"},
    {"841", "Ростелеком", "Пенза и область", "Fixed-Line", "UTC+3"},
    {"842", "Ростелеком", "Ульяновск и область", "Fixed-Line", "UTC+4"},
    {"843", "Таттелеком", "Казань / Татарстан", "Fixed-Line", "UTC+3"},
    {"844", "Ростелеком", "Волгоград и область", "Fixed-Line", "UTC+3"},
    {"845", "Ростелеком", "Саратов и область", "Fixed-Line", "UTC+4"},
    {"846", "Ростелеком", "Самара и область", "Fixed-Line", "UTC+4"},
    {"848", "Ростелеком", "Тольятти", "Fixed-Line", "UTC+4"},
    {"851", "Ростелеком", "Астрахань и область", "Fixed-Line", "UTC+4"},
    {"855", "Таттелеком", "Набережные Челны", "Fixed-Line", "UTC+3"},
    {"861", "Ростелеком", "Краснодар и край", "Fixed-Line", "UTC+3"},
    {"862", "Ростелеком", "Сочи", "Fixed-Line", "UTC+3"},
    {"863", "Ростелеком", "Ростов-на-Дону и область", "Fixed-Line", "UTC+3"},
    {"865", "Ростелеком", "Ставрополь и край", "Fixed-Line", "UTC+3"},
    {"866", "Ростелеком", "Нальчик / Кабардино-Балкария", "Fixed-Line", "UTC+3"},
    {"867", "Ростелеком", "Владикавказ / Северная Осетия", "Fixed-Line", "UTC+3"},
    {"869", "Севтелеком", "Севастополь", "Fixed-Line", "UTC+3"},
    {"871", "Вайнах Телеком", "Грозный / Чеченская Респ.", "Fixed-Line", "UTC+3"},
    {"872", "Ростелеком", "Махачкала / Дагестан", "Fixed-Line", "UTC+3"},
    {"877", "Ростелеком", "Майкоп / Адыгея", "Fixed-Line", "UTC+3"},
    {"878", "Ростелеком", "Черкесск / КЧР", "Fixed-Line", "UTC+3"},
};

void ApplyKazakhstanRules(std::string_view p3, PhoneIntel& out) {
    out.country_iso = "KZ";
    out.country_name = "Казахстан";
    out.timezone = "UTC+5";
    out.line_type = "Mobile";

    if (p3 == "700" || p3 == "708") out.operator_name = "Altel";
    else if (p3 == "701" || p3 == "702" || p3 == "775" || p3 == "778") out.operator_name = "Kcell / Activ";
    else if (p3 == "705" || p3 == "771" || p3 == "776" || p3 == "777") out.operator_name = "Beeline KZ";
    else if (p3 == "707" || p3 == "747") out.operator_name = "Tele2 KZ";
    else if (p3 == "727") { out.operator_name = "Казахтелеком"; out.region = "Алматы"; out.line_type = "Fixed-Line"; }
    else if (p3 == "717") { out.operator_name = "Казахтелеком"; out.region = "Астана"; out.line_type = "Fixed-Line"; }
    else if (p3 == "721") { out.operator_name = "Казахтелеком"; out.region = "Караганда"; out.line_type = "Fixed-Line"; }
    else if (p3 == "725") { out.operator_name = "Казахтелеком"; out.region = "Шымкент"; out.line_type = "Fixed-Line"; }
    else out.operator_name = "Оператор Казахстана";

    if (out.region.empty()) out.region = "Казахстан (национальный DEF)";
    out.notes = "Нумерация +7 7XX относится к Казахстану (совместная зона нумерации с РФ).";
}

void ApplyBelarusRules(std::string_view p2, PhoneIntel& out) {
    out.line_type = "Mobile";
    if (p2 == "29") out.operator_name = "МТС / A1 (velcom)";
    else if (p2 == "33") out.operator_name = "МТС Беларусь";
    else if (p2 == "44") out.operator_name = "A1 Беларусь";
    else if (p2 == "25") out.operator_name = "life:) Беларусь";
    else if (p2 == "17") { out.operator_name = "Белтелеком"; out.region = "Минск и Минская обл."; out.line_type = "Fixed-Line"; }
    else if (p2 == "15") { out.operator_name = "Белтелеком"; out.region = "Гродно и область"; out.line_type = "Fixed-Line"; }
    else if (p2 == "16") { out.operator_name = "Белтелеком"; out.region = "Брест и область"; out.line_type = "Fixed-Line"; }
    else if (p2 == "21") { out.operator_name = "Белтелеком"; out.region = "Витебск и область"; out.line_type = "Fixed-Line"; }
    else if (p2 == "22") { out.operator_name = "Белтелеком"; out.region = "Могилёв и область"; out.line_type = "Fixed-Line"; }
    else if (p2 == "23") { out.operator_name = "Белтелеком"; out.region = "Гомель и область"; out.line_type = "Fixed-Line"; }
    else out.operator_name = "Оператор Беларуси";
    if (out.region.empty()) out.region = "Беларусь";
}

void ApplyUkraineRules(std::string_view p2, PhoneIntel& out) {
    out.line_type = "Mobile";
    if (p2 == "50" || p2 == "66" || p2 == "95" || p2 == "99") out.operator_name = "Vodafone Ukraine";
    else if (p2 == "67" || p2 == "68" || p2 == "96" || p2 == "97" || p2 == "98") out.operator_name = "Kyivstar";
    else if (p2 == "63" || p2 == "73" || p2 == "93") out.operator_name = "lifecell";
    else if (p2 == "91") out.operator_name = "ТриМоб (3Mob)";
    else if (p2 == "92") out.operator_name = "PEOPLEnet";
    else if (p2 == "94") out.operator_name = "Интертелеком";
    else if (p2 == "44") { out.operator_name = "Укртелеком"; out.region = "Киев"; out.line_type = "Fixed-Line"; }
    else if (p2 == "32") { out.operator_name = "Укртелеком"; out.region = "Львов"; out.line_type = "Fixed-Line"; }
    else if (p2 == "48") { out.operator_name = "Укртелеком"; out.region = "Одесса"; out.line_type = "Fixed-Line"; }
    else if (p2 == "56") { out.operator_name = "Укртелеком"; out.region = "Днепр"; out.line_type = "Fixed-Line"; }
    else if (p2 == "57") { out.operator_name = "Укртелеком"; out.region = "Харьков"; out.line_type = "Fixed-Line"; }
    else out.operator_name = "Оператор Украины";
    if (out.region.empty()) out.region = "Украина";
}

void ApplyUzbekistanRules(std::string_view p2, PhoneIntel& out) {
    out.line_type = "Mobile";
    if (p2 == "90" || p2 == "91") out.operator_name = "Beeline UZ";
    else if (p2 == "93" || p2 == "94" || p2 == "50") out.operator_name = "Ucell";
    else if (p2 == "95" || p2 == "99" || p2 == "77") out.operator_name = "Uzmobile";
    else if (p2 == "97" || p2 == "88") out.operator_name = "Mobiuz";
    else if (p2 == "71") { out.operator_name = "Uztelecom"; out.region = "Ташкент"; out.line_type = "Fixed-Line"; }
    else out.operator_name = "Оператор Узбекистана";
    if (out.region.empty()) out.region = "Узбекистан";
}

void ApplyCisExtraRules(std::string_view cc, std::string_view p2, PhoneIntel& out) {
    out.line_type = "Mobile";
    if (cc == "994") {
        if (p2 == "50" || p2 == "51" || p2 == "10") out.operator_name = "Azercell";
        else if (p2 == "55" || p2 == "99") out.operator_name = "Bakcell";
        else if (p2 == "70" || p2 == "77") out.operator_name = "Nar Mobile";
        else if (p2 == "12") { out.operator_name = "Aztelekom"; out.region = "Баку"; out.line_type = "Fixed-Line"; }
    } else if (cc == "374") {
        if (p2 == "91" || p2 == "96" || p2 == "99" || p2 == "43") out.operator_name = "Team Telecom Armenia";
        else if (p2 == "93" || p2 == "94" || p2 == "77" || p2 == "98") out.operator_name = "Viva-MTS";
        else if (p2 == "55" || p2 == "95" || p2 == "41") out.operator_name = "Ucom";
    } else if (cc == "995") {
        if (p2 == "59" || p2 == "55" || p2 == "51") out.operator_name = "MagtiCom / Silknet";
        else if (p2 == "57" || p2 == "56") out.operator_name = "Cellfie (Beeline GE)";
    } else if (cc == "996") {
        if (p2 == "55" || p2 == "99" || p2 == "75") out.operator_name = "MegaCom";
        else if (p2 == "77" || p2 == "22") out.operator_name = "Beeline KG";
        else if (p2 == "70" || p2 == "50") out.operator_name = "O! Mobile";
    }
    if (out.operator_name.empty()) out.operator_name = "Оператор (" + out.country_iso + ")";
    if (out.region.empty()) out.region = out.country_name;
}

std::string FormatInternationalPretty(std::string_view digits, std::string_view cc) {
    if (cc == "7" && digits.size() == 11) {
        return "+7 (" + std::string(digits.substr(1, 3)) + ") " +
               std::string(digits.substr(4, 3)) + "-" +
               std::string(digits.substr(7, 2)) + "-" +
               std::string(digits.substr(9, 2));
    }
    if (cc == "1" && digits.size() == 11) {
        return "+1 (" + std::string(digits.substr(1, 3)) + ") " +
               std::string(digits.substr(4, 3)) + "-" +
               std::string(digits.substr(7, 4));
    }
    if ((cc == "375" || cc == "380" || cc == "998" || cc == "994" || cc == "995" || cc == "996") && digits.size() == 12) {
        return "+" + std::string(cc) + " (" + std::string(digits.substr(3, 2)) + ") " +
               std::string(digits.substr(5, 3)) + "-" +
               std::string(digits.substr(8, 2)) + "-" +
               std::string(digits.substr(10, 2));
    }
    return "+" + std::string(digits);
}

std::string NormalizeWithRegionHint(std::string digits, bool had_plus, SearchCountry hint, bool& applied_hint) {
    applied_hint = false;
    if (had_plus) return digits;

    if (hint == SearchCountry::Auto) {
        if (digits.size() == 11 && digits.front() == '8') {
            digits[0] = '7';
        } else if (digits.size() == 10 && digits.front() == '9') {
            digits = "7" + digits;
            applied_hint = true;
        }
        return digits;
    }

    switch (hint) {
        case SearchCountry::Russia:
        case SearchCountry::Kazakhstan:
            if (digits.size() == 11 && digits.front() == '8') {
                digits[0] = '7';
            } else if (digits.size() == 10) {
                digits = "7" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Belarus:
            if (digits.size() == 11 && digits.rfind("80", 0) == 0) {
                digits = "375" + digits.substr(2);
                applied_hint = true;
            } else if (digits.size() == 10 && digits.front() == '0') {
                digits = "375" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 9) {
                digits = "375" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Ukraine:
            if (digits.size() == 10 && digits.front() == '0') {
                digits = "380" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 9) {
                digits = "380" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Uzbekistan:
            if (digits.size() == 9) {
                digits = "998" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Azerbaijan:
            if (digits.size() == 10 && digits.front() == '0') {
                digits = "994" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 9) {
                digits = "994" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Armenia:
            if (digits.size() == 9 && digits.front() == '0') {
                digits = "374" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 8) {
                digits = "374" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Georgia:
            if (digits.size() == 10 && digits.front() == '0') {
                digits = "995" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 9) {
                digits = "995" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Kyrgyzstan:
            if (digits.size() == 10 && digits.front() == '0') {
                digits = "996" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 9) {
                digits = "996" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Moldova:
            if (digits.size() == 9 && digits.front() == '0') {
                digits = "373" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 8) {
                digits = "373" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Poland:
            if (digits.size() == 9) {
                digits = "48" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Germany:
            if (digits.size() >= 10 && digits.size() <= 12 && digits.front() == '0') {
                digits = "49" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() >= 10 && digits.size() <= 11 && digits.rfind("49", 0) != 0) {
                digits = "49" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Turkey:
            if (digits.size() == 11 && digits.front() == '0') {
                digits = "90" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 10) {
                digits = "90" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::UK:
            if (digits.size() == 11 && digits.front() == '0') {
                digits = "44" + digits.substr(1);
                applied_hint = true;
            } else if (digits.size() == 10) {
                digits = "44" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::USA:
            if (digits.size() == 10) {
                digits = "1" + digits;
                applied_hint = true;
            }
            break;
        case SearchCountry::Auto:
            break;
    }
    return digits;
}

SearchCountry ResolvePivotCountry(SearchCountry hint, std::string_view iso) {
    if (hint != SearchCountry::Auto) return hint;
    if (iso == "BY") return SearchCountry::Belarus;
    if (iso == "UA") return SearchCountry::Ukraine;
    if (iso == "KZ") return SearchCountry::Kazakhstan;
    if (iso == "UZ") return SearchCountry::Uzbekistan;
    if (iso == "AZ") return SearchCountry::Azerbaijan;
    if (iso == "AM") return SearchCountry::Armenia;
    if (iso == "GE") return SearchCountry::Georgia;
    if (iso == "KG") return SearchCountry::Kyrgyzstan;
    if (iso == "MD") return SearchCountry::Moldova;
    if (iso == "PL") return SearchCountry::Poland;
    if (iso == "DE") return SearchCountry::Germany;
    if (iso == "TR") return SearchCountry::Turkey;
    if (iso == "GB") return SearchCountry::UK;
    if (iso == "US/CA") return SearchCountry::USA;
    return SearchCountry::Russia;
}

}

PhoneIntel AnalyzePhoneNumber(std::string_view raw_input, SearchCountry region_hint) {
    PhoneIntel out;
    out.raw_input = utils::Trim(raw_input);
    std::string digits = utils::DigitsOnly(out.raw_input);

    if (digits.empty()) {
        out.notes = "Не обнаружены цифры в номере.";
        return out;
    }

    const bool had_plus = (!out.raw_input.empty() && out.raw_input.front() == '+');
    bool applied_hint = false;
    digits = NormalizeWithRegionHint(std::move(digits), had_plus, region_hint, applied_hint);

    out.normalized_e164 = "+" + digits;
    out.is_possible = (digits.size() >= 8 && digits.size() <= 15);

    const CountryPrefix* matched = nullptr;
    size_t best_len = 0;
    for (const auto& c : kCountries) {
        const std::string_view code(c.code);
        if (digits.size() >= code.size() && digits.compare(0, code.size(), code) == 0) {
            if (code.size() > best_len) {
                best_len = code.size();
                matched = &c;
            }
        }
    }

    if (matched) {
        out.country_code = "+" + std::string(matched->code);
        out.country_iso = matched->iso;
        out.country_name = matched->name_ru;
        out.timezone = matched->tz;
        out.valid_format = (static_cast<int>(digits.size()) >= matched->min_len &&
                            static_cast<int>(digits.size()) <= matched->max_len);
        out.international_format = FormatInternationalPretty(digits, matched->code);
        if (std::string_view(matched->code) == "7" && digits.size() == 11) {
            out.national_format = "8 (" + digits.substr(1, 3) + ") " +
                                  digits.substr(4, 3) + "-" + digits.substr(7, 2) + "-" + digits.substr(9, 2);
        } else {
            out.national_format = digits.substr(best_len);
        }
    } else {
        out.country_code = "Unknown";
        out.country_iso = "??";
        out.country_name = "Неизвестная страна";
        out.timezone = "N/A";
        out.international_format = out.normalized_e164;
        out.national_format = digits;
        out.valid_format = false;
    }

    if (matched && std::string_view(matched->code) == "7" && digits.size() >= 4) {
        const std::string p3 = digits.substr(1, 3);
        if (p3[0] == '7') {
            ApplyKazakhstanRules(p3, out);
        } else {
            bool found_ru = false;
            for (const auto& r : kRuRules) {
                if (p3 == r.prefix) {
                    out.operator_name = r.op;
                    out.region = r.region;
                    out.line_type = r.type;
                    out.timezone = r.tz;
                    found_ru = true;
                    break;
                }
            }
            if (!found_ru) {
                if (p3[0] == '9') {
                    out.operator_name = "Российский мобильный оператор (DEF " + p3 + ")";
                    out.region = "Российская Федерация";
                    out.line_type = "Mobile";
                } else {
                    out.operator_name = "Региональный оператор связи (ABC " + p3 + ")";
                    out.region = "Российская Федерация";
                    out.line_type = "Fixed-Line / Special";
                }
            }
            if (out.line_type == "Mobile" || out.line_type == "Mobile / MVNO") {
                out.notes = "Оператор определен по первичной емкости DEF. Учитывайте возможный перенос номера (MNP).";
            }
            if (applied_hint) {
                out.notes += (out.notes.empty() ? "" : " ") +
                             std::string("Применен выбранный региональный префикс.");
            }
        }
    } else if (matched && std::string_view(matched->code) == "375" && digits.size() >= 5) {
        ApplyBelarusRules(digits.substr(3, 2), out);
    } else if (matched && std::string_view(matched->code) == "380" && digits.size() >= 5) {
        ApplyUkraineRules(digits.substr(3, 2), out);
    } else if (matched && std::string_view(matched->code) == "998" && digits.size() >= 5) {
        ApplyUzbekistanRules(digits.substr(3, 2), out);
    } else if (matched && (std::string_view(matched->code) == "994" ||
                           std::string_view(matched->code) == "374" ||
                           std::string_view(matched->code) == "995" ||
                           std::string_view(matched->code) == "996") && digits.size() >= 5) {
        ApplyCisExtraRules(matched->code, digits.substr(3, 2), out);
    } else if (matched) {
        out.operator_name = "Международный оператор (" + out.country_iso + ")";
        out.region = out.country_name;
        out.line_type = "International";
    }

    if (out.notes.empty()) {
        out.notes = out.valid_format
            ? "Формат номера соответствует длине плана нумерации страны."
            : "Длина номера отличается от стандартной для выбранного кода страны.";
    }

    const std::string q_e164 = utils::UrlEncode("\"" + out.normalized_e164 + "\"");
    const std::string q_digits = utils::UrlEncode("\"" + digits + "\"");
    std::string dork = q_e164 + "+OR+" + q_digits;
    if (!out.national_format.empty() && out.national_format != digits) {
        dork += "+OR+" + utils::UrlEncode("\"" + out.national_format + "\"");
    }

    const SearchCountry pivot_country = ResolvePivotCountry(region_hint, out.country_iso);
    const std::string gl = utils::SearchCountryGoogleGl(pivot_country);
    const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
    const std::string ya_dom = utils::SearchCountryYandexDomain(pivot_country);

    out.osint_links.emplace_back("Telegram (t.me/+...)", "https://t.me/+" + digits);
    out.osint_links.emplace_back("WhatsApp (wa.me/...)", "https://wa.me/" + digits);
    out.osint_links.emplace_back("Viber (chat link)", "https://vb.me/" + digits);
    out.osint_links.emplace_back("Google Dork", "https://www.google.com/search?q=" + dork + gl_param);
    out.osint_links.emplace_back("Yandex (" + ya_dom + ")", "https://" + ya_dom + "/search/?text=" + dork);
    out.osint_links.emplace_back("DuckDuckGo Search", "https://duckduckgo.com/?q=" + dork);

    if (pivot_country == SearchCountry::Belarus) {
        out.osint_links.emplace_back("Kufar / Onliner (BY)", "https://www.google.com/search?gl=by&q=(site:kufar.by+OR+site:onliner.by+OR+site:av.by)+(" + dork + ")");
    } else if (pivot_country == SearchCountry::Ukraine) {
        out.osint_links.emplace_back("OLX / Prom (UA)", "https://www.google.com/search?gl=ua&q=(site:olx.ua+OR+site:prom.ua)+(" + dork + ")");
    } else if (pivot_country == SearchCountry::Kazakhstan) {
        out.osint_links.emplace_back("OLX / Kolesa (KZ)", "https://www.google.com/search?gl=kz&q=(site:olx.kz+OR+site:kolesa.kz+OR+site:krisha.kz)+(" + dork + ")");
    } else if (pivot_country == SearchCountry::Uzbekistan) {
        out.osint_links.emplace_back("OLX (UZ)", "https://www.google.com/search?gl=uz&q=site:olx.uz+(" + dork + ")");
    } else if (pivot_country == SearchCountry::Poland) {
        out.osint_links.emplace_back("OLX / Allegro (PL)", "https://www.google.com/search?gl=pl&q=(site:olx.pl+OR+site:allegro.pl)+(" + dork + ")");
    } else if (pivot_country == SearchCountry::Germany) {
        out.osint_links.emplace_back("Kleinanzeigen (DE)", "https://www.google.com/search?gl=de&q=site:kleinanzeigen.de+(" + dork + ")");
    } else {
        out.osint_links.emplace_back("Avito / Youla (RU)", "https://www.google.com/search?gl=ru&q=(site:avito.ru+OR+site:youla.ru)+(" + dork + ")");
    }

    return out;
}

}
