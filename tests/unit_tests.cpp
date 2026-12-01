#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/report_exporter.hpp"
#include "modules/domain_ip_osint.hpp"
#include "modules/email_osint.hpp"
#include "modules/geoint_osint.hpp"
#include "modules/image_osint.hpp"
#include "modules/phone_osint.hpp"
#include "modules/telegram_osint.hpp"
#include "modules/username_osint.hpp"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace osint;

namespace {

void TestCryptoAndUtils() {
    assert(utils::ComputeMd5Hex("test@example.com") == "55502f40dc8b7c769880b10874abc9d0");
    assert(utils::ComputeSha256Hex("abc") ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    assert(utils::DetectTargetKind("+7 (916) 555-01-99") == TargetKind::Phone);
    assert(utils::DetectTargetKind("89991234567") == TargetKind::Phone);
    assert(utils::DetectTargetKind("octocat@github.com") == TargetKind::Email);
    assert(utils::DetectTargetKind("8.8.8.8") == TargetKind::DomainOrIp);
    assert(utils::DetectTargetKind("https://github.com/torvalds") == TargetKind::DomainOrIp);
    assert(utils::DetectTargetKind("torvalds") == TargetKind::Username);
    assert(utils::DetectTargetKind("@durov") == TargetKind::Username);
    assert(utils::DetectTargetKind("https://t.me/durov") == TargetKind::Telegram);
    assert(utils::DetectTargetKind("C:\\photos\\test.png") == TargetKind::Image);
    assert(utils::DetectTargetKind("\"C:\\photos\\test.webp\"") == TargetKind::Image);

    const std::string html =
        "<html><head><title>Test &amp; Title</title>"
        "<meta property=\"og:title\" content=\"John Doe\">"
        "<meta property=\"og:description\" content=\"Security researcher\"></head></html>";
    assert(utils::ExtractHtmlTitle(html) == "Test & Title");
    assert(utils::ExtractMetaContent(html, "og:title") == "John Doe");
    assert(utils::ExtractMetaContent(html, "og:description") == "Security researcher");
    std::cout << "[PASS] TestCryptoAndUtils\n";
}

void TestPhoneOsint() {
    auto ru = phone::AnalyzePhoneNumber("8 (916) 555-01-99");
    assert(ru.valid_format);
    assert(ru.normalized_e164 == "+79165550199");
    assert(ru.country_iso == "RU");
    assert(ru.operator_name == "МТС");
    assert(!ru.osint_links.empty());

    auto tf = phone::AnalyzePhoneNumber("8-800-555-35-35");
    assert(tf.valid_format);
    assert(tf.line_type == "Toll-Free");

    auto spb = phone::AnalyzePhoneNumber("+7 (812) 555-01-01");
    assert(spb.valid_format);
    assert(spb.region == "Санкт-Петербург");

    auto kz = phone::AnalyzePhoneNumber("+7 701 123 45 67");
    assert(kz.valid_format);
    assert(kz.country_iso == "KZ");
    assert(kz.operator_name == "Kcell / Activ");

    auto by = phone::AnalyzePhoneNumber("+375 29 123 45 67");
    assert(by.valid_format);
    assert(by.country_iso == "BY");

    auto by_local = phone::AnalyzePhoneNumber("29 123-45-67", SearchCountry::Belarus);
    assert(by_local.valid_format);
    assert(by_local.normalized_e164 == "+375291234567");
    assert(by_local.country_iso == "BY");
    bool has_kufar = false;
    for (const auto& l : by_local.osint_links) {
        if (l.second.find("kufar.by") != std::string::npos) has_kufar = true;
    }
    assert(has_kufar);

    auto by_80 = phone::AnalyzePhoneNumber("80291234567", SearchCountry::Belarus);
    assert(by_80.valid_format);
    assert(by_80.normalized_e164 == "+375291234567");
    assert(by_80.country_iso == "BY");
    assert(by_80.operator_name == "МТС / A1 (velcom)");

    auto by_minsk = phone::AnalyzePhoneNumber("17 200-00-00", SearchCountry::Belarus);
    assert(by_minsk.valid_format);
    assert(by_minsk.normalized_e164 == "+375172000000");
    assert(by_minsk.country_iso == "BY");
    assert(by_minsk.line_type == "Fixed-Line");
    assert(by_minsk.region == "Минск и Минская обл.");

    auto ua_local = phone::AnalyzePhoneNumber("067 123-45-67", SearchCountry::Ukraine);
    assert(ua_local.valid_format);
    assert(ua_local.normalized_e164 == "+380671234567");
    assert(ua_local.country_iso == "UA");
    assert(ua_local.operator_name == "Kyivstar");
    bool has_olx_ua = false;
    for (const auto& l : ua_local.osint_links) {
        if (l.second.find("olx.ua") != std::string::npos) has_olx_ua = true;
    }
    assert(has_olx_ua);

    auto kz_local = phone::AnalyzePhoneNumber("701 123-45-67", SearchCountry::Kazakhstan);
    assert(kz_local.valid_format);
    assert(kz_local.normalized_e164 == "+77011234567");
    assert(kz_local.country_iso == "KZ");
    assert(kz_local.operator_name == "Kcell / Activ");
    bool has_olx_kz = false;
    for (const auto& l : kz_local.osint_links) {
        if (l.second.find("olx.kz") != std::string::npos) has_olx_kz = true;
    }
    assert(has_olx_kz);

    auto de_local = phone::AnalyzePhoneNumber("0151 12345678", SearchCountry::Germany);
    assert(de_local.valid_format);
    assert(de_local.normalized_e164 == "+4915112345678");
    assert(de_local.country_iso == "DE");
    bool has_klein = false;
    for (const auto& l : de_local.osint_links) {
        if (l.second.find("kleinanzeigen.de") != std::string::npos) has_klein = true;
    }
    assert(has_klein);

    auto us = phone::AnalyzePhoneNumber("+1 202 555 0144");
    assert(us.valid_format);
    assert(us.country_iso == "US/CA");
    std::cout << "[PASS] TestPhoneOsint\n";
}

void TestUsernameEvaluation() {
    auto all = username::LoadPlatforms();
    assert(all.size() >= 70);

    PlatformSpec tg{"Telegram", "Social", "https://t.me/{u}", "", "", {}, {"tgme_page_title"}, true};
    auto tg_miss = username::EvaluatePlatformResponse(
        tg, "missing_u", 200, 40, "https://t.me/missing_u",
        "<html><body>If you have Telegram, you can contact @missing_u</body></html>", "");
    assert(tg_miss.status == MatchStatus::NotFound);

    auto tg_hit = username::EvaluatePlatformResponse(
        tg, "durov", 200, 35, "https://t.me/durov",
        "<html><head><meta property=\"og:title\" content=\"Pavel Durov\"></head>"
        "<body><div class=\"tgme_page_title\">Pavel Durov</div></body></html>",
        "");
    assert(tg_hit.status == MatchStatus::Confirmed);
    assert(tg_hit.display_name == "Pavel Durov");

    PlatformSpec gh{"GitHub", "Dev", "https://github.com/{u}", "https://api.github.com/users/{u}", "github", {}, {}, true};
    auto gh_hit = username::EvaluatePlatformResponse(
        gh, "torvalds", 200, 50, "https://api.github.com/users/torvalds",
        R"({"login":"torvalds","name":null,"bio":null,"public_repos":8,"followers":200000,"created_at":"2011-09-03T15:26:22Z"})",
        "");
    assert(gh_hit.status == MatchStatus::Confirmed);
    assert(gh_hit.display_name == "torvalds");

    PlatformSpec hn{"HackerNews", "Dev", "https://news.ycombinator.com/user?id={u}", "", "hackernews", {}, {}, true};
    auto hn_null_field = username::EvaluatePlatformResponse(
        hn, "pg", 200, 30, "", R"({"id":"pg","created":null,"karma":150000})", "");
    assert(hn_null_field.status == MatchStatus::Confirmed);

    PlatformSpec gl{"GitLab", "Dev", "https://gitlab.com/{u}", "https://gitlab.com/api/v4/users?username={u}", "gitlab", {}, {}, true};
    auto gl_miss = username::EvaluatePlatformResponse(gl, "nobody_999", 200, 30, "", "[]", "");
    assert(gl_miss.status == MatchStatus::NotFound);

    auto waf = username::EvaluatePlatformResponse(tg, "x", 429, 25, "", "rate limit", "");
    assert(waf.status == MatchStatus::BlockedOrWaf);
    std::cout << "[PASS] TestUsernameEvaluation\n";
}

void TestImageAndCropMatcher() {
    auto tmp_dir = std::filesystem::temp_directory_path() / L"osint_img_test";
    std::filesystem::create_directories(tmp_dir);

    image::LoadedImage scene;
    scene.file_name = "scene.png";
    scene.width = 64;
    scene.height = 64;
    scene.rgba.resize(64 * 64 * 4);
    for (int y = 0; y < 64; ++y) {
        for (int x = 0; x < 64; ++x) {
            size_t idx = static_cast<size_t>((y * 64 + x) * 4);
            uint8_t r = static_cast<uint8_t>((x * 3 + y * 5) & 255);
            uint8_t g = static_cast<uint8_t>((x * 7 + y * 2) & 255);
            uint8_t b = static_cast<uint8_t>((x + y * 11) & 255);
            if (x >= 20 && x < 44 && y >= 20 && y < 44) {
                r = static_cast<uint8_t>((x - 20) * 10);
                g = static_cast<uint8_t>(255 - (y - 20) * 10);
                b = ((x + y) % 4 == 0) ? 255 : 40;
            }
            scene.rgba[idx + 0] = r;
            scene.rgba[idx + 1] = g;
            scene.rgba[idx + 2] = b;
            scene.rgba[idx + 3] = 255;
        }
    }

    auto scene_path = tmp_dir / L"scene.png";
    assert(image::SaveCroppedPngToFile(scene, {0.0f, 0.0f, 1.0f, 1.0f}, utils::WideToUtf8(scene_path.wstring())));

    image::LoadedImage loaded;
    std::string quoted_path = "\"" + utils::WideToUtf8(scene_path.wstring()) + "\"";
    assert(image::LoadImageRgba(quoted_path, loaded));
    assert(loaded.width == 64 && loaded.height == 64);

    int pw = 0, ph = 0;
    std::vector<uint8_t> prgba;
    image::BuildPreviewRgba(loaded, 32, pw, ph, prgba);
    assert(pw == 32 && ph == 32 && prgba.size() == 32 * 32 * 4);

    image::CropRectNorm crop{20.0f / 64.0f, 20.0f / 64.0f, 44.0f / 64.0f, 44.0f / 64.0f};
    auto matches = image::SearchFragmentInFolder(loaded, crop, utils::WideToUtf8(tmp_dir.wstring()));
    assert(!matches.empty());
    assert(matches[0].similarity_pct > 70.0);

    AppSettings cfg;
    auto intel = image::AnalyzeAndReverseSearchImage(loaded, crop, false, utils::WideToUtf8(tmp_dir.wstring()), cfg);
    assert(intel.is_cropped_region);
    assert(!intel.dhash_hex.empty());
    assert(!intel.md5_hash.empty());
    assert(!intel.local_matches.empty());

    std::filesystem::remove_all(tmp_dir);
    std::cout << "[PASS] TestImageAndCropMatcher\n";
}

void TestReportExporter() {
    ScanSession s;
    s.id = 1;
    s.timestamp = "2026-11-30 18:50:00";
    s.target = "+79165550199";
    s.kind = TargetKind::Phone;
    s.duration_ms = 12;
    s.has_phone = true;
    s.phone = phone::AnalyzePhoneNumber(s.target);

    const std::string json_str = report::RenderJson(s);
    const std::string md_str = report::RenderMarkdown(s);
    const std::string html_str = report::RenderHtml(s);
    assert(json_str.find("+79165550199") != std::string::npos);
    assert(md_str.find("Phone Intelligence") != std::string::npos);
    assert(html_str.find("<!DOCTYPE html>") != std::string::npos);

    auto tmp = std::filesystem::temp_directory_path() / L"osint_test_report.html";
    assert(report::WriteReportToFile(tmp, s, report::ExportFormat::Html));
    assert(std::filesystem::exists(tmp));
    std::filesystem::remove(tmp);
    std::cout << "[PASS] TestReportExporter\n";
}

void TestTelegramOsint() {
    assert(telegram::NormalizeTelegramUsername("https://t.me/s/durov?q=1") == "durov");
    assert(telegram::NormalizeTelegramUsername("@test_handle") == "test_handle");

    const std::string prof_html =
        "<html><head><meta property=\"og:image\" content=\"https://cdn.example/a.jpg\"></head><body>"
        "<div class=\"tgme_page_title\">Test Channel</div>"
        "<div class=\"tgme_page_extra\">1 200 subscribers</div>"
        "<div class=\"tgme_page_description\">Контакт: +7 (916) 555-01-99 или @backup_mgr, почта info@example.org</div>"
        "<a class=\"tgme_action_button_new\">Preview channel</a>"
        "</body></html>";
    const std::string chan_html =
        "<div class=\"tgme_widget_message_text\">Заказы по номеру 8 (926) 555-01-44</div>";

    auto tg = telegram::ParseTelegramHtml("test_chan", prof_html, chan_html);
    assert(tg.exists);
    assert(tg.entity_type == "Публичный канал");
    assert(tg.extracted_phones.size() == 2);
    assert(tg.extracted_emails.size() == 1 && tg.extracted_emails[0] == "info@example.org");
    assert(tg.extracted_mentions.size() == 1 && tg.extracted_mentions[0] == "@backup_mgr");
    assert(tg.recent_posts.size() == 1);
    assert(!tg.osint_links.empty());

    auto tg_by = telegram::ParseTelegramHtml("test_chan", prof_html, chan_html, SearchCountry::Belarus);
    bool tg_has_by_site = false;
    bool tg_has_yandex_by = false;
    bool tg_has_375_dork = false;
    for (const auto& l : tg_by.osint_links) {
        if (l.second.find("kufar.by") != std::string::npos) tg_has_by_site = true;
        if (l.second.find("yandex.by") != std::string::npos) tg_has_yandex_by = true;
        if (l.second.find("8029") != std::string::npos) tg_has_375_dork = true;
    }
    assert(tg_has_by_site);
    assert(tg_has_yandex_by);
    assert(tg_has_375_dork);

    std::cout << "[PASS] TestTelegramOsint\n";
}

void TestEmailOsint() {
    EmailIntel em;
    const std::string grav_json = R"({
        "entry": [{
            "profileUrl": "https://gravatar.com/jdoe",
            "preferredUsername": "jdoe",
            "displayName": "John Doe",
            "aboutMe": "Software Engineer",
            "currentLocation": "Minsk",
            "job_title": "Lead Dev",
            "company": "Acme",
            "accounts": [
                {"name": "X", "username": "jdoe_x", "url": "https://x.com/jdoe_x"},
                {"name": "GitHub", "username": "jdoe_gh", "url": "https://github.com/jdoe_gh"}
            ]
        }]
    })";
    email::ParseGravatarJson(grav_json, "205e460b479e2e5b48aec07710c08d50", em);
    assert(em.gravatar_found);
    assert(em.gravatar_username == "jdoe");
    assert(em.gravatar_job == "Lead Dev @ Acme");
    assert(em.gravatar_accounts.size() == 2);

    const std::string xon_json = R"({
        "BreachMetrics": {"risk": [{"risk_label": "High", "risk_score": 82}]},
        "ExposedBreaches": {"breaches_details": [
            {"breach": "Adobe", "domain": "adobe.com", "xposed_date": "2013", "xposed_data": "Emails;Passwords", "details": "Leak dump"}
        ]}
    })";
    email::ParseXposedOrNotAnalyticsJson(xon_json, em);
    assert(em.breach_checked);
    assert(em.risk_label == "High");
    assert(em.risk_score == 82);
    assert(em.breaches.size() == 1);

    const std::string lc_json = R"({
        "success": true,
        "found": 2,
        "fields": ["password", "phone", "username"],
        "sources": [
            {"name": "Adobe", "date": "2013-10"},
            {"name": "Canva", "date": "2019-05"}
        ]
    })";
    email::ParseLeakCheckJson(lc_json, em);
    assert(em.leakcheck_count == 2);
    assert(em.exposed_fields.size() == 3);
    assert(em.breaches.size() == 3 || em.breaches.size() == 2);

    const std::string hr_json = R"({
        "message": "Found",
        "stealers": [{
            "date_compromised": "2026-10-12T10:00:00.000Z",
            "computer_name": "DESKTOP-XYZ",
            "operating_system": "Windows 11",
            "ip": "1.2.3.4",
            "total_corporate_services": 1,
            "total_user_services": 45,
            "antiviruses": ["Windows Defender"]
        }]
    })";
    email::ParseHudsonRockJson(hr_json, em);
    assert(em.stealer_intel_checked);
    assert(em.stealer_intel_found);
    assert(em.stealer_entries.size() == 1);
    assert(em.stealer_entries[0].date_compromised == "2026-10-12");

    const std::string hkp_proton =
        "info:1:1\n"
        "pub:c4bc9337cc23a0ba855a3ef32ee753bbba66ee76:22::1651613687::\n"
        "uid:security@proton.me <security@proton.me>:1651613687::\n";
    email::ParseHkpIndex(hkp_proton, "Proton HKP", "security@proton.me", em, true);
    assert(em.proton_account_found);
    assert(!em.proton_key_created.empty());
    assert(em.pgp_keys.size() == 1);
    assert(em.pgp_keys[0].uids.size() == 1);

    const std::string wf_json = R"({
        "subject": "acct:alice@example.org",
        "links": [
            {"rel": "http://webfinger.net/rel/profile-page", "href": "https://example.org/@alice"}
        ]
    })";
    email::ParseWebFingerJson(wf_json, em);
    assert(em.webfinger_links.size() == 1);

    std::cout << "[PASS] TestEmailOsint\n";
}

void TestConcurrentTasks() {
    AppSettings cfg;
    cfg.threads = 4;
    cfg.timeout_ms = 4000;
    auto all = username::LoadPlatforms();
    std::vector<PlatformSpec> sub(all.begin(), all.begin() + std::min<size_t>(6, all.size()));

    std::thread t1([&]() {
        auto p = phone::AnalyzePhoneNumber("+7 916 555 01 99");
        assert(p.valid_format);
    });
    std::thread t2([&]() {
        auto hits = username::HuntUsername("torvalds", sub, cfg, nullptr);
        assert(!hits.empty());
    });
    std::thread t3([&]() {
        auto hits2 = username::HuntUsername("durov", sub, cfg, nullptr);
        assert(!hits2.empty());
    });
    t1.join();
    t2.join();
    t3.join();
    std::cout << "[PASS] TestConcurrentTasks\n";
}

void TestGeoIntOsint() {
    auto eph = geoint::ComputeSolarEphemerisUtc(2026, 6, 21, 10, 12, 0);
    assert(eph.declination_deg > 23.0 && eph.declination_deg < 23.6);

    double el = 0.0, az = 0.0;
    geoint::ComputeObserverSolar(eph, 53.9006, 27.5590, el, az);
    assert(el > 58.0 && el < 61.5);
    assert(az > 165.0 && az < 195.0);

    double rec_lat = 0.0, rec_lon = 0.0;
    bool solved = geoint::SolveCoordFromSunAngles(eph, el, az, rec_lat, rec_lon);
    assert(solved);
    assert(std::abs(rec_lat - 53.9006) < 0.05);
    assert(std::abs(rec_lon - 27.5590) < 0.05);

    auto curve = geoint::SampleSolarIsoAltitudeCurve(eph, el, 2);
    assert(curve.size() > 60);
    auto by_pts = geoint::FilterCurveForCountry(curve, SearchCountry::Belarus, 3.0, true);
    assert(!by_pts.empty());

    int uy = 0, um = 0, ud = 0, uh = 0, umin = 0, us = 0;
    double uoff = 0.0;
    bool has_off = false;
    bool ts_ok = geoint::ParseExifTimestampToUtc("2026:06:21 13:15:00", "+03:00", SearchCountry::Belarus,
                                                  uy, um, ud, uh, umin, us, uoff, has_off);
    assert(ts_ok && has_off);
    assert(uy == 2026 && um == 6 && ud == 21 && uh == 10 && umin == 15);
    assert(std::abs(uoff - 3.0) < 0.01);

    geoint::GeoIntRequest req;
    req.year = 2026; req.month = 6; req.day = 21;
    req.utc_hour = 10; req.utc_minute = 12; req.utc_second = 0;
    req.has_shadow_points = true;
    req.object_height_px = 100.0;
    req.shadow_length_px = 58.8;
    req.surface_tilt_factor = 1.0;
    req.use_compass_azimuth = true;
    req.shadow_compass_deg = 0.0;

    GeoIntIntel gi;
    geoint::ComputeSolarModelOnly(req, SearchCountry::Belarus, 3.0, true, gi);
    assert(gi.shadow_measured);
    assert(gi.solar_elevation_deg > 58.0 && gi.solar_elevation_deg < 61.0);
    assert(gi.has_solved_coord);
    assert(gi.solved_lat > 45.0 && gi.solved_lat < 60.0);

    image::LoadedImage warm_img;
    warm_img.width = 16;
    warm_img.height = 16;
    warm_img.rgba.resize(16 * 16 * 4);
    for (size_t i = 0; i < 256; ++i) {
        warm_img.rgba[i * 4 + 0] = 250;
        warm_img.rgba[i * 4 + 1] = 170;
        warm_img.rgba[i * 4 + 2] = 80;
        warm_img.rgba[i * 4 + 3] = 255;
    }
    GeoIntIntel light_res;
    geoint::AnalyzeImageLighting(warm_img, {0.0f, 0.0f, 1.0f, 1.0f}, light_res);
    assert(light_res.color_temp_kelvin < 3700.0);

    std::vector<GeoPoiPlace> pois;
    const std::string nom_json = R"([
        {"name":"Surf Coffee","category":"amenity","type":"cafe","display_name":"Surf Coffee, Minsk, Belarus","lat":"53.89717","lon":"27.55929"}
    ])";
    geoint::ParseNominatimSearchJson(nom_json, 53.9, 27.56, true, pois);
    assert(pois.size() == 1);
    assert(pois[0].name == "Surf Coffee");
    assert(pois[0].maps_url.find("google.com/maps") != std::string::npos);
    assert(pois[0].distance_km >= 0.0 && pois[0].distance_km < 2.0);

    std::string rev_addr;
    geoint::ParseNominatimReverseJson(
        R"({"name":"Площадь Независимости","display_name":"Площадь Независимости, Минск, Беларусь","addresstype":"place","address":{"city":"Минск","country":"Беларусь"}})",
        53.8960, 27.5480, rev_addr, pois);
    assert(!rev_addr.empty());

    std::vector<GeoPoiPlace> wk_pois;
    const std::string wk_json = R"({
        "query":{"geosearch":[{"pageid":1,"title":"Троицкое предместье","lat":53.9083,"lon":27.5558,"dist":350.5}]}
    })";
    geoint::ParseWikipediaGeoSearchJson(wk_json, 53.905, 27.555, true, wk_pois);
    assert(wk_pois.size() == 1);
    assert(wk_pois[0].name == "Троицкое предместье");

    auto cities = geoint::MatchCitiesOnSolarArc(eph, el, SearchCountry::Belarus, 3.0, true);
    assert(!cities.empty());
    assert(cities[0].label.find("Минск") != std::string::npos);

    geoint::GeoIntRequest mreq;
    mreq.year = 2026; mreq.month = 6; mreq.day = 21;
    mreq.utc_hour = 10; mreq.utc_minute = 12;
    mreq.has_manual_ratio = true;
    mreq.manual_height_val = 1.0;
    mreq.manual_shadow_val = 1.0;
    GeoIntIntel mgi;
    geoint::ComputeSolarModelOnly(mreq, SearchCountry::Auto, 3.0, true, mgi);
    assert(mgi.shadow_measured);
    assert(std::abs(mgi.solar_elevation_deg - 45.0) < 0.1);
    assert(!mgi.matched_cities.empty());

    std::cout << "[PASS] TestGeoIntOsint\n";
}

void RunLiveSmokeTest() {
    AppSettings settings;
    settings.threads = 8;
    settings.timeout_ms = 10000;

    std::cout << "[LIVE] Testing GitHub, Telegram, Lichess, Modrinth, StackOverflow...\n";
    auto all_platforms = username::LoadPlatforms();
    std::vector<PlatformSpec> subset;
    for (const auto& p : all_platforms) {
        if (p.name == "GitHub" || p.name == "Telegram" || p.name == "Lichess" ||
            p.name == "Modrinth" || p.name == "Crates.io") {
            subset.push_back(p);
        }
    }
    auto hits = username::HuntUsername("torvalds", subset, settings, nullptr);
    int confirmed = 0;
    for (const auto& h : hits) {
        std::cout << "  - " << h.platform << ": " << utils::MatchStatusLabel(h.status)
                  << " (HTTP " << h.http_code << ", " << h.latency_ms << "ms) "
                  << (h.error_detail.empty() ? h.display_name : ("ERR=" + h.error_detail)) << "\n";
        if (h.status == MatchStatus::Confirmed) ++confirmed;
    }
    assert(confirmed >= 1);

    std::cout << "[LIVE] Testing Email OSINT (DNS, Breaches, Stealers, PGP, Gravatar)...\n";
    auto em = email::AnalyzeEmail("octocat@github.com", settings, nullptr);
    assert(em.syntax_valid);
    assert(!em.mx_records.empty());
    assert(!em.candidate_usernames.empty());
    assert(!em.osint_links.empty());
    std::cout << "  - octocat@github.com provider=" << em.provider_hint
              << " breachChecked=" << em.breach_checked
              << " stealerChecked=" << em.stealer_intel_checked
              << " breaches=" << em.breaches.size()
              << " risk=" << (em.risk_label.empty() ? "N/A" : em.risk_label)
              << " pgp=" << em.pgp_keys.size()
              << " Cavalier=" << em.stealer_intel_summary << "\n";

    std::cout << "[LIVE] Testing Domain/IP OSINT (8.8.8.8)...\n";
    auto net_ip = network::AnalyzeDomainOrIp("8.8.8.8", settings, nullptr);
    assert(net_ip.is_ip);
    std::cout << "  - 8.8.8.8 GeoOK=" << net_ip.geo_ok << " Country=" << net_ip.country
              << " WHOIS=" << net_ip.whois_server << " RDAP=" << net_ip.rdap_handle << "\n";

    std::cout << "[LIVE] Testing Telegram Deep Recon (durov)...\n";
    auto tg = telegram::AnalyzeTelegramProfile("https://t.me/durov", settings, nullptr);
    assert(tg.exists);
    std::cout << "  - Telegram @" << tg.username << " (" << tg.entity_type << ") posts=" << tg.recent_posts.size() << "\n";

    std::cout << "[LIVE] Testing GEOINT (Landmark + Solar Curve & Cities)...\n";
    settings.country = SearchCountry::Belarus;
    geoint::GeoIntRequest greq;
    greq.year = 2026; greq.month = 6; greq.day = 21;
    greq.utc_hour = 10; greq.utc_minute = 12;
    greq.has_shadow_points = true;
    greq.object_height_px = 100.0;
    greq.shadow_length_px = 58.8;
    greq.run_ocr = false;
    greq.upload_crop_reverse = false;
    greq.text_clues = "Площадь Независимости Минск";
    image::LoadedImage empty_img;
    auto gi = geoint::AnalyzeGeoLocation(empty_img, {0.0f, 0.0f, 1.0f, 1.0f}, greq, settings, nullptr);
    assert(gi.has_solved_coord);
    assert(!gi.matched_cities.empty());
    assert(!gi.matched_places.empty());
    std::cout << "  - GEOINT places=" << gi.matched_places.size()
              << " cities=" << gi.matched_cities.size()
              << " first=" << gi.matched_places[0].name
              << " (" << gi.matched_places[0].lat << ", " << gi.matched_places[0].lon << ")\n";
}

}

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    TestCryptoAndUtils();
    TestPhoneOsint();
    TestUsernameEvaluation();
    TestImageAndCropMatcher();
    TestTelegramOsint();
    TestEmailOsint();
    TestGeoIntOsint();
    TestReportExporter();

    if (argc > 1 && std::string(argv[1]) == "--live") {
        TestConcurrentTasks();
        RunLiveSmokeTest();
    }

    std::cout << "ALL TESTS PASSED.\n";
    return 0;
}
