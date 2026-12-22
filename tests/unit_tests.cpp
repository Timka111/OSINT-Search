#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/report_exporter.hpp"
#include "modules/ctf_crypto.hpp"
#include "modules/ctf_forensics.hpp"
#include "modules/ctf_misc.hpp"
#include "modules/ctf_web.hpp"
#include "modules/dataset_intel.hpp"
#include "modules/domain_ip_osint.hpp"
#include "modules/email_osint.hpp"
#include "modules/entity_resolution.hpp"
#include "modules/geoint_osint.hpp"
#include "modules/geointel_engine.hpp"
#include "modules/graph_analytics.hpp"
#include "modules/image_osint.hpp"
#include "modules/name_osint.hpp"
#include "modules/phone_osint.hpp"
#include "modules/telegram_osint.hpp"
#include "modules/username_osint.hpp"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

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
    assert(utils::DetectTargetKind("Иванов Иван") == TargetKind::FullName);
    assert(utils::DetectTargetKind("Pavel Durov") == TargetKind::FullName);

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
    assert(by_80.operator_name == "A1 Беларусь");

    auto by_mts = phone::AnalyzePhoneNumber("+375 29 723-45-67", SearchCountry::Belarus);
    assert(by_mts.valid_format);
    assert(by_mts.operator_name == "МТС Беларусь");

    auto by_minsk = phone::AnalyzePhoneNumber("17 200-00-00", SearchCountry::Belarus);
    assert(by_minsk.valid_format);
    assert(by_minsk.normalized_e164 == "+375172000000");
    assert(by_minsk.country_iso == "BY");
    assert(by_minsk.line_type == "Fixed-Line");
    assert(by_minsk.region == "Минск и Минская обл.");

    auto by_bar = phone::AnalyzePhoneNumber("163 41-00-00", SearchCountry::Belarus);
    assert(by_bar.valid_format);
    assert(by_bar.region.find("Барановичи") != std::string::npos);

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

    auto ua_lviv = phone::AnalyzePhoneNumber("0322 22-33-44", SearchCountry::Ukraine);
    assert(ua_lviv.valid_format);
    assert(ua_lviv.line_type == "Fixed-Line");
    assert(ua_lviv.region.find("Львов") != std::string::npos);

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

    auto kz_kar = phone::AnalyzePhoneNumber("+7 721 241 00 00");
    assert(kz_kar.valid_format);
    assert(kz_kar.country_iso == "KZ");
    assert(kz_kar.region == "Караганда");

    auto ru_nvr = phone::AnalyzePhoneNumber("+7 861 760 11 22");
    assert(ru_nvr.valid_format);
    assert(ru_nvr.region == "Новороссийск");

    auto sm = phone::AnalyzePhoneNumber("+378 0549 881234");
    assert(sm.country_iso == "SM");

    bool has_social_dork = false;
    for (const auto& l : ru.osint_links) {
        if (l.second.find("vk.com") != std::string::npos) has_social_dork = true;
    }
    assert(has_social_dork);

    auto by_flex = phone::AnalyzePhoneNumber("+375333630802", SearchCountry::Belarus);
    bool has_kufar_direct = false;
    bool has_yandex_pipe = false;
    bool has_tail = false;
    for (const auto& l : by_flex.osint_links) {
        if (l.second == "https://www.kufar.by/l?query=375333630802") has_kufar_direct = true;
        if (l.second.find("yandex.by") != std::string::npos) {
            assert(l.second.find("+OR+") == std::string::npos);
            if (l.second.find("%7C") != std::string::npos) has_yandex_pipe = true;
        }
        if (l.second.find("363-08-02") != std::string::npos) has_tail = true;
    }
    assert(has_kufar_direct);
    assert(has_yandex_pipe);
    assert(has_tail);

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
    assert(all.size() >= 85);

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

    PlatformSpec cw{"Codewars", "Dev", "https://www.codewars.com/users/{u}", "", "codewars", {}, {}, true};
    auto cw_hit = username::EvaluatePlatformResponse(
        cw, "g964", 200, 20, "", R"({"username":"g964","name":"g964","honor":1500,"clan":"C++","ranks":{"overall":{"name":"1 dan"}}})", "");
    assert(cw_hit.status == MatchStatus::Confirmed);
    assert(cw_hit.extra_info.find("1500") != std::string::npos);

    PlatformSpec tw{"Twitch", "Media", "https://www.twitch.tv/{u}", "", "twitch_ivr", {}, {}, true};
    auto tw_hit = username::EvaluatePlatformResponse(
        tw, "shroud", 200, 20, "", R"([{"id":"1","login":"shroud","displayName":"shroud","description":"fps","followers":100}])", "");
    assert(tw_hit.status == MatchStatus::Confirmed);
    auto tw_miss = username::EvaluatePlatformResponse(tw, "nobody_xyz", 200, 20, "", "[]", "");
    assert(tw_miss.status == MatchStatus::NotFound);

    PlatformSpec lm{"Lemmy.world", "Social", "https://lemmy.world/u/{u}", "", "lemmy", {}, {}, true};
    auto lm_hit = username::EvaluatePlatformResponse(
        lm, "nutomic", 200, 20, "", R"({"person_view":{"person":{"name":"nutomic","display_name":"Nutomic","bio":"dev"},"counts":{"post_count":10,"comment_count":20}}})", "");
    assert(lm_hit.status == MatchStatus::Confirmed);
    assert(lm_hit.display_name == "Nutomic");

    PlatformSpec tr{"Trello", "Dev", "https://trello.com/u/{u}", "", "trello", {}, {}, true};
    auto tr_hit = username::EvaluatePlatformResponse(
        tr, "jdoe", 200, 20, "", R"({"id":"1","username":"jdoe","fullName":"John Doe","avatarUrl":"https://trello-members.s3.amazonaws.com/abc"})", "");
    assert(tr_hit.status == MatchStatus::Confirmed);
    assert(tr_hit.avatar_url == "https://trello-members.s3.amazonaws.com/abc/170.png");

    PlatformSpec cv{"Civitai", "Media", "https://civitai.com/user/{u}", "", "civitai", {}, {}, true};
    auto cv_hit = username::EvaluatePlatformResponse(
        cv, "artuser", 200, 20, "", R"({"items":[{"username":"other"},{"username":"ArtUser","modelCount":12}]})", "");
    assert(cv_hit.status == MatchStatus::Confirmed);
    auto cv_miss = username::EvaluatePlatformResponse(
        cv, "nobody", 200, 20, "", R"({"items":[{"username":"ArtUser","modelCount":12}]})", "");
    assert(cv_miss.status == MatchStatus::NotFound);

    PlatformSpec kk{"Kick", "Media", "https://kick.com/{u}", "", "kick", {}, {}, true};
    auto kk_hit = username::EvaluatePlatformResponse(
        kk, "xqc", 200, 20, "", R"({"id":123,"slug":"xqc","followers_count":500,"user":{"username":"xQc","bio":"live","profile_pic":"https://a/b.jpg"}})", "");
    assert(kk_hit.status == MatchStatus::Confirmed);

    PlatformSpec mt{"Monkeytype", "Gaming", "https://monkeytype.com/profile/{u}", "", "monkeytype", {}, {}, true};
    auto mt_hit = username::EvaluatePlatformResponse(
        mt, "miodec", 200, 20, "", R"({"data":{"name":"miodec","xp":9000,"typingStats":{"completedTests":50},"details":{"bio":"dev"}}})", "");
    assert(mt_hit.status == MatchStatus::Confirmed);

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
    bool has_s4f = false;
    for (const auto& rl : intel.reverse_links) {
        if (rl.second.find("search4faces.com") != std::string::npos) has_s4f = true;
    }
    assert(has_s4f);

    image::LoadedImage large_img;
    large_img.width = 1400;
    large_img.height = 700;
    large_img.rgba.assign(static_cast<size_t>(1400) * 700 * 4, 128);
    auto jpg = image::EncodeRgbaRegionForUploadJpeg(large_img, {0.0f, 0.0f, 1.0f, 1.0f}, 640);
    assert(jpg.size() > 100);
    assert(jpg[0] == 0xFF && jpg[1] == 0xD8);

    image::LoadedImage face_scene;
    face_scene.width = 160;
    face_scene.height = 160;
    face_scene.rgba.resize(160 * 160 * 4);
    for (int y = 0; y < 160; ++y) {
        for (int x = 0; x < 160; ++x) {
            size_t idx = static_cast<size_t>((y * 160 + x) * 4);
            double dx = (x - 80.0) / 28.0;
            double dy = (y - 76.0) / 36.0;
            bool in_face = (dx * dx + dy * dy) <= 1.0;
            bool eye_l = ((x - 69) * (x - 69) + (y - 66) * (y - 66)) <= 20;
            bool eye_r = ((x - 91) * (x - 91) + (y - 66) * (y - 66)) <= 20;
            bool mouth = (std::abs(x - 80) <= 10 && std::abs(y - 94) <= 2);
            if (in_face && !eye_l && !eye_r && !mouth) {
                face_scene.rgba[idx + 0] = 218;
                face_scene.rgba[idx + 1] = 165;
                face_scene.rgba[idx + 2] = 130;
            } else {
                face_scene.rgba[idx + 0] = 28;
                face_scene.rgba[idx + 1] = 32;
                face_scene.rgba[idx + 2] = 44;
            }
            face_scene.rgba[idx + 3] = 255;
        }
    }
    auto faces = image::DetectFaceCandidates(face_scene);
    assert(!faces.empty());
    float cx = 0.5f * (faces[0].x0 + faces[0].x1);
    float cy = 0.5f * (faces[0].y0 + faces[0].y1);
    assert(cx > 0.35f && cx < 0.65f);
    assert(cy > 0.30f && cy < 0.70f);

    const std::string face_file = utils::WideToUtf8((tmp_dir / L"portrait_target.png").wstring());
    assert(image::SaveCroppedPngToFile(face_scene, {0.0f, 0.0f, 1.0f, 1.0f}, face_file));
    auto face_hits = image::SearchFaceInFolder(face_scene, {faces[0].x0, faces[0].y0, faces[0].x1, faces[0].y1},
                                               utils::WideToUtf8(tmp_dir.wstring()));
    assert(!face_hits.empty());
    assert(face_hits[0].file_name == "portrait_target.png");
    assert(face_hits[0].similarity_pct > 85.0);

    std::filesystem::remove_all(tmp_dir);
    std::cout << "[PASS] TestImageAndCropMatcher\n";
}

void TestNameOsint() {
    assert(names::TransliterateCyrillicToLatin("Иван Петров") == "Ivan Petrov");

    NameCandidate ok_ru;
    assert(names::ValidateHumanName("Павел Дуров", ok_ru));
    assert(ok_ru.validated);

    NameCandidate ok_en;
    assert(names::ValidateHumanName("Pavel Durov", ok_en));
    assert(ok_en.first_name == "Pavel");

    NameCandidate bad_noise;
    assert(!names::ValidateHumanName("Telegram Channel", bad_noise));
    assert(!names::ValidateHumanName("ООО Ромашка", bad_noise));
    assert(!names::ValidateHumanName("Support Bot", bad_noise));

    auto ext = names::ExtractValidNamesFromText("Связь: Алексей Смирнов (Минск) или info@example.com", "TG", "tg:demo");
    assert(!ext.empty());
    assert(ext[0].full_name.find("Алексей") != std::string::npos);

    NameCandidate inf_ok;
    assert(names::InferValidNameFromEmailLocalPart("ivan.petrov", inf_ok));
    assert(inf_ok.first_name == "ivan" || inf_ok.first_name == "Ivan");

    NameCandidate inf_bad;
    assert(!names::InferValidNameFromEmailLocalPart("admin_support", inf_bad));
    assert(!names::InferValidNameFromEmailLocalPart("x99zz", inf_bad));

    std::cout << "[PASS] TestNameOsint\n";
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
    s.has_fullname = true;
    s.fullname.query = "Pavel Durov";
    s.fullname.normalized_en = "Pavel Durov";
    NameCandidate nc;
    nc.full_name = "Pavel Durov";
    nc.first_name = "Pavel";
    nc.last_name = "Durov";
    nc.source_label = "Telegram Profile";
    nc.parent_key = "tg:durov";
    nc.confidence_pct = 90;
    nc.validated = true;
    nc.obtained_at = "2026-11-30";
    nc.match_basis = "Profile display name";
    nc.entity_card_key = "name:pavel durov";
    s.candidate_names.push_back(std::move(nc));

    const std::string json_str = report::RenderJson(s);
    const std::string md_str = report::RenderMarkdown(s);
    const std::string html_str = report::RenderHtml(s);
    assert(json_str.find("+79165550199") != std::string::npos);
    assert(json_str.find("fullname_intel") != std::string::npos);
    assert(json_str.find("candidate_names") != std::string::npos);
    assert(md_str.find("Phone Intelligence") != std::string::npos);
    assert(md_str.find("Validated Candidate Names") != std::string::npos);
    assert(html_str.find("<!DOCTYPE html>") != std::string::npos);
    assert(html_str.find("VALIDATED CANDIDATE NAMES") != std::string::npos);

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
        "<div class=\"tgme_page_title\">Test Channel <i class=\"verified-icon\"></i></div>"
        "<div class=\"tgme_page_extra\">1 200 subscribers</div>"
        "<div class=\"tgme_page_description\">Контакт: +7 (916) 555-01-99 или @backup_mgr, почта info@example.org, чат https://t.me/+AbCdEf12345</div>"
        "<a class=\"tgme_action_button_new\">Preview channel</a>"
        "</body></html>";
    const std::string chan_html =
        "<div class=\"tgme_channel_info_counter\"><span class=\"counter_value\">42</span><span class=\"counter_type\">photos</span></div>"
        "<div class=\"tgme_channel_info_counter\"><span class=\"counter_value\">5</span><span class=\"counter_type\">links</span></div>"
        "<div class=\"tgme_widget_message_forwarded_from\"><a href=\"https://t.me/partner_news\">Partner</a></div>"
        "<div class=\"tgme_widget_message_text\">Заказы по номеру 8 (926) 555-01-44, бот @order_helper_bot, г. Минск #osint ETH 0x111122223333444455556666777788889999aaaa</div>";

    auto tg = telegram::ParseTelegramHtml("test_chan", prof_html, chan_html);
    assert(tg.exists);
    assert(tg.is_verified);
    assert(tg.photos_counter == "42");
    assert(tg.links_counter == "5");
    assert(tg.entity_type == "Публичный канал");
    assert(tg.extracted_phones.size() == 2);
    assert(tg.extracted_emails.size() == 1 && tg.extracted_emails[0] == "info@example.org");
    assert(tg.forwarded_from.size() == 1 && tg.forwarded_from[0] == "@partner_news");
    assert(!tg.invite_links.empty());
    assert(!tg.mentioned_bots.empty());
    assert(!tg.hashtags.empty() && tg.hashtags[0] == "#osint");
    assert(!tg.crypto_addresses.empty());
    assert(!tg.extracted_locations.empty() && tg.extracted_locations[0] == "Минск");
    assert(tg.recent_posts.size() == 1);
    assert(!tg.osint_links.empty());

    auto tg_by = telegram::ParseTelegramHtml("test_chan", prof_html, chan_html, SearchCountry::Belarus);
    bool tg_has_by_site = false;
    bool tg_has_yandex_by = false;
    bool tg_has_375_dork = false;
    bool tg_has_broad = false;
    for (const auto& l : tg_by.osint_links) {
        if (l.second.find("kufar.by") != std::string::npos) tg_has_by_site = true;
        if (l.second.find("yandex.by") != std::string::npos) {
            assert(l.second.find("+OR+") == std::string::npos);
            tg_has_yandex_by = true;
        }
        if (l.second.find("8029") != std::string::npos) tg_has_375_dork = true;
        if (l.second.find("test_chan+telegram") != std::string::npos) tg_has_broad = true;
    }
    assert(tg_has_by_site);
    assert(tg_has_yandex_by);
    assert(tg_has_375_dork);
    assert(tg_has_broad);

    const std::string pers_html =
        "<html><body><div class=\"tgme_page_title\">Александр Волков</div>"
        "<div class=\"tgme_page_description\">Разработчик</div>"
        "<a class=\"tgme_action_button_new\">Send Message</a></body></html>";
    auto tg_p = telegram::ParseTelegramHtml("alex_v", pers_html, "");
    assert(tg_p.exists);
    assert(!tg_p.extracted_names.empty());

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

    assert(email::NormalizeBreachKey("Crunchbase (crunchbase.com)") == "crunchbase");
    assert(email::NormalizeBreachKey("Crunchbase.com") == "crunchbase");
    assert(email::StripHtmlTags("<a href=\"https://x\">Yahoo</a> &amp; Co") == "Yahoo & Co");

    const std::string xon_json = R"({
        "BreachMetrics": {"risk": [{"risk_label": "High", "risk_score": 82}]},
        "ExposedBreaches": {"breaches_details": [
            {"breach": "Adobe", "domain": "adobe.com", "xposed_date": "2013", "xposed_records": 152445165, "industry": "Software", "password_risk": "easytocrack", "xposed_data": "Emails;Passwords", "details": "Leak dump"}
        ]}
    })";
    email::ParseXposedOrNotAnalyticsJson(xon_json, em);
    assert(em.breach_checked);
    assert(em.risk_label == "High");
    assert(em.risk_score == 82);
    assert(em.breaches.size() == 1);
    assert(em.breaches[0].record_count == 152445165);
    assert(em.breaches[0].industry == "Software");

    const std::string lc_json = R"({
        "success": true,
        "found": 2,
        "fields": ["password", "phone", "username"],
        "sources": [
            {"name": "Adobe.com", "date": "2013-10"},
            {"name": "Canva", "date": "2019-05"}
        ]
    })";
    email::ParseLeakCheckJson(lc_json, em);
    assert(em.leakcheck_count == 2);
    assert(em.exposed_fields.size() == 3);
    assert(em.breaches.size() == 2);
    assert(em.breaches[0].exposed_data == "Emails;Passwords");
    assert(em.breaches[0].details == "Leak dump");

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
    std::vector<PlatformSpec> sub(all.begin(), all.begin() + (std::min<size_t>)(6, all.size()));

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

    auto extracted = geoint::ExtractCityMentionsFromText("Переехал из Минска в Warsaw, раньше жил в St. Petersburg");
    assert(extracted.size() >= 3);
    double clat = 0.0, clon = 0.0;
    std::string ccanon;
    assert(geoint::FindOfflineCityCoordinates("Minsk", clat, clon, ccanon));
    assert(ccanon == "Минск" && std::abs(clat - 53.9) < 0.2);

    NetworkIntel net_t;
    network::ParseShodanInternetDbJson(R"({"ports":[53,443],"hostnames":["dns.google"],"vulns":["CVE-2024-0001"],"tags":["cloud"]})", net_t);
    assert(net_t.shodan_open_ports.size() == 2);
    assert(net_t.shodan_vulns.size() == 1);
    network::ParseHudsonRockDomainJson(R"({"total":42,"employees":3,"users":35,"third_parties":4,"last_employee_compromised":"2026-01-15T10:00:00Z"})", net_t);
    assert(net_t.domain_stealer_checked && net_t.domain_stealer_total == 42 && net_t.domain_stealer_employees == 3);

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

    std::cout << "[LIVE] Testing new verified APIs (Codewars, Twitch IVR, Monkeytype, Launchpad, Lemmy.world)...\n";
    std::vector<PlatformSpec> new_apis;
    for (const auto& p : all_platforms) {
        if (p.name == "Twitch" || p.name == "Codewars" || p.name == "Monkeytype" ||
            p.name == "Launchpad" || p.name == "Lemmy.world") {
            new_apis.push_back(p);
        }
    }
    assert(new_apis.size() == 5);
    auto new_hits = username::HuntUsername("shroud", new_apis, settings, nullptr);
    int new_ok = 0;
    for (const auto& h : new_hits) {
        std::cout << "  - " << h.platform << ": " << utils::MatchStatusLabel(h.status)
                  << " (HTTP " << h.http_code << ", " << h.latency_ms << "ms) "
                  << (h.error_detail.empty() ? h.display_name : ("ERR=" + h.error_detail)) << "\n";
        if (h.status == MatchStatus::Confirmed || h.status == MatchStatus::NotFound) ++new_ok;
    }
    assert(new_ok >= 3);

    std::cout << "[LIVE] Testing compact JPEG reverse upload...\n";
    image::LoadedImage live_img;
    live_img.width = 96;
    live_img.height = 96;
    live_img.rgba.assign(96 * 96 * 4, 200);
    std::string up_err;
    std::string up_url = image::UploadCropForSearch(live_img, {0.0f, 0.0f, 1.0f, 1.0f}, settings, nullptr, &up_err);
    std::cout << "  - Upload URL=" << (up_url.empty() ? ("FAILED: " + up_err) : up_url) << "\n";
    assert(up_url.rfind("http", 0) == 0);

    std::cout << "[LIVE] Testing Email OSINT (DNS, Breaches + 1800+ Catalog, Stealers, PGP, Gravatar)...\n";
    auto em = email::AnalyzeEmail("octocat@github.com", settings, nullptr);
    assert(em.syntax_valid);
    assert(!em.mx_records.empty());
    assert(!em.candidate_usernames.empty());
    assert(!em.osint_links.empty());
    std::cout << "  - octocat@github.com provider=" << em.provider_hint
              << " catalog=" << email::GetCachedBreachCatalogSize()
              << " breachChecked=" << em.breach_checked
              << " stealerChecked=" << em.stealer_intel_checked
              << " breaches=" << em.breaches.size()
              << " risk=" << (em.risk_label.empty() ? "N/A" : em.risk_label)
              << " pgp=" << em.pgp_keys.size() << "\n";
    if (!em.breaches.empty()) {
        std::cout << "  - Sample breach: " << em.breaches[0].source
                  << " [" << em.breaches[0].date << "] -> " << em.breaches[0].details.substr(0, 80) << "\n";
    }

    std::cout << "[LIVE] Testing Phone Breach Enrichment & htmlweb (+79165550199)...\n";
    auto ph_live = phone::AnalyzePhoneNumber("+79165550199", SearchCountry::Russia);
    phone::EnrichPhoneBreachesOnline(ph_live, settings, nullptr);
    std::cout << "  - Phone onlineGeo=" << ph_live.online_geo_checked
              << " op=" << ph_live.online_operator
              << " reg=" << ph_live.online_region
              << " breachChecked=" << ph_live.breach_checked
              << " leakcheckCount=" << ph_live.leakcheck_count
              << " breaches=" << ph_live.breaches.size() << "\n";

    std::cout << "[LIVE] Testing Full Name / FIO OSINT (Pavel Durov + Иван Петров)...\n";
    auto fn_live = names::AnalyzeFullName("Pavel Durov", settings, nullptr);
    std::cout << "  - FIO EN (Pavel Durov): ranked=" << fn_live.ranked_matches.size()
              << " gh=" << fn_live.github_matches.size()
              << " soc=" << fn_live.social_matches.size()
              << " reg=" << fn_live.registry_public_hits.size()
              << " emails=" << fn_live.extracted_emails.size() << "\n";
    assert(!fn_live.ranked_matches.empty());

    auto fn_ru = names::AnalyzeFullName("Иван Петров", settings, nullptr);
    std::cout << "  - FIO RU (Иван Петров): ranked=" << fn_ru.ranked_matches.size()
              << " gh=" << fn_ru.github_matches.size()
              << " soc=" << fn_ru.social_matches.size()
              << " reg=" << fn_ru.registry_public_hits.size()
              << " emails=" << fn_ru.extracted_emails.size()
              << " orgs=" << fn_ru.extracted_orgs.size() << "\n";
    for (size_t k = 0; k < (std::min<size_t>)(fn_ru.ranked_matches.size(), 5); ++k) {
        const auto& m = fn_ru.ranked_matches[k];
        std::cout << "      #" << (k + 1) << " [" << m.similarity_pct << "%] " << m.full_name
                  << " | " << m.source_name << " | " << m.identifier << "\n";
    }
    assert(fn_ru.ranked_matches.size() >= 3);

    std::cout << "[LIVE] Testing Domain/IP OSINT (8.8.8.8)...\n";
    auto net_ip = network::AnalyzeDomainOrIp("8.8.8.8", settings, nullptr);
    assert(net_ip.is_ip);
    std::cout << "  - 8.8.8.8 GeoOK=" << net_ip.geo_ok << " Country=" << net_ip.country
              << " Ports=" << net_ip.shodan_open_ports.size()
              << " OTX=" << net_ip.otx_summary
              << " WHOIS=" << net_ip.whois_server << " RDAP=" << net_ip.rdap_handle << "\n";

    std::cout << "[LIVE] Testing Telegram Deep Recon (durov)...\n";
    auto tg = telegram::AnalyzeTelegramProfile("https://t.me/durov", settings, nullptr);
    assert(tg.exists);
    std::cout << "  - Telegram @" << tg.username << " verified=" << tg.is_verified
              << " (" << tg.entity_type << ") posts=" << tg.recent_posts.size()
              << " chats=" << tg.linked_chats.size() << "\n";

    std::cout << "[LIVE] Testing City -> Socials Reverse GEOINT (Minsk)...\n";
    auto city_res = geoint::SearchSocialsByCity("Minsk", "", settings, nullptr);
    assert(city_res.has_coord);
    std::cout << "  - City=" << city_res.resolved_name << " github=" << city_res.github_users.size()
              << " bluesky=" << city_res.bluesky_users.size() << " mastodon=" << city_res.mastodon_users.size() << "\n";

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

void TestFuzzyFioAndReverseIdentity() {
    assert(utils::DetectTargetKind("Иванов И.И.") == TargetKind::FullName);
    assert(utils::DetectTargetKind("Дуров") == TargetKind::FullName);

    assert(names::ComputeDamerauLevenshtein("durov", "duorv") == 1);
    assert(names::ComputeDamerauLevenshtein("pavel", "pavle") == 1);

    std::string basis;
    assert(names::ComputeFioMatchScore("Павел Дуров", "Pavel Durov", &basis) >= 85);
    assert(names::ComputeFioMatchScore("Павле Дуорв", "Павел Дуров", &basis) >= 70);
    assert(names::ComputeFioMatchScore("Иванов А.С.", "Иванов Алексей Сергеевич", &basis) >= 72);
    assert(names::ComputeFioMatchScore("Саша Петров", "Александр Петров", &basis) >= 75);
    assert(names::ComputeFioMatchScore("Дуров", "Павел Дуров", &basis) >= 60);

    auto tv = names::GenerateTransliterationVariants("Алексей Щербаков");
    assert(!tv.empty());
    auto alt = names::ExpandAlternateGivenNames("Саша");
    bool has_alex = false;
    for (const auto& a : alt) {
        if (utils::ContainsInsensitive(a, "александр") || utils::ContainsInsensitive(a, "alexander")) has_alex = true;
    }
    assert(has_alex);

    auto h1 = names::InferValidNamesFromHandle("ivan_petrov", "TG", "tg:ivan_petrov");
    assert(!h1.empty());
    auto h2 = names::InferValidNamesFromHandle("AlexeySmirnov", "GitHub", "user:alexeysmirnov");
    assert(!h2.empty());

    NameCandidate prof_en;
    assert(names::ValidateHumanName("Guido van Rossum", prof_en, false, true));
    NameCandidate prof_emoji;
    assert(names::ValidateHumanName("Павел Дуров 🚀 | Telegram", prof_emoji, false, true));
    assert(prof_emoji.full_name == "Павел Дуров");

    auto h3 = names::InferValidNamesFromHandle("a_ivanov", "TG", "tg:a_ivanov");
    assert(!h3.empty());
    auto h4 = names::InferValidNamesFromHandle("smirnov88", "GitHub", "user:smirnov88");
    assert(!h4.empty());

    std::cout << "[PASS] TestFuzzyFioAndReverseIdentity\n";
}

void TestDatasetsBreachesAndPerformance() {
    datasets::ClearAllDatasets();
    assert(datasets::LoadSyntheticDemoDataset());
    auto list0 = datasets::ListImportedDatasets();
    assert(list0.size() >= 2);
    assert(!list0[0].sha256_hash.empty());

    std::string err;
    const std::string csv_data =
        "full_name,phone,email,username,organization,city,home_address,passport\n"
        "Алексей Иванов,+79165550111,a.ivanov@corp.example,aivanov,AlphaTech,Москва,ул. Пример 1,4500 111222\n"
        "Александр Иванов,+79165550111,sasha.ivanov@mail.example,sivanov,BetaLab,Москва,ул. Пример 2,4500 333444\n"
        "Алексей Иванов,+79165550111,a.ivanov@corp.example,aivanov,AlphaTech,Москва,ул. Пример 1,4500 111222\n";
    assert(datasets::ImportDatasetFromContent("test_csv", "csv", csv_data, "mem://csv", true, false, &err));

    const std::string json_data =
        "[{\"name\":\"Мария Соколова\",\"email\":\"m.sokolova@corp.example\",\"phone\":\"+79165550222\",\"company\":\"AlphaTech\",\"city\":\"Минск\"}]";
    assert(datasets::ImportDatasetFromContent("test_json", "json", json_data, "mem://json", true, true, &err));

    const std::string sql_data =
        "INSERT INTO users (full_name, phone, email, username, org, city) VALUES ('Дмитрий Орлов', '+79165550333', 'd.orlov@corp.example', 'dorlov', 'AlphaTech', 'Казань');\n";
    assert(datasets::ImportDatasetFromContent("test_sql", "sql", sql_data, "mem://sql", true, false, &err));

    const std::string txt_data =
        "Сергей Волков | +79165550444 | s.volkov@corp.example | svolkov | GammaSec | Санкт-Петербург\n";
    assert(datasets::ImportDatasetFromContent("test_txt", "txt", txt_data, "mem://txt", true, false, &err));

    auto ds_all = datasets::ListImportedDatasets();
    bool saw_redacted_and_dup = false;
    for (const auto& d : ds_all) {
        if (d.name == "test_csv") {
            assert(d.redacted_sensitive_cols >= 2);
            assert(d.duplicate_rows >= 1);
            saw_redacted_and_dup = true;
        }
    }
    assert(saw_redacted_and_dup);

    auto rev_cands = datasets::ExtractCandidateNamesForIdentifier("+79165550111", TargetKind::Phone, "phone:+79165550111");
    assert(rev_cands.size() >= 2);

    auto fio_hits = datasets::SearchDatasetsByFio("Иванов Алексей", 65);
    assert(!fio_hits.empty());

    auto isects = datasets::ComputeDatasetIntersections();
    assert(!isects.empty());
    auto reps = datasets::FindRepeatedIdentifiers(20);
    assert(!reps.empty());

    ScanSession cache_s;
    cache_s.target = "cache_probe";
    cache_s.kind = TargetKind::Username;
    datasets::ClearSessionCache();
    datasets::StoreCachedSession(cache_s);
    assert(datasets::GetCachedSessionCount() == 1);
    ScanSession cache_out;
    assert(datasets::TryGetCachedSession(TargetKind::Username, "cache_probe", cache_out));
    assert(cache_out.target == "cache_probe");
    datasets::ClearSessionCache();
    assert(datasets::GetCachedSessionCount() == 0);

    std::string big_csv = "full_name,phone,email,username,organization,city\n";
    big_csv.reserve(200000);
    for (int i = 0; i < 2500; ++i) {
        big_csv += "Иван Петров_" + std::to_string(i) + ",+7999" + std::to_string(1000000 + i) +
                   ",user" + std::to_string(i) + "@example.org,u" + std::to_string(i) + ",Org" + std::to_string(i % 20) + ",Москва\n";
    }
    const auto t0 = std::chrono::steady_clock::now();
    assert(datasets::ImportDatasetFromContent("perf_2500", "csv", big_csv, "mem://perf", true, false, &err));
    auto perf_hits = datasets::SearchDatasetsByIdentifier("+79991001234", TargetKind::Phone);
    auto perf_fio = datasets::SearchDatasetsByFio("Иван Петров", 60);
    const auto t1 = std::chrono::steady_clock::now();
    const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    assert(!perf_hits.empty());
    assert(!perf_fio.empty());
    assert(ms < 1500);
    datasets::ClearAllDatasets();
    std::cout << "[PASS] TestDatasetsBreachesAndPerformance (2500 rows in " << ms << " ms)\n";
}

void TestGraphAnalyticsTimelineContradictions() {
    std::vector<graph::AnalyticsNodeRef> nodes = {
        {"phone:+79165550111", "+79165550111", "Phone", "Input", 0},
        {"name:alexey", "Алексей Иванов", "Person", "Dataset", 1},
        {"org:alphatech", "AlphaTech", "Organization", "Dataset", 2},
        {"email:a@corp", "a@corp", "Email", "Dataset", 1},
        {"breach:testdb", "TestDB", "SecurityIncident", "Breach", 2},
        {"city:moscow", "Москва", "Location", "Geo", 1}
    };
    std::vector<graph::AnalyticsEdgeRef> edges = {
        {0, 1, "Возможное имя", "possible_identity", "Dataset", 84},
        {1, 2, "Организация", "org_affiliation", "Dataset", 85},
        {0, 3, "Email", "direct_attribute", "Dataset", 90},
        {3, 4, "Утечка", "incident_mention", "Breach", 82},
        {1, 4, "Утечка", "incident_mention", "Breach", 80},
        {0, 5, "Регион", "location_ref", "Phone", 75}
    };

    auto rep = graph::AnalyzeGraphStructure(nodes, edges);
    assert(rep.total_nodes == 6);
    assert(rep.total_edges == 6);
    assert(rep.cluster_count == 1);
    assert(!rep.top_nodes.empty());

    auto path = graph::FindShortestPath(nodes.size(), edges, 5, 2);
    assert(path.found);
    assert(path.node_indices.front() == 5 && path.node_indices.back() == 2);
    assert(path.edge_indices.size() == 3);

    auto cmp = graph::CompareGraphEntities(nodes, edges, 0, 4);
    assert(!cmp.common_neighbors.empty());
    assert(cmp.shared_cluster >= 0);

    ScanSession s;
    s.timestamp = "2026-12-07 12:00:00";
    s.has_phone = true;
    s.phone.region = "Москва";
    s.has_email = true;
    s.email.gravatar_location = "Санкт-Петербург";
    GeoLocationClue g1;
    g1.place_name = "Москва";
    g1.source_label = "Phone (RU)";
    GeoLocationClue g2;
    g2.place_name = "Санкт-Петербург";
    g2.source_label = "Gravatar";
    s.geo_clues.push_back(g1);
    s.geo_clues.push_back(g2);
    EmailBreachRecord br;
    br.source = "ExampleBreach";
    br.date = "2024-05-10";
    s.email.breaches.push_back(br);

    auto tl = graph::BuildSessionTimeline(s);
    assert(!tl.empty());
    auto ctr = graph::DetectSessionContradictions(s);
    assert(!ctr.empty());

    std::cout << "[PASS] TestGraphAnalyticsTimelineContradictions\n";
}

void TestEntityResolutionAndCrossCorrelation() {
    ScanSession s;
    s.id = 42;
    s.timestamp = "2026-12-07 23:00:00";
    s.target = "+79165550111";
    s.kind = TargetKind::Phone;
    s.has_phone = true;
    s.phone = phone::AnalyzePhoneNumber("+79165550111", SearchCountry::Russia);
    s.has_telegram = true;
    s.telegram.exists = true;
    s.telegram.username = "alex_demo";
    s.telegram.profile_url = "https://t.me/alex_demo";
    s.telegram.extracted_phones.push_back("+79165550111");
    s.telegram.extracted_emails.push_back("alex@demo.org");

    UsernameHit gh;
    gh.platform = "GitHub";
    gh.status = MatchStatus::Confirmed;
    gh.display_name = "Alex Demo";
    gh.profile_url = "https://github.com/alex_demo";
    gh.extracted_links.push_back("https://keybase.io/alex_demo");
    gh.extracted_emails.push_back("alex@demo.org");
    gh.organization = "DemoLabs";
    s.username_hits.push_back(gh);

    UsernameHit kb;
    kb.platform = "Keybase";
    kb.status = MatchStatus::Confirmed;
    kb.display_name = "Alex Demo";
    kb.profile_url = "https://keybase.io/alex_demo";
    kb.extracted_links.push_back("https://github.com/alex_demo");
    s.username_hits.push_back(kb);

    UsernameHit weak_hit;
    weak_hit.platform = "SomeForum";
    weak_hit.status = MatchStatus::Probable;
    weak_hit.profile_url = "https://forum.example/alex_demo";
    s.username_hits.push_back(weak_hit);

    NameCandidate c1;
    c1.full_name = "Алексей Иванов";
    c1.first_name = "Алексей";
    c1.last_name = "Иванов";
    c1.source_label = "Dataset A";
    c1.confidence_pct = 88;
    c1.validated = true;
    NameCandidate c2;
    c2.full_name = "Алексей Петров";
    c2.first_name = "Алексей";
    c2.last_name = "Петров";
    c2.source_label = "Dataset B";
    c2.confidence_pct = 86;
    c2.validated = true;
    s.candidate_names.push_back(c1);
    s.candidate_names.push_back(c2);

    AppSettings cfg;
    entity::ResolveSessionEntity(s, cfg, false, nullptr);

    assert(s.resolved_entity.confirmed_ids.size() >= 4);
    assert(!s.resolved_entity.cross_proofs.empty());
    bool has_bidir = false;
    for (const auto& pr : s.resolved_entity.cross_proofs) {
        if (pr.proof_type.find("Взаимная") != std::string::npos || pr.proof_type.find("Keybase") != std::string::npos) {
            has_bidir = true;
        }
    }
    assert(has_bidir);

    bool weak_in_hypo = false;
    bool conflicting_name_in_hypo = false;
    for (const auto& hp : s.resolved_entity.hypotheses) {
        if (hp.key == "soc:someforum") weak_in_hypo = true;
        if (hp.kind == "Person") conflicting_name_in_hypo = true;
    }
    assert(weak_in_hypo);
    assert(conflicting_name_in_hypo);

    assert(entity::UndoEntityMerge(s, "soc:github"));
    bool gh_now_hypo = false;
    for (const auto& hp : s.resolved_entity.hypotheses) {
        if (hp.key == "soc:github") gh_now_hypo = true;
    }
    assert(gh_now_hypo);
    assert(entity::RestoreEntityMerge(s, "soc:github"));

    std::string rep_json = report::RenderJson(s);
    assert(rep_json.find("resolved_entity") != std::string::npos);
    assert(rep_json.find("cross_proofs") != std::string::npos);

    std::cout << "[PASS] TestEntityResolutionAndCrossCorrelation\n";
}

void TestGeoIntelEngine() {
    const std::string prompt = geointel::BuildGeoIntelPrompt("Summer 2025", "Minsk", "OCR: Кафе Беларусбанк");
    assert(prompt.find("TEXT & SIGNAGE") != std::string::npos);
    assert(prompt.find("ROAD INFRASTRUCTURE") != std::string::npos);
    assert(prompt.find("PHASE 3: CROSS-VALIDATION") != std::string::npos);
    assert(prompt.find("Summer 2025") != std::string::npos);
    assert(prompt.find("Minsk") != std::string::npos);
    assert(prompt.find("Беларусбанк") != std::string::npos);

    assert(geointel::DetectImageMimeType({0xFF, 0xD8, 0xFF, 0xE0}, "") == "image/jpeg");
    assert(geointel::DetectImageMimeType({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, "") == "image/png");
    assert(geointel::DetectImageMimeType({'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'E', 'B', 'P'}, "") == "image/webp");
    assert(geointel::DetectImageMimeType({'G', 'I', 'F', '8', '9', 'a'}, "") == "image/gif");
    assert(geointel::DetectImageMimeType({1, 2, 3}, "photo.webp?x=1") == "image/webp");
    assert(geointel::EncodeBase64(reinterpret_cast<const uint8_t*>("abc"), 3) == "YWJj");

    const std::string gemini_thinking_resp =
        R"({"candidates":[{"content":{"parts":[{"text":"Step 1 analyzing road signs...","thought":true},{"text":"```json\n{\"interpretation\":\"Cyrillic signage and trolleybus overhead wires match Minsk center.\",\"locations\":[{\"country\":\"Belarus\",\"state\":\"Minsk\",\"city\":\"Minsk\",\"confidence\":\"Low\",\"coordinates\":{\"latitude\":53.89,\"longitude\":27.55},\"explanation\":\"Secondary area.\"},{\"country\":\"Belarus\",\"state\":\"Minsk\",\"city\":\"Minsk\",\"confidence\":\"High\",\"coordinates\":{\"latitude\":53.9022,\"longitude\":27.5618},\"explanation\":\"Exact facade match on Nezalezhnastsi Ave.\"}]}\n```"}]}}]})";
    std::string extracted;
    std::string err;
    assert(geointel::ExtractGeminiResponseText(gemini_thinking_resp, extracted, &err));
    assert(extracted.find("Cyrillic signage") != std::string::npos);
    assert(extracted.find("Step 1 analyzing") == std::string::npos);

    GeoIntelAnalysis parsed;
    assert(geointel::ParseGeoIntelResponse(extracted, parsed, &err));
    assert(parsed.locations.size() == 2);
    assert(parsed.locations[0].confidence == "High");
    assert(parsed.locations[0].confidence_pct == 90);
    assert(parsed.locations[0].has_coord);
    assert(std::abs(parsed.locations[0].lat - 53.9022) < 0.001);
    assert(!parsed.locations[0].maps_url.empty());
    assert(!parsed.locations[0].street_view_url.empty());

    const std::string roundtrip = geointel::FormatGeoIntelJson(parsed);
    GeoIntelAnalysis parsed2;
    assert(geointel::ParseGeoIntelResponse(roundtrip, parsed2, &err));
    assert(parsed2.locations.size() == 2);

    const std::string legacy_json =
        R"({"interpretation":"Single legacy object.","country":"Poland","state":"Masovian","city":"Warsaw","confidence":"medium","latitude":52.2297,"longitude":21.0122,"explanation":"Tram livery."})";
    GeoIntelAnalysis legacy_out;
    assert(geointel::ParseGeoIntelResponse(legacy_json, legacy_out, &err));
    assert(legacy_out.locations.size() == 1);
    assert(legacy_out.locations[0].city == "Warsaw");
    assert(legacy_out.locations[0].confidence == "Medium");
    assert(legacy_out.locations[0].has_coord);

    const std::string truncated_json =
        R"({"interpretation":"Tower visible","locations":[{"country":"Turkey","state":"Istanbul","city":"Istanbul","confidence":"High","coordinates":{"latitude":41.0256,"longitude":28.9741},"explanation":"Galata Tower)";
    GeoIntelAnalysis trunc_out;
    assert(geointel::ParseGeoIntelResponse(truncated_json, trunc_out, &err));
    assert(!trunc_out.locations.empty());
    assert(trunc_out.locations[0].city == "Istanbul");

    const std::string openai_resp =
        R"({"choices":[{"message":{"content":"{\"interpretation\":\"Bridge in Kyiv.\",\"locations\":[{\"country\":\"Ukraine\",\"city\":\"Kyiv\",\"confidence\":\"High\",\"coordinates\":{\"latitude\":50.45,\"longitude\":30.52},\"explanation\":\"Dnipro bank.\"}]}"}}]})";
    std::string oai_txt;
    assert(geointel::ExtractOpenAiResponseText(openai_resp, oai_txt, &err));
    GeoIntelAnalysis oai_out;
    assert(geointel::ParseGeoIntelResponse(oai_txt, oai_out, &err));
    assert(oai_out.locations.size() == 1 && oai_out.locations[0].city == "Kyiv");

    const std::filesystem::path tmp_cfg = std::filesystem::temp_directory_path() / "osint_test_geointel_cfg.json";
    AppSettings s_save;
    s_save.geointel_mode = 2;
    s_save.geointel_api_key = "test_key_12345";
    s_save.geointel_model = "gemini-3-flash-preview";
    s_save.geointel_web_url = "http://127.0.0.1:5055";
    s_save.geointel_timeout_sec = 75;
    assert(geointel::SaveGeoIntelConfig(s_save, utils::WideToUtf8(tmp_cfg.wstring()), &err));

    AppSettings s_load;
    assert(geointel::LoadGeoIntelConfig(s_load, utils::WideToUtf8(tmp_cfg.wstring())));
    assert(s_load.geointel_mode == 2);
    assert(s_load.geointel_api_key == "test_key_12345");
    assert(s_load.geointel_model == "gemini-3-flash-preview");
    assert(s_load.geointel_web_url == "http://127.0.0.1:5055");
    assert(s_load.geointel_timeout_sec == 75);
    std::error_code ec;
    std::filesystem::remove(tmp_cfg, ec);

    ScanSession rep_s;
    rep_s.target = "photo.jpg";
    rep_s.kind = TargetKind::GeoInt;
    rep_s.has_geoint = true;
    rep_s.geoint.geointel = parsed;
    rep_s.geoint.geointel.ok = true;
    rep_s.geoint.geointel.attempted = true;
    rep_s.geoint.geointel.backend_used = "Native GeoIntel (gemini-2.5-flash)";
    assert(report::RenderJson(rep_s).find("Cyrillic signage") != std::string::npos);
    assert(report::RenderMarkdown(rep_s).find("GeoIntel Visual Geolocation") != std::string::npos);
    assert(report::RenderHtml(rep_s).find("Nezalezhnastsi") != std::string::npos);

    AppSettings cfg_auto;
    cfg_auto.geointel_mode = static_cast<int>(geointel::EngineMode::AutoZeroApi);
    cfg_auto.geointel_api_key.clear();
    geointel::GeoIntelQuery q_zero;
    q_zero.osint_hints = "OCR text on photo: 1234 AB-7 | Беларусбанк belarusbank.by | +375 29 123-45-67 | Минск";
    image::LoadedImage empty_img;
    auto r_zero = geointel::AnalyzeImageWithGeoIntel(empty_img, {0.0f, 0.0f, 1.0f, 1.0f}, q_zero, cfg_auto);
    assert(r_zero.ok);
    assert(!r_zero.locations.empty());
    assert(r_zero.locations.front().has_coord);
    assert(std::abs(r_zero.locations.front().lat - 53.9006) < 0.1);

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (srv != INVALID_SOCKET) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            if (bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && listen(srv, 8) == 0) {
                int alen = sizeof(addr);
                getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen);
                const unsigned short port = ntohs(addr.sin_port);

                std::atomic<bool> stop_srv{false};
                std::atomic<int> seen_web_analyze{0};
                std::atomic<int> seen_gemini{0};
                std::atomic<int> seen_openai{0};

                std::thread srv_thr([&]() {
                    while (!stop_srv.load()) {
                        fd_set fds;
                        FD_ZERO(&fds);
                        FD_SET(srv, &fds);
                        timeval tv{0, 50000};
                        if (select(0, &fds, nullptr, nullptr, &tv) <= 0) continue;
                        SOCKET cli = accept(srv, nullptr, nullptr);
                        if (cli == INVALID_SOCKET) continue;
                        DWORD rto = 2000;
                        setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));
                        std::string req_raw;
                        char rbuf[4096];
                        int content_len = 0;
                        size_t hdr_end = std::string::npos;
                        while (true) {
                            int n = recv(cli, rbuf, sizeof(rbuf), 0);
                            if (n <= 0) break;
                            req_raw.append(rbuf, n);
                            if (hdr_end == std::string::npos) {
                                hdr_end = req_raw.find("\r\n\r\n");
                                if (hdr_end != std::string::npos) {
                                    std::string low_h = utils::ToLowerAscii(req_raw.substr(0, hdr_end));
                                    size_t clp = low_h.find("content-length:");
                                    if (clp != std::string::npos) {
                                        content_len = std::atoi(low_h.c_str() + clp + 15);
                                    }
                                }
                            }
                            if (hdr_end != std::string::npos &&
                                req_raw.size() >= hdr_end + 4 + static_cast<size_t>(content_len)) {
                                break;
                            }
                        }

                        std::string resp_body;
                        std::string status_line = "HTTP/1.1 200 OK";
                        if (req_raw.find("GET /api/health") == 0) {
                            resp_body = R"({"status":"ok","message":"GeoIntel Web API is running"})";
                        } else if (req_raw.find("GET /api/models") == 0) {
                            resp_body = R"({"models":{"gemini-3-flash-preview":"Gemini 3 Flash","gemini-3.1-flash-lite":"Gemini 3.1 Flash Lite"}})";
                        } else if (req_raw.find("POST /api/analyze") == 0) {
                            if (req_raw.find("x-api-key") != std::string::npos || req_raw.find("X-Api-Key") != std::string::npos) {
                                if (req_raw.find("data:image/jpeg;base64,") != std::string::npos) {
                                    ++seen_web_analyze;
                                }
                            }
                            resp_body = R"({"interpretation":"Mock GeoIntel Web response.","locations":[{"country":"Belarus","state":"Minsk","city":"Minsk","confidence":"High","coordinates":{"latitude":53.9006,"longitude":27.5590},"explanation":"Matched Minsk center."}]})";
                        } else if (req_raw.find("gemini-2.5-flash:generateContent") != std::string::npos) {
                            status_line = "HTTP/1.1 404 Not Found";
                            resp_body = R"({"error":{"code":404,"message":"This model models/gemini-2.5-flash is no longer available to new users."}})";
                        } else if (req_raw.find(":generateContent") != std::string::npos) {
                            if (req_raw.find("inline_data") != std::string::npos &&
                                (req_raw.find("x-goog-api-key") != std::string::npos || req_raw.find("X-Goog-Api-Key") != std::string::npos)) {
                                ++seen_gemini;
                            }
                            resp_body = R"({"candidates":[{"content":{"parts":[{"text":"{\"interpretation\":\"Native Gemini mock.\",\"locations\":[{\"country\":\"Germany\",\"state\":\"Berlin\",\"city\":\"Berlin\",\"confidence\":\"High\",\"coordinates\":{\"latitude\":52.52,\"longitude\":13.405},\"explanation\":\"Fernsehturm silhouette.\"}]}"}]}}]})";
                        } else if (req_raw.find("POST /v1/chat/completions") == 0) {
                            if (req_raw.find("image_url") != std::string::npos && req_raw.find("Bearer test-oai-key") != std::string::npos) {
                                ++seen_openai;
                            }
                            resp_body = R"({"choices":[{"message":{"content":"{\"interpretation\":\"OpenAI vision mock.\",\"locations\":[{\"country\":\"France\",\"state\":\"Ile-de-France\",\"city\":\"Paris\",\"confidence\":\"Medium\",\"coordinates\":{\"latitude\":48.8566,\"longitude\":2.3522},\"explanation\":\"Haussmann facades.\"}]}"}}]})";
                        } else {
                            resp_body = R"({"error":"not found"})";
                        }
                        std::string http_resp =
                            status_line + "\r\nContent-Type: application/json\r\nContent-Length: " +
                            std::to_string(resp_body.size()) + "\r\nConnection: close\r\n\r\n" + resp_body;
                        send(cli, http_resp.data(), static_cast<int>(http_resp.size()), 0);
                        closesocket(cli);
                    }
                });

                image::LoadedImage mock_img;
                mock_img.file_name = "mock.jpg";
                mock_img.width = 16;
                mock_img.height = 16;
                mock_img.rgba.assign(16 * 16 * 4, 180);
                image::CropRectNorm full_crop{0.0f, 0.0f, 1.0f, 1.0f};
                geointel::GeoIntelQuery gq;
                gq.context_info = "Test context";
                gq.location_guess = "Europe";

                const std::string base = "http://127.0.0.1:" + std::to_string(port);

                AppSettings cfg_web;
                cfg_web.geointel_mode = static_cast<int>(geointel::EngineMode::ExternalGeoIntelWeb);
                cfg_web.geointel_web_url = base;
                cfg_web.geointel_api_key = "test-web-key";
                auto probe = geointel::ProbeGeoIntelBackend(cfg_web);
                assert(probe.available);
                assert(probe.models.size() >= 2);
                auto r_web = geointel::AnalyzeImageWithGeoIntel(mock_img, full_crop, gq, cfg_web);
                assert(r_web.ok && r_web.locations.size() == 1 && r_web.locations[0].city == "Minsk");
                assert(seen_web_analyze.load() == 1);

                AppSettings cfg_gem;
                cfg_gem.geointel_mode = static_cast<int>(geointel::EngineMode::NativeGemini);
                cfg_gem.geointel_endpoint = base + "/v1beta/models";
                cfg_gem.geointel_model = "gemini-2.5-flash";
                cfg_gem.geointel_api_key = "test-gem-key";
                auto r_gem = geointel::AnalyzeImageWithGeoIntel(mock_img, full_crop, gq, cfg_gem);
                assert(r_gem.ok && r_gem.locations.size() == 1 && r_gem.locations[0].city == "Berlin");
                assert(r_gem.model_used == "gemini-3-flash-preview");
                assert(seen_gemini.load() == 1);

                AppSettings cfg_oai;
                cfg_oai.geointel_mode = static_cast<int>(geointel::EngineMode::OpenAiCompatible);
                cfg_oai.geointel_endpoint = base + "/v1/chat/completions";
                cfg_oai.geointel_model = "qwen2.5vl:7b";
                cfg_oai.geointel_api_key = "test-oai-key";
                auto r_oai = geointel::AnalyzeImageWithGeoIntel(mock_img, full_crop, gq, cfg_oai);
                assert(r_oai.ok && r_oai.locations.size() == 1 && r_oai.locations[0].city == "Paris");
                assert(seen_openai.load() == 1);

                stop_srv.store(true);
                if (srv_thr.joinable()) srv_thr.join();
            }
            closesocket(srv);
        }
        WSACleanup();
    }

    std::cout << "[PASS] TestGeoIntelEngine\n";
}

void TestCtfWebForensicsCryptoMisc() {
    const std::string hdr_b64 = ctf_web::Base64UrlEncode(
        reinterpret_cast<const uint8_t*>(R"({"alg":"HS256","typ":"JWT"})"), 27);
    const std::string pay_str = R"({"sub":"42","role":"analyst","exp":4102444800})";
    const std::string pay_b64 = ctf_web::Base64UrlEncode(
        reinterpret_cast<const uint8_t*>(pay_str.data()), pay_str.size());
    const std::string sig_input = hdr_b64 + "." + pay_b64;
    const std::string raw_mac = ctf_web::ComputeHmacSha256Raw("unit_test_secret", sig_input);
    const std::string sig_b64 = ctf_web::Base64UrlEncode(
        reinterpret_cast<const uint8_t*>(raw_mac.data()), raw_mac.size());
    const std::string jwt = sig_input + "." + sig_b64;

    auto jres_ok = ctf_web::InspectJwtToken(jwt, "unit_test_secret");
    assert(jres_ok.valid_structure);
    assert(jres_ok.algorithm == "HS256");
    assert(jres_ok.signature_checked && jres_ok.signature_valid);

    auto jres_bad = ctf_web::InspectJwtToken(jwt, "wrong_secret");
    assert(jres_bad.signature_checked && !jres_bad.signature_valid);

    auto qp = ctf_web::ParseUrlQueryParams("https://example.org/search?q=hello%20world&id=7#frag");
    assert(qp.size() == 2 && qp[0].first == "q" && qp[1].second == "7");

    std::vector<uint8_t> fake_png = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R',
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x06, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
    const uint32_t ihdr_crc = ctf_forensics::ComputeCrc32(fake_png.data() + 12, 17);
    fake_png[29] = static_cast<uint8_t>((ihdr_crc >> 24) & 0xFF);
    fake_png[30] = static_cast<uint8_t>((ihdr_crc >> 16) & 0xFF);
    fake_png[31] = static_cast<uint8_t>((ihdr_crc >> 8) & 0xFF);
    fake_png[32] = static_cast<uint8_t>(ihdr_crc & 0xFF);

    const std::string text_chunk_data = std::string("Author") + '\0' + "flag{png_meta_ok}";
    const uint32_t tlen = static_cast<uint32_t>(text_chunk_data.size());
    fake_png.push_back(static_cast<uint8_t>((tlen >> 24) & 0xFF));
    fake_png.push_back(static_cast<uint8_t>((tlen >> 16) & 0xFF));
    fake_png.push_back(static_cast<uint8_t>((tlen >> 8) & 0xFF));
    fake_png.push_back(static_cast<uint8_t>(tlen & 0xFF));
    const size_t ttype_pos = fake_png.size();
    fake_png.insert(fake_png.end(), {'t', 'E', 'X', 't'});
    fake_png.insert(fake_png.end(), text_chunk_data.begin(), text_chunk_data.end());
    const uint32_t tcrc = ctf_forensics::ComputeCrc32(fake_png.data() + ttype_pos, 4 + text_chunk_data.size());
    fake_png.push_back(static_cast<uint8_t>((tcrc >> 24) & 0xFF));
    fake_png.push_back(static_cast<uint8_t>((tcrc >> 16) & 0xFF));
    fake_png.push_back(static_cast<uint8_t>((tcrc >> 8) & 0xFF));
    fake_png.push_back(static_cast<uint8_t>(tcrc & 0xFF));

    const uint8_t iend[] = {0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82};
    fake_png.insert(fake_png.end(), std::begin(iend), std::end(iend));
    const std::string trail = "PK\x03\x04trailing_zip_flag{carve_ok}";
    fake_png.insert(fake_png.end(), trail.begin(), trail.end());

    auto frep = ctf_forensics::AnalyzeBytesForensics(fake_png, "suspicious.jpg", "", 5);
    assert(frep.loaded);
    assert(frep.detected_type == "PNG Image");
    assert(frep.extension_mismatch);
    assert(frep.png_chunks.size() == 3);
    assert(frep.png_chunks[0].crc_ok && frep.png_chunks[1].crc_ok && frep.png_chunks[2].crc_ok);
    assert(frep.trailing_bytes == trail.size());
    assert(!frep.embedded.empty() && frep.embedded[0].extension == "zip");
    assert(frep.flag_hits.size() >= 2);
    auto hits = ctf_forensics::SearchBytes(frep.bytes, "50 4B 03 04", true);
    assert(!hits.empty());

    image::LoadedImage lsb_img;
    lsb_img.width = 32;
    lsb_img.height = 4;
    lsb_img.rgba.assign(32 * 4 * 4, 200);
    const std::string secret_msg = "flag{lsb_test}!!";
    for (size_t bi = 0; bi < secret_msg.size() * 8; ++bi) {
        const uint8_t bit = (static_cast<uint8_t>(secret_msg[bi / 8]) >> (7 - (bi % 8))) & 1u;
        lsb_img.rgba[bi * 4 + 0] = static_cast<uint8_t>((lsb_img.rgba[bi * 4 + 0] & 0xFEu) | bit);
    }
    auto lsb_out = ctf_forensics::ExtractLsbText(lsb_img, 0, 0, 64);
    assert(lsb_out.printable_preview.find("flag{lsb_test}") != std::string::npos);
    assert(!lsb_out.flag_hits.empty());

    int pw = 0, ph = 0;
    std::vector<uint8_t> plane_rgba;
    ctf_forensics::BuildBitPlanePreviewRgba(lsb_img, 0, 128, pw, ph, plane_rgba);
    assert(pw == 32 && ph == 4 && plane_rgba.size() == 32 * 4 * 4);

    const std::string plain = "flag{magic_chain_ok}";
    const std::string layered = ctf_crypto::HexEncodeStr(ctf_crypto::Base64EncodeStr(ctf_crypto::Base32EncodeStr(plain)), false);
    auto mdec = ctf_crypto::MagicAutoDecode(layered);
    assert(mdec.steps.size() >= 3);
    assert(mdec.final_text == plain);

    assert(ctf_crypto::Base58DecodeStr(ctf_crypto::Base58EncodeStr("hello_ctf")) == "hello_ctf");
    assert(ctf_crypto::MorseDecodeStr(ctf_crypto::MorseEncodeStr("SOS CTF")) == "SOS CTF");
    assert(ctf_crypto::VigenereTransform(ctf_crypto::VigenereTransform("AttackAtDawn", "LEMON", false), "LEMON", true) == "AttackAtDawn");
    auto rot_all = ctf_crypto::CaesarAllShifts(ctf_crypto::CaesarShift("flag{caesar_works}", 7));
    assert(!rot_all.empty() && rot_all.front().has_flag);

    const std::string xored = ctf_crypto::XorTransform("flag{single_byte_xor}", "K", false, false, true);
    auto xcands = ctf_crypto::AnalyzeSingleByteXor(xored, true, 5);
    assert(!xcands.empty() && xcands.front().text == "flag{single_byte_xor}");

    auto hashes = ctf_crypto::ComputeAllHashes("abc", "key");
    assert(hashes.md5 == "900150983cd24fb0d6963f7d28e17f72");
    assert(hashes.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert(hashes.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert(hashes.sha512.size() == 128 && hashes.hmac_sha256.size() == 64);
    assert(!ctf_crypto::IdentifyHashFormat(hashes.sha256).empty());

    auto bconv = ctf_crypto::ConvertNumberBase("0x666c6167");
    assert(bconv.ok && bconv.ascii_str == "flag");
    auto rsa = ctf_crypto::ComputeRsaMath(61, 53, 17, 2790, true);
    assert(rsa.ok && rsa.n == 3233 && rsa.d == 2753 && rsa.decrypted_m == 65);

    auto pat = ctf_misc::ExtractPatternsFromText("Contact admin@ctf.local at 10.0.0.5 https://ctf.local/a MYCTF{pattern_ok} " + jwt, "MYCTF");
    assert(pat.flags.size() == 1 && pat.ips.size() == 1 && pat.emails.size() == 1 && pat.urls.size() == 1 && pat.jwts.size() == 1);

    std::vector<uint8_t> elf_hdr(64, 0);
    elf_hdr[0] = 0x7F; elf_hdr[1] = 'E'; elf_hdr[2] = 'L'; elf_hdr[3] = 'F';
    elf_hdr[4] = 2; elf_hdr[5] = 1; elf_hdr[16] = 3; elf_hdr[18] = 0x3E;
    auto bin_r = ctf_misc::InspectBinaryHeaders(elf_hdr);
    assert(bin_r.ok && bin_r.architecture == "x86-64" && bin_r.format.find("ELF64") != std::string::npos);

    std::cout << "[PASS] TestCtfWebForensicsCryptoMisc\n";
}

}

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    TestCryptoAndUtils();
    TestPhoneOsint();
    TestUsernameEvaluation();
    TestImageAndCropMatcher();
    TestNameOsint();
    TestFuzzyFioAndReverseIdentity();
    TestDatasetsBreachesAndPerformance();
    TestGraphAnalyticsTimelineContradictions();
    TestEntityResolutionAndCrossCorrelation();
    TestTelegramOsint();
    TestEmailOsint();
    TestGeoIntOsint();
    TestGeoIntelEngine();
    TestCtfWebForensicsCryptoMisc();
    TestReportExporter();

    if (argc > 1 && std::string(argv[1]) == "--live") {
        TestConcurrentTasks();
        RunLiveSmokeTest();
    }

    std::cout << "ALL TESTS PASSED.\n";
    return 0;
}
