#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/report_exporter.hpp"
#include "modules/domain_ip_osint.hpp"
#include "modules/email_osint.hpp"
#include "modules/image_osint.hpp"
#include "modules/phone_osint.hpp"
#include "modules/telegram_osint.hpp"
#include "modules/username_osint.hpp"

#include <cassert>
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
    std::cout << "[PASS] TestTelegramOsint\n";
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

void RunLiveSmokeTest() {
    AppSettings settings;
    settings.threads = 8;
    settings.timeout_ms = 6000;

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

    std::cout << "[LIVE] Testing Email OSINT (DNS MX/SPF/DKIM + Gravatar + Cavalier)...\n";
    auto em = email::AnalyzeEmail("octocat@github.com", settings, nullptr);
    assert(em.syntax_valid);
    assert(!em.mx_records.empty());
    std::cout << "  - Email provider: " << em.provider_hint << ", Cavalier=" << em.stealer_intel_summary << "\n";

    std::cout << "[LIVE] Testing Domain/IP OSINT (8.8.8.8)...\n";
    auto net_ip = network::AnalyzeDomainOrIp("8.8.8.8", settings, nullptr);
    assert(net_ip.is_ip);
    std::cout << "  - 8.8.8.8 GeoOK=" << net_ip.geo_ok << " Country=" << net_ip.country
              << " WHOIS=" << net_ip.whois_server << " RDAP=" << net_ip.rdap_handle << "\n";

    std::cout << "[LIVE] Testing Telegram Deep Recon (durov)...\n";
    auto tg = telegram::AnalyzeTelegramProfile("https://t.me/durov", settings, nullptr);
    assert(tg.exists);
    std::cout << "  - Telegram @" << tg.username << " (" << tg.entity_type << ") posts=" << tg.recent_posts.size() << "\n";
}

}

int main(int argc, char** argv) {
    TestCryptoAndUtils();
    TestPhoneOsint();
    TestUsernameEvaluation();
    TestImageAndCropMatcher();
    TestTelegramOsint();
    TestReportExporter();

    if (argc > 1 && std::string(argv[1]) == "--live") {
        TestConcurrentTasks();
        RunLiveSmokeTest();
    }

    std::cout << "ALL TESTS PASSED.\n";
    return 0;
}
