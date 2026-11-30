#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/report_exporter.hpp"
#include "modules/domain_ip_osint.hpp"
#include "modules/email_osint.hpp"
#include "modules/phone_osint.hpp"
#include "modules/username_osint.hpp"

#include <cassert>
#include <filesystem>
#include <iostream>
#include <string>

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
        R"({"login":"torvalds","name":"Linus Torvalds","public_repos":8,"followers":200000,"created_at":"2011-09-03T15:26:22Z"})",
        "");
    assert(gh_hit.status == MatchStatus::Confirmed);
    assert(gh_hit.display_name == "Linus Torvalds");

    PlatformSpec gl{"GitLab", "Dev", "https://gitlab.com/{u}", "https://gitlab.com/api/v4/users?username={u}", "gitlab", {}, {}, true};
    auto gl_miss = username::EvaluatePlatformResponse(gl, "nobody_999", 200, 30, "", "[]", "");
    assert(gl_miss.status == MatchStatus::NotFound);

    auto waf = username::EvaluatePlatformResponse(tg, "x", 429, 25, "", "rate limit", "");
    assert(waf.status == MatchStatus::BlockedOrWaf);
    std::cout << "[PASS] TestUsernameEvaluation\n";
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

void RunLiveSmokeTest() {
    AppSettings settings;
    settings.threads = 8;
    settings.timeout_ms = 6000;

    std::cout << "[LIVE] Testing GitHub & Telegram username recon...\n";
    auto all_platforms = username::LoadPlatforms();
    std::vector<PlatformSpec> subset;
    for (const auto& p : all_platforms) {
        if (p.name == "GitHub" || p.name == "Telegram" || p.name == "HackerNews" || p.name == "Lichess") {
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

    std::cout << "[LIVE] Testing Email OSINT (DNS MX/SPF + Gravatar)...\n";
    auto em = email::AnalyzeEmail("octocat@github.com", settings, nullptr);
    assert(em.syntax_valid);
    assert(!em.mx_records.empty());
    std::cout << "  - Email provider: " << em.provider_hint << ", MX count: " << em.mx_records.size() << "\n";

    std::cout << "[LIVE] Testing Domain/IP OSINT (8.8.8.8 + github.com)...\n";
    auto net_ip = network::AnalyzeDomainOrIp("8.8.8.8", settings, nullptr);
    assert(net_ip.is_ip);
    std::cout << "  - 8.8.8.8 GeoOK=" << net_ip.geo_ok << " Country=" << net_ip.country << " WHOIS=" << net_ip.whois_server << "\n";
}

} // namespace

int main(int argc, char** argv) {
    TestCryptoAndUtils();
    TestPhoneOsint();
    TestUsernameEvaluation();
    TestReportExporter();

    if (argc > 1 && std::string(argv[1]) == "--live") {
        RunLiveSmokeTest();
    }

    std::cout << "ALL TESTS PASSED.\n";
    return 0;
}
