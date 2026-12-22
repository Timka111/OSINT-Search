#include "ui/app_gui.hpp"
#include "core/crypto_utils.hpp"
#include "ui/cyber_theme.hpp"

#include <d3d11.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace osint::ui {

namespace {

bool CreateDxSrvRgba(
    ID3D11Device* dev,
    const uint8_t* rgba,
    int w,
    int h,
    ID3D11ShaderResourceView*& out_srv) {
    if (!dev || !rgba || w <= 0 || h <= 0) return false;
    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = static_cast<UINT>(w);
    desc.Height = static_cast<UINT>(h);
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

    D3D11_SUBRESOURCE_DATA init{};
    init.pSysMem = rgba;
    init.SysMemPitch = static_cast<UINT>(w * 4);

    ID3D11Texture2D* tex = nullptr;
    if (FAILED(dev->CreateTexture2D(&desc, &init, &tex)) || !tex) return false;

    D3D11_SHADER_RESOURCE_VIEW_DESC srv_desc{};
    srv_desc.Format = desc.Format;
    srv_desc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
    srv_desc.Texture2D.MipLevels = 1;
    HRESULT hr = dev->CreateShaderResourceView(tex, &srv_desc, &out_srv);
    tex->Release();
    return SUCCEEDED(hr) && out_srv != nullptr;
}

void CopyTextBtn(const char* label, const std::string& val, std::string& toast, float& timer) {
    if (ImGui::SmallButton(label)) {
        ImGui::SetClipboardText(val.c_str());
        toast = "Скопировано в буфер";
        timer = 1.6f;
    }
}

void SetTextBuf(char* buf, size_t cap, const std::string& s) {
    if (!buf || cap == 0) return;
    const size_t n = (std::min)(cap - 1, s.size());
    std::memcpy(buf, s.data(), n);
    buf[n] = '\0';
}

}

void AppGui::ReleaseForensicsTexture() {
    if (for_plane_srv_) {
        for_plane_srv_->Release();
        for_plane_srv_ = nullptr;
    }
    for_plane_w_ = 0;
    for_plane_h_ = 0;
}

void AppGui::UpdateForensicsBitPlaneTexture() {
    ReleaseForensicsTexture();
    if (for_image_.rgba.empty()) return;
    std::vector<uint8_t> rgba;
    int pw = 0, ph = 0;
    ctf_forensics::BuildBitPlanePreviewRgba(for_image_, for_plane_mode_, 720, pw, ph, rgba);
    if (!rgba.empty() && pw > 0 && ph > 0) {
        if (CreateDxSrvRgba(d3d_device_, rgba.data(), pw, ph, for_plane_srv_)) {
            for_plane_w_ = pw;
            for_plane_h_ = ph;
        }
    }
}

bool AppGui::LoadForensicsFile(const std::string& utf8_path) {
    std::string clean = utils::Trim(utf8_path);
    if (clean.empty()) return false;
    std::snprintf(for_path_buf_, sizeof(for_path_buf_), "%s", clean.c_str());
    for_report_ = ctf_forensics::AnalyzeFileForensics(clean, static_cast<size_t>(std::max(3, for_min_str_len_)));
    for_search_hits_.clear();
    for_hex_jump_offset_ = 0;
    for_hex_need_scroll_ = true;

    misc_bin_res_ = ctf_misc::InspectBinaryHeaders(for_report_.bytes);

    for_image_ = image::LoadedImage{};
    for_lsb_res_ = ctf_forensics::LsbExtractResult{};
    ReleaseForensicsTexture();
    if (for_report_.loaded) {
        image::LoadedImage maybe_img;
        if (image::LoadImageRgba(clean, maybe_img)) {
            for_image_ = std::move(maybe_img);
            UpdateForensicsBitPlaneTexture();
            for_lsb_res_ = ctf_forensics::ExtractLsbText(for_image_, for_lsb_channel_, for_lsb_bit_);
        }
        PushLog(LogLevel::Hit, "FORENSICS",
                "Loaded " + for_report_.file_name + " (" + std::to_string(for_report_.file_size) +
                " B) | " + for_report_.detected_type +
                " | flags=" + std::to_string(for_report_.flag_hits.size()));
        status_toast_ = "Файл загружен: " + for_report_.file_name;
        toast_timer_ = 2.2f;
        return true;
    }
    PushLog(LogLevel::Err, "FORENSICS", for_report_.error);
    status_toast_ = for_report_.error;
    toast_timer_ = 2.5f;
    return false;
}

void AppGui::StartWebInspectRequest() {
    if (web_running_.exchange(true)) return;
    if (web_worker_.joinable()) web_worker_.join();

    static constexpr const char* kMethods[] = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"};
    ctf_web::WebRequestSpec spec;
    spec.method = kMethods[std::clamp(web_method_idx_, 0, 6)];
    spec.url = web_url_buf_;
    spec.raw_headers = web_headers_buf_;
    spec.body = web_body_buf_;
    spec.follow_redirects = web_follow_redirects_;
    spec.timeout_ms = (std::max)(settings_.timeout_ms, 8000);
    const AppSettings cfg = settings_;

    PushLog(LogLevel::Sys, "WEB", spec.method + " " + spec.url);
    web_worker_ = std::thread([this, spec, cfg]() {
        auto r = ctf_web::ExecuteWebInspect(spec, cfg);
        {
            std::lock_guard<std::mutex> lock(web_mtx_);
            web_res_ = r;
        }
        PushLog(r.ok ? LogLevel::Hit : LogLevel::Err, "WEB",
                r.ok ? ("HTTP " + std::to_string(r.status_code) + " (" + std::to_string(r.latency_ms) +
                        " ms, " + std::to_string(r.response_body.size()) + " B)")
                     : r.error_message);
        web_running_.store(false);
    });
}

void AppGui::StartWebMetaRequest() {
    if (web_running_.exchange(true)) return;
    if (web_worker_.joinable()) web_worker_.join();

    const std::string target_url = web_url_buf_;
    const AppSettings cfg = settings_;
    PushLog(LogLevel::Sys, "WEB", "Fetching robots.txt / sitemap.xml / security.txt for " + target_url);
    web_worker_ = std::thread([this, target_url, cfg]() {
        auto m = ctf_web::FetchPublicWebMetadata(target_url, cfg);
        {
            std::lock_guard<std::mutex> lock(web_mtx_);
            web_meta_res_ = m;
        }
        PushLog(m.ok ? LogLevel::Hit : LogLevel::Warn, "WEB",
                "Meta robots=" + std::to_string(m.robots_status) +
                " sitemap=" + std::to_string(m.sitemap_status) +
                " security.txt=" + std::to_string(m.security_txt_status));
        web_running_.store(false);
    });
}

void AppGui::StartBannerCheckRequest() {
    if (misc_banner_running_.exchange(true)) return;
    if (misc_banner_worker_.joinable()) misc_banner_worker_.join();

    const std::string host = misc_banner_host_buf_;
    const int port = std::clamp(misc_banner_port_, 1, 65535);
    const std::string send_data = misc_banner_send_buf_;
    PushLog(LogLevel::Sys, "NET", "TCP banner check " + host + ":" + std::to_string(port));
    misc_banner_worker_ = std::thread([this, host, port, send_data]() {
        auto r = ctf_misc::GrabSingleServiceBanner(host, port, send_data, 4000);
        {
            std::lock_guard<std::mutex> lock(misc_mtx_);
            misc_banner_res_ = r;
        }
        PushLog(r.ok ? LogLevel::Hit : LogLevel::Err, "NET",
                r.ok ? ("Connected in " + std::to_string(r.latency_ms) + " ms, received " + std::to_string(r.banner.size()) + " B")
                     : r.error);
        misc_banner_running_.store(false);
    });
}

void AppGui::RenderDomainWeb() {
    DrawSectionHeader("WEB", "HTTP INSPECTOR, SECURITY HEADERS AUDIT, PUBLIC METADATA & JWT VERIFIER", mono_font_);

    if (ImGui::BeginTabBar("##WEB_SUBTABS")) {
        if (ImGui::BeginTabItem("HTTP Client & Inspector")) {
            const float total_w = ImGui::GetContentRegionAvail().x;
            const float avail_h = (std::max)(260.0f * ui_scale_, ImGui::GetContentRegionAvail().y);
            if (web_split_left_w_ <= 10.0f) web_split_left_w_ = total_w * 0.42f;
            web_split_left_w_ = std::clamp(web_split_left_w_, 240.0f * ui_scale_, (std::max)(260.0f * ui_scale_, total_w - 280.0f * ui_scale_));

            ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
            ImGui::BeginChild("##WEB_REQ_PANE", ImVec2(web_split_left_w_, avail_h), ImGuiChildFlags_Borders);
            ImGui::TextColored(colors::NeonCyan, "REQUEST BUILDER");
            ImGui::Separator();

            static constexpr const char* kMethods[] = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"};
            ImGui::SetNextItemWidth(92.0f * ui_scale_);
            ImGui::Combo("##W_METH", &web_method_idx_, kMethods, 7);
            ImGui::SameLine();
            ImGui::SetNextItemWidth(std::max(120.0f, ImGui::GetContentRegionAvail().x - 86.0f * ui_scale_));
            bool enter_send = ImGui::InputTextWithHint("##W_URL", "https://example.com/api", web_url_buf_, sizeof(web_url_buf_), ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            const bool busy = web_running_.load();
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.06f, 0.56f, 0.36f, 0.94f));
            if ((ImGui::Button(busy ? "..." : "SEND", ImVec2(76.0f * ui_scale_, 0)) || enter_send) && !busy) {
                StartWebInspectRequest();
            }
            ImGui::PopStyleColor();

            ImGui::Checkbox("Follow Redirects", &web_follow_redirects_);
            ImGui::SameLine();
            if (ImGui::SmallButton("robots / sitemap") && !busy) {
                StartWebMetaRequest();
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy cURL")) {
                ctf_web::WebRequestSpec sp;
                sp.method = kMethods[std::clamp(web_method_idx_, 0, 6)];
                sp.url = web_url_buf_;
                sp.raw_headers = web_headers_buf_;
                sp.body = web_body_buf_;
                sp.follow_redirects = web_follow_redirects_;
                ImGui::SetClipboardText(ctf_web::BuildCurlCommand(sp).c_str());
                status_toast_ = "cURL скопирован";
                toast_timer_ = 1.6f;
            }

            ImGui::Spacing();
            ImGui::TextColored(colors::TextMuted, "Custom Headers (Key: Value):");
            ImGui::InputTextMultiline("##W_HDRS", web_headers_buf_, sizeof(web_headers_buf_),
                                      ImVec2(-1.0f, 110.0f * ui_scale_));

            ImGui::Spacing();
            ImGui::TextColored(colors::TextMuted, "Request Body (JSON / Form / Raw):");
            const float body_h = (std::max)(80.0f * ui_scale_, ImGui::GetContentRegionAvail().y - 90.0f * ui_scale_);
            ImGui::InputTextMultiline("##W_BODY", web_body_buf_, sizeof(web_body_buf_), ImVec2(-1.0f, body_h));

            auto qparams = ctf_web::ParseUrlQueryParams(web_url_buf_);
            if (!qparams.empty()) {
                ImGui::Separator();
                ImGui::TextColored(colors::NeonCyan, "URL Query Params (%zu):", qparams.size());
                for (size_t i = 0; i < (std::min<size_t>)(qparams.size(), 6); ++i) {
                    ImGui::BulletText("%s = %s", qparams[i].first.c_str(), ctf_crypto::UrlDecodeStr(qparams[i].second).c_str());
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();

            ImGui::SameLine(0.0f, 0.0f);
            DrawVSplitter("##WEB_VSPLIT", web_split_left_w_, 240.0f * ui_scale_, 280.0f * ui_scale_, total_w, avail_h, total_w * 0.42f);
            ImGui::SameLine(0.0f, 0.0f);

            ctf_web::WebInspectorResult rcopy;
            {
                std::lock_guard<std::mutex> lock(web_mtx_);
                rcopy = web_res_;
            }

            ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
            ImGui::BeginChild("##WEB_RESP_PANE", ImVec2(0, avail_h), ImGuiChildFlags_Borders);
            ImGui::TextColored(colors::NeonCyan, "RESPONSE & SECURITY ANALYSIS");
            if (rcopy.status_code > 0) {
                ImGui::SameLine();
                char sp[48];
                std::snprintf(sp, sizeof(sp), "HTTP %d | %lld ms | %zu B",
                              rcopy.status_code, rcopy.latency_ms, rcopy.response_body.size());
                const ImVec4 scol = (rcopy.status_code >= 200 && rcopy.status_code < 300)
                    ? colors::NeonGreen
                    : (rcopy.status_code < 400 ? colors::NeonAmber : colors::NeonRed);
                DrawStatusPill(sp, scol);
            }
            ImGui::Separator();

            if (!rcopy.error_message.empty() && !rcopy.ok) {
                ImGui::TextColored(colors::NeonRed, "Error: %s", rcopy.error_message.c_str());
            } else if (!rcopy.ok) {
                ImGui::TextColored(colors::TextMuted, "Введите URL слева и нажмите SEND для инспекции HTTP-ответа, заголовков безопасности, HTML-комментариев, форм и ссылок.");
            } else {
                if (!rcopy.page_title.empty()) {
                    ImGui::TextColored(colors::NeonGreen, "Title: %s", rcopy.page_title.c_str());
                }
                if (!rcopy.technologies.empty()) {
                    std::string tech;
                    for (size_t i = 0; i < rcopy.technologies.size(); ++i) {
                        if (i > 0) tech += "  |  ";
                        tech += rcopy.technologies[i];
                    }
                    ImGui::TextColored(colors::NeonCyan, "Stack: %s", tech.c_str());
                }
                if (!rcopy.pattern_hits.empty()) {
                    ImGui::TextColored(colors::NeonGreen, "Detected Patterns / Flags / JWT (%zu):", rcopy.pattern_hits.size());
                    for (const auto& ph : rcopy.pattern_hits) {
                        ImGui::BulletText("%s", ph.c_str());
                    }
                }
                ImGui::Spacing();
                if (ImGui::BeginTabBar("##WEB_RESP_TABS")) {
                    if (ImGui::BeginTabItem("Body")) {
                        CopyTextBtn("Copy Body", rcopy.response_body, status_toast_, toast_timer_);
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Отправить в Pattern Extractor [MISC]")) {
                            SetTextBuf(misc_pattern_in_buf_, sizeof(misc_pattern_in_buf_), rcopy.response_body);
                            misc_pat_res_ = ctf_misc::ExtractPatternsFromText(misc_pattern_in_buf_, misc_flag_prefix_buf_);
                            active_domain_ = AppDomain::Misc;
                            misc_subtab_ = 1;
                        }
                        if (mono_font_) ImGui::PushFont(mono_font_);
                        std::string body_view = rcopy.response_body.size() > 65536
                            ? (rcopy.response_body.substr(0, 65536) + "\n...[truncated]")
                            : rcopy.response_body;
                        ImGui::InputTextMultiline("##W_BODY_VIEW", body_view.data(), body_view.size() + 1,
                                                  ImVec2(-1.0f, -1.0f), ImGuiInputTextFlags_ReadOnly);
                        if (mono_font_) ImGui::PopFont();
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("Headers & Audit")) {
                        if (ImGui::BeginTable("##W_SEC_AUD", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                                              ImVec2(0, 175.0f * ui_scale_))) {
                            ImGui::TableSetupScrollFreeze(0, 1);
                            ImGui::TableSetupColumn("Header", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
                            ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 85.0f * ui_scale_);
                            ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);
                            ImGui::TableSetupColumn("Assessment", ImGuiTableColumnFlags_WidthStretch);
                            ImGui::TableHeadersRow();
                            for (const auto& a : rcopy.security_audit) {
                                ImGui::TableNextRow();
                                ImGui::TableNextColumn(); ImGui::TextUnformatted(a.header_name.c_str());
                                ImGui::TableNextColumn(); ImGui::TextColored(a.ok ? colors::NeonGreen : colors::NeonAmber, "%s", a.status.c_str());
                                ImGui::TableNextColumn(); ImGui::TextUnformatted(a.value.empty() ? "-" : a.value.c_str());
                                ImGui::TableNextColumn(); ImGui::TextUnformatted(a.note.c_str());
                            }
                            ImGui::EndTable();
                        }
                        ImGui::Spacing();
                        ImGui::TextColored(colors::NeonCyan, "All Response Headers (%zu):", rcopy.response_headers.size());
                        if (ImGui::BeginTable("##W_ALL_HDR", 2, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                            ImGui::TableSetupScrollFreeze(0, 1);
                            ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, 185.0f * ui_scale_);
                            ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);
                            ImGui::TableHeadersRow();
                            for (const auto& [k, v] : rcopy.response_headers) {
                                ImGui::TableNextRow();
                                ImGui::TableNextColumn(); ImGui::TextColored(colors::NeonCyan, "%s", k.c_str());
                                ImGui::TableNextColumn(); ImGui::TextWrapped("%s", v.c_str());
                            }
                            ImGui::EndTable();
                        }
                        ImGui::EndTabItem();
                    }
                    if (ImGui::BeginTabItem("HTML Comments & Links")) {
                        ImGui::TextColored(colors::NeonAmber, "HTML Comments (%zu):", rcopy.html_comments.size());
                        for (const auto& cm : rcopy.html_comments) ImGui::BulletText("%s", cm.c_str());
                        ImGui::Separator();
                        ImGui::TextColored(colors::NeonCyan, "Forms (%zu):", rcopy.extracted_forms.size());
                        for (const auto& fm : rcopy.extracted_forms) ImGui::BulletText("%s", fm.c_str());
                        ImGui::Separator();
                        ImGui::TextColored(colors::NeonGreen, "Scripts (%zu):", rcopy.extracted_scripts.size());
                        for (const auto& sc : rcopy.extracted_scripts) ImGui::BulletText("%s", sc.c_str());
                        ImGui::Separator();
                        ImGui::TextColored(colors::TextPrimary, "Links / Actions (%zu):", rcopy.extracted_links.size());
                        for (const auto& lk : rcopy.extracted_links) ImGui::BulletText("%s", lk.c_str());
                        ImGui::EndTabItem();
                    }
                    ImGui::EndTabBar();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("JWT Inspector & Verifier")) {
            ImGui::TextColored(colors::TextMuted, "Вставьте JWT-токен (eyJ...) для декодирования Header/Payload, аудита claims и проверки подписи HS256 по известному ключу:");
            bool jwt_chg = ImGui::InputTextMultiline("##JWT_IN", web_jwt_buf_, sizeof(web_jwt_buf_), ImVec2(-1.0f, 80.0f * ui_scale_));
            ImGui::SetNextItemWidth(300.0f * ui_scale_);
            bool sec_chg = ImGui::InputTextWithHint("##JWT_SEC", "Ключ проверки HS256 (опционально)", web_jwt_secret_buf_, sizeof(web_jwt_secret_buf_));
            ImGui::SameLine();
            if (ImGui::Button("Разобрать JWT") || jwt_chg || sec_chg) {
                web_jwt_res_ = ctf_web::InspectJwtToken(web_jwt_buf_, web_jwt_secret_buf_);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Пример JWT")) {
                std::snprintf(web_jwt_buf_, sizeof(web_jwt_buf_),
                              "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkNURiBBbmFseXN0Iiwicm9sZSI6ImFkbWluIiwiaWF0IjoxNzAwMDAwMDAwfQ.9-9H1wS-n1h8s9K3hL0rM8W3zT3aY1u2v3w4x5y6z7A");
                web_jwt_res_ = ctf_web::InspectJwtToken(web_jwt_buf_, web_jwt_secret_buf_);
            }
            ImGui::Separator();
            if (!web_jwt_res_.valid_structure) {
                if (!web_jwt_res_.error.empty()) {
                    ImGui::TextColored(colors::NeonRed, "%s", web_jwt_res_.error.c_str());
                }
            } else {
                DrawStatusPill(("ALG: " + web_jwt_res_.algorithm).c_str(), colors::NeonCyan);
                if (web_jwt_res_.signature_checked) {
                    ImGui::SameLine();
                    DrawStatusPill(web_jwt_res_.signature_valid ? "HS256 SIGNATURE VALID" : "HS256 SIGNATURE MISMATCH",
                                   web_jwt_res_.signature_valid ? colors::NeonGreen : colors::NeonRed);
                }
                for (const auto& note : web_jwt_res_.audit_notes) {
                    ImGui::TextColored(note.find("WARNING") != std::string::npos || note.find("EXPIRED") != std::string::npos
                                           ? colors::NeonAmber : colors::TextMuted,
                                       "  * %s", note.c_str());
                }
                ImGui::Spacing();
                const float jw = (ImGui::GetContentRegionAvail().x - 10.0f) * 0.5f;
                const float jh = (std::max)(180.0f * ui_scale_, ImGui::GetContentRegionAvail().y);
                ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
                ImGui::BeginChild("##JWT_HDR_BOX", ImVec2(jw, jh), ImGuiChildFlags_Borders | ImGuiChildFlags_ResizeX);
                ImGui::TextColored(colors::NeonCyan, "HEADER JSON");
                ImGui::Separator();
                if (mono_font_) ImGui::PushFont(mono_font_);
                ImGui::TextWrapped("%s", web_jwt_res_.header_json.c_str());
                if (mono_font_) ImGui::PopFont();
                ImGui::EndChild();
                ImGui::SameLine();
                ImGui::BeginChild("##JWT_PAY_BOX", ImVec2(0, jh), ImGuiChildFlags_Borders);
                ImGui::TextColored(colors::NeonGreen, "PAYLOAD JSON & CLAIMS");
                ImGui::Separator();
                if (mono_font_) ImGui::PushFont(mono_font_);
                ImGui::TextWrapped("%s", web_jwt_res_.payload_json.c_str());
                if (mono_font_) ImGui::PopFont();
                if (!web_jwt_res_.claims_summary.empty()) {
                    ImGui::Separator();
                    for (const auto& [k, v] : web_jwt_res_.claims_summary) {
                        ImGui::BulletText("%s: %s", k.c_str(), v.c_str());
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleColor();
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("robots.txt / sitemap / security.txt")) {
            ImGui::SetNextItemWidth(340.0f * ui_scale_);
            ImGui::InputTextWithHint("##W_META_URL", "https://example.com", web_url_buf_, sizeof(web_url_buf_));
            ImGui::SameLine();
            if (ImGui::Button(web_running_.load() ? "Загрузка..." : "Проверить публичные метаданные") && !web_running_.load()) {
                StartWebMetaRequest();
            }
            ctf_web::PublicMetaResult mc;
            {
                std::lock_guard<std::mutex> lock(web_mtx_);
                mc = web_meta_res_;
            }
            if (!mc.base_url.empty()) {
                ImGui::Spacing();
                char mbuf[128];
                std::snprintf(mbuf, sizeof(mbuf), "robots.txt: HTTP %d  |  sitemap.xml: HTTP %d  |  security.txt: HTTP %d",
                              mc.robots_status, mc.sitemap_status, mc.security_txt_status);
                ImGui::TextColored(colors::NeonCyan, "%s", mbuf);
                ImGui::Separator();
                if (!mc.disallowed_paths.empty()) {
                    ImGui::TextColored(colors::NeonAmber, "Disallow entries (%zu):", mc.disallowed_paths.size());
                    for (const auto& dp : mc.disallowed_paths) ImGui::BulletText("%s", dp.c_str());
                }
                if (!mc.sitemap_urls.empty()) {
                    ImGui::TextColored(colors::NeonGreen, "Sitemap URLs (%zu):", mc.sitemap_urls.size());
                    for (const auto& su : mc.sitemap_urls) ImGui::BulletText("%s", su.c_str());
                }
                if (!mc.security_txt_body.empty()) {
                    ImGui::TextColored(colors::NeonCyan, "security.txt:");
                    ImGui::TextWrapped("%s", mc.security_txt_body.c_str());
                }
            }
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }
}

void AppGui::RenderDomainForensics() {
    DrawSectionHeader("FORENSICS", "FILE MAGIC, ENTROPY, HEX VIEWER, CARVING, PNG CHUNKS, PCAP & BIT-PLANE STEGO", mono_font_);

    if (ImGui::Button("Открыть файл...##FOR")) {
        pending_dialog_ = PendingDialog::OpenAnyFile;
    }
    ImGui::SameLine();
    if (ImGui::Button("Взять фото из OSINT") && !loaded_image_.file_path.empty()) {
        LoadForensicsFile(loaded_image_.file_path);
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(280.0f * ui_scale_);
    bool enter_load = ImGui::InputTextWithHint("##FOR_PATH", "Путь к файлу (или перетащите файл в окно)...", for_path_buf_, sizeof(for_path_buf_), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button("Анализ") || enter_load) {
        LoadForensicsFile(for_path_buf_);
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(70.0f * ui_scale_);
    ImGui::SliderInt("MinStr", &for_min_str_len_, 3, 16);

    if (!for_report_.loaded) {
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
        ImGui::BeginChild("##FOR_EMPTY", ImVec2(0, 0), ImGuiChildFlags_Borders);
        ImGui::TextColored(colors::NeonGreen, ">> FORENSICS & STEGO LAB READY");
        ImGui::Spacing();
        ImGui::BulletText("Откройте или перетащите в окно ЛЮБОЙ файл: PNG, JPG, ZIP, PDF, ELF, EXE, PCAP, WAV, BIN...");
        ImGui::BulletText("Автоматический анализ: Magic-сигнатура + несоответствие расширения, MD5/SHA256/CRC32, энтропия Шеннона (график по 64 блокам).");
        ImGui::BulletText("Hex & ASCII просмотрщик с поиском байтов/строк, поиск скрытых/приклеенных файлов (Binwalk-style) + извлечение хвоста (Trailing data).");
        ImGui::BulletText("Разбор PNG чанков (IHDR/tEXt/iTXt/CRC32), PCAP-пакетов и живой StegSolve визуализатор битовых плоскостей + LSB-экстрактор.");
        ImGui::EndChild();
        ImGui::PopStyleColor();
        return;
    }

    const auto& r = for_report_;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCardAccent);
    ImGui::BeginChild("##FOR_META_STRIP", ImVec2(0, 92.0f * ui_scale_), ImGuiChildFlags_Borders | ImGuiChildFlags_ResizeY);
    ImGui::TextColored(colors::NeonGreen, "%s", r.file_name.c_str());
    ImGui::SameLine();
    DrawStatusPill(r.detected_type.c_str(), colors::NeonCyan);
    if (r.extension_mismatch) {
        ImGui::SameLine();
        DrawStatusPill("EXT MISMATCH!", colors::NeonRed);
    }
    if (!r.flag_hits.empty()) {
        ImGui::SameLine();
        char fb[32];
        std::snprintf(fb, sizeof(fb), "FLAGS: %zu", r.flag_hits.size());
        DrawStatusPill(fb, colors::NeonGreen);
    }
    if (r.trailing_bytes > 0) {
        ImGui::SameLine();
        char tb[48];
        std::snprintf(tb, sizeof(tb), "TRAILING: +%zu B", r.trailing_bytes);
        DrawStatusPill(tb, colors::NeonAmber);
    }

    ImGui::Text("Size: %zu B  |  Entropy: %.3f / 8.0 (%s)  |  CRC32: %08X",
                r.file_size, r.shannon_entropy, r.entropy_verdict.c_str(), r.crc32);
    ImGui::TextColored(colors::TextMuted, "MD5: %s  |  SHA256: %s", r.md5_hex.c_str(), r.sha256_hex.c_str());
    ImGui::PlotHistogram("##FOR_ENT", r.entropy_buckets.data(), 64, 0, "Entropy Map (0..8 bits/byte)", 0.0f, 8.0f,
                         ImVec2(ImGui::GetContentRegionAvail().x, 26.0f * ui_scale_));
    ImGui::EndChild();
    ImGui::PopStyleColor();

    const float total_w = ImGui::GetContentRegionAvail().x;
    const float avail_h = (std::max)(220.0f * ui_scale_, ImGui::GetContentRegionAvail().y);
    if (for_split_left_w_ <= 10.0f) for_split_left_w_ = total_w * 0.60f;
    for_split_left_w_ = std::clamp(for_split_left_w_, 280.0f * ui_scale_, (std::max)(300.0f * ui_scale_, total_w - 240.0f * ui_scale_));

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##FOR_LEFT_PANE", ImVec2(for_split_left_w_, avail_h), ImGuiChildFlags_Borders);

    if (ImGui::BeginTabBar("##FOR_TABS")) {
        if (ImGui::BeginTabItem("Hex & Search")) {
            ImGui::SetNextItemWidth(200.0f * ui_scale_);
            bool do_find = ImGui::InputTextWithHint("##FOR_SRCH", for_search_hex_ ? "Hex: 50 4B 03 04" : "ASCII: flag{", for_search_buf_, sizeof(for_search_buf_), ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            ImGui::Checkbox("Hex", &for_search_hex_);
            ImGui::SameLine();
            if (ImGui::SmallButton("Найти") || do_find) {
                for_search_hits_ = ctf_forensics::SearchBytes(r.bytes, for_search_buf_, for_search_hex_);
                if (!for_search_hits_.empty()) {
                    for_hex_jump_offset_ = for_search_hits_.front();
                    for_hex_need_scroll_ = true;
                }
            }
            if (!for_search_hits_.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(colors::NeonGreen, "Hits: %zu", for_search_hits_.size());
                for (size_t hi = 0; hi < (std::min<size_t>)(for_search_hits_.size(), 6); ++hi) {
                    ImGui::SameLine();
                    char hb[32];
                    std::snprintf(hb, sizeof(hb), "0x%zX##H%zu", for_search_hits_[hi], hi);
                    if (ImGui::SmallButton(hb)) {
                        for_hex_jump_offset_ = for_search_hits_[hi];
                        for_hex_need_scroll_ = true;
                    }
                }
            }

            ImGui::Separator();
            ImGui::BeginChild("##FOR_HEX_SCROLL", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
            if (mono_font_) ImGui::PushFont(mono_font_);
            const size_t total_lines = (r.bytes.size() + 15) / 16;
            if (for_hex_need_scroll_) {
                const float line_h = ImGui::GetTextLineHeightWithSpacing();
                ImGui::SetScrollY(static_cast<float>(for_hex_jump_offset_ / 16) * line_h);
                for_hex_need_scroll_ = false;
            }
            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(total_lines));
            while (clipper.Step()) {
                for (int line = clipper.DisplayStart; line < clipper.DisplayEnd; ++line) {
                    const size_t base = static_cast<size_t>(line) * 16;
                    char row[128];
                    int p = std::snprintf(row, sizeof(row), "%08zX: ", base);
                    for (size_t k = 0; k < 16; ++k) {
                        if (base + k < r.bytes.size()) {
                            p += std::snprintf(row + p, sizeof(row) - static_cast<size_t>(p), "%02X ", r.bytes[base + k]);
                        } else {
                            p += std::snprintf(row + p, sizeof(row) - static_cast<size_t>(p), "   ");
                        }
                        if (k == 7) row[p++] = ' ';
                    }
                    row[p++] = '|';
                    row[p++] = ' ';
                    for (size_t k = 0; k < 16 && base + k < r.bytes.size(); ++k) {
                        const uint8_t b = r.bytes[base + k];
                        row[p++] = (b >= 0x20 && b <= 0x7E) ? static_cast<char>(b) : '.';
                    }
                    row[p] = '\0';
                    const bool is_hl = (for_hex_jump_offset_ >= base && for_hex_jump_offset_ < base + 16 && !for_search_hits_.empty());
                    if (is_hl) ImGui::TextColored(colors::NeonGreen, "%s", row);
                    else ImGui::TextUnformatted(row);
                }
            }
            if (mono_font_) ImGui::PopFont();
            ImGui::EndChild();
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Strings & Flags")) {
            if (!r.flag_hits.empty()) {
                ImGui::TextColored(colors::NeonGreen, "DETECTED FLAGS (%zu):", r.flag_hits.size());
                for (size_t i = 0; i < r.flag_hits.size(); ++i) {
                    ImGui::PushID(static_cast<int>(31000 + i));
                    ImGui::TextColored(colors::NeonGreen, ">> %s", r.flag_hits[i].c_str());
                    ImGui::SameLine();
                    CopyTextBtn("Copy", r.flag_hits[i], status_toast_, toast_timer_);
                    ImGui::PopID();
                }
                ImGui::Separator();
            }
            if (!r.ioc_hits.empty()) {
                ImGui::TextColored(colors::NeonCyan, "URLs / IPs / Emails (%zu):", r.ioc_hits.size());
                for (size_t i = 0; i < (std::min<size_t>)(r.ioc_hits.size(), 15); ++i) {
                    ImGui::BulletText("%s", r.ioc_hits[i].c_str());
                }
                ImGui::Separator();
            }
            ImGui::SetNextItemWidth(220.0f * ui_scale_);
            ImGui::InputTextWithHint("##FOR_STR_F", "Фильтр строк...", for_str_filter_buf_, sizeof(for_str_filter_buf_));
            ImGui::SameLine();
            ImGui::TextColored(colors::TextMuted, "Всего строк: %zu", r.ascii_strings.size());

            ImGui::BeginChild("##FOR_STR_LIST", ImVec2(0, 0), ImGuiChildFlags_None);
            const std::string fl = utils::ToLowerAscii(for_str_filter_buf_);
            for (size_t i = 0; i < r.ascii_strings.size(); ++i) {
                if (!fl.empty() && !utils::ContainsInsensitive(r.ascii_strings[i], fl)) continue;
                ImGui::PushID(static_cast<int>(32000 + i));
                if (ImGui::Selectable(r.ascii_strings[i].c_str(), false)) {
                    ImGui::SetClipboardText(r.ascii_strings[i].c_str());
                    status_toast_ = "Строка скопирована";
                    toast_timer_ = 1.4f;
                }
                ImGui::PopID();
            }
            ImGui::EndChild();
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Carving & Trailing")) {
            if (r.trailing_bytes > 0) {
                ImGui::TextColored(colors::NeonAmber, "TRAILING DATA AFTER EOF: offset 0x%zX (%zu bytes)", r.trailing_offset, r.trailing_bytes);
                ImGui::TextWrapped("Preview: %s", r.trailing_preview.c_str());
                if (ImGui::SmallButton("Извлечь хвост в файл...")) {
                    for_extract_offset_ = r.trailing_offset;
                    for_extract_len_ = r.trailing_bytes;
                    for_extract_default_name_ = "trailing_data.bin";
                    pending_dialog_ = PendingDialog::SaveExtractedSlice;
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Перейти в Hex##TR")) {
                    for_hex_jump_offset_ = r.trailing_offset;
                    for_hex_need_scroll_ = true;
                }
                ImGui::Separator();
            }
            ImGui::TextColored(colors::NeonCyan, "Embedded Signatures (%zu):", r.embedded.size());
            if (ImGui::BeginTable("##FOR_CARV", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, 90.0f * ui_scale_);
                ImGui::TableSetupColumn("Format", ImGuiTableColumnFlags_WidthFixed, 125.0f * ui_scale_);
                ImGui::TableSetupColumn("Note", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 125.0f * ui_scale_);
                ImGui::TableHeadersRow();
                for (size_t i = 0; i < r.embedded.size(); ++i) {
                    const auto& e = r.embedded[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(33000 + i));
                    ImGui::TableNextColumn(); ImGui::Text("0x%zX", e.offset);
                    ImGui::TableNextColumn(); ImGui::TextColored(colors::NeonGreen, "%s", e.signature_name.c_str());
                    ImGui::TableNextColumn(); ImGui::TextUnformatted(e.note.c_str());
                    ImGui::TableNextColumn();
                    if (ImGui::SmallButton("Extract")) {
                        for_extract_offset_ = e.offset;
                        for_extract_len_ = e.size_hint;
                        for_extract_default_name_ = "carved_" + std::to_string(e.offset) + "." + e.extension;
                        pending_dialog_ = PendingDialog::SaveExtractedSlice;
                    }
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Hex")) {
                        for_hex_jump_offset_ = e.offset;
                        for_hex_need_scroll_ = true;
                    }
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }

        if (!r.png_chunks.empty() && ImGui::BeginTabItem("PNG Chunks")) {
            if (!r.png_text_meta.empty()) {
                ImGui::TextColored(colors::NeonGreen, "PNG Text Metadata (%zu):", r.png_text_meta.size());
                for (const auto& [k, v] : r.png_text_meta) {
                    ImGui::BulletText("%s = %s", k.c_str(), v.c_str());
                }
                ImGui::Separator();
            }
            if (ImGui::BeginTable("##FOR_PNG", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, 80.0f * ui_scale_);
                ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 56.0f * ui_scale_);
                ImGui::TableSetupColumn("Length", ImGuiTableColumnFlags_WidthFixed, 76.0f * ui_scale_);
                ImGui::TableSetupColumn("CRC32", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);
                ImGui::TableSetupColumn("Details", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                for (const auto& ch : r.png_chunks) {
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn(); ImGui::Text("0x%zX", ch.offset);
                    ImGui::TableNextColumn(); ImGui::TextColored(colors::NeonCyan, "%s", ch.type.c_str());
                    ImGui::TableNextColumn(); ImGui::Text("%u", ch.length);
                    ImGui::TableNextColumn(); ImGui::TextColored(ch.crc_ok ? colors::NeonGreen : colors::NeonRed, "%s", ch.crc_ok ? "OK" : "BAD");
                    ImGui::TableNextColumn(); ImGui::TextWrapped("%s", ch.details.c_str());
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }

        if (r.pcap.is_pcap && ImGui::BeginTabItem("PCAP Traffic")) {
            ImGui::TextColored(colors::NeonGreen, "PCAP Packets: %u | IPv4: %u | TCP: %u | UDP: %u | ICMP: %u",
                               r.pcap.total_packets, r.pcap.ipv4_packets, r.pcap.tcp_packets, r.pcap.udp_packets, r.pcap.icmp_packets);
            ImGui::Separator();
            if (!r.pcap.flag_hits.empty()) {
                ImGui::TextColored(colors::NeonGreen, "Flags in Packets:");
                for (const auto& f : r.pcap.flag_hits) ImGui::BulletText("%s", f.c_str());
            }
            ImGui::TextColored(colors::NeonCyan, "HTTP Snippets (%zu):", r.pcap.http_snippets.size());
            for (const auto& hs : r.pcap.http_snippets) ImGui::BulletText("%s", hs.c_str());
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();

    ImGui::SameLine(0.0f, 0.0f);
    DrawVSplitter("##FOR_VSPLIT", for_split_left_w_, 280.0f * ui_scale_, 240.0f * ui_scale_, total_w, avail_h, total_w * 0.60f);
    ImGui::SameLine(0.0f, 0.0f);

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##FOR_RIGHT_STEGO", ImVec2(0, avail_h), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::NeonCyan, "BIT-PLANE VISUALIZER & LSB STEGO");
    ImGui::Separator();
    if (for_image_.rgba.empty()) {
        ImGui::TextColored(colors::TextMuted, "Загрузите изображение (PNG/BMP/JPG/GIF), чтобы включить визуализатор битовых плоскостей и извлечение LSB.");
    } else {
        static constexpr const char* kPlaneModes[] = {
            "Red Bit 0 (LSB)", "Green Bit 0 (LSB)", "Blue Bit 0 (LSB)", "Alpha Bit 0 (LSB)",
            "RGB Combined LSB", "RGB Bit 1", "RGB Bit 2", "RGB Bit 7 (MSB)", "Inverted Colors", "Channel XOR"
        };
        ImGui::SetNextItemWidth(175.0f * ui_scale_);
        if (ImGui::Combo("Plane", &for_plane_mode_, kPlaneModes, 10)) {
            UpdateForensicsBitPlaneTexture();
        }
        if (for_plane_srv_ && for_plane_w_ > 0 && for_plane_h_ > 0) {
            const float mw = (std::max)(80.0f, ImGui::GetContentRegionAvail().x - 6.0f);
            const float mh = (std::min)(250.0f * ui_scale_, avail_h * 0.48f);
            const float asp = static_cast<float>(for_plane_w_) / static_cast<float>(for_plane_h_);
            float dw = mw;
            float dh = dw / (std::max)(0.05f, asp);
            if (dh > mh) { dh = mh; dw = dh * asp; }
            ImGui::Image(static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(for_plane_srv_)), ImVec2(dw, dh));
        }

        ImGui::Separator();
        static constexpr const char* kLsbCh[] = {"Red", "Green", "Blue", "Alpha", "RGB"};
        ImGui::SetNextItemWidth(80.0f * ui_scale_);
        bool lsb_chg = ImGui::Combo("Ch##LSB", &for_lsb_channel_, kLsbCh, 5);
        ImGui::SameLine();
        ImGui::SetNextItemWidth(70.0f * ui_scale_);
        if (ImGui::SliderInt("Bit", &for_lsb_bit_, 0, 7)) lsb_chg = true;
        ImGui::SameLine();
        if (ImGui::SmallButton("Extract LSB") || lsb_chg) {
            for_lsb_res_ = ctf_forensics::ExtractLsbText(for_image_, for_lsb_channel_, for_lsb_bit_);
        }
        if (!for_lsb_res_.magic_hint.empty()) {
            ImGui::TextColored(colors::NeonCyan, "LSB Stream Magic: %s", for_lsb_res_.magic_hint.c_str());
        }
        if (!for_lsb_res_.flag_hits.empty()) {
            for (const auto& fh : for_lsb_res_.flag_hits) {
                ImGui::TextColored(colors::NeonGreen, "LSB FLAG: %s", fh.c_str());
            }
        }
        if (!for_lsb_res_.printable_preview.empty()) {
            ImGui::TextColored(colors::TextMuted, "LSB Preview:");
            if (mono_font_) ImGui::PushFont(mono_font_);
            ImGui::TextWrapped("%s", for_lsb_res_.printable_preview.c_str());
            if (mono_font_) ImGui::PopFont();
        }
        if (!for_lsb_res_.detected_strings.empty()) {
            ImGui::TextColored(colors::NeonAmber, "LSB Readable Strings (%zu):", for_lsb_res_.detected_strings.size());
            for (size_t i = 0; i < (std::min<size_t>)(for_lsb_res_.detected_strings.size(), 10); ++i) {
                ImGui::BulletText("%s", for_lsb_res_.detected_strings[i].c_str());
            }
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderDomainCrypto() {
    DrawSectionHeader("CRYPTO", "CYBERCHEF ENCODING, MAGIC AUTO-DECODE, CLASSICAL CIPHERS, XOR, HASHES & RSA MATH", mono_font_);

    if (ImGui::BeginTabBar("##CRY_TABS")) {
        if (ImGui::BeginTabItem("Encode / Decode & Magic")) {
            const float total_w = ImGui::GetContentRegionAvail().x;
            const float avail_h = (std::max)(240.0f * ui_scale_, ImGui::GetContentRegionAvail().y);
            if (cry_split_left_w_ <= 10.0f) cry_split_left_w_ = total_w * 0.48f;
            cry_split_left_w_ = std::clamp(cry_split_left_w_, 240.0f * ui_scale_, (std::max)(260.0f * ui_scale_, total_w - 240.0f * ui_scale_));

            ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
            ImGui::BeginChild("##CRY_IN_PANE", ImVec2(cry_split_left_w_, avail_h), ImGuiChildFlags_Borders);
            ImGui::TextColored(colors::NeonCyan, "INPUT");
            ImGui::SameLine();
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.06f, 0.56f, 0.36f, 0.94f));
            if (ImGui::SmallButton("MAGIC AUTO-DECODE")) {
                cry_magic_res_ = ctf_crypto::MagicAutoDecode(cry_input_buf_);
                SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), cry_magic_res_.final_text);
            }
            ImGui::PopStyleColor();
            ImGui::SameLine();
            if (ImGui::SmallButton("Swap In <-> Out")) {
                std::string tmp(cry_input_buf_);
                SetTextBuf(cry_input_buf_, sizeof(cry_input_buf_), cry_output_buf_);
                SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), tmp);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Clear")) {
                cry_input_buf_[0] = '\0';
                cry_output_buf_[0] = '\0';
                cry_magic_res_ = {};
            }
            ImGui::Separator();

            if (mono_font_) ImGui::PushFont(mono_font_);
            ImGui::InputTextMultiline("##CRY_IN", cry_input_buf_, sizeof(cry_input_buf_),
                                      ImVec2(-1.0f, (std::max)(120.0f * ui_scale_, avail_h - 190.0f * ui_scale_)));
            if (mono_font_) ImGui::PopFont();

            auto apply_op = [&](const std::string& r) { SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), r); };
            if (ImGui::SmallButton("Base64 Enc")) apply_op(ctf_crypto::Base64EncodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Base64 Dec")) apply_op(ctf_crypto::Base64DecodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Base32 Enc")) apply_op(ctf_crypto::Base32EncodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Base32 Dec")) apply_op(ctf_crypto::Base32DecodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Base58 Enc")) apply_op(ctf_crypto::Base58EncodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Base58 Dec")) apply_op(ctf_crypto::Base58DecodeStr(cry_input_buf_));

            if (ImGui::SmallButton("Hex Enc")) apply_op(ctf_crypto::HexEncodeStr(cry_input_buf_, false));
            ImGui::SameLine();
            if (ImGui::SmallButton("Hex Dec")) apply_op(ctf_crypto::HexDecodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Bin Enc")) apply_op(ctf_crypto::BinaryEncodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Bin Dec")) apply_op(ctf_crypto::BinaryDecodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("DecASCII Enc")) apply_op(ctf_crypto::DecimalAsciiEncodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("DecASCII Dec")) apply_op(ctf_crypto::DecimalAsciiDecodeStr(cry_input_buf_));

            if (ImGui::SmallButton("URL Enc")) apply_op(utils::UrlEncode(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("URL Dec")) apply_op(ctf_crypto::UrlDecodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("HTML Dec")) apply_op(ctf_crypto::HtmlEntityDecodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Morse Enc")) apply_op(ctf_crypto::MorseEncodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Morse Dec")) apply_op(ctf_crypto::MorseDecodeStr(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Reverse")) apply_op(ctf_crypto::ReverseStr(cry_input_buf_));

            ImGui::EndChild();
            ImGui::PopStyleColor();

            ImGui::SameLine(0.0f, 0.0f);
            DrawVSplitter("##CRY_VSPLIT", cry_split_left_w_, 240.0f * ui_scale_, 240.0f * ui_scale_, total_w, avail_h, total_w * 0.48f);
            ImGui::SameLine(0.0f, 0.0f);

            ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
            ImGui::BeginChild("##CRY_OUT_PANE", ImVec2(0, avail_h), ImGuiChildFlags_Borders);
            ImGui::TextColored(colors::NeonGreen, "OUTPUT");
            ImGui::SameLine();
            CopyTextBtn("Copy Output", cry_output_buf_, status_toast_, toast_timer_);
            ImGui::Separator();
            if (mono_font_) ImGui::PushFont(mono_font_);
            const float out_h = cry_magic_res_.steps.empty()
                ? -1.0f
                : (std::max)(120.0f * ui_scale_, avail_h * 0.55f);
            ImGui::InputTextMultiline("##CRY_OUT", cry_output_buf_, sizeof(cry_output_buf_), ImVec2(-1.0f, out_h));
            if (mono_font_) ImGui::PopFont();

            if (!cry_magic_res_.steps.empty()) {
                ImGui::Spacing();
                ImGui::TextColored(colors::NeonCyan, "MAGIC DECODE CHAIN (%zu steps):", cry_magic_res_.steps.size());
                for (size_t i = 0; i < cry_magic_res_.steps.size(); ++i) {
                    ImGui::BulletText("[%zu] %s -> %s",
                                      i + 1,
                                      cry_magic_res_.steps[i].method.c_str(),
                                      utils::SanitizeSingleLine(cry_magic_res_.steps[i].output, 120).c_str());
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Ciphers & XOR")) {
            ImGui::TextColored(colors::TextMuted, "Input text / hex ciphertext:");
            ImGui::InputTextMultiline("##CIPH_IN", cry_input_buf_, sizeof(cry_input_buf_), ImVec2(-1.0f, 75.0f * ui_scale_));

            ImGui::SetNextItemWidth(75.0f * ui_scale_);
            ImGui::SliderInt("ROT", &cry_caesar_shift_, 1, 25);
            ImGui::SameLine();
            if (ImGui::SmallButton("Caesar Shift")) SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), ctf_crypto::CaesarShift(cry_input_buf_, cry_caesar_shift_));
            ImGui::SameLine();
            if (ImGui::SmallButton("All 25 ROTs")) cry_candidates_ = ctf_crypto::CaesarAllShifts(cry_input_buf_);
            ImGui::SameLine();
            if (ImGui::SmallButton("ROT13")) SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), ctf_crypto::CaesarShift(cry_input_buf_, 13));
            ImGui::SameLine();
            if (ImGui::SmallButton("ROT47")) SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), ctf_crypto::Rot47Transform(cry_input_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Atbash")) SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), ctf_crypto::AtbashTransform(cry_input_buf_));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(65.0f * ui_scale_);
            ImGui::SliderInt("Rails", &cry_rail_count_, 2, 10);
            ImGui::SameLine();
            if (ImGui::SmallButton("RailFence Dec")) SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), ctf_crypto::RailFenceDecode(cry_input_buf_, cry_rail_count_));

            ImGui::SetNextItemWidth(190.0f * ui_scale_);
            ImGui::InputTextWithHint("##CIPH_KEY", "Ключ (Vigenere / XOR)", cry_key_buf_, sizeof(cry_key_buf_));
            ImGui::SameLine();
            if (ImGui::SmallButton("Vigenere Dec")) SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), ctf_crypto::VigenereTransform(cry_input_buf_, cry_key_buf_, true));
            ImGui::SameLine();
            if (ImGui::SmallButton("Vigenere Enc")) SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_), ctf_crypto::VigenereTransform(cry_input_buf_, cry_key_buf_, false));
            ImGui::SameLine();
            ImGui::Checkbox("InHex", &cry_xor_in_hex_);
            ImGui::SameLine();
            ImGui::Checkbox("KeyHex", &cry_xor_key_hex_);
            ImGui::SameLine();
            ImGui::Checkbox("OutHex", &cry_xor_out_hex_);
            ImGui::SameLine();
            if (ImGui::SmallButton("XOR Key")) {
                SetTextBuf(cry_output_buf_, sizeof(cry_output_buf_),
                           ctf_crypto::XorTransform(cry_input_buf_, cry_key_buf_, cry_xor_in_hex_, cry_xor_key_hex_, cry_xor_out_hex_));
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("1-Byte XOR Freq")) {
                cry_candidates_ = ctf_crypto::AnalyzeSingleByteXor(cry_input_buf_, cry_xor_in_hex_, 15);
            }

            ImGui::InputTextMultiline("##CIPH_OUT", cry_output_buf_, sizeof(cry_output_buf_), ImVec2(-1.0f, 70.0f * ui_scale_));

            if (!cry_candidates_.empty()) {
                ImGui::Separator();
                if (ImGui::BeginTable("##CIPH_CAND", 4, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                    ImGui::TableSetupScrollFreeze(0, 1);
                    ImGui::TableSetupColumn("Key / Shift", ImGuiTableColumnFlags_WidthFixed, 105.0f * ui_scale_);
                    ImGui::TableSetupColumn("Score", ImGuiTableColumnFlags_WidthFixed, 64.0f * ui_scale_);
                    ImGui::TableSetupColumn("Result", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Copy", ImGuiTableColumnFlags_WidthFixed, 58.0f * ui_scale_);
                    ImGui::TableHeadersRow();
                    for (size_t i = 0; i < cry_candidates_.size(); ++i) {
                        const auto& c = cry_candidates_[i];
                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(35000 + i));
                        ImGui::TableNextColumn(); ImGui::TextColored(c.has_flag ? colors::NeonGreen : colors::NeonCyan, "%s", c.label.c_str());
                        ImGui::TableNextColumn(); ImGui::Text("%.1f", c.score);
                        ImGui::TableNextColumn(); ImGui::TextColored(c.has_flag ? colors::NeonGreen : colors::TextPrimary, "%s", utils::SanitizeSingleLine(c.text, 160).c_str());
                        ImGui::TableNextColumn(); CopyTextBtn("Copy", c.text, status_toast_, toast_timer_);
                        ImGui::PopID();
                    }
                    ImGui::EndTable();
                }
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Hashes & Identifier")) {
            bool h_chg = ImGui::InputTextMultiline("##HASH_IN", cry_input_buf_, sizeof(cry_input_buf_), ImVec2(-1.0f, 70.0f * ui_scale_));
            ImGui::SetNextItemWidth(240.0f * ui_scale_);
            bool k_chg = ImGui::InputTextWithHint("##HMAC_K", "HMAC-SHA256 Key (опционально)", cry_hmac_key_buf_, sizeof(cry_hmac_key_buf_));
            ImGui::SameLine();
            if (ImGui::Button("Вычислить хэши") || h_chg || k_chg) {
                cry_hashes_ = ctf_crypto::ComputeAllHashes(cry_input_buf_, cry_hmac_key_buf_);
            }
            if (!cry_hashes_.md5.empty()) {
                if (ImGui::BeginTable("##HASH_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
                    ImGui::TableSetupColumn("Alg", ImGuiTableColumnFlags_WidthFixed, 110.0f * ui_scale_);
                    ImGui::TableSetupColumn("Digest", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Copy", ImGuiTableColumnFlags_WidthFixed, 58.0f * ui_scale_);
                    auto row = [&](const char* a, const std::string& v, int id) {
                        if (v.empty()) return;
                        ImGui::TableNextRow();
                        ImGui::PushID(id);
                        ImGui::TableNextColumn(); ImGui::TextColored(colors::NeonCyan, "%s", a);
                        ImGui::TableNextColumn(); ImGui::TextUnformatted(v.c_str());
                        ImGui::TableNextColumn(); CopyTextBtn("Copy", v, status_toast_, toast_timer_);
                        ImGui::PopID();
                    };
                    row("MD5", cry_hashes_.md5, 36001);
                    row("SHA-1", cry_hashes_.sha1, 36002);
                    row("SHA-256", cry_hashes_.sha256, 36003);
                    row("SHA-512", cry_hashes_.sha512, 36004);
                    row("CRC32", cry_hashes_.crc32, 36005);
                    row("HMAC-SHA256", cry_hashes_.hmac_sha256, 36006);
                    ImGui::EndTable();
                }
            }
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::TextColored(colors::NeonCyan, "HASH FORMAT IDENTIFIER");
            ImGui::SetNextItemWidth(420.0f * ui_scale_);
            bool id_chg = ImGui::InputTextWithHint("##HASH_ID_IN", "Вставьте хэш ($2b$..., 32/40/64/128 hex, eyJ...)", cry_hash_id_buf_, sizeof(cry_hash_id_buf_));
            ImGui::SameLine();
            if (ImGui::Button("Определить") || id_chg) {
                cry_hash_id_res_ = ctf_crypto::IdentifyHashFormat(cry_hash_id_buf_);
            }
            for (const auto& rline : cry_hash_id_res_) {
                ImGui::BulletText("%s", rline.c_str());
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Base Converter & RSA Math")) {
            ImGui::TextColored(colors::NeonCyan, "NUMBER BASE CONVERTER (Dec / 0xHex / 0bBin / 0oOct -> ASCII)");
            ImGui::SetNextItemWidth(300.0f * ui_scale_);
            bool bc = ImGui::InputTextWithHint("##BASE_IN", "42 или 0x666c6167 или 0b101010", cry_base_in_buf_, sizeof(cry_base_in_buf_));
            ImGui::SameLine();
            if (ImGui::Button("Convert") || bc) {
                cry_base_res_ = ctf_crypto::ConvertNumberBase(cry_base_in_buf_);
            }
            if (cry_base_res_.ok) {
                ImGui::Text("DEC: %s  |  HEX: %s  |  OCT: %s", cry_base_res_.dec_str.c_str(), cry_base_res_.hex_str.c_str(), cry_base_res_.oct_str.c_str());
                ImGui::Text("BIN: %s", cry_base_res_.bin_str.c_str());
                ImGui::TextColored(colors::NeonGreen, "ASCII: %s", cry_base_res_.ascii_str.c_str());
            }

            ImGui::Spacing();
            ImGui::Separator();
            ImGui::TextColored(colors::NeonCyan, "MODULAR ARITHMETIC / EDUCATIONAL RSA CALCULATOR (64-bit)");
            ImGui::SetNextItemWidth(160.0f * ui_scale_); ImGui::InputTextWithHint("p", "61", cry_rsa_p_buf_, sizeof(cry_rsa_p_buf_));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(160.0f * ui_scale_); ImGui::InputTextWithHint("q", "53", cry_rsa_q_buf_, sizeof(cry_rsa_q_buf_));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(130.0f * ui_scale_); ImGui::InputTextWithHint("e", "17", cry_rsa_e_buf_, sizeof(cry_rsa_e_buf_));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(180.0f * ui_scale_); ImGui::InputTextWithHint("c (opt)", "2790", cry_rsa_c_buf_, sizeof(cry_rsa_c_buf_));
            ImGui::SameLine();
            if (ImGui::Button("Compute RSA")) {
                uint64_t p = std::strtoull(cry_rsa_p_buf_, nullptr, 0);
                uint64_t q = std::strtoull(cry_rsa_q_buf_, nullptr, 0);
                uint64_t e = std::strtoull(cry_rsa_e_buf_, nullptr, 0);
                bool has_c = !utils::Trim(cry_rsa_c_buf_).empty();
                uint64_t c = has_c ? std::strtoull(cry_rsa_c_buf_, nullptr, 0) : 0;
                cry_rsa_res_ = ctf_crypto::ComputeRsaMath(p, q, e, c, has_c);
            }
            if (!cry_rsa_res_.error.empty()) {
                ImGui::TextColored(colors::NeonRed, "%s", cry_rsa_res_.error.c_str());
            } else if (cry_rsa_res_.ok) {
                ImGui::Text("n = %llu  |  phi(n) = %llu  |  d = %llu",
                            static_cast<unsigned long long>(cry_rsa_res_.n),
                            static_cast<unsigned long long>(cry_rsa_res_.phi),
                            static_cast<unsigned long long>(cry_rsa_res_.d));
                if (cry_rsa_res_.has_decrypted) {
                    ImGui::TextColored(colors::NeonGreen, "m = c^d mod n = %llu  (%s  |  ASCII: %s)",
                                       static_cast<unsigned long long>(cry_rsa_res_.decrypted_m),
                                       cry_rsa_res_.decrypted_hex.c_str(),
                                       cry_rsa_res_.decrypted_ascii.c_str());
                }
            }
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }
}

void AppGui::RenderDomainMisc() {
    DrawSectionHeader("MISC / NET", "PE/ELF BINARY INSPECTOR, FLAG/IOC EXTRACTOR, TCP SERVICE DIAGNOSTICS & SCRATCHPAD", mono_font_);

    const float total_w = ImGui::GetContentRegionAvail().x;
    const float avail_h = (std::max)(240.0f * ui_scale_, ImGui::GetContentRegionAvail().y);
    if (misc_split_left_w_ <= 10.0f) misc_split_left_w_ = total_w * 0.65f;
    misc_split_left_w_ = std::clamp(misc_split_left_w_, 280.0f * ui_scale_, (std::max)(300.0f * ui_scale_, total_w - 220.0f * ui_scale_));

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##MISC_LEFT", ImVec2(misc_split_left_w_, avail_h), ImGuiChildFlags_Borders);

    if (ImGui::BeginTabBar("##MISC_TABS")) {
        if (ImGui::BeginTabItem("Binary Inspector (PE/ELF)")) {
            if (ImGui::Button("Открыть EXE / DLL / ELF...")) {
                pending_dialog_ = PendingDialog::OpenAnyFile;
            }
            ImGui::SameLine();
            ImGui::TextColored(colors::TextMuted, "Файл: %s", for_report_.file_name.empty() ? "<не загружен>" : for_report_.file_name.c_str());
            ImGui::Separator();

            if (!misc_bin_res_.ok) {
                ImGui::TextColored(colors::TextMuted, "%s",
                                   misc_bin_res_.error.empty() ? "Откройте бинарник PE или ELF (или перетащите файл в окно)." : misc_bin_res_.error.c_str());
            } else {
                ImGui::TextColored(colors::NeonGreen, "%s  |  Arch: %s  |  Type: %s",
                                   misc_bin_res_.format.c_str(), misc_bin_res_.architecture.c_str(), misc_bin_res_.binary_type.c_str());
                ImGui::Text("Entry Point: 0x%llX", static_cast<unsigned long long>(misc_bin_res_.entry_point));
                for (const auto& m : misc_bin_res_.mitigations) ImGui::BulletText("%s", m.c_str());
                for (const auto& n : misc_bin_res_.notes) ImGui::TextColored(colors::NeonAmber, "  ! %s", n.c_str());
                ImGui::Spacing();
                if (ImGui::BeginTable("##BIN_SEC", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                    ImGui::TableSetupScrollFreeze(0, 1);
                    ImGui::TableSetupColumn("Section", ImGuiTableColumnFlags_WidthFixed, 95.0f * ui_scale_);
                    ImGui::TableSetupColumn("VirtAddr", ImGuiTableColumnFlags_WidthFixed, 100.0f * ui_scale_);
                    ImGui::TableSetupColumn("RawSize", ImGuiTableColumnFlags_WidthFixed, 85.0f * ui_scale_);
                    ImGui::TableSetupColumn("Perms", ImGuiTableColumnFlags_WidthFixed, 55.0f * ui_scale_);
                    ImGui::TableSetupColumn("Entropy", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableHeadersRow();
                    for (const auto& s : misc_bin_res_.sections) {
                        ImGui::TableNextRow();
                        ImGui::TableNextColumn(); ImGui::TextColored(colors::NeonCyan, "%s", s.name.c_str());
                        ImGui::TableNextColumn(); ImGui::Text("0x%llX", static_cast<unsigned long long>(s.virtual_addr));
                        ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(s.raw_size));
                        ImGui::TableNextColumn(); ImGui::Text("%s", s.permissions.c_str());
                        ImGui::TableNextColumn(); ImGui::TextColored(s.entropy >= 7.2 ? colors::NeonAmber : colors::TextPrimary, "%.2f", s.entropy);
                    }
                    ImGui::EndTable();
                }
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Flag & IOC Extractor")) {
            ImGui::SetNextItemWidth(160.0f * ui_scale_);
            ImGui::InputTextWithHint("##FLAG_PREF", "Префикс флага (CTF)", misc_flag_prefix_buf_, sizeof(misc_flag_prefix_buf_));
            ImGui::SameLine();
            if (ImGui::Button("Извлечь паттерны")) {
                misc_pat_res_ = ctf_misc::ExtractPatternsFromText(misc_pattern_in_buf_, misc_flag_prefix_buf_);
            }
            ImGui::InputTextMultiline("##PAT_IN", misc_pattern_in_buf_, sizeof(misc_pattern_in_buf_), ImVec2(-1.0f, 115.0f * ui_scale_));
            ImGui::Separator();

            auto show_bucket = [&](const char* title, const std::vector<std::string>& items, const ImVec4& col) {
                if (items.empty()) return;
                ImGui::TextColored(col, "%s (%zu):", title, items.size());
                for (const auto& it : items) ImGui::BulletText("%s", it.c_str());
            };
            show_bucket("FLAGS", misc_pat_res_.flags, colors::NeonGreen);
            show_bucket("JWTs", misc_pat_res_.jwts, colors::NeonPurple);
            show_bucket("URLs", misc_pat_res_.urls, colors::NeonCyan);
            show_bucket("IPv4", misc_pat_res_.ips, colors::NeonAmber);
            show_bucket("Emails", misc_pat_res_.emails, colors::TextPrimary);
            show_bucket("Hashes (MD5/SHA1/SHA256)", misc_pat_res_.hashes, colors::NeonCyan);
            show_bucket("Base64 Candidates", misc_pat_res_.base64_candidates, colors::TextMuted);
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("TCP Service Banner")) {
            ImGui::SetNextItemWidth(200.0f * ui_scale_);
            ImGui::InputTextWithHint("##TCP_HOST", "host (e.g. 127.0.0.1)", misc_banner_host_buf_, sizeof(misc_banner_host_buf_));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(80.0f * ui_scale_);
            ImGui::InputInt("Port", &misc_banner_port_, 0, 0);
            ImGui::SameLine();
            if (ImGui::Button(misc_banner_running_.load() ? "..." : "Connect & Read") && !misc_banner_running_.load()) {
                StartBannerCheckRequest();
            }
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputTextWithHint("##TCP_SEND", "Опционально отправить (поддерживает \\r\\n): HEAD / HTTP/1.0\\r\\n\\r\\n", misc_banner_send_buf_, sizeof(misc_banner_send_buf_));
            ImGui::Separator();

            ctf_misc::ServiceBannerResult bc;
            {
                std::lock_guard<std::mutex> lock(misc_mtx_);
                bc = misc_banner_res_;
            }
            if (!bc.error.empty()) {
                ImGui::TextColored(colors::NeonRed, "Error: %s", bc.error.c_str());
            } else if (bc.ok) {
                ImGui::TextColored(colors::NeonGreen, "Connected to %s:%d (%lld ms, %zu bytes)",
                                   bc.host.c_str(), bc.port, bc.latency_ms, bc.banner.size());
                if (mono_font_) ImGui::PushFont(mono_font_);
                ImGui::TextWrapped("%s", bc.banner.empty() ? "<no banner received>" : bc.banner.c_str());
                if (mono_font_) ImGui::PopFont();
            }
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();

    ImGui::SameLine(0.0f, 0.0f);
    DrawVSplitter("##MISC_VSPLIT", misc_split_left_w_, 280.0f * ui_scale_, 220.0f * ui_scale_, total_w, avail_h, total_w * 0.65f);
    ImGui::SameLine(0.0f, 0.0f);

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##MISC_NOTES", ImVec2(0, avail_h), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::NeonGreen, "CTF SCRATCHPAD / NOTES");
    ImGui::SameLine();
    CopyTextBtn("Copy", misc_notes_buf_, status_toast_, toast_timer_);
    ImGui::SameLine();
    if (ImGui::SmallButton("Clear")) misc_notes_buf_[0] = '\0';
    ImGui::Separator();
    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::InputTextMultiline("##SCRATCH_TXT", misc_notes_buf_, sizeof(misc_notes_buf_), ImVec2(-1.0f, -1.0f));
    if (mono_font_) ImGui::PopFont();
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

}
