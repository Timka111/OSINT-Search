#include "ui/app_gui.hpp"
#include "core/crypto_utils.hpp"
#include "core/report_exporter.hpp"
#include "modules/domain_ip_osint.hpp"
#include "modules/email_osint.hpp"
#include "modules/phone_osint.hpp"
#include "modules/username_osint.hpp"
#include "ui/cyber_theme.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>

namespace osint::ui {

namespace {

ImVec4 StatusColor(MatchStatus st) {
    switch (st) {
        case MatchStatus::Confirmed: return colors::NeonGreen;
        case MatchStatus::Probable: return colors::NeonAmber;
        case MatchStatus::BlockedOrWaf: return colors::NeonPurple;
        case MatchStatus::Error: return colors::NeonRed;
        case MatchStatus::NotFound: return colors::TextMuted;
    }
    return colors::TextMuted;
}

ImVec4 LogColor(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Sys: return colors::NeonCyan;
        case LogLevel::Info: return colors::TextPrimary;
        case LogLevel::Hit: return colors::NeonGreen;
        case LogLevel::Warn: return colors::NeonAmber;
        case LogLevel::Err: return colors::NeonRed;
    }
    return colors::TextPrimary;
}

const char* LogPrefix(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Sys: return "SYS";
        case LogLevel::Info: return "INF";
        case LogLevel::Hit: return "HIT";
        case LogLevel::Warn: return "WRN";
        case LogLevel::Err: return "ERR";
    }
    return "INF";
}

void CopyToClipboard(const std::string& val, std::string& toast, float& timer) {
    if (val.empty()) return;
    ImGui::SetClipboardText(val.c_str());
    toast = "Скопировано в буфер обмена";
    timer = 2.0f;
}

void KeyValueRow(const char* label, const std::string& value, std::string& toast, float& timer, int id_salt, const ImVec4* val_color = nullptr) {
    ImGui::TableNextRow();
    ImGui::TableNextColumn();
    ImGui::TextColored(colors::TextMuted, "%s", label);
    ImGui::TableNextColumn();
    if (val_color) {
        ImGui::TextColored(*val_color, "%s", value.empty() ? "—" : value.c_str());
    } else {
        ImGui::TextWrapped("%s", value.empty() ? "—" : value.c_str());
    }
    ImGui::TableNextColumn();
    if (!value.empty()) {
        ImGui::PushID(id_salt);
        if (ImGui::SmallButton("Copy")) {
            CopyToClipboard(value, toast, timer);
        }
        ImGui::PopID();
    }
}

} // namespace

AppGui::AppGui(HWND hwnd, float ui_scale, ImFont* ui_font, ImFont* mono_font, ImFont* mono_big_font)
    : hwnd_(hwnd),
      ui_scale_(ui_scale > 0.5f ? ui_scale : 1.0f),
      ui_font_(ui_font),
      mono_font_(mono_font),
      mono_big_font_(mono_big_font) {
    platforms_ = username::LoadPlatforms();
    std::snprintf(input_buf_, sizeof(input_buf_), "torvalds");
    PushLog(LogLevel::Sys, "CORE", "OSINT-Search v2.0 initialized. Loaded " + std::to_string(platforms_.size()) + " username recon signatures.");
    PushLog(LogLevel::Info, "CORE", "Passive/Open-Source Intelligence mode active. Ready for target acquisition.");
}

AppGui::~AppGui() {
    AbortScan();
    JoinWorker();
}

void AppGui::PushLog(LogLevel level, const std::string& module, const std::string& msg) {
    std::lock_guard<std::mutex> lock(data_mutex_);
    logs_.push_back(LogEntry{utils::NowTimeHms(), level, module, msg});
    while (logs_.size() > 500) {
        logs_.pop_front();
    }
}

void AppGui::AbortScan() {
    if (scanning_.load()) {
        cancel_flag_.store(true);
        PushLog(LogLevel::Warn, "CTRL", "Abort signal dispatched to worker pool...");
    }
}

void AppGui::JoinWorker() {
    if (worker_.joinable()) {
        worker_.join();
    }
}

void AppGui::StartScan(TargetKind forced_kind, const std::string& raw_target) {
    const std::string target = utils::Trim(raw_target);
    if (target.empty()) {
        status_toast_ = "Введите цель (номер, ник, e-mail или домен/IP)";
        toast_timer_ = 2.5f;
        return;
    }

    if (scanning_.load()) {
        AbortScan();
    }
    JoinWorker();

    TargetKind kind = (forced_kind == TargetKind::Auto) ? utils::DetectTargetKind(target) : forced_kind;

    cancel_flag_.store(false);
    scanning_.store(true);
    progress_done_.store(0);
    progress_total_.store(0);

    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        current_session_ = ScanSession{};
        current_session_.id = next_session_id_++;
        current_session_.timestamp = utils::NowTimestamp();
        current_session_.target = target;
        current_session_.kind = kind;
        selected_hit_idx_ = -1;
        live_phase_ = "RECON ACTIVE // " + utils::TargetKindLabel(kind);
    }

    // Switch automatically to relevant module tab when triggered from Full Recon or specific tab
    if (active_tab_ == NavTab::FullRecon) {
        // Stay on FullRecon where summary updates live, or user can inspect detailed tabs
    } else if (kind == TargetKind::Phone && active_tab_ != NavTab::PhoneIntel) {
        active_tab_ = NavTab::PhoneIntel;
    } else if (kind == TargetKind::Username && active_tab_ != NavTab::UserHunter) {
        active_tab_ = NavTab::UserHunter;
    } else if (kind == TargetKind::Email && active_tab_ != NavTab::EmailIntel) {
        active_tab_ = NavTab::EmailIntel;
    } else if (kind == TargetKind::DomainOrIp && active_tab_ != NavTab::NetWhois) {
        active_tab_ = NavTab::NetWhois;
    }

    PushLog(LogLevel::Sys, "DISPATCH", "Target locked: [" + target + "] -> Mode: " + utils::TargetKindLabel(kind));

    const AppSettings cfg = settings_;
    const auto platforms_snapshot = platforms_;

    worker_ = std::thread([this, target, kind, cfg, platforms_snapshot]() {
        const auto t0 = std::chrono::steady_clock::now();

        if (kind == TargetKind::Phone) {
            {
                std::lock_guard<std::mutex> lock(data_mutex_);
                live_phase_ = "ANALYZING NUMBER PLAN & PREFIXES";
            }
            progress_total_.store(1);
            PhoneIntel p = phone::AnalyzePhoneNumber(target);
            progress_done_.store(1);
            {
                std::lock_guard<std::mutex> lock(data_mutex_);
                current_session_.has_phone = true;
                current_session_.phone = p;
            }
            PushLog(LogLevel::Hit, "PHONE",
                    "Decoded " + p.normalized_e164 + " -> " + p.country_name + " | " + p.operator_name + " | " + p.region);
        } else if (kind == TargetKind::Username) {
            size_t active_cnt = 0;
            for (const auto& p : platforms_snapshot) {
                if (p.enabled) ++active_cnt;
            }
            progress_total_.store(active_cnt);
            {
                std::lock_guard<std::mutex> lock(data_mutex_);
                live_phase_ = "HUNTING USERNAME ACROSS " + std::to_string(active_cnt) + " SOURCES";
            }

            auto hits = username::HuntUsername(
                target,
                platforms_snapshot,
                cfg,
                &cancel_flag_,
                [this](const UsernameHit& hit, size_t done, size_t total) {
                    progress_done_.store(done);
                    progress_total_.store(total);
                    {
                        std::lock_guard<std::mutex> lock(data_mutex_);
                        current_session_.username_hits.push_back(hit);
                    }
                    if (hit.status == MatchStatus::Confirmed) {
                        PushLog(LogLevel::Hit, "USER",
                                "[+] " + hit.platform + " (" + std::to_string(hit.latency_ms) + "ms) -> " + hit.profile_url);
                    } else if (hit.status == MatchStatus::Probable) {
                        PushLog(LogLevel::Warn, "USER",
                                "[?] " + hit.platform + " probable match -> " + hit.profile_url);
                    } else if (hit.status == MatchStatus::BlockedOrWaf) {
                        PushLog(LogLevel::Warn, "USER",
                                "[!] " + hit.platform + " WAF/RateLimit (HTTP " + std::to_string(hit.http_code) + ")");
                    }
                });

            // Sort final hits: Confirmed -> Probable -> Blocked -> NotFound -> Error
            std::sort(hits.begin(), hits.end(), [](const UsernameHit& a, const UsernameHit& b) {
                if (a.status != b.status) return static_cast<int>(a.status) < static_cast<int>(b.status);
                return a.platform < b.platform;
            });
            std::lock_guard<std::mutex> lock(data_mutex_);
            current_session_.username_hits = std::move(hits);
        } else if (kind == TargetKind::Email) {
            progress_total_.store(3);
            {
                std::lock_guard<std::mutex> lock(data_mutex_);
                live_phase_ = "DNS MX/SPF/DMARC & GRAVATAR RECON";
            }
            EmailIntel em = email::AnalyzeEmail(target, cfg, &cancel_flag_);
            progress_done_.store(3);
            {
                std::lock_guard<std::mutex> lock(data_mutex_);
                current_session_.has_email = true;
                current_session_.email = em;
            }
            PushLog(em.syntax_valid ? LogLevel::Hit : LogLevel::Err, "EMAIL",
                    em.email + " | Provider: " + em.provider_hint +
                    " | MX: " + std::to_string(em.mx_records.size()) +
                    (em.gravatar_found ? " | Gravatar: FOUND" : ""));
        } else if (kind == TargetKind::DomainOrIp) {
            progress_total_.store(4);
            {
                std::lock_guard<std::mutex> lock(data_mutex_);
                live_phase_ = "DNS / GEOIP / WHOIS PORT 43 RECON";
            }
            NetworkIntel net = network::AnalyzeDomainOrIp(target, cfg, &cancel_flag_);
            progress_done_.store(4);
            {
                std::lock_guard<std::mutex> lock(data_mutex_);
                current_session_.has_network = true;
                current_session_.network = net;
            }
            PushLog(LogLevel::Hit, "NET",
                    net.target + " | IP: " + (net.ipv4_records.empty() ? net.geo_ip : net.ipv4_records.front()) +
                    (net.geo_ok ? (" | " + net.country + " / " + net.asn) : ""));
        }

        const auto t1 = std::chrono::steady_clock::now();
        const long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

        {
            std::lock_guard<std::mutex> lock(data_mutex_);
            current_session_.duration_ms = elapsed;
            history_.insert(history_.begin(), current_session_);
            if (history_.size() > 30) history_.resize(30);
            live_phase_ = cancel_flag_.load()
                ? "ABORTED BY OPERATOR"
                : ("COMPLETE // " + std::to_string(elapsed) + " ms");
        }

        PushLog(cancel_flag_.load() ? LogLevel::Warn : LogLevel::Sys, "DONE",
                "Scan finished in " + std::to_string(elapsed) + " ms.");
        scanning_.store(false);
    });
}

void AppGui::RebuildLinkGraph(const ScanSession& s) {
    graph_nodes_.clear();
    graph_edges_.clear();
    graph_session_id_ = s.id;

    if (s.target.empty()) return;

    GraphNode root;
    root.label = s.target;
    root.sublabel = utils::TargetKindLabel(s.kind);
    root.color = colors::NeonGreen;
    root.radius = 24.0f;
    root.is_root = true;
    graph_nodes_.push_back(root);

    std::vector<GraphNode> leaves;

    if (s.has_phone) {
        const auto& p = s.phone;
        if (!p.country_name.empty()) {
            leaves.push_back({p.country_name, "COUNTRY (" + p.country_iso + ")", "", {}, colors::NeonCyan, 17.0f, false});
        }
        if (!p.operator_name.empty()) {
            leaves.push_back({p.operator_name, "OPERATOR", "", {}, colors::NeonAmber, 16.0f, false});
        }
        if (!p.region.empty()) {
            leaves.push_back({p.region, "REGION", "", {}, colors::NeonCyan, 15.0f, false});
        }
        for (const auto& [lbl, url] : p.osint_links) {
            leaves.push_back({lbl, "OSINT PIVOT", url, {}, colors::NeonPurple, 14.0f, false});
        }
    }

    for (const auto& h : s.username_hits) {
        if (h.status == MatchStatus::Confirmed || h.status == MatchStatus::Probable) {
            leaves.push_back({
                h.platform,
                h.display_name.empty() ? h.category : h.display_name,
                h.profile_url,
                {},
                (h.status == MatchStatus::Confirmed) ? colors::NeonGreen : colors::NeonAmber,
                15.0f,
                false
            });
        }
    }

    if (s.has_email) {
        const auto& e = s.email;
        leaves.push_back({e.domain, "MAIL DOMAIN", "", {}, colors::NeonCyan, 16.0f, false});
        leaves.push_back({e.provider_hint, "PROVIDER", "", {}, colors::NeonAmber, 15.0f, false});
        if (e.gravatar_found) {
            leaves.push_back({"Gravatar: " + e.gravatar_name, "VERIFIED PROFILE", e.gravatar_url, {}, colors::NeonGreen, 17.0f, false});
        }
        for (const auto& gh : e.github_accounts) {
            leaves.push_back({"GitHub: " + gh, "PUBLIC COMMIT/USER", "", {}, colors::NeonGreen, 16.0f, false});
        }
        for (const auto& mx : e.mx_records) {
            leaves.push_back({mx, "MX SERVER", "", {}, colors::NeonPurple, 13.0f, false});
        }
    }

    if (s.has_network) {
        const auto& n = s.network;
        for (const auto& ip : n.ipv4_records) {
            leaves.push_back({ip, "IPv4 A-RECORD", "", {}, colors::NeonCyan, 15.0f, false});
        }
        if (n.geo_ok) {
            leaves.push_back({n.country + ", " + n.city, "GEO LOCATION", "", {}, colors::NeonGreen, 16.0f, false});
            if (!n.asn.empty()) {
                leaves.push_back({n.asn, "ASN / ISP", "", {}, colors::NeonAmber, 15.0f, false});
            }
        }
        if (!n.registrar.empty()) {
            leaves.push_back({n.registrar, "WHOIS REGISTRAR", "", {}, colors::NeonPurple, 15.0f, false});
        }
        for (const auto& ns : n.ns_records) {
            leaves.push_back({ns, "NAMESERVER", "", {}, colors::NeonCyan, 13.0f, false});
        }
    }

    const size_t count = leaves.size();
    for (size_t i = 0; i < count; ++i) {
        const float angle = (2.0f * 3.1415926f * static_cast<float>(i)) / static_cast<float>(std::max<size_t>(1, count));
        const float ring = (i % 2 == 0) ? 165.0f : 235.0f;
        leaves[i].pos = ImVec2(std::cos(angle) * ring, std::sin(angle) * ring);
        const size_t node_idx = graph_nodes_.size();
        graph_nodes_.push_back(leaves[i]);
        graph_edges_.push_back({0, node_idx, ImVec4(leaves[i].color.x, leaves[i].color.y, leaves[i].color.z, 0.45f)});
    }
}

void AppGui::RenderFrame(float time_sec, float display_w, float display_h) {
    if (toast_timer_ > 0.0f) {
        toast_timer_ -= ImGui::GetIO().DeltaTime;
        if (toast_timer_ <= 0.0f) status_toast_.clear();
    }

    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(ImVec2(display_w, display_h));
    ImGuiWindowFlags root_flags =
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
        ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10.0f, 10.0f));
    ImGui::Begin("##OSINT_ROOT", nullptr, root_flags);
    ImGui::PopStyleVar();

    // Draw cyber backdrop behind workspace
    DrawCyberBackdrop(
        ImGui::GetWindowDrawList(),
        ImVec2(0, 0),
        ImVec2(display_w, display_h),
        time_sec,
        settings_.enable_matrix_bg,
        settings_.enable_scanlines);

    RenderTopHud(time_sec);

    const float console_h = show_console_ ? (168.0f * ui_scale_) : (36.0f * ui_scale_);
    const float body_h = std::max(200.0f * ui_scale_, ImGui::GetContentRegionAvail().y - console_h - 8.0f * ui_scale_);

    ImGui::BeginChild("##MAIN_BODY", ImVec2(0, body_h), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar);
    RenderSidebar();
    ImGui::SameLine();
    RenderActiveWorkspace(time_sec);
    ImGui::EndChild();

    RenderBottomConsole();

    ImGui::End();
}

void AppGui::RenderTopHud(float time_sec) {
    const bool is_busy = scanning_.load();
    std::string phase;
    ScanSession snap;
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        phase = live_phase_;
        snap = current_session_;
    }

    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.035f, 0.055f, 0.094f, 0.96f));
    ImGui::BeginChild("##TOP_HUD", ImVec2(0, 78.0f * ui_scale_), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);

    // Radar animation + Brand Title
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const float rad = 22.0f * ui_scale_;
    DrawRadarPulse(ImGui::GetWindowDrawList(), ImVec2(p0.x + 26.0f * ui_scale_, p0.y + 27.0f * ui_scale_), rad, time_sec, is_busy);

    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 60.0f * ui_scale_);
    ImGui::BeginGroup();
    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "OSINT // SEARCH");
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill("v2.0 CYBER RECON", colors::NeonCyan);

    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(is_busy ? colors::NeonGreen : colors::TextMuted, "STATE: %s", phase.c_str());
    if (mono_font_) ImGui::PopFont();
    ImGui::EndGroup();

    // Right side command bar
    ImGui::SameLine(355.0f * ui_scale_);
    ImGui::BeginGroup();
    const float avail_w = ImGui::GetContentRegionAvail().x;
    const float btns_w = 340.0f * ui_scale_;
    ImGui::SetNextItemWidth(std::max(150.0f * ui_scale_, avail_w - btns_w));
    bool enter_pressed = ImGui::InputTextWithHint(
        "##GLOBAL_TARGET",
        "Введите номер (+7999...), @username, e-mail или домен/IP...",
        input_buf_,
        sizeof(input_buf_),
        ImGuiInputTextFlags_EnterReturnsTrue);

    ImGui::SameLine();
    const TargetKind detected = utils::DetectTargetKind(input_buf_);
    DrawStatusPill(utils::TargetKindLabel(detected).c_str(), colors::NeonCyan);

    ImGui::SameLine();
    const float scan_w = 118.0f * ui_scale_;
    if (!is_busy) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 0.55f, 0.36f, 0.85f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.0f, 0.78f, 0.50f, 0.95f));
        if (ImGui::Button("SCAN [ENTER]", ImVec2(scan_w, 0.0f)) || enter_pressed) {
            StartScan(TargetKind::Auto, input_buf_);
        }
        ImGui::PopStyleColor(2);
    } else {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.65f, 0.12f, 0.24f, 0.90f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.85f, 0.18f, 0.32f, 1.0f));
        if (ImGui::Button("ABORT SCAN", ImVec2(scan_w, 0.0f))) {
            AbortScan();
        }
        ImGui::PopStyleColor(2);
    }

    ImGui::SameLine();
    if (ImGui::Button("EXPORT", ImVec2(82.0f * ui_scale_, 0.0f))) {
        if (snap.target.empty()) {
            status_toast_ = "Сначала выполните поиск";
            toast_timer_ = 2.0f;
        } else {
            std::string err;
            std::string saved = report::PromptAndExportReport(hwnd_, snap, &err);
            if (!saved.empty()) {
                PushLog(LogLevel::Sys, "EXPORT", "Saved dossier -> " + saved);
                status_toast_ = "Отчет сохранен";
                toast_timer_ = 2.5f;
            } else if (!err.empty()) {
                PushLog(LogLevel::Err, "EXPORT", err);
            }
        }
    }

    // Progress bar / toast under top input
    const size_t done = progress_done_.load();
    const size_t total = progress_total_.load();
    if (is_busy && total > 0) {
        const float frac = static_cast<float>(done) / static_cast<float>(total);
        char overlay[64];
        std::snprintf(overlay, sizeof(overlay), "%zu / %zu", done, total);
        ImGui::PushStyleColor(ImGuiCol_PlotHistogram, colors::NeonGreen);
        ImGui::ProgressBar(frac, ImVec2(avail_w - 16.0f, 14.0f), overlay);
        ImGui::PopStyleColor();
    } else if (!status_toast_.empty()) {
        ImGui::TextColored(colors::NeonGreen, "[OK] %s", status_toast_.c_str());
    } else {
        ImGui::TextColored(colors::TextMuted, "Passive OSINT | WinHTTP TLS | Native DNS & WHOIS | Static C++20 Build");
    }
    ImGui::EndGroup();

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderSidebar() {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.035f, 0.055f, 0.094f, 0.94f));
    ImGui::BeginChild("##SIDEBAR", ImVec2(224.0f * ui_scale_, 0), ImGuiChildFlags_Borders);

    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::NeonCyan, "// MODULES");
    if (mono_font_) ImGui::PopFont();
    ImGui::Separator();

    struct NavItem { NavTab tab; const char* code; const char* label; };
    constexpr NavItem items[] = {
        {NavTab::FullRecon,     "01", "FULL RECON"},
        {NavTab::PhoneIntel,    "02", "PHONE INTEL"},
        {NavTab::UserHunter,    "03", "USER HUNTER"},
        {NavTab::EmailIntel,    "04", "EMAIL & HASH"},
        {NavTab::NetWhois,      "05", "NET / WHOIS"},
        {NavTab::LinkGraph,     "06", "LINK GRAPH"},
        {NavTab::HistoryConfig, "07", "HISTORY & CFG"},
    };

    for (const auto& item : items) {
        const bool selected = (active_tab_ == item.tab);
        if (selected) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 1.0f, 0.61f, 0.18f));
            ImGui::PushStyleColor(ImGuiCol_Border, colors::NeonGreen);
            ImGui::PushStyleColor(ImGuiCol_Text, colors::NeonGreen);
        } else {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.05f, 0.08f, 0.14f, 0.65f));
            ImGui::PushStyleColor(ImGuiCol_Border, colors::BorderDim);
            ImGui::PushStyleColor(ImGuiCol_Text, colors::TextPrimary);
        }
        std::string btn_label = std::string("[") + item.code + "] " + item.label;
        if (ImGui::Button(btn_label.c_str(), ImVec2(-1.0f, 34.0f * ui_scale_))) {
            active_tab_ = item.tab;
        }
        ImGui::PopStyleColor(3);
    }

    ImGui::Spacing();
    ImGui::Separator();
    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::NeonCyan, "// TELEMETRY");
    if (mono_font_) ImGui::PopFont();

    ScanSession snap;
    size_t hist_cnt = 0;
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        snap = current_session_;
        hist_cnt = history_.size();
    }

    int confirmed = 0;
    int probable = 0;
    for (const auto& h : snap.username_hits) {
        if (h.status == MatchStatus::Confirmed) ++confirmed;
        else if (h.status == MatchStatus::Probable) ++probable;
    }

    ImGui::TextColored(colors::TextMuted, "Target:");
    ImGui::TextWrapped("%s", snap.target.empty() ? "<none>" : snap.target.c_str());
    ImGui::TextColored(colors::TextMuted, "Sources: %zu", platforms_.size());
    ImGui::TextColored(colors::NeonGreen, "Hits: %d (+%d prob)", confirmed, probable);
    ImGui::TextColored(colors::TextMuted, "History: %zu scans", hist_cnt);
    ImGui::TextColored(colors::TextMuted, "Threads: %d", settings_.threads);

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(colors::TextMuted, "ETHICS NOTICE:");
    ImGui::TextWrapped("Только открытые источники (OSINT). Без обхода авторизации и закрытых баз.");

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderActiveWorkspace(float time_sec) {
    ScanSession snap;
    const bool is_busy = scanning_.load();
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        snap = current_session_;
    }

    ImGui::BeginChild("##WORKSPACE", ImVec2(0, 0), true);
    switch (active_tab_) {
        case NavTab::FullRecon: RenderTabFullRecon(snap, is_busy); break;
        case NavTab::PhoneIntel: RenderTabPhone(snap); break;
        case NavTab::UserHunter: RenderTabUserHunter(snap, is_busy); break;
        case NavTab::EmailIntel: RenderTabEmail(snap); break;
        case NavTab::NetWhois: RenderTabNetWhois(snap); break;
        case NavTab::LinkGraph: RenderTabLinkGraph(snap, time_sec); break;
        case NavTab::HistoryConfig: RenderTabHistoryConfig(); break;
    }
    ImGui::EndChild();
}

void AppGui::RenderTabFullRecon(const ScanSession& s, bool scanning) {
    DrawSectionHeader("01", "UNIFIED RECON COMMAND CENTER", mono_font_);

    ImGui::TextWrapped(
        "Универсальный ввод автоматически определяет тип цели: номер телефона, никнейм, e-mail или домен/IP-адрес. "
        "Выберите быстрый пресет для демонстрации или введите собственную цель сверху.");
    ImGui::Spacing();

    struct Preset { const char* label; const char* value; TargetKind kind; };
    constexpr Preset presets[] = {
        {"Phone RU (+7 916)", "+7 (916) 555-01-99", TargetKind::Phone},
        {"Phone KZ (+7 701)", "+7 701 555 01 44", TargetKind::Phone},
        {"Username (torvalds)", "torvalds", TargetKind::Username},
        {"Username (durov)", "durov", TargetKind::Username},
        {"Email (Gravatar/DNS)", "octocat@github.com", TargetKind::Email},
        {"Domain (github.com)", "github.com", TargetKind::DomainOrIp},
        {"IP (8.8.8.8)", "8.8.8.8", TargetKind::DomainOrIp},
    };

    for (size_t i = 0; i < sizeof(presets) / sizeof(presets[0]); ++i) {
        if (i > 0 && i != 4) ImGui::SameLine();
        if (ImGui::Button(presets[i].label)) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", presets[i].value);
            StartScan(presets[i].kind, presets[i].value);
        }
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    if (s.target.empty()) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
        ImGui::BeginChild("##WELCOME_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
        if (mono_big_font_) ImGui::PushFont(mono_big_font_);
        ImGui::TextColored(colors::NeonGreen, ">> SYSTEM READY FOR OSINT COLLECTION");
        if (mono_big_font_) ImGui::PopFont();
        ImGui::Spacing();
        ImGui::BulletText("Phone Intel: страна, ISO, оператор, регион (РФ/СНГ DEF+ABC и 90+ стран мира), часовой пояс, ссылки на мессенджеры и дорки.");
        ImGui::BulletText("Username Hunter: параллельный поиск по %zu+ открытым площадкам и JSON API (GitHub, Telegram, GitLab, Codeberg, Habr, Steam, Chess, Lichess, Bluesky и др.).", platforms_.size());
        ImGui::BulletText("Email & Hash: синтаксис, одноразовые домены, MX/SPF/DMARC через Windows DNS, MD5/SHA256, Gravatar и поиск публичных коммитов GitHub.");
        ImGui::BulletText("Net / WHOIS: DNS A/AAAA/MX/NS/TXT, GeoIP/ASN, нативный порт-43 WHOIS клиент, аудит HTTP Security заголовков.");
        ImGui::BulletText("Link Graph & Export: интерактивный граф связей и экспорт досье в HTML / JSON / Markdown.");
        ImGui::EndChild();
        ImGui::PopStyleColor();
        return;
    }

    // KPI strip
    int conf = 0, prob = 0;
    for (const auto& h : s.username_hits) {
        if (h.status == MatchStatus::Confirmed) ++conf;
        else if (h.status == MatchStatus::Probable) ++prob;
    }
    ImGui::TextColored(colors::NeonCyan, "ACTIVE DOSSIER:");
    ImGui::SameLine();
    ImGui::TextColored(colors::NeonGreen, "%s", s.target.c_str());
    ImGui::SameLine();
    ImGui::TextColored(colors::TextMuted, "(%s | %lld ms%s)",
                       utils::TargetKindLabel(s.kind).c_str(),
                       s.duration_ms,
                       scanning ? " | running..." : "");

    ImGui::Spacing();

    if (s.has_phone) {
        RenderPhoneCard(s.phone);
    }

    if (!s.username_hits.empty()) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
        ImGui::BeginChild("##SUMMARY_USER", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
        ImGui::TextColored(colors::NeonGreen, "USERNAME HITS (%d confirmed, %d probable)", conf, prob);
        ImGui::Separator();
        for (size_t i = 0; i < s.username_hits.size(); ++i) {
            const auto& h = s.username_hits[i];
            if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
            ImGui::PushID(static_cast<int>(i));
            ImGui::TextColored(StatusColor(h.status), "[%s]", utils::MatchStatusLabel(h.status).c_str());
            ImGui::SameLine();
            ImGui::Text("%s", h.platform.c_str());
            if (!h.display_name.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(colors::TextMuted, "(%s)", h.display_name.c_str());
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Open")) utils::OpenUrlInBrowser(h.profile_url);
            ImGui::PopID();
        }
        if (ImGui::Button("Открыть подробную таблицу [03 USER HUNTER]")) {
            active_tab_ = NavTab::UserHunter;
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    if (s.has_email) {
        RenderTabEmail(s);
    }

    if (s.has_network) {
        RenderTabNetWhois(s);
    }
}

void AppGui::RenderPhoneCard(const PhoneIntel& p) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##PHONE_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "%s", p.international_format.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill(p.valid_format ? "VALID FORMAT" : "CHECK LENGTH",
                   p.valid_format ? colors::NeonGreen : colors::NeonAmber);
    ImGui::SameLine();
    DrawStatusPill(p.country_iso.c_str(), colors::NeonCyan);

    ImGui::Separator();

    if (ImGui::BeginTable("##PHONE_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        KeyValueRow("E.164", p.normalized_e164, status_toast_, toast_timer_, 101, &colors::NeonGreen);
        KeyValueRow("Страна", p.country_name + " (" + p.country_iso + ", " + p.country_code + ")", status_toast_, toast_timer_, 102);
        KeyValueRow("Регион", p.region, status_toast_, toast_timer_, 103);
        KeyValueRow("Оператор (DEF/ABC)", p.operator_name, status_toast_, toast_timer_, 104, &colors::NeonCyan);
        KeyValueRow("Тип линии", p.line_type, status_toast_, toast_timer_, 105);
        KeyValueRow("Часовой пояс", p.timezone, status_toast_, toast_timer_, 106);
        KeyValueRow("Национальный вид", p.national_format, status_toast_, toast_timer_, 107);
        KeyValueRow("Примечание", p.notes, status_toast_, toast_timer_, 108, &colors::NeonAmber);
        ImGui::EndTable();
    }

    ImGui::Spacing();
    RenderPivotLinks(p.osint_links);
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderPivotLinks(const std::vector<std::pair<std::string, std::string>>& links) {
    if (links.empty()) return;
    ImGui::TextColored(colors::NeonCyan, "OSINT PIVOT LINKS:");
    for (size_t i = 0; i < links.size(); ++i) {
        if (i > 0 && i % 3 != 0) ImGui::SameLine();
        ImGui::PushID(static_cast<int>(5000 + i));
        if (ImGui::Button(links[i].first.c_str())) {
            utils::OpenUrlInBrowser(links[i].second);
        }
        ImGui::PopID();
    }
}

void AppGui::RenderTabPhone(const ScanSession& s) {
    DrawSectionHeader("02", "PHONE NUMBER INTELLIGENCE (DEF / ABC / E.164)", mono_font_);

    static char phone_buf[128] = "+7 (999) 123-45-67";
    ImGui::SetNextItemWidth(320.0f);
    bool go = ImGui::InputTextWithHint("##PHONE_IN", "+7..., 8999..., +375...", phone_buf, sizeof(phone_buf), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button("Analyze Phone") || go) {
        std::snprintf(input_buf_, sizeof(input_buf_), "%s", phone_buf);
        StartScan(TargetKind::Phone, phone_buf);
    }

    ImGui::Spacing();
    if (s.has_phone) {
        RenderPhoneCard(s.phone);
    } else {
        ImGui::TextColored(colors::TextMuted, "Введите номер телефона выше и нажмите Analyze Phone.");
    }
}

void AppGui::RenderTabUserHunter(const ScanSession& s, bool scanning) {
    DrawSectionHeader("03", "USERNAME HUNTER (35+ PLATFORMS & PUBLIC APIs)", mono_font_);

    static char u_buf[128] = "torvalds";
    ImGui::SetNextItemWidth(260.0f);
    bool go = ImGui::InputTextWithHint("##USER_IN", "username (без @)", u_buf, sizeof(u_buf), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button(scanning ? "Scanning..." : "Hunt Username") || go) {
        std::snprintf(input_buf_, sizeof(input_buf_), "%s", u_buf);
        StartScan(TargetKind::Username, u_buf);
    }

    ImGui::SameLine();
    ImGui::SetNextItemWidth(170.0f);
    ImGui::InputTextWithHint("##FILTER_U", "Фильтр по названию...", user_filter_buf_, sizeof(user_filter_buf_));

    ImGui::SameLine();
    const char* cats[] = {"All", "Dev", "Social", "Gaming", "Media", "Security"};
    ImGui::SetNextItemWidth(110.0f);
    ImGui::Combo("##CAT", &selected_category_idx_, cats, 6);

    ImGui::SameLine();
    ImGui::Checkbox("Только найденные", &settings_.show_only_hits);

    ImGui::Spacing();

    int c_conf = 0, c_prob = 0, c_waf = 0, c_miss = 0;
    for (const auto& h : s.username_hits) {
        if (h.status == MatchStatus::Confirmed) ++c_conf;
        else if (h.status == MatchStatus::Probable) ++c_prob;
        else if (h.status == MatchStatus::BlockedOrWaf) ++c_waf;
        else if (h.status == MatchStatus::NotFound) ++c_miss;
    }

    ImGui::TextColored(colors::NeonGreen, "Confirmed: %d", c_conf);
    ImGui::SameLine();
    ImGui::TextColored(colors::NeonAmber, "Probable: %d", c_prob);
    ImGui::SameLine();
    ImGui::TextColored(colors::NeonPurple, "WAF/Limit: %d", c_waf);
    ImGui::SameLine();
    ImGui::TextColored(colors::TextMuted, "Miss: %d", c_miss);

    const float avail_h = ImGui::GetContentRegionAvail().y;
    const float list_w = ImGui::GetContentRegionAvail().x * 0.64f;

    ImGui::BeginChild("##USER_TBL_PANE", ImVec2(list_w, avail_h), false);
    if (ImGui::BeginTable("##USER_RESULTS", 5,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Платформа", ImGuiTableColumnFlags_WidthFixed, 120.0f * ui_scale_);
        ImGui::TableSetupColumn("Категория", ImGuiTableColumnFlags_WidthFixed, 80.0f * ui_scale_);
        ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 100.0f * ui_scale_);
        ImGui::TableSetupColumn("Имя / Инфо", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действия", ImGuiTableColumnFlags_WidthFixed, 110.0f * ui_scale_);
        ImGui::TableHeadersRow();

        const std::string filter_low = utils::ToLowerAscii(user_filter_buf_);
        const std::string cat_sel = cats[selected_category_idx_];

        for (size_t i = 0; i < s.username_hits.size(); ++i) {
            const auto& h = s.username_hits[i];
            if (settings_.show_only_hits &&
                h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) {
                continue;
            }
            if (cat_sel != "All" && h.category != cat_sel) continue;
            if (!filter_low.empty() && !utils::ContainsInsensitive(h.platform, filter_low) &&
                !utils::ContainsInsensitive(h.display_name, filter_low)) {
                continue;
            }

            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));

            ImGui::TableNextColumn();
            if (ImGui::Selectable(h.platform.c_str(), selected_hit_idx_ == static_cast<int>(i), ImGuiSelectableFlags_None)) {
                selected_hit_idx_ = static_cast<int>(i);
            }

            ImGui::TableNextColumn();
            ImGui::TextColored(colors::TextMuted, "%s", h.category.c_str());

            ImGui::TableNextColumn();
            ImGui::TextColored(StatusColor(h.status), "%s", utils::MatchStatusLabel(h.status).c_str());

            ImGui::TableNextColumn();
            std::string preview = !h.display_name.empty() ? h.display_name : h.extra_info;
            if (preview.empty()) preview = "HTTP " + std::to_string(h.http_code) + " (" + std::to_string(h.latency_ms) + "ms)";
            ImGui::TextUnformatted(preview.c_str());

            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Open")) {
                utils::OpenUrlInBrowser(h.profile_url);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy")) {
                CopyToClipboard(h.profile_url, status_toast_, toast_timer_);
            }

            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();

    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##USER_INSPECTOR", ImVec2(0, avail_h), true);
    ImGui::TextColored(colors::NeonCyan, "PROFILE INSPECTOR");
    ImGui::Separator();

    if (selected_hit_idx_ >= 0 && static_cast<size_t>(selected_hit_idx_) < s.username_hits.size()) {
        const auto& h = s.username_hits[static_cast<size_t>(selected_hit_idx_)];
        if (mono_big_font_) ImGui::PushFont(mono_big_font_);
        ImGui::TextColored(colors::NeonGreen, "%s", h.platform.c_str());
        if (mono_big_font_) ImGui::PopFont();
        DrawStatusPill(utils::MatchStatusLabel(h.status).c_str(), StatusColor(h.status));
        ImGui::Spacing();

        ImGui::TextColored(colors::TextMuted, "URL:");
        ImGui::TextWrapped("%s", h.profile_url.c_str());
        ImGui::TextColored(colors::TextMuted, "HTTP / Latency: %d / %lld ms", h.http_code, h.latency_ms);
        if (!h.display_name.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::TextMuted, "Display Name:");
            ImGui::TextWrapped("%s", h.display_name.c_str());
        }
        if (!h.location.empty()) {
            ImGui::TextColored(colors::TextMuted, "Location: %s", h.location.c_str());
        }
        if (!h.extra_info.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonCyan, "Telemetry:");
            ImGui::TextWrapped("%s", h.extra_info.c_str());
        }
        if (!h.bio.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::TextMuted, "Bio / Description:");
            ImGui::TextWrapped("%s", h.bio.c_str());
        }
        if (!h.error_detail.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonRed, "Error: %s", h.error_detail.c_str());
        }

        ImGui::Spacing();
        if (ImGui::Button("Открыть в браузере", ImVec2(-1.0f, 0.0f))) {
            utils::OpenUrlInBrowser(h.profile_url);
        }
        if (ImGui::Button("Копировать ссылку", ImVec2(-1.0f, 0.0f))) {
            CopyToClipboard(h.profile_url, status_toast_, toast_timer_);
        }
    } else {
        ImGui::TextColored(colors::TextMuted, "Кликните по строке в таблице слева, чтобы просмотреть извлеченные метаданные профиля.");
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabEmail(const ScanSession& s) {
    if (active_tab_ == NavTab::EmailIntel) {
        DrawSectionHeader("04", "EMAIL OSINT (DNS MX/SPF/DMARC, GRAVATAR, GITHUB)", mono_font_);
        static char email_buf[160] = "octocat@github.com";
        ImGui::SetNextItemWidth(320.0f);
        bool go = ImGui::InputTextWithHint("##EMAIL_IN", "user@domain.com", email_buf, sizeof(email_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        if (ImGui::Button("Analyze Email") || go) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", email_buf);
            StartScan(TargetKind::Email, email_buf);
        }
        ImGui::Spacing();
    }

    if (!s.has_email) {
        ImGui::TextColored(colors::TextMuted, "Введите e-mail адрес для проверки MX/SPF/DMARC, хешей и Gravatar.");
        return;
    }

    const auto& e = s.email;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##EMAIL_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);

    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "%s", e.email.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill(e.syntax_valid ? "VALID SYNTAX" : "INVALID", e.syntax_valid ? colors::NeonGreen : colors::NeonRed);
    ImGui::SameLine();
    DrawStatusPill(e.is_disposable ? "DISPOSABLE MAIL" : "STANDARD DOMAIN",
                   e.is_disposable ? colors::NeonRed : colors::NeonCyan);

    ImGui::Separator();

    if (ImGui::BeginTable("##EMAIL_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        KeyValueRow("Провайдер", e.provider_hint, status_toast_, toast_timer_, 201, &colors::NeonCyan);
        KeyValueRow("MD5 Hash", e.md5_hash, status_toast_, toast_timer_, 202);
        KeyValueRow("SHA256 Hash", e.sha256_hash, status_toast_, toast_timer_, 203);
        KeyValueRow("SPF Record", e.spf_record, status_toast_, toast_timer_, 204);
        KeyValueRow("DMARC Record", e.dmarc_record, status_toast_, toast_timer_, 205);

        std::string mx_joined;
        for (size_t i = 0; i < e.mx_records.size(); ++i) {
            if (i > 0) mx_joined += "\n";
            mx_joined += e.mx_records[i];
        }
        KeyValueRow("MX Records", mx_joined, status_toast_, toast_timer_, 206);
        KeyValueRow("Gravatar",
                    e.gravatar_found ? (e.gravatar_name + " | " + e.gravatar_url + " | " + e.gravatar_bio) : "Не найден",
                    status_toast_, toast_timer_, 207,
                    e.gravatar_found ? &colors::NeonGreen : &colors::TextMuted);
        ImGui::EndTable();
    }

    if (!e.github_accounts.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "GitHub Public Email Matches:");
        for (const auto& acc : e.github_accounts) {
            ImGui::BulletText("%s", acc.c_str());
        }
    }

    ImGui::Spacing();
    if (!e.local_part.empty()) {
        std::string pivot_btn = "Проверить ник \"" + e.local_part + "\" в User Hunter";
        if (ImGui::Button(pivot_btn.c_str())) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", e.local_part.c_str());
            active_tab_ = NavTab::UserHunter;
            StartScan(TargetKind::Username, e.local_part);
        }
    }
    ImGui::SameLine();
    if (!e.domain.empty()) {
        std::string dom_btn = "Проверить домен \"" + e.domain + "\" (WHOIS/DNS)";
        if (ImGui::Button(dom_btn.c_str())) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", e.domain.c_str());
            active_tab_ = NavTab::NetWhois;
            StartScan(TargetKind::DomainOrIp, e.domain);
        }
    }

    ImGui::Spacing();
    RenderPivotLinks(e.osint_links);
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabNetWhois(const ScanSession& s) {
    if (active_tab_ == NavTab::NetWhois) {
        DrawSectionHeader("05", "NETWORK, DNS, GEOIP & PORT 43 WHOIS", mono_font_);
        static char net_buf[160] = "github.com";
        ImGui::SetNextItemWidth(320.0f);
        bool go = ImGui::InputTextWithHint("##NET_IN", "domain.com или 8.8.8.8", net_buf, sizeof(net_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        if (ImGui::Button("Scan Host / IP") || go) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", net_buf);
            StartScan(TargetKind::DomainOrIp, net_buf);
        }
        ImGui::Spacing();
    }

    if (!s.has_network) {
        ImGui::TextColored(colors::TextMuted, "Введите домен или IPv4/IPv6 для DNS, GeoIP/ASN и WHOIS разведки.");
        return;
    }

    const auto& n = s.network;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##NET_CARD", ImVec2(0, 0), true);

    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "%s", n.target.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill(n.is_ip ? "IP ADDRESS" : "DOMAIN HOST", colors::NeonCyan);
    if (n.geo_ok && n.is_proxy) { ImGui::SameLine(); DrawStatusPill("PROXY / VPN", colors::NeonAmber); }
    if (n.geo_ok && n.is_hosting) { ImGui::SameLine(); DrawStatusPill("DATACENTER / HOSTING", colors::NeonPurple); }

    ImGui::Separator();

    if (ImGui::BeginTable("##NET_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        auto join_vec = [](const std::vector<std::string>& v) {
            std::string out;
            for (size_t i = 0; i < v.size(); ++i) {
                if (i > 0) out += ", ";
                out += v[i];
            }
            return out;
        };

        if (!n.ipv4_records.empty()) KeyValueRow("IPv4 (A)", join_vec(n.ipv4_records), status_toast_, toast_timer_, 301, &colors::NeonGreen);
        if (!n.ipv6_records.empty()) KeyValueRow("IPv6 (AAAA)", join_vec(n.ipv6_records), status_toast_, toast_timer_, 302);
        if (!n.ns_records.empty()) KeyValueRow("Nameservers (NS)", join_vec(n.ns_records), status_toast_, toast_timer_, 303);
        if (!n.mx_records.empty()) KeyValueRow("Mail Servers (MX)", join_vec(n.mx_records), status_toast_, toast_timer_, 304);

        if (n.geo_ok) {
            KeyValueRow("Geo Location", n.country + " (" + n.country_code + "), " + n.region + ", " + n.city, status_toast_, toast_timer_, 305, &colors::NeonCyan);
            KeyValueRow("ISP / Org", n.isp + " | " + n.org, status_toast_, toast_timer_, 306);
            KeyValueRow("ASN", n.asn, status_toast_, toast_timer_, 307);
            KeyValueRow("Timezone / Reverse", n.timezone + (n.reverse_dns.empty() ? "" : (" | PTR: " + n.reverse_dns)), status_toast_, toast_timer_, 308);
        }

        if (!n.whois_server.empty()) {
            KeyValueRow("WHOIS Server", n.whois_server, status_toast_, toast_timer_, 309);
            KeyValueRow("Registrar / Org", n.registrar, status_toast_, toast_timer_, 310);
            KeyValueRow("Created / Expires", n.creation_date + "  ->  " + n.expiry_date, status_toast_, toast_timer_, 311);
        }

        if (n.http_status > 0) {
            KeyValueRow("HTTP Status / Server", std::to_string(n.http_status) + " | " + n.http_server, status_toast_, toast_timer_, 312);
            KeyValueRow("Page Title", n.page_title, status_toast_, toast_timer_, 313);
        }
        ImGui::EndTable();
    }

    if (!n.security_headers.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "HTTP SECURITY HEADERS AUDIT:");
        for (size_t i = 0; i < n.security_headers.size(); ++i) {
            const auto& [k, v] = n.security_headers[i];
            const bool missing = (v == "MISSING");
            ImGui::TextColored(missing ? colors::NeonAmber : colors::NeonGreen, "  [%s] %s:", missing ? "MISS" : "PASS", k.c_str());
            ImGui::SameLine();
            ImGui::TextWrapped("%s", v.c_str());
        }
    }

    if (!n.whois_raw.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "RAW WHOIS RESPONSE:");
        ImGui::SameLine();
        if (ImGui::SmallButton("Copy WHOIS")) {
            CopyToClipboard(n.whois_raw, status_toast_, toast_timer_);
        }
        if (mono_font_) ImGui::PushFont(mono_font_);
        ImGui::InputTextMultiline(
            "##WHOIS_RAW",
            const_cast<char*>(n.whois_raw.c_str()),
            n.whois_raw.size() + 1,
            ImVec2(-1.0f, 180.0f * ui_scale_),
            ImGuiInputTextFlags_ReadOnly);
        if (mono_font_) ImGui::PopFont();
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabLinkGraph(const ScanSession& s, float time_sec) {
    DrawSectionHeader("06", "INTERACTIVE OSINT LINK GRAPH", mono_font_);

    if (s.id != graph_session_id_ || (graph_nodes_.empty() && !s.target.empty())) {
        RebuildLinkGraph(s);
    }

    ImGui::TextColored(colors::TextMuted, "Перетаскивайте холст ЛКМ, масштабируйте колесом мыши. Клик по узлу со ссылкой открывает URL.");
    ImGui::SameLine();
    if (ImGui::SmallButton("Reset View")) {
        graph_pan_ = ImVec2(0, 0);
        graph_zoom_ = 1.0f;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Rebuild Graph")) {
        RebuildLinkGraph(s);
    }

    const ImVec2 canvas_p0 = ImGui::GetCursorScreenPos();
    const ImVec2 canvas_sz = ImGui::GetContentRegionAvail();
    if (canvas_sz.x < 50.0f || canvas_sz.y < 50.0f) return;
    const ImVec2 canvas_p1(canvas_p0.x + canvas_sz.x, canvas_p0.y + canvas_sz.y);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(canvas_p0, canvas_p1, IM_COL32(5, 8, 14, 240), 6.0f);
    dl->AddRect(canvas_p0, canvas_p1, IM_COL32(25, 45, 70, 200), 6.0f);
    dl->PushClipRect(canvas_p0, canvas_p1, true);

    ImGui::InvisibleButton("##GRAPH_CANVAS", canvas_sz, ImGuiButtonFlags_MouseButtonLeft);
    const bool hovered = ImGui::IsItemHovered();
    if (hovered) {
        if (ImGui::IsMouseDragging(ImGuiMouseButton_Left)) {
            const ImVec2 delta = ImGui::GetIO().MouseDelta;
            graph_pan_.x += delta.x;
            graph_pan_.y += delta.y;
        }
        const float wheel = ImGui::GetIO().MouseWheel;
        if (std::abs(wheel) > 0.01f) {
            graph_zoom_ = std::clamp(graph_zoom_ + wheel * 0.1f, 0.45f, 2.2f);
        }
    }

    const ImVec2 origin(
        canvas_p0.x + canvas_sz.x * 0.5f + graph_pan_.x,
        canvas_p0.y + canvas_sz.y * 0.5f + graph_pan_.y);

    if (graph_nodes_.empty()) {
        dl->AddText(ImVec2(origin.x - 130.0f, origin.y - 10.0f), IM_COL32(120, 150, 180, 220),
                    "Run a scan to populate the OSINT Link Graph");
        dl->PopClipRect();
        return;
    }

    // Draw edges
    for (const auto& edge : graph_edges_) {
        const auto& a = graph_nodes_[edge.from];
        const auto& b = graph_nodes_[edge.to];
        const ImVec2 pa(origin.x + a.pos.x * graph_zoom_, origin.y + a.pos.y * graph_zoom_);
        const ImVec2 pb(origin.x + b.pos.x * graph_zoom_, origin.y + b.pos.y * graph_zoom_);
        const ImU32 col = ImGui::ColorConvertFloat4ToU32(edge.color);
        dl->AddLine(pa, pb, col, 1.4f);
    }

    // Draw nodes & handle click/hover
    const ImVec2 mouse = ImGui::GetIO().MousePos;
    const GraphNode* hovered_node = nullptr;
    for (const auto& n : graph_nodes_) {
        const ImVec2 p(origin.x + n.pos.x * graph_zoom_, origin.y + n.pos.y * graph_zoom_);
        const float r = n.radius * graph_zoom_;
        const ImU32 col = ImGui::ColorConvertFloat4ToU32(n.color);
        const ImU32 glow = ImGui::ColorConvertFloat4ToU32(ImVec4(n.color.x, n.color.y, n.color.z, 0.20f));

        const float pulse = n.is_root ? (3.0f + std::sin(time_sec * 3.5f) * 2.5f) : 2.0f;
        dl->AddCircleFilled(p, r + pulse + 4.0f, glow, 28);
        dl->AddCircleFilled(p, r, IM_COL32(10, 18, 30, 245), 28);
        dl->AddCircle(p, r, col, 28, n.is_root ? 2.4f : 1.6f);

        dl->AddText(ImVec2(p.x + r + 6.0f, p.y - 8.0f), IM_COL32(230, 242, 252, 240), n.label.c_str());
        if (!n.sublabel.empty()) {
            dl->AddText(ImVec2(p.x + r + 6.0f, p.y + 7.0f), IM_COL32(130, 165, 195, 200), n.sublabel.c_str());
        }

        const float dx = mouse.x - p.x;
        const float dy = mouse.y - p.y;
        if (hovered && (dx * dx + dy * dy) <= (r + 8.0f) * (r + 8.0f)) {
            hovered_node = &n;
            if (ImGui::IsMouseClicked(ImGuiMouseButton_Left) && !n.url.empty()) {
                utils::OpenUrlInBrowser(n.url);
            }
        }
    }

    dl->PopClipRect();

    if (hovered_node) {
        ImGui::BeginTooltip();
        ImGui::TextColored(hovered_node->color, "%s", hovered_node->label.c_str());
        if (!hovered_node->sublabel.empty()) ImGui::Text("%s", hovered_node->sublabel.c_str());
        if (!hovered_node->url.empty()) ImGui::TextColored(colors::NeonCyan, "Click to open: %s", hovered_node->url.c_str());
        ImGui::EndTooltip();
    }
}

void AppGui::RenderTabHistoryConfig() {
    DrawSectionHeader("07", "SCAN HISTORY, ENGINE SETTINGS & SOURCES", mono_font_);

    const float half_w = ImGui::GetContentRegionAvail().x * 0.48f;
    const float avail_h = ImGui::GetContentRegionAvail().y;

    ImGui::BeginChild("##HIST_LEFT", ImVec2(half_w, avail_h), true);
    ImGui::TextColored(colors::NeonCyan, "SESSION HISTORY");
    ImGui::Separator();

    std::vector<ScanSession> hist_copy;
    {
        std::lock_guard<std::mutex> lock(data_mutex_);
        hist_copy = history_;
    }

    if (hist_copy.empty()) {
        ImGui::TextColored(colors::TextMuted, "История поисков пока пуста.");
    } else {
        for (size_t i = 0; i < hist_copy.size(); ++i) {
            const auto& hs = hist_copy[i];
            ImGui::PushID(static_cast<int>(10000 + i));
            ImGui::TextColored(colors::NeonGreen, "[%s]", utils::TargetKindLabel(hs.kind).c_str());
            ImGui::SameLine();
            ImGui::Text("%s", hs.target.c_str());
            ImGui::SameLine();
            ImGui::TextColored(colors::TextMuted, "(%s)", hs.timestamp.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Load")) {
                std::lock_guard<std::mutex> lock(data_mutex_);
                current_session_ = hs;
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", hs.target.c_str());
                active_tab_ = NavTab::FullRecon;
            }
            ImGui::PopID();
        }
    }
    ImGui::EndChild();

    ImGui::SameLine();
    ImGui::BeginChild("##CFG_RIGHT", ImVec2(0, avail_h), true);
    ImGui::TextColored(colors::NeonCyan, "ENGINE & VISUAL SETTINGS");
    ImGui::Separator();

    ImGui::SliderInt("Worker Threads", &settings_.threads, 1, 20);
    ImGui::SliderInt("HTTP Timeout (ms)", &settings_.timeout_ms, 2000, 15000);
    ImGui::Checkbox("Matrix Rain Backdrop", &settings_.enable_matrix_bg);
    ImGui::Checkbox("CRT Scanlines Overlay", &settings_.enable_scanlines);
    ImGui::Checkbox("Enable GeoIP/ASN Query", &settings_.enable_online_geo);
    ImGui::Checkbox("Enable Port 43 WHOIS", &settings_.enable_whois);

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(colors::NeonCyan, "USERNAME PLATFORMS (%zu)", platforms_.size());

    ImGui::BeginChild("##PLAT_LIST", ImVec2(0, 0), false);
    for (size_t i = 0; i < platforms_.size(); ++i) {
        ImGui::PushID(static_cast<int>(20000 + i));
        ImGui::Checkbox(platforms_[i].name.c_str(), &platforms_[i].enabled);
        ImGui::SameLine(170.0f);
        ImGui::TextColored(colors::TextMuted, "[%s]", platforms_[i].category.c_str());
        ImGui::PopID();
    }
    ImGui::EndChild();

    ImGui::EndChild();
}

void AppGui::RenderBottomConsole() {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.020f, 0.031f, 0.055f, 0.96f));
    ImGui::BeginChild("##BOTTOM_CONSOLE", ImVec2(0, 0), true, ImGuiWindowFlags_NoScrollbar);

    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::NeonGreen, "[LIVE RECON TERMINAL]");
    if (mono_font_) ImGui::PopFont();
    ImGui::SameLine();
    if (ImGui::SmallButton(show_console_ ? "Collapse" : "Expand")) {
        show_console_ = !show_console_;
    }

    if (show_console_) {
        ImGui::SameLine();
        ImGui::Checkbox("Auto-scroll", &auto_scroll_log_);
        ImGui::SameLine();
        if (ImGui::SmallButton("Clear")) {
            std::lock_guard<std::mutex> lock(data_mutex_);
            logs_.clear();
        }

        ImGui::Separator();
        ImGui::BeginChild("##LOG_STREAM", ImVec2(0, 0), false, ImGuiWindowFlags_HorizontalScrollbar);
        if (mono_font_) ImGui::PushFont(mono_font_);

        std::deque<LogEntry> copy;
        {
            std::lock_guard<std::mutex> lock(data_mutex_);
            copy = logs_;
        }
        for (const auto& entry : copy) {
            ImGui::TextColored(colors::TextMuted, "[%s]", entry.timestamp.c_str());
            ImGui::SameLine();
            ImGui::TextColored(LogColor(entry.level), "[%s][%s]", LogPrefix(entry.level), entry.module.c_str());
            ImGui::SameLine();
            ImGui::TextUnformatted(entry.message.c_str());
        }
        if (auto_scroll_log_ && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f) {
            ImGui::SetScrollHereY(1.0f);
        }
        if (mono_font_) ImGui::PopFont();
        ImGui::EndChild();
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

} // namespace osint::ui
