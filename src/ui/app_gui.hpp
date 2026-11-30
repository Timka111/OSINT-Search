#pragma once

#include "core/types.hpp"

#include <imgui.h>

#include <atomic>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct HWND__;
using HWND = HWND__*;

namespace osint::ui {

enum class NavTab {
    FullRecon = 0,
    PhoneIntel,
    UserHunter,
    EmailIntel,
    NetWhois,
    LinkGraph,
    HistoryConfig
};

struct GraphNode {
    std::string label;
    std::string sublabel;
    std::string url;
    ImVec2 pos{0, 0};
    ImVec4 color{0, 1, 0.6f, 1};
    float radius = 14.0f;
    bool is_root = false;
};

struct GraphEdge {
    size_t from = 0;
    size_t to = 0;
    ImVec4 color{0, 0.9f, 1.0f, 0.4f};
};

class AppGui {
public:
    AppGui(HWND hwnd, float ui_scale, ImFont* ui_font, ImFont* mono_font, ImFont* mono_big_font);
    ~AppGui();

    void RenderFrame(float time_sec, float display_w, float display_h);

private:
    void StartScan(TargetKind forced_kind, const std::string& raw_target);
    void AbortScan();
    void JoinWorker();
    void PushLog(LogLevel level, const std::string& module, const std::string& msg);

    void RebuildLinkGraph(const ScanSession& s);

    void RenderTopHud(float time_sec);
    void RenderSidebar();
    void RenderActiveWorkspace(float time_sec);
    void RenderBottomConsole();

    void RenderTabFullRecon(const ScanSession& s, bool scanning);
    void RenderTabPhone(const ScanSession& s);
    void RenderTabUserHunter(const ScanSession& s, bool scanning);
    void RenderTabEmail(const ScanSession& s);
    void RenderTabNetWhois(const ScanSession& s);
    void RenderTabLinkGraph(const ScanSession& s, float time_sec);
    void RenderTabHistoryConfig();

    void RenderPhoneCard(const PhoneIntel& p);
    void RenderPivotLinks(const std::vector<std::pair<std::string, std::string>>& links);

    HWND hwnd_ = nullptr;
    float ui_scale_ = 1.0f;
    ImFont* ui_font_ = nullptr;
    ImFont* mono_font_ = nullptr;
    ImFont* mono_big_font_ = nullptr;

    NavTab active_tab_ = NavTab::FullRecon;
    char input_buf_[512]{};
    char user_filter_buf_[128]{};
    int selected_category_idx_ = 0;
    int selected_hit_idx_ = -1;
    bool show_console_ = true;
    bool auto_scroll_log_ = true;
    std::string status_toast_;
    float toast_timer_ = 0.0f;

    // Graph pan/zoom state
    ImVec2 graph_pan_{0.0f, 0.0f};
    float graph_zoom_ = 1.0f;
    std::vector<GraphNode> graph_nodes_;
    std::vector<GraphEdge> graph_edges_;
    int graph_session_id_ = -1;

    AppSettings settings_;
    std::vector<PlatformSpec> platforms_;

    // Background worker synchronization
    std::mutex data_mutex_;
    std::thread worker_;
    std::atomic<bool> scanning_{false};
    std::atomic<bool> cancel_flag_{false};
    std::atomic<size_t> progress_done_{0};
    std::atomic<size_t> progress_total_{0};
    std::string live_phase_ = "IDLE // AWAITING TARGET";

    ScanSession current_session_;
    std::vector<ScanSession> history_;
    std::deque<LogEntry> logs_;
    int next_session_id_ = 1;
};

} // namespace osint::ui
