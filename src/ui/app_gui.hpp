#pragma once

#include "core/types.hpp"
#include "modules/ctf_crypto.hpp"
#include "modules/ctf_forensics.hpp"
#include "modules/ctf_misc.hpp"
#include "modules/ctf_web.hpp"
#include "modules/geoint_osint.hpp"
#include "modules/geointel_engine.hpp"
#include "modules/graph_analytics.hpp"
#include "modules/image_osint.hpp"

#include <imgui.h>

#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct HWND__;
using HWND = HWND__*;
struct ID3D11Device;
struct ID3D11ShaderResourceView;

namespace osint::ui {

enum class AppDomain {
    Osint = 0,
    Web,
    Forensics,
    Crypto,
    Misc,
    Config
};

enum class NavTab {
    FullRecon = 0,
    PhoneIntel,
    UserHunter,
    EmailIntel,
    NetWhois,
    PhotoIntel,
    TelegramRecon,
    GeoInt,
    LinkGraph,
    FullNameSearch,
    BreachDatasets,
    HistoryConfig
};

struct GraphNode {
    std::string key;
    std::string label;
    std::string sublabel;
    std::string url;
    std::string details;
    ImVec2 pos{0, 0};
    ImVec4 color{0, 1, 0.6f, 1};
    float radius = 14.0f;
    bool is_root = false;
    int depth = 0;
    std::string image_path;
    std::string kind_tag;
    std::string entity_type = "Identifier";
    std::string source_label{};
    std::string obtained_at{};
    int confidence_pct = 85;
    int cluster_id = 0;
    double importance_score = 0.0;
};

struct GraphThumb {
    ID3D11ShaderResourceView* srv = nullptr;
    int width = 0;
    int height = 0;
};

struct GraphEdge {
    size_t from = 0;
    size_t to = 0;
    ImVec4 color{0, 0.9f, 1.0f, 0.4f};
    std::string relation;
    std::string relation_type = "associated";
    std::string source_label;
    std::string obtained_at;
    std::string basis;
    int confidence_pct = 80;
    bool is_unverified = false;
};

struct ScanTask {
    int id = 0;
    std::string target;
    TargetKind kind = TargetKind::Auto;
    std::atomic<bool> running{true};
    std::atomic<bool> cancel{false};
    std::atomic<size_t> done{0};
    std::atomic<size_t> total{0};
    std::atomic<bool> recorded_in_history{false};

    std::mutex mtx;
    std::string phase;
    ScanSession session;
    std::thread worker;
};

class AppGui {
public:
    AppGui(HWND hwnd, ID3D11Device* d3d_device, float ui_scale, ImFont* ui_font, ImFont* mono_font, ImFont* mono_big_font);
    ~AppGui();

    void RenderFrame(float time_sec, float display_w, float display_h);
    void ProcessPendingActions();
    void QueueDroppedFile(const std::string& utf8_path);

private:
    enum class PendingDialog {
        None = 0,
        OpenImage,
        SaveCrop,
        SelectFolder,
        ExportReport,
        AddGraphPhoto,
        ImportDataset,
        ExportGraphJson,
        OpenAnyFile,
        SaveExtractedSlice
    };

    void StartScan(TargetKind forced_kind, const std::string& raw_target);
    void StartChainPivot(
        TargetKind pivot_kind,
        const std::string& raw_target,
        const std::string& from_key,
        const std::string& relation);
    void StartImageScan(bool upload_reverse_search, const std::string& local_folder, bool face_mode = false);
    void StartGeoIntScan(const geoint::GeoIntRequest& req);
    void AttachPhotoToGraph(const std::string& file_path_or_url, const std::string& from_key, const std::string& relation);
    void AttachLoadedImageToGraph(image::LoadedImage img, const std::string& from_key, const std::string& relation);
    void AttachCustomNodeToGraph(
        const std::string& label,
        const std::string& details,
        const std::string& url,
        const std::string& from_key,
        const std::string& relation);
    void RemoveCustomNodeFromGraph(const std::string& node_key);
    void SaveEntityNote(const std::string& node_key, const std::string& note);
    void ToggleEntityMerge(const std::string& identifier_key, bool undo_merge);
    void ExportGraphToJsonFile(const std::string& utf8_path);
    const GraphThumb* GetOrCreateGraphThumb(const std::string& file_path);
    void ReleaseGraphThumbs();
    void AbortTask(int task_id);
    void AbortAllTasks();
    void ReapFinishedTasks();
    void PushLog(LogLevel level, const std::string& module, const std::string& msg);

    bool LoadPreviewImage(const std::string& utf8_path);
    bool ApplyLoadedImage(image::LoadedImage img);
    void ReleasePreviewTexture();
    geoint::GeoIntRequest BuildGeoIntRequest() const;
    void RefreshLiveGeoPreview();

    ScanSession SnapshotDisplayedSession();
    size_t CountRunningTasks() const;
    std::shared_ptr<ScanTask> FindActiveTask();

    void RebuildLinkGraph(const ScanSession& s);
    void ResetWorkspaceLayout();

    void RenderTopCategoryBar(float time_sec);
    void RenderTopHud(float time_sec);
    void RenderTaskStrip();
    void RenderSidebar();
    void RenderActiveWorkspace(float time_sec);
    void RenderBottomConsole();

    void RenderDomainWeb();
    void RenderDomainForensics();
    void RenderDomainCrypto();
    void RenderDomainMisc();
    bool LoadForensicsFile(const std::string& utf8_path);
    void UpdateForensicsBitPlaneTexture();
    void ReleaseForensicsTexture();
    void StartWebInspectRequest();
    void StartWebMetaRequest();
    void StartBannerCheckRequest();

    void RenderTabFullRecon(const ScanSession& s, bool scanning);
    void RenderTabPhone(const ScanSession& s);
    void RenderTabUserHunter(const ScanSession& s, bool scanning);
    void RenderTabEmail(const ScanSession& s);
    void RenderTabNetWhois(const ScanSession& s);
    void RenderTabPhoto(const ScanSession& s, bool scanning);
    void RenderTabTelegram(const ScanSession& s, bool scanning);
    void RenderTabGeoInt(const ScanSession& s, bool scanning);
    void RenderGeoMiniMap(const GeoIntIntel& gi, float width, float height);
    void RenderGeoIntelConfigControls(const char* id_suffix);
    void SyncGeoIntelBuffersFromSettings();
    void SyncGeoIntelSettingsFromBuffers();
    void StartGeoIntelProbe();
    void RenderTabLinkGraph(const ScanSession& s, float time_sec);
    void RenderTabFullName(const ScanSession& s, bool scanning);
    void RenderTabBreachDatasets(const ScanSession& s);
    void RenderTabHistoryConfig();

    void RenderPhoneCard(const PhoneIntel& p);
    void RenderUnifiedEntityCard(const ScanSession& s);
    void RenderCandidateNamesCard(const ScanSession& s);
    void RenderPhoneTgCorrelationCard(const ScanSession& s);
    void RenderDatasetHitsCard(const ScanSession& s);
    void RenderPivotLinks(const std::vector<std::pair<std::string, std::string>>& links);

    HWND hwnd_ = nullptr;
    ID3D11Device* d3d_device_ = nullptr;
    float ui_scale_ = 1.0f;
    ImFont* ui_font_ = nullptr;
    ImFont* mono_font_ = nullptr;
    ImFont* mono_big_font_ = nullptr;

    AppDomain active_domain_ = AppDomain::Osint;
    NavTab active_tab_ = NavTab::FullRecon;
    bool sidebar_visible_ = true;
    bool show_full_recon_presets_ = false;
    float sidebar_width_ = 212.0f;
    float console_height_ = 148.0f;
    float user_split_left_w_ = 0.0f;
    float photo_split_left_w_ = 0.0f;
    float geo_split_left_w_ = 0.0f;
    float geo_img_area_h_ = 0.0f;
    float graph_canvas_w_ = 0.0f;
    float web_split_left_w_ = 0.0f;
    float for_split_left_w_ = 0.0f;
    float cry_split_left_w_ = 0.0f;
    float misc_split_left_w_ = 0.0f;

    int web_subtab_ = 0;
    int web_method_idx_ = 0;
    bool web_follow_redirects_ = true;
    char web_url_buf_[512]{};
    char web_headers_buf_[2048]{};
    char web_body_buf_[4096]{};
    char web_jwt_buf_[4096]{};
    char web_jwt_secret_buf_[256]{};
    ctf_web::JwtInspectResult web_jwt_res_;
    std::mutex web_mtx_;
    std::atomic<bool> web_running_{false};
    std::thread web_worker_;
    ctf_web::WebInspectorResult web_res_;
    ctf_web::PublicMetaResult web_meta_res_;

    int for_subtab_ = 0;
    int for_min_str_len_ = 5;
    int for_plane_mode_ = 0;
    int for_lsb_channel_ = 4;
    int for_lsb_bit_ = 0;
    bool for_search_hex_ = false;
    char for_path_buf_[512]{};
    char for_search_buf_[256]{};
    char for_str_filter_buf_[128]{};
    size_t for_hex_jump_offset_ = 0;
    bool for_hex_need_scroll_ = false;
    size_t for_extract_offset_ = 0;
    size_t for_extract_len_ = 0;
    std::string for_extract_default_name_;
    std::vector<size_t> for_search_hits_;
    ctf_forensics::ForensicsReport for_report_;
    image::LoadedImage for_image_;
    ID3D11ShaderResourceView* for_plane_srv_ = nullptr;
    int for_plane_w_ = 0;
    int for_plane_h_ = 0;
    ctf_forensics::LsbExtractResult for_lsb_res_;

    int cry_subtab_ = 0;
    char cry_input_buf_[8192]{};
    char cry_output_buf_[8192]{};
    char cry_key_buf_[256]{};
    char cry_hmac_key_buf_[256]{};
    char cry_hash_id_buf_[512]{};
    char cry_base_in_buf_[128]{};
    char cry_rsa_p_buf_[64]{};
    char cry_rsa_q_buf_[64]{};
    char cry_rsa_e_buf_[64]{};
    char cry_rsa_c_buf_[64]{};
    int cry_caesar_shift_ = 13;
    int cry_rail_count_ = 3;
    bool cry_xor_in_hex_ = false;
    bool cry_xor_key_hex_ = false;
    bool cry_xor_out_hex_ = false;
    ctf_crypto::MagicDecodeResult cry_magic_res_;
    std::vector<ctf_crypto::ScoredCandidate> cry_candidates_;
    ctf_crypto::MultiHashResult cry_hashes_;
    std::vector<std::string> cry_hash_id_res_;
    ctf_crypto::BaseConvertResult cry_base_res_;
    ctf_crypto::RsaMathResult cry_rsa_res_;

    int misc_subtab_ = 0;
    char misc_pattern_in_buf_[8192]{};
    char misc_flag_prefix_buf_[64]{};
    char misc_banner_host_buf_[256]{};
    int misc_banner_port_ = 80;
    char misc_banner_send_buf_[512]{};
    char misc_notes_buf_[8192]{};
    ctf_misc::BinaryInspectResult misc_bin_res_;
    ctf_misc::PatternExtractResult misc_pat_res_;
    std::mutex misc_mtx_;
    std::atomic<bool> misc_banner_running_{false};
    std::thread misc_banner_worker_;
    ctf_misc::ServiceBannerResult misc_banner_res_;

    char input_buf_[512]{};
    char user_filter_buf_[128]{};
    char image_path_buf_[512]{};
    char local_folder_buf_[512]{};
    char geo_clues_buf_[256]{};
    char phone_chain_buf_[160]{};
    char graph_chain_buf_[256]{};
    char graph_relation_buf_[96]{};
    PendingDialog pending_dialog_ = PendingDialog::None;
    std::string pending_dropped_path_;
    bool reverse_upload_enabled_ = true;
    int selected_category_idx_ = 0;
    int selected_hit_idx_ = -1;
    int selected_email_breach_idx_ = 0;
    int graph_chain_kind_idx_ = 0;
    std::string graph_parent_key_;
    std::string selected_graph_node_key_;
    bool show_console_ = true;
    bool auto_scroll_log_ = true;
    std::string status_toast_;
    float toast_timer_ = 0.0f;

    image::LoadedImage loaded_image_;
    ID3D11ShaderResourceView* image_srv_ = nullptr;
    image::CropRectNorm crop_rect_{0.0f, 0.0f, 1.0f, 1.0f};
    std::vector<FaceCandidate> detected_faces_;
    bool dragging_crop_ = false;
    ImVec2 drag_start_norm_{0.0f, 0.0f};
    std::string image_load_error_;

    int geo_date_[3] = {2026, 6, 21};
    int geo_time_[3] = {13, 0, 0};
    float geo_utc_offset_h_ = 3.0f;
    int geo_canvas_mode_ = 0;
    int shadow_pts_count_ = 0;
    ImVec2 shadow_pts_norm_[3]{};
    float geo_tilt_factor_ = 1.0f;
    bool geo_use_compass_ = false;
    float geo_shadow_compass_deg_ = 45.0f;
    bool geo_use_manual_ratio_ = false;
    float geo_manual_h_ = 1.0f;
    float geo_manual_l_ = 1.0f;
    bool geo_run_ocr_ = true;
    bool geo_upload_crop_ = true;
    bool geo_run_geointel_ = true;
    bool geo_geointel_use_crop_ = false;
    bool geo_show_geointel_cfg_ = false;
    bool geo_show_api_key_ = false;
    char geo_context_buf_[384]{};
    char geo_guess_buf_[256]{};
    char geo_img_url_buf_[512]{};
    char geointel_key_buf_[256]{};
    char geointel_model_buf_[128]{};
    char geointel_endpoint_buf_[256]{};
    char geointel_web_url_buf_[256]{};
    char geointel_cli_buf_[256]{};
    std::mutex geointel_probe_mtx_;
    std::atomic<bool> geointel_probing_{false};
    geointel::GeoIntelProbeResult geointel_probe_result_;
    std::thread geointel_probe_thread_;
    GeoIntIntel geo_live_preview_;

    ImVec2 graph_pan_{0.0f, 0.0f};
    float graph_zoom_ = 1.0f;
    std::vector<GraphNode> graph_nodes_;
    std::vector<GraphEdge> graph_edges_;
    graph::GraphAnalyticsReport graph_analytics_;
    graph::ShortestPathResult graph_shortest_path_;
    graph::EntityComparisonResult graph_comparison_;
    int graph_session_id_ = -1;
    size_t graph_data_sig_ = 0;
    std::unordered_map<std::string, GraphThumb> graph_thumbs_;

    int graph_filter_entity_idx_ = 0;
    int graph_filter_rel_idx_ = 0;
    char graph_filter_source_buf_[96]{};
    char graph_search_buf_[128]{};
    int graph_max_depth_ = 5;
    int graph_min_confidence_ = 0;
    bool graph_unified_mode_ = true;
    bool graph_hide_secondary_ = false;
    bool graph_show_arrows_ = true;
    std::unordered_set<std::string> graph_collapsed_keys_;
    std::string graph_path_start_key_;
    std::string graph_path_end_key_;
    int graph_selected_edge_idx_ = -1;
    std::string graph_note_key_;
    char graph_note_buf_[512]{};

    char breach_filter_buf_[128]{};
    std::vector<BreachIncidentInfo> breach_incidents_;
    bool breach_incidents_loaded_ = false;
    bool dataset_mark_incident_ = false;
    int dataset_selected_idx_ = 0;
    int dataset_page_ = 0;
    int fio_min_sim_ = 30;
    char fio_last_buf_[96]{};
    char fio_first_buf_[96]{};
    char fio_mid_buf_[96]{};

    AppSettings settings_;
    std::vector<PlatformSpec> platforms_;

    std::vector<std::shared_ptr<ScanTask>> tasks_;
    int displayed_task_id_ = 0;
    bool viewing_history_override_ = false;
    ScanSession history_override_session_;

    std::mutex log_mutex_;
    std::deque<LogEntry> logs_;
    std::vector<ScanSession> history_;
    int next_session_id_ = 1;
};

}
