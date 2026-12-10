#include "ui/cyber_theme.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>

namespace osint::ui {

void ApplyCyberStyle(float dpi_scale) {
    ImGuiStyle& st = ImGui::GetStyle();
    st = ImGuiStyle();

    st.WindowPadding = ImVec2(14.0f, 11.0f);
    st.FramePadding = ImVec2(10.0f, 6.5f);
    st.CellPadding = ImVec2(10.0f, 6.5f);
    st.ItemSpacing = ImVec2(10.0f, 8.0f);
    st.ItemInnerSpacing = ImVec2(6.0f, 4.0f);
    st.ScrollbarSize = 10.0f;
    st.GrabMinSize = 10.0f;

    st.WindowBorderSize = 1.0f;
    st.ChildBorderSize = 1.0f;
    st.FrameBorderSize = 1.0f;
    st.TabBorderSize = 0.0f;

    st.WindowRounding = 0.0f;
    st.ChildRounding = 8.0f;
    st.FrameRounding = 6.0f;
    st.PopupRounding = 8.0f;
    st.ScrollbarRounding = 6.0f;
    st.GrabRounding = 5.0f;
    st.TabRounding = 6.0f;

    ImVec4* c = st.Colors;
    c[ImGuiCol_Text]                 = colors::TextPrimary;
    c[ImGuiCol_TextDisabled]         = colors::TextMuted;
    c[ImGuiCol_WindowBg]             = ImVec4(0.031f, 0.047f, 0.078f, 0.94f);
    c[ImGuiCol_ChildBg]              = colors::BgPanel;
    c[ImGuiCol_PopupBg]              = ImVec4(0.051f, 0.075f, 0.125f, 0.99f);
    c[ImGuiCol_Border]               = colors::BorderDim;
    c[ImGuiCol_BorderShadow]         = ImVec4(0, 0, 0, 0);

    c[ImGuiCol_FrameBg]              = ImVec4(0.067f, 0.102f, 0.165f, 0.96f);
    c[ImGuiCol_FrameBgHovered]       = ImVec4(0.086f, 0.137f, 0.220f, 1.00f);
    c[ImGuiCol_FrameBgActive]        = ImVec4(0.102f, 0.173f, 0.275f, 1.00f);

    c[ImGuiCol_TitleBg]              = colors::BgVoid;
    c[ImGuiCol_TitleBgActive]        = ImVec4(0.043f, 0.067f, 0.114f, 1.00f);
    c[ImGuiCol_TitleBgCollapsed]     = colors::BgVoid;

    c[ImGuiCol_ScrollbarBg]          = ImVec4(0.031f, 0.047f, 0.078f, 0.55f);
    c[ImGuiCol_ScrollbarGrab]        = ImVec4(0.157f, 0.247f, 0.365f, 0.80f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.133f, 0.827f, 0.969f, 0.65f);
    c[ImGuiCol_ScrollbarGrabActive]  = colors::NeonGreen;

    c[ImGuiCol_CheckMark]            = colors::NeonGreen;
    c[ImGuiCol_SliderGrab]           = colors::NeonCyan;
    c[ImGuiCol_SliderGrabActive]     = colors::NeonGreen;

    c[ImGuiCol_Button]               = ImVec4(0.078f, 0.125f, 0.200f, 0.96f);
    c[ImGuiCol_ButtonHovered]        = ImVec4(0.110f, 0.184f, 0.294f, 1.00f);
    c[ImGuiCol_ButtonActive]         = ImVec4(0.055f, 0.450f, 0.360f, 0.85f);

    c[ImGuiCol_Header]               = ImVec4(0.133f, 0.827f, 0.969f, 0.14f);
    c[ImGuiCol_HeaderHovered]        = ImVec4(0.133f, 0.827f, 0.969f, 0.22f);
    c[ImGuiCol_HeaderActive]         = ImVec4(0.063f, 0.941f, 0.620f, 0.28f);

    c[ImGuiCol_Separator]            = ImVec4(0.125f, 0.196f, 0.298f, 0.72f);
    c[ImGuiCol_SeparatorHovered]     = colors::NeonCyan;
    c[ImGuiCol_SeparatorActive]      = colors::NeonGreen;

    c[ImGuiCol_Tab]                  = ImVec4(0.059f, 0.090f, 0.149f, 0.92f);
    c[ImGuiCol_TabHovered]           = ImVec4(0.133f, 0.827f, 0.969f, 0.22f);
    c[ImGuiCol_TabSelected]          = ImVec4(0.063f, 0.941f, 0.620f, 0.22f);

    c[ImGuiCol_TableHeaderBg]        = ImVec4(0.055f, 0.090f, 0.153f, 1.00f);
    c[ImGuiCol_TableBorderStrong]    = ImVec4(0.122f, 0.192f, 0.290f, 0.85f);
    c[ImGuiCol_TableBorderLight]     = ImVec4(0.094f, 0.149f, 0.227f, 0.55f);
    c[ImGuiCol_TableRowBg]           = ImVec4(0.043f, 0.067f, 0.110f, 0.45f);
    c[ImGuiCol_TableRowBgAlt]        = ImVec4(0.059f, 0.090f, 0.145f, 0.58f);

    c[ImGuiCol_PlotHistogram]        = colors::NeonGreen;
    c[ImGuiCol_TextSelectedBg]       = ImVec4(0.133f, 0.827f, 0.969f, 0.28f);

    if (dpi_scale > 0.5f && std::abs(dpi_scale - 1.0f) > 0.01f) {
        st.ScaleAllSizes(dpi_scale);
    }
}

void DrawCyberBackdrop(
    ImDrawList* dl,
    ImVec2 origin,
    ImVec2 size,
    float time_sec,
    bool matrix_rain,
    bool scanlines) {
    if (!dl || size.x <= 10.0f || size.y <= 10.0f) return;

    const ImVec2 end(origin.x + size.x, origin.y + size.y);
    dl->AddRectFilledMultiColor(
        origin,
        end,
        IM_COL32(7, 11, 19, 255),
        IM_COL32(9, 15, 26, 255),
        IM_COL32(6, 10, 18, 255),
        IM_COL32(8, 12, 21, 255));

    const float grid_step = 56.0f;
    const ImU32 grid_col = IM_COL32(24, 44, 70, 34);
    for (float x = origin.x; x < end.x; x += grid_step) {
        dl->AddLine(ImVec2(x, origin.y), ImVec2(x, end.y), grid_col, 1.0f);
    }
    for (float y = origin.y; y < end.y; y += grid_step) {
        dl->AddLine(ImVec2(origin.x, y), ImVec2(end.x, y), grid_col, 1.0f);
    }

    if (matrix_rain) {
        static constexpr const char kHexGlyphs[] = "0123456789ABCDEF";
        const float col_w = 34.0f;
        const int cols = std::min(48, static_cast<int>(size.x / col_w));
        for (int c = 0; c < cols; ++c) {
            const uint32_t seed = static_cast<uint32_t>(c * 2654435761u + 1337u);
            const float speed = 28.0f + static_cast<float>(seed % 38);
            const float offset = static_cast<float>((seed >> 8) % 900);
            const float head_y = std::fmod(time_sec * speed + offset, size.y + 180.0f) - 40.0f;
            const float x = origin.x + static_cast<float>(c) * col_w + 8.0f;

            for (int k = 0; k < 6; ++k) {
                const float y = origin.y + head_y - static_cast<float>(k) * 18.0f;
                if (y < origin.y || y > end.y - 14.0f) continue;
                const int alpha = (k == 0) ? 26 : std::max(4, 18 - k * 3);
                const ImU32 col = (k == 0)
                    ? IM_COL32(120, 240, 220, alpha)
                    : IM_COL32(16, 220, 160, alpha);
                const char ch = kHexGlyphs[(seed + static_cast<uint32_t>(k * 7 + static_cast<int>(time_sec * 3.0f))) % (sizeof(kHexGlyphs) - 1)];
                char buf[2] = {ch, '\0'};
                dl->AddText(ImVec2(x, y), col, buf);
            }
        }
    }

    if (scanlines) {
        const ImU32 scan_col = IM_COL32(0, 0, 0, 14);
        for (float y = origin.y; y < end.y; y += 4.0f) {
            dl->AddLine(ImVec2(origin.x, y), ImVec2(end.x, y), scan_col, 1.0f);
        }
    }
}

void DrawRadarPulse(
    ImDrawList* dl,
    ImVec2 center,
    float radius,
    float time_sec,
    bool active_scan) {
    if (!dl || radius <= 2.0f) return;

    dl->AddCircleFilled(center, radius, IM_COL32(10, 19, 34, 240), 32);
    dl->AddCircle(center, radius, active_scan ? IM_COL32(16, 240, 158, 220) : IM_COL32(34, 211, 247, 155), 32, 1.6f);
    dl->AddCircle(center, radius * 0.56f, IM_COL32(34, 211, 247, 70), 24, 1.0f);

    dl->AddLine(ImVec2(center.x - radius * 0.84f, center.y), ImVec2(center.x + radius * 0.84f, center.y), IM_COL32(34, 211, 247, 50), 1.0f);
    dl->AddLine(ImVec2(center.x, center.y - radius * 0.84f), ImVec2(center.x, center.y + radius * 0.84f), IM_COL32(34, 211, 247, 50), 1.0f);

    const float speed = active_scan ? 4.0f : 1.2f;
    const float angle = time_sec * speed;
    const ImVec2 tip(center.x + std::cos(angle) * radius * 0.88f, center.y + std::sin(angle) * radius * 0.88f);
    const ImVec2 trail(center.x + std::cos(angle - 0.55f) * radius * 0.88f, center.y + std::sin(angle - 0.55f) * radius * 0.88f);

    dl->AddTriangleFilled(center, trail, tip, active_scan ? IM_COL32(16, 240, 158, 72) : IM_COL32(34, 211, 247, 45));
    dl->AddLine(center, tip, active_scan ? IM_COL32(16, 240, 158, 235) : IM_COL32(34, 211, 247, 195), 1.8f);
    dl->AddCircleFilled(center, 2.5f, IM_COL32(16, 240, 158, 255));
}

void DrawStatusPill(const char* label, const ImVec4& color) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(color.x, color.y, color.z, 0.13f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(color.x, color.y, color.z, 0.22f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(color.x, color.y, color.z, 0.28f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(color.x, color.y, color.z, 0.48f));
    ImGui::PushStyleColor(ImGuiCol_Text, color);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(9.0f, 3.0f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 12.0f);
    ImGui::SmallButton(label);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(5);
}

void DrawSectionHeader(const char* tag, const char* title, ImFont* mono_font) {
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const float bar_h = ImGui::GetTextLineHeight() + 2.0f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, ImVec2(p0.x + 3.5f, p0.y + bar_h), IM_COL32(16, 240, 158, 235), 2.0f);
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 10.0f);
    if (mono_font) ImGui::PushFont(mono_font);
    ImGui::TextColored(colors::NeonGreen, "%s", tag);
    if (mono_font) ImGui::PopFont();
    ImGui::SameLine(0.0f, 8.0f);
    ImGui::TextColored(colors::TextPrimary, "%s", title);
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
}

void DrawKpiCard(
    const char* id,
    const char* label,
    const char* value,
    const char* subtitle,
    const ImVec4& accent,
    float width,
    float height,
    ImFont* value_font) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(accent.x, accent.y, accent.z, 0.35f));
    ImGui::BeginChild(id, ImVec2(width, height), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);
    const ImVec2 p0 = ImGui::GetWindowPos();
    const ImVec2 sz = ImGui::GetWindowSize();
    ImGui::GetWindowDrawList()->AddRectFilled(
        ImVec2(p0.x, p0.y),
        ImVec2(p0.x + sz.x, p0.y + 3.0f),
        ImGui::ColorConvertFloat4ToU32(accent),
        2.0f);
    ImGui::TextColored(colors::TextMuted, "%s", label);
    if (value_font) ImGui::PushFont(value_font);
    ImGui::TextColored(accent, "%s", value);
    if (value_font) ImGui::PopFont();
    if (subtitle && subtitle[0] != '\0') {
        ImGui::TextColored(colors::TextMuted, "%s", subtitle);
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);
}

}
