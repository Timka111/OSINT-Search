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

    st.WindowPadding = ImVec2(12.0f, 10.0f);
    st.FramePadding = ImVec2(10.0f, 6.0f);
    st.CellPadding = ImVec2(8.0f, 6.0f);
    st.ItemSpacing = ImVec2(10.0f, 8.0f);
    st.ItemInnerSpacing = ImVec2(6.0f, 4.0f);
    st.ScrollbarSize = 11.0f;
    st.GrabMinSize = 10.0f;

    st.WindowBorderSize = 1.0f;
    st.ChildBorderSize = 1.0f;
    st.FrameBorderSize = 1.0f;
    st.TabBorderSize = 1.0f;

    st.WindowRounding = 0.0f;
    st.ChildRounding = 6.0f;
    st.FrameRounding = 5.0f;
    st.PopupRounding = 6.0f;
    st.ScrollbarRounding = 6.0f;
    st.GrabRounding = 4.0f;
    st.TabRounding = 5.0f;

    ImVec4* c = st.Colors;
    c[ImGuiCol_Text]                 = colors::TextPrimary;
    c[ImGuiCol_TextDisabled]         = colors::TextMuted;
    c[ImGuiCol_WindowBg]             = ImVec4(0.024f, 0.035f, 0.059f, 0.90f);
    c[ImGuiCol_ChildBg]              = colors::BgPanel;
    c[ImGuiCol_PopupBg]              = ImVec4(0.039f, 0.059f, 0.098f, 0.98f);
    c[ImGuiCol_Border]               = colors::BorderDim;
    c[ImGuiCol_BorderShadow]         = ImVec4(0, 0, 0, 0);

    c[ImGuiCol_FrameBg]              = ImVec4(0.055f, 0.086f, 0.141f, 0.95f);
    c[ImGuiCol_FrameBgHovered]       = ImVec4(0.075f, 0.125f, 0.200f, 1.00f);
    c[ImGuiCol_FrameBgActive]        = ImVec4(0.090f, 0.165f, 0.250f, 1.00f);

    c[ImGuiCol_TitleBg]              = colors::BgVoid;
    c[ImGuiCol_TitleBgActive]        = ImVec4(0.035f, 0.055f, 0.090f, 1.00f);
    c[ImGuiCol_TitleBgCollapsed]     = colors::BgVoid;

    c[ImGuiCol_ScrollbarBg]          = ImVec4(0.024f, 0.035f, 0.059f, 0.70f);
    c[ImGuiCol_ScrollbarGrab]        = ImVec4(0.137f, 0.235f, 0.345f, 0.85f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.000f, 0.898f, 1.000f, 0.65f);
    c[ImGuiCol_ScrollbarGrabActive]  = colors::NeonGreen;

    c[ImGuiCol_CheckMark]            = colors::NeonGreen;
    c[ImGuiCol_SliderGrab]           = colors::NeonCyan;
    c[ImGuiCol_SliderGrabActive]     = colors::NeonGreen;

    c[ImGuiCol_Button]               = ImVec4(0.067f, 0.114f, 0.184f, 0.95f);
    c[ImGuiCol_ButtonHovered]        = ImVec4(0.094f, 0.180f, 0.282f, 1.00f);
    c[ImGuiCol_ButtonActive]         = ImVec4(0.000f, 0.520f, 0.400f, 0.75f);

    c[ImGuiCol_Header]               = ImVec4(0.000f, 0.898f, 1.000f, 0.14f);
    c[ImGuiCol_HeaderHovered]        = ImVec4(0.000f, 0.898f, 1.000f, 0.24f);
    c[ImGuiCol_HeaderActive]         = ImVec4(0.000f, 1.000f, 0.612f, 0.30f);

    c[ImGuiCol_Separator]            = colors::BorderDim;
    c[ImGuiCol_SeparatorHovered]     = colors::NeonCyan;
    c[ImGuiCol_SeparatorActive]      = colors::NeonGreen;

    c[ImGuiCol_Tab]                  = ImVec4(0.047f, 0.078f, 0.129f, 0.90f);
    c[ImGuiCol_TabHovered]           = ImVec4(0.000f, 0.898f, 1.000f, 0.25f);
    c[ImGuiCol_TabSelected]          = ImVec4(0.000f, 1.000f, 0.612f, 0.22f);

    c[ImGuiCol_TableHeaderBg]        = ImVec4(0.047f, 0.082f, 0.137f, 1.00f);
    c[ImGuiCol_TableBorderStrong]    = colors::BorderDim;
    c[ImGuiCol_TableBorderLight]     = ImVec4(0.082f, 0.137f, 0.204f, 0.65f);
    c[ImGuiCol_TableRowBg]           = ImVec4(0.035f, 0.055f, 0.090f, 0.50f);
    c[ImGuiCol_TableRowBgAlt]        = ImVec4(0.051f, 0.078f, 0.125f, 0.55f);

    c[ImGuiCol_PlotHistogram]        = colors::NeonGreen;
    c[ImGuiCol_TextSelectedBg]       = ImVec4(0.000f, 0.898f, 1.000f, 0.30f);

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
    dl->AddRectFilled(origin, end, IM_COL32(6, 9, 15, 255));

    // Tactical background grid
    const float grid_step = 48.0f;
    const ImU32 grid_col = IM_COL32(18, 36, 56, 75);
    for (float x = origin.x; x < end.x; x += grid_step) {
        dl->AddLine(ImVec2(x, origin.y), ImVec2(x, end.y), grid_col, 1.0f);
    }
    for (float y = origin.y; y < end.y; y += grid_step) {
        dl->AddLine(ImVec2(origin.x, y), ImVec2(end.x, y), grid_col, 1.0f);
    }

    // Subtle Matrix hex rain columns
    if (matrix_rain) {
        static constexpr const char kHexGlyphs[] = "0123456789ABCDEF*+#@%";
        const float col_w = 26.0f;
        const int cols = std::min(64, static_cast<int>(size.x / col_w));
        for (int c = 0; c < cols; ++c) {
            const uint32_t seed = static_cast<uint32_t>(c * 2654435761u + 1337u);
            const float speed = 38.0f + static_cast<float>(seed % 55);
            const float offset = static_cast<float>((seed >> 8) % 900);
            const float head_y = std::fmod(time_sec * speed + offset, size.y + 180.0f) - 40.0f;
            const float x = origin.x + static_cast<float>(c) * col_w + 6.0f;

            for (int k = 0; k < 8; ++k) {
                const float y = origin.y + head_y - static_cast<float>(k) * 16.0f;
                if (y < origin.y || y > end.y - 14.0f) continue;
                const int alpha = (k == 0) ? 55 : std::max(6, 38 - k * 5);
                const ImU32 col = (k == 0)
                    ? IM_COL32(140, 255, 220, alpha)
                    : IM_COL32(0, 255, 156, alpha);
                const char ch = kHexGlyphs[(seed + static_cast<uint32_t>(k * 7 + static_cast<int>(time_sec * 4.0f))) % (sizeof(kHexGlyphs) - 1)];
                char buf[2] = {ch, '\0'};
                dl->AddText(ImVec2(x, y), col, buf);
            }
        }
    }

    // Subtle scanline overlay
    if (scanlines) {
        const ImU32 scan_col = IM_COL32(0, 0, 0, 28);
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

    dl->AddCircleFilled(center, radius, IM_COL32(8, 16, 28, 230), 32);
    dl->AddCircle(center, radius, active_scan ? IM_COL32(0, 255, 156, 200) : IM_COL32(0, 229, 255, 140), 32, 1.5f);
    dl->AddCircle(center, radius * 0.58f, IM_COL32(0, 229, 255, 70), 24, 1.0f);

    dl->AddLine(ImVec2(center.x - radius * 0.85f, center.y), ImVec2(center.x + radius * 0.85f, center.y), IM_COL32(0, 229, 255, 55), 1.0f);
    dl->AddLine(ImVec2(center.x, center.y - radius * 0.85f), ImVec2(center.x, center.y + radius * 0.85f), IM_COL32(0, 229, 255, 55), 1.0f);

    const float speed = active_scan ? 4.2f : 1.3f;
    const float angle = time_sec * speed;
    const ImVec2 tip(center.x + std::cos(angle) * radius * 0.88f, center.y + std::sin(angle) * radius * 0.88f);
    const ImVec2 trail(center.x + std::cos(angle - 0.55f) * radius * 0.88f, center.y + std::sin(angle - 0.55f) * radius * 0.88f);

    dl->AddTriangleFilled(center, trail, tip, active_scan ? IM_COL32(0, 255, 156, 75) : IM_COL32(0, 229, 255, 45));
    dl->AddLine(center, tip, active_scan ? IM_COL32(0, 255, 156, 235) : IM_COL32(0, 229, 255, 190), 1.8f);
    dl->AddCircleFilled(center, 2.5f, IM_COL32(0, 255, 156, 255));
}

void DrawStatusPill(const char* label, const ImVec4& color) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(color.x, color.y, color.z, 0.14f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(color.x, color.y, color.z, 0.22f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(color.x, color.y, color.z, 0.28f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(color.x, color.y, color.z, 0.55f));
    ImGui::PushStyleColor(ImGuiCol_Text, color);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(8.0f, 3.0f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 10.0f);
    ImGui::SmallButton(label);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(5);
}

void DrawSectionHeader(const char* tag, const char* title, ImFont* mono_font) {
    if (mono_font) ImGui::PushFont(mono_font);
    ImGui::TextColored(colors::NeonGreen, "[%s]", tag);
    if (mono_font) ImGui::PopFont();
    ImGui::SameLine();
    ImGui::TextColored(colors::NeonCyan, "%s", title);
    ImGui::Separator();
}

} // namespace osint::ui
