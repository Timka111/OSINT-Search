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

    st.WindowPadding = ImVec2(10.0f, 8.0f);
    st.FramePadding = ImVec2(9.0f, 5.5f);
    st.CellPadding = ImVec2(8.0f, 5.5f);
    st.ItemSpacing = ImVec2(8.0f, 6.0f);
    st.ItemInnerSpacing = ImVec2(5.0f, 4.0f);
    st.ScrollbarSize = 10.0f;
    st.GrabMinSize = 10.0f;

    st.WindowBorderSize = 1.0f;
    st.ChildBorderSize = 1.0f;
    st.FrameBorderSize = 1.0f;
    st.TabBorderSize = 0.0f;

    st.WindowRounding = 0.0f;
    st.ChildRounding = 6.0f;
    st.FrameRounding = 5.0f;
    st.PopupRounding = 6.0f;
    st.ScrollbarRounding = 5.0f;
    st.GrabRounding = 4.0f;
    st.TabRounding = 5.0f;

    ImVec4* c = st.Colors;
    c[ImGuiCol_Text]                 = colors::TextPrimary;
    c[ImGuiCol_TextDisabled]         = colors::TextMuted;
    c[ImGuiCol_WindowBg]             = colors::BgVoid;
    c[ImGuiCol_ChildBg]              = colors::BgPanel;
    c[ImGuiCol_PopupBg]              = ImVec4(0.055f, 0.055f, 0.067f, 0.99f);
    c[ImGuiCol_Border]               = colors::BorderDim;
    c[ImGuiCol_BorderShadow]         = ImVec4(0, 0, 0, 0);

    c[ImGuiCol_FrameBg]              = ImVec4(0.063f, 0.063f, 0.075f, 1.00f);
    c[ImGuiCol_FrameBgHovered]       = ImVec4(0.098f, 0.098f, 0.118f, 1.00f);
    c[ImGuiCol_FrameBgActive]        = ImVec4(0.130f, 0.130f, 0.157f, 1.00f);

    c[ImGuiCol_TitleBg]              = colors::BgVoid;
    c[ImGuiCol_TitleBgActive]        = ImVec4(0.040f, 0.040f, 0.048f, 1.00f);
    c[ImGuiCol_TitleBgCollapsed]     = colors::BgVoid;

    c[ImGuiCol_ScrollbarBg]          = ImVec4(0.015f, 0.015f, 0.020f, 0.85f);
    c[ImGuiCol_ScrollbarGrab]        = ImVec4(0.180f, 0.180f, 0.215f, 0.90f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.280f, 0.280f, 0.340f, 0.95f);
    c[ImGuiCol_ScrollbarGrabActive]  = colors::NeonGreen;

    c[ImGuiCol_CheckMark]            = colors::NeonGreen;
    c[ImGuiCol_SliderGrab]           = ImVec4(0.750f, 0.750f, 0.820f, 0.85f);
    c[ImGuiCol_SliderGrabActive]     = colors::NeonGreen;

    c[ImGuiCol_Button]               = ImVec4(0.078f, 0.078f, 0.094f, 1.00f);
    c[ImGuiCol_ButtonHovered]        = ImVec4(0.133f, 0.133f, 0.160f, 1.00f);
    c[ImGuiCol_ButtonActive]         = ImVec4(0.063f, 0.560f, 0.360f, 0.90f);

    c[ImGuiCol_Header]               = ImVec4(0.140f, 0.140f, 0.170f, 0.65f);
    c[ImGuiCol_HeaderHovered]        = ImVec4(0.200f, 0.200f, 0.245f, 0.80f);
    c[ImGuiCol_HeaderActive]         = ImVec4(0.063f, 0.910f, 0.560f, 0.26f);

    c[ImGuiCol_Separator]            = ImVec4(0.145f, 0.145f, 0.175f, 0.85f);
    c[ImGuiCol_SeparatorHovered]     = colors::NeonGreen;
    c[ImGuiCol_SeparatorActive]      = colors::NeonGreen;

    c[ImGuiCol_ResizeGrip]           = ImVec4(0.260f, 0.260f, 0.320f, 0.55f);
    c[ImGuiCol_ResizeGripHovered]    = colors::NeonGreen;
    c[ImGuiCol_ResizeGripActive]     = colors::NeonGreen;

    c[ImGuiCol_Tab]                  = ImVec4(0.047f, 0.047f, 0.058f, 1.00f);
    c[ImGuiCol_TabHovered]           = ImVec4(0.130f, 0.130f, 0.160f, 1.00f);
    c[ImGuiCol_TabSelected]          = ImVec4(0.063f, 0.910f, 0.560f, 0.20f);

    c[ImGuiCol_TableHeaderBg]        = ImVec4(0.055f, 0.055f, 0.068f, 1.00f);
    c[ImGuiCol_TableBorderStrong]    = ImVec4(0.155f, 0.155f, 0.185f, 0.90f);
    c[ImGuiCol_TableBorderLight]     = ImVec4(0.105f, 0.105f, 0.125f, 0.70f);
    c[ImGuiCol_TableRowBg]           = ImVec4(0.025f, 0.025f, 0.030f, 0.60f);
    c[ImGuiCol_TableRowBgAlt]        = ImVec4(0.045f, 0.045f, 0.055f, 0.75f);

    c[ImGuiCol_PlotHistogram]        = colors::NeonGreen;
    c[ImGuiCol_TextSelectedBg]       = ImVec4(0.063f, 0.910f, 0.560f, 0.25f);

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
    dl->AddRectFilled(origin, end, IM_COL32(0, 0, 0, 255));

    const float grid_step = 64.0f;
    const ImU32 grid_col = IM_COL32(28, 28, 34, 24);
    for (float x = origin.x; x < end.x; x += grid_step) {
        dl->AddLine(ImVec2(x, origin.y), ImVec2(x, end.y), grid_col, 1.0f);
    }
    for (float y = origin.y; y < end.y; y += grid_step) {
        dl->AddLine(ImVec2(origin.x, y), ImVec2(end.x, y), grid_col, 1.0f);
    }

    if (matrix_rain) {
        static constexpr const char kHexGlyphs[] = "0123456789ABCDEF";
        const float col_w = 38.0f;
        const int cols = (std::min)(44, static_cast<int>(size.x / col_w));
        for (int c = 0; c < cols; ++c) {
            const uint32_t seed = static_cast<uint32_t>(c * 2654435761u + 1337u);
            const float speed = 26.0f + static_cast<float>(seed % 34);
            const float offset = static_cast<float>((seed >> 8) % 900);
            const float head_y = std::fmod(time_sec * speed + offset, size.y + 180.0f) - 40.0f;
            const float x = origin.x + static_cast<float>(c) * col_w + 8.0f;

            for (int k = 0; k < 5; ++k) {
                const float y = origin.y + head_y - static_cast<float>(k) * 18.0f;
                if (y < origin.y || y > end.y - 14.0f) continue;
                const int alpha = (k == 0) ? 22 : (std::max)(4, 14 - k * 3);
                const ImU32 col = (k == 0)
                    ? IM_COL32(180, 255, 220, alpha)
                    : IM_COL32(16, 220, 140, alpha);
                const char ch = kHexGlyphs[(seed + static_cast<uint32_t>(k * 7 + static_cast<int>(time_sec * 3.0f))) % (sizeof(kHexGlyphs) - 1)];
                char buf[2] = {ch, '\0'};
                dl->AddText(ImVec2(x, y), col, buf);
            }
        }
    }

    if (scanlines) {
        const ImU32 scan_col = IM_COL32(255, 255, 255, 4);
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

    dl->AddCircleFilled(center, radius, IM_COL32(10, 10, 14, 250), 28);
    dl->AddCircle(center, radius, active_scan ? IM_COL32(16, 232, 143, 230) : IM_COL32(90, 90, 108, 180), 28, 1.4f);
    dl->AddCircle(center, radius * 0.56f, IM_COL32(70, 70, 86, 90), 20, 1.0f);

    dl->AddLine(ImVec2(center.x - radius * 0.84f, center.y), ImVec2(center.x + radius * 0.84f, center.y), IM_COL32(70, 70, 86, 70), 1.0f);
    dl->AddLine(ImVec2(center.x, center.y - radius * 0.84f), ImVec2(center.x, center.y + radius * 0.84f), IM_COL32(70, 70, 86, 70), 1.0f);

    const float speed = active_scan ? 4.2f : 1.1f;
    const float angle = time_sec * speed;
    const ImVec2 tip(center.x + std::cos(angle) * radius * 0.88f, center.y + std::sin(angle) * radius * 0.88f);
    const ImVec2 trail(center.x + std::cos(angle - 0.55f) * radius * 0.88f, center.y + std::sin(angle - 0.55f) * radius * 0.88f);

    dl->AddTriangleFilled(center, trail, tip, active_scan ? IM_COL32(16, 232, 143, 80) : IM_COL32(180, 180, 200, 45));
    dl->AddLine(center, tip, active_scan ? IM_COL32(16, 232, 143, 240) : IM_COL32(210, 210, 225, 190), 1.6f);
    dl->AddCircleFilled(center, 2.2f, IM_COL32(16, 232, 143, 255));
}

void DrawStatusPill(const char* label, const ImVec4& color) {
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(color.x, color.y, color.z, 0.12f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(color.x, color.y, color.z, 0.22f));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(color.x, color.y, color.z, 0.28f));
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(color.x, color.y, color.z, 0.45f));
    ImGui::PushStyleColor(ImGuiCol_Text, color);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(8.0f, 2.5f));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 10.0f);
    ImGui::SmallButton(label);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(5);
}

void DrawSectionHeader(const char* tag, const char* title, ImFont* mono_font) {
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const float bar_h = ImGui::GetTextLineHeight() + 2.0f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, ImVec2(p0.x + 3.0f, p0.y + bar_h), IM_COL32(16, 232, 143, 235), 2.0f);
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 9.0f);
    if (mono_font) ImGui::PushFont(mono_font);
    ImGui::TextColored(colors::NeonGreen, "%s", tag);
    if (mono_font) ImGui::PopFont();
    ImGui::SameLine(0.0f, 8.0f);
    ImGui::TextColored(colors::TextPrimary, "%s", title);
    ImGui::Separator();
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
    const float min_h = (std::max)(height, 84.0f);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(accent.x, accent.y, accent.z, 0.32f));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10.0f, 7.0f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(4.0f, 2.0f));
    ImGui::BeginChild(id, ImVec2(width, min_h), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);
    const ImVec2 p0 = ImGui::GetWindowPos();
    const ImVec2 sz = ImGui::GetWindowSize();
    ImGui::GetWindowDrawList()->AddRectFilled(
        ImVec2(p0.x, p0.y),
        ImVec2(p0.x + sz.x, p0.y + 2.5f),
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
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(2);
}

bool DrawVSplitter(
    const char* id,
    float& size_left,
    float min_left,
    float min_right,
    float total_w,
    float height,
    float default_left) {
    const float thick = 7.0f;
    const float h = height > 1.0f ? height : (std::max)(24.0f, ImGui::GetContentRegionAvail().y);
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    ImGui::InvisibleButton(id, ImVec2(thick, h));
    const bool hovered = ImGui::IsItemHovered();
    const bool active = ImGui::IsItemActive();
    bool changed = false;

    if (hovered || active) {
        ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeEW);
    }
    if (hovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && default_left > 0.0f) {
        size_left = default_left;
        changed = true;
    } else if (active) {
        const float dx = ImGui::GetIO().MouseDelta.x;
        if (std::abs(dx) > 0.01f) {
            size_left += dx;
            changed = true;
        }
    }

    const float max_left = (std::max)(min_left, total_w - min_right - thick);
    size_left = std::clamp(size_left, min_left, max_left);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float cx = p0.x + thick * 0.5f;
    const ImU32 line_col = active
        ? IM_COL32(16, 232, 143, 255)
        : (hovered ? IM_COL32(140, 140, 165, 220) : IM_COL32(42, 42, 52, 160));
    dl->AddLine(ImVec2(cx, p0.y + 4.0f), ImVec2(cx, p0.y + h - 4.0f), line_col, active ? 2.2f : 1.2f);
    const float cy = p0.y + h * 0.5f;
    const ImU32 dot_col = (hovered || active) ? IM_COL32(16, 232, 143, 240) : IM_COL32(95, 95, 112, 180);
    for (int i = -1; i <= 1; ++i) {
        dl->AddCircleFilled(ImVec2(cx, cy + static_cast<float>(i) * 6.0f), 1.5f, dot_col);
    }
    if (hovered && !active) {
        ImGui::SetTooltip("Потяните для изменения ширины (двойной клик — сброс)");
    }
    return changed;
}

bool DrawHSplitter(
    const char* id,
    float& size_top,
    float min_top,
    float min_bottom,
    float total_h,
    float width,
    float default_top) {
    const float thick = 7.0f;
    const float w = width > 1.0f ? width : (std::max)(24.0f, ImGui::GetContentRegionAvail().x);
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    ImGui::InvisibleButton(id, ImVec2(w, thick));
    const bool hovered = ImGui::IsItemHovered();
    const bool active = ImGui::IsItemActive();
    bool changed = false;

    if (hovered || active) {
        ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeNS);
    }
    if (hovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && default_top > 0.0f) {
        size_top = default_top;
        changed = true;
    } else if (active) {
        const float dy = ImGui::GetIO().MouseDelta.y;
        if (std::abs(dy) > 0.01f) {
            size_top += dy;
            changed = true;
        }
    }

    const float max_top = (std::max)(min_top, total_h - min_bottom - thick);
    size_top = std::clamp(size_top, min_top, max_top);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float cy = p0.y + thick * 0.5f;
    const ImU32 line_col = active
        ? IM_COL32(16, 232, 143, 255)
        : (hovered ? IM_COL32(140, 140, 165, 220) : IM_COL32(42, 42, 52, 160));
    dl->AddLine(ImVec2(p0.x + 4.0f, cy), ImVec2(p0.x + w - 4.0f, cy), line_col, active ? 2.2f : 1.2f);
    const float cx = p0.x + w * 0.5f;
    const ImU32 dot_col = (hovered || active) ? IM_COL32(16, 232, 143, 240) : IM_COL32(95, 95, 112, 180);
    for (int i = -1; i <= 1; ++i) {
        dl->AddCircleFilled(ImVec2(cx + static_cast<float>(i) * 7.0f, cy), 1.5f, dot_col);
    }
    if (hovered && !active) {
        ImGui::SetTooltip("Потяните для изменения высоты (двойной клик — сброс)");
    }
    return changed;
}

}
