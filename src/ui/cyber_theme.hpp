#pragma once

#include <imgui.h>

namespace osint::ui {

namespace colors {
inline constexpr ImVec4 BgVoid       = {0.000f, 0.000f, 0.000f, 1.00f};
inline constexpr ImVec4 BgPanel      = {0.027f, 0.027f, 0.033f, 0.99f};
inline constexpr ImVec4 BgCard       = {0.047f, 0.047f, 0.055f, 0.99f};
inline constexpr ImVec4 BgCardAccent = {0.071f, 0.075f, 0.086f, 0.99f};
inline constexpr ImVec4 BorderDim    = {0.135f, 0.135f, 0.160f, 0.92f};
inline constexpr ImVec4 BorderBright = {0.260f, 0.260f, 0.310f, 1.00f};
inline constexpr ImVec4 NeonGreen    = {0.063f, 0.910f, 0.560f, 1.00f};
inline constexpr ImVec4 NeonCyan     = {0.220f, 0.741f, 0.973f, 1.00f};
inline constexpr ImVec4 NeonAmber    = {0.961f, 0.690f, 0.145f, 1.00f};
inline constexpr ImVec4 NeonRed      = {0.980f, 0.278f, 0.388f, 1.00f};
inline constexpr ImVec4 NeonPurple   = {0.655f, 0.545f, 0.980f, 1.00f};
inline constexpr ImVec4 TextPrimary  = {0.945f, 0.945f, 0.960f, 1.00f};
inline constexpr ImVec4 TextMuted    = {0.545f, 0.545f, 0.600f, 1.00f};
}

void ApplyCyberStyle(float dpi_scale);

void DrawCyberBackdrop(
    ImDrawList* dl,
    ImVec2 origin,
    ImVec2 size,
    float time_sec,
    bool matrix_rain,
    bool scanlines);

void DrawRadarPulse(
    ImDrawList* dl,
    ImVec2 center,
    float radius,
    float time_sec,
    bool active_scan);

void DrawStatusPill(const char* label, const ImVec4& color);
void DrawSectionHeader(const char* tag, const char* title, ImFont* mono_font = nullptr);
void DrawKpiCard(
    const char* id,
    const char* label,
    const char* value,
    const char* subtitle,
    const ImVec4& accent,
    float width,
    float height,
    ImFont* value_font = nullptr);

bool DrawVSplitter(
    const char* id,
    float& size_left,
    float min_left,
    float min_right,
    float total_w,
    float height,
    float default_left = -1.0f);

bool DrawHSplitter(
    const char* id,
    float& size_top,
    float min_top,
    float min_bottom,
    float total_h,
    float width = 0.0f,
    float default_top = -1.0f);

}
