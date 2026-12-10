#pragma once

#include <imgui.h>

namespace osint::ui {

namespace colors {
inline constexpr ImVec4 BgVoid       = {0.031f, 0.047f, 0.078f, 1.00f};
inline constexpr ImVec4 BgPanel      = {0.047f, 0.071f, 0.118f, 0.96f};
inline constexpr ImVec4 BgCard       = {0.063f, 0.094f, 0.153f, 0.98f};
inline constexpr ImVec4 BgCardAccent = {0.051f, 0.118f, 0.118f, 0.98f};
inline constexpr ImVec4 BorderDim    = {0.118f, 0.184f, 0.278f, 0.85f};
inline constexpr ImVec4 BorderBright = {0.000f, 0.850f, 0.650f, 0.60f};
inline constexpr ImVec4 NeonGreen    = {0.063f, 0.941f, 0.620f, 1.00f};
inline constexpr ImVec4 NeonCyan     = {0.133f, 0.827f, 0.969f, 1.00f};
inline constexpr ImVec4 NeonAmber    = {0.996f, 0.749f, 0.141f, 1.00f};
inline constexpr ImVec4 NeonRed      = {0.969f, 0.282f, 0.431f, 1.00f};
inline constexpr ImVec4 NeonPurple   = {0.678f, 0.502f, 0.988f, 1.00f};
inline constexpr ImVec4 TextPrimary  = {0.918f, 0.949f, 0.980f, 1.00f};
inline constexpr ImVec4 TextMuted    = {0.533f, 0.631f, 0.737f, 1.00f};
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

}
