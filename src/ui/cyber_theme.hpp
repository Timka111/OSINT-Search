#pragma once

#include <imgui.h>

namespace osint::ui {

namespace colors {
inline constexpr ImVec4 BgVoid       = {0.024f, 0.035f, 0.059f, 1.00f}; // #06090F
inline constexpr ImVec4 BgPanel      = {0.043f, 0.067f, 0.110f, 0.94f}; // #0B111C
inline constexpr ImVec4 BgCard       = {0.059f, 0.094f, 0.153f, 0.96f}; // #0F1827
inline constexpr ImVec4 BorderDim    = {0.102f, 0.173f, 0.255f, 0.85f}; // #1A2C41
inline constexpr ImVec4 NeonGreen    = {0.000f, 1.000f, 0.612f, 1.00f}; // #00FF9C
inline constexpr ImVec4 NeonCyan     = {0.000f, 0.898f, 1.000f, 1.00f}; // #00E5FF
inline constexpr ImVec4 NeonAmber    = {1.000f, 0.722f, 0.000f, 1.00f}; // #FFB800
inline constexpr ImVec4 NeonRed      = {1.000f, 0.200f, 0.400f, 1.00f}; // #FF3366
inline constexpr ImVec4 NeonPurple   = {0.678f, 0.420f, 1.000f, 1.00f}; // #AD6BFF
inline constexpr ImVec4 TextPrimary  = {0.886f, 0.937f, 0.976f, 1.00f}; // #E2EFF9
inline constexpr ImVec4 TextMuted    = {0.482f, 0.592f, 0.698f, 1.00f}; // #7B97B2
} // namespace colors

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

} // namespace osint::ui
