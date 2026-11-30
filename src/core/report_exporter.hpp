#pragma once

#include "core/types.hpp"

#include <filesystem>
#include <string>

struct HWND__;
using HWND = HWND__*;

namespace osint::report {

enum class ExportFormat {
    Html,
    Json,
    Markdown
};

std::string RenderJson(const ScanSession& session);
std::string RenderMarkdown(const ScanSession& session);
std::string RenderHtml(const ScanSession& session);

bool WriteReportToFile(
    const std::filesystem::path& path,
    const ScanSession& session,
    ExportFormat fmt,
    std::string* err_out = nullptr);

// Opens native Windows Save File dialog; returns saved path (UTF-8) or empty if cancelled.
std::string PromptAndExportReport(HWND owner, const ScanSession& session, std::string* err_out = nullptr);

} // namespace osint::report
