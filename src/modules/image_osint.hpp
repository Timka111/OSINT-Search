#pragma once

#include "core/types.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

struct HWND__;
using HWND = HWND__*;

namespace osint::image {

struct LoadedImage {
    std::string file_path;
    std::string file_name;
    size_t file_size_bytes = 0;
    int width = 0;
    int height = 0;
    std::vector<uint8_t> rgba;
};

struct CropRectNorm {
    float x0 = 0.0f;
    float y0 = 0.0f;
    float x1 = 1.0f;
    float y1 = 1.0f;
};

bool LoadImageRgba(std::string_view utf8_path, LoadedImage& out, std::string* err_out = nullptr);
bool DownloadImageFromUrl(
    std::string_view url,
    std::string_view dest_folder_utf8,
    LoadedImage& out_img,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr,
    std::string* err_out = nullptr);
bool LoadImageFromClipboard(HWND owner, LoadedImage& out, std::string* err_out = nullptr);
void BuildPreviewRgba(const LoadedImage& img, int max_dim, int& out_w, int& out_h, std::vector<uint8_t>& out_rgba);

std::vector<uint8_t> EncodeRgbaRegionToPng(
    const LoadedImage& img,
    const CropRectNorm& crop,
    int* out_x = nullptr,
    int* out_y = nullptr,
    int* out_w = nullptr,
    int* out_h = nullptr);

std::vector<uint8_t> EncodeRgbaRegionForUploadJpeg(
    const LoadedImage& img,
    const CropRectNorm& crop,
    int max_dim = 1280);

std::vector<FaceCandidate> DetectFaceCandidates(const LoadedImage& img);

bool CopyCropToClipboard(
    HWND owner,
    const LoadedImage& img,
    const CropRectNorm& crop,
    std::string* err_out = nullptr);

std::string ComputeDHashRgba(
    const uint8_t* rgba,
    int full_w,
    int full_h,
    int rx,
    int ry,
    int rw,
    int rh);

std::string UploadCropForSearch(
    const LoadedImage& img,
    const CropRectNorm& crop,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr,
    std::string* err_out = nullptr);

bool ExtractFileMetadataOnly(std::string_view utf8_path, ImageIntel& out);

ImageIntel AnalyzeAndReverseSearchImage(
    const LoadedImage& img,
    const CropRectNorm& crop,
    bool do_upload_reverse_search,
    std::string_view local_search_folder,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag = nullptr);

std::vector<FragmentMatch> SearchFragmentInFolder(
    const LoadedImage& template_img,
    const CropRectNorm& crop,
    std::string_view folder_utf8,
    const std::atomic<bool>* cancel_flag = nullptr);

std::vector<FragmentMatch> SearchFaceInFolder(
    const LoadedImage& query_img,
    const CropRectNorm& crop,
    std::string_view folder_utf8,
    const std::atomic<bool>* cancel_flag = nullptr);

bool SaveCroppedPngToFile(
    const LoadedImage& img,
    const CropRectNorm& crop,
    std::string_view dest_utf8,
    std::string* err_out = nullptr);

std::string PromptOpenImageFile(HWND owner);
std::string PromptSaveCropFile(HWND owner, std::string_view default_name);
std::string PromptSelectFolder(HWND owner);

}
