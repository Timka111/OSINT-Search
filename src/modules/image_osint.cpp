#include "modules/image_osint.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"

#include <nlohmann/json.hpp>

#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
#include <commdlg.h>
#include <shlobj.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace osint::image {

namespace {

struct GdiPlusGuard {
    ULONG_PTR token = 0;
    GdiPlusGuard() {
        Gdiplus::GdiplusStartupInput input;
        Gdiplus::GdiplusStartup(&token, &input, nullptr);
    }
    ~GdiPlusGuard() {
        if (token) Gdiplus::GdiplusShutdown(token);
    }
};

void EnsureGdiPlus() {
    static GdiPlusGuard guard;
    (void)guard;
}

bool GetEncoderClsid(const wchar_t* format, CLSID* clsid) {
    UINT num = 0;
    UINT size = 0;
    Gdiplus::GetImageEncodersSize(&num, &size);
    if (size == 0) return false;
    std::vector<uint8_t> buf(size);
    auto* info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
    Gdiplus::GetImageEncoders(num, size, info);
    for (UINT i = 0; i < num; ++i) {
        if (info[i].MimeType && wcscmp(info[i].MimeType, format) == 0) {
            *clsid = info[i].Clsid;
            return true;
        }
    }
    return false;
}

std::string ReadPropAscii(const Gdiplus::PropertyItem* item) {
    if (!item || !item->value || item->length == 0) return {};
    const char* p = static_cast<const char*>(item->value);
    size_t len = item->length;
    while (len > 0 && p[len - 1] == '\0') --len;
    return utils::SanitizeSingleLine(std::string_view(p, len), 180);
}

bool ReadGpsCoord(const Gdiplus::PropertyItem* item, char ref_char, double& out_deg) {
    if (!item || !item->value || item->length < 24) return false;
    const uint32_t* vals = static_cast<const uint32_t*>(item->value);
    auto ratio = [](uint32_t num, uint32_t den) -> double {
        return den == 0 ? 0.0 : static_cast<double>(num) / static_cast<double>(den);
    };
    double d = ratio(vals[0], vals[1]);
    double m = ratio(vals[2], vals[3]);
    double s = ratio(vals[4], vals[5]);
    double deg = d + m / 60.0 + s / 3600.0;
    if (ref_char == 'S' || ref_char == 's' || ref_char == 'W' || ref_char == 'w') {
        deg = -deg;
    }
    out_deg = deg;
    return true;
}

void ExtractExifFromBitmap(Gdiplus::Bitmap& bmp, ImageIntel& out) {
    UINT total_size = 0;
    UINT count = 0;
    bmp.GetPropertySize(&total_size, &count);
    if (total_size == 0 || count == 0) return;

    std::vector<uint8_t> buf(total_size);
    auto* items = reinterpret_cast<Gdiplus::PropertyItem*>(buf.data());
    if (bmp.GetAllPropertyItems(total_size, count, items) != Gdiplus::Ok) return;

    char lat_ref = 'N';
    char lon_ref = 'E';
    const Gdiplus::PropertyItem* lat_item = nullptr;
    const Gdiplus::PropertyItem* lon_item = nullptr;

    for (UINT i = 0; i < count; ++i) {
        const auto& it = items[i];
        switch (it.id) {
            case 0x010F: out.camera_make = ReadPropAscii(&it); break;
            case 0x0110: out.camera_model = ReadPropAscii(&it); break;
            case 0x0131: out.software = ReadPropAscii(&it); break;
            case 0x9003: out.date_taken = ReadPropAscii(&it); break;
            case 0x0132:
                if (out.date_taken.empty()) out.date_taken = ReadPropAscii(&it);
                break;
            case 0x010E: out.description = ReadPropAscii(&it); break;
            case 0x0001: {
                std::string r = ReadPropAscii(&it);
                if (!r.empty()) lat_ref = r[0];
                break;
            }
            case 0x0002: lat_item = &it; break;
            case 0x0003: {
                std::string r = ReadPropAscii(&it);
                if (!r.empty()) lon_ref = r[0];
                break;
            }
            case 0x0004: lon_item = &it; break;
            case 0x829A:
                out.extra_metadata.emplace_back("Exposure", ReadPropAscii(&it));
                break;
            case 0x920A:
                out.extra_metadata.emplace_back("FocalLen", ReadPropAscii(&it));
                break;
            case 0xA431:
                out.extra_metadata.emplace_back("Serial", ReadPropAscii(&it));
                break;
            default: break;
        }
    }

    double lat = 0.0, lon = 0.0;
    if (ReadGpsCoord(lat_item, lat_ref, lat) && ReadGpsCoord(lon_item, lon_ref, lon)) {
        if (std::abs(lat) > 0.00001 || std::abs(lon) > 0.00001) {
            out.has_gps = true;
            out.gps_lat = lat;
            out.gps_lon = lon;
        }
    }
}

void ExtractPngTextChunks(const std::vector<uint8_t>& raw, ImageIntel& out) {
    if (raw.size() < 24) return;
    static constexpr uint8_t kSig[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    if (std::memcmp(raw.data(), kSig, 8) != 0) return;

    size_t pos = 8;
    while (pos + 12 <= raw.size()) {
        uint32_t len = (static_cast<uint32_t>(raw[pos]) << 24) |
                       (static_cast<uint32_t>(raw[pos + 1]) << 16) |
                       (static_cast<uint32_t>(raw[pos + 2]) << 8) |
                       static_cast<uint32_t>(raw[pos + 3]);
        std::string type(reinterpret_cast<const char*>(raw.data() + pos + 4), 4);
        pos += 8;
        if (pos + len + 4 > raw.size()) break;

        if (type == "tEXt" && len > 2 && len < 4096) {
            std::string chunk(reinterpret_cast<const char*>(raw.data() + pos), len);
            size_t nul = chunk.find('\0');
            if (nul != std::string::npos && nul > 0 && nul + 1 < chunk.size()) {
                std::string k = utils::SanitizeSingleLine(chunk.substr(0, nul), 60);
                std::string v = utils::SanitizeSingleLine(chunk.substr(nul + 1), 180);
                if (!k.empty() && !v.empty()) {
                    out.extra_metadata.emplace_back("PNG:" + k, v);
                }
            }
        }
        if (type == "IEND") break;
        pos += len + 4;
    }
}

void ComputeCropPixels(const LoadedImage& img, const CropRectNorm& crop, int& rx, int& ry, int& rw, int& rh) {
    float x0 = std::clamp(std::min(crop.x0, crop.x1), 0.0f, 1.0f);
    float y0 = std::clamp(std::min(crop.y0, crop.y1), 0.0f, 1.0f);
    float x1 = std::clamp(std::max(crop.x0, crop.x1), 0.0f, 1.0f);
    float y1 = std::clamp(std::max(crop.y0, crop.y1), 0.0f, 1.0f);

    if ((x1 - x0) < 0.02f || (y1 - y0) < 0.02f) {
        rx = 0;
        ry = 0;
        rw = img.width;
        rh = img.height;
        return;
    }

    rx = std::clamp(static_cast<int>(x0 * img.width), 0, std::max(0, img.width - 1));
    ry = std::clamp(static_cast<int>(y0 * img.height), 0, std::max(0, img.height - 1));
    int end_x = std::clamp(static_cast<int>(x1 * img.width), rx + 1, img.width);
    int end_y = std::clamp(static_cast<int>(y1 * img.height), ry + 1, img.height);
    rw = end_x - rx;
    rh = end_y - ry;
}

std::vector<float> BuildGrayDownscaled(const uint8_t* rgba, int w, int h, int rx, int ry, int rw, int rh, int dst_w, int dst_h) {
    std::vector<float> gray(static_cast<size_t>(dst_w * dst_h), 0.0f);
    for (int y = 0; y < dst_h; ++y) {
        int sy = std::clamp(ry + (y * rh) / std::max(1, dst_h), 0, h - 1);
        for (int x = 0; x < dst_w; ++x) {
            int sx = std::clamp(rx + (x * rw) / std::max(1, dst_w), 0, w - 1);
            size_t idx = static_cast<size_t>((sy * w + sx) * 4);
            float lum = 0.299f * rgba[idx] + 0.587f * rgba[idx + 1] + 0.114f * rgba[idx + 2];
            gray[static_cast<size_t>(y * dst_w + x)] = lum;
        }
    }
    return gray;
}

double MatchTemplateZncc(
    const std::vector<float>& img, int iw, int ih,
    const std::vector<float>& tpl, int tw, int th,
    int& best_x, int& best_y) {
    if (tw < 4 || th < 4 || tw > iw || th > ih) return -1.0;

    double tpl_mean = 0.0;
    const size_t n = static_cast<size_t>(tw * th);
    for (size_t i = 0; i < n; ++i) tpl_mean += tpl[i];
    tpl_mean /= static_cast<double>(n);

    double tpl_var = 0.0;
    std::vector<float> tpl_zm(n);
    for (size_t i = 0; i < n; ++i) {
        float d = tpl[i] - static_cast<float>(tpl_mean);
        tpl_zm[i] = d;
        tpl_var += static_cast<double>(d) * static_cast<double>(d);
    }
    if (tpl_var < 1e-3) return -1.0;

    double best_score = -1.0;
    const int step = (iw > 160 || ih > 160) ? 2 : 1;

    for (int y = 0; y <= ih - th; y += step) {
        for (int x = 0; x <= iw - tw; x += step) {
            double sum = 0.0;
            for (int ty = 0; ty < th; ++ty) {
                const float* row = &img[static_cast<size_t>((y + ty) * iw + x)];
                for (int tx = 0; tx < tw; ++tx) {
                    sum += row[tx];
                }
            }
            double mean = sum / static_cast<double>(n);
            double num = 0.0;
            double img_var = 0.0;
            for (int ty = 0; ty < th; ++ty) {
                const float* row = &img[static_cast<size_t>((y + ty) * iw + x)];
                const float* trow = &tpl_zm[static_cast<size_t>(ty * tw)];
                for (int tx = 0; tx < tw; ++tx) {
                    double dv = static_cast<double>(row[tx]) - mean;
                    num += dv * static_cast<double>(trow[tx]);
                    img_var += dv * dv;
                }
            }
            if (img_var > 1e-3) {
                double zncc = num / std::sqrt(img_var * tpl_var);
                if (zncc > best_score) {
                    best_score = zncc;
                    best_x = x;
                    best_y = y;
                }
            }
        }
    }
    return best_score;
}

std::string UploadTempImageForReverseSearch(const std::vector<uint8_t>& png_bytes, const AppSettings& settings, const std::atomic<bool>* cancel_flag, std::string& err_out) {
    HttpRequestOptions opts;
    opts.timeout_ms = std::max(settings.timeout_ms, 10000);
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    HttpResponse u1 = HttpPostMultipart(
        "https://uguu.se/upload",
        {},
        "files[]",
        "osint_fragment.png",
        "image/png",
        png_bytes,
        opts);
    if (u1.ok && u1.status_code == 200) {
        auto j = nlohmann::json::parse(u1.body, nullptr, false);
        if (j.is_object() && jutil::GetBool(j, "success", false) &&
            j.contains("files") && j["files"].is_array() && !j["files"].empty() && j["files"][0].is_object()) {
            std::string url = jutil::GetStr(j["files"][0], "url", 400);
            if (!url.empty()) return url;
        }
    }

    if (cancel_flag && cancel_flag->load()) return {};

    HttpResponse u2 = HttpPostMultipart(
        "https://tmpfiles.org/api/v1/upload",
        {},
        "file",
        "osint_fragment.png",
        "image/png",
        png_bytes,
        opts);
    if (u2.ok && u2.status_code == 200) {
        auto j = nlohmann::json::parse(u2.body, nullptr, false);
        if (j.is_object() && jutil::GetStr(j, "status") == "success" &&
            j.contains("data") && j["data"].is_object()) {
            std::string url = jutil::GetStr(j["data"], "url", 400);
            size_t pos = url.find("tmpfiles.org/");
            if (pos != std::string::npos) {
                url.insert(pos + 13, "dl/");
            }
            if (!url.empty()) return url;
        }
    }

    err_out = !u1.error_message.empty() ? u1.error_message : (!u2.error_message.empty() ? u2.error_message : "Upload failed");
    return {};
}

}

bool LoadImageRgba(std::string_view utf8_path, LoadedImage& out, std::string* err_out) {
    EnsureGdiPlus();
    std::wstring wpath = utils::Utf8ToWide(utf8_path);
    std::filesystem::path fsp(wpath);
    std::error_code ec;
    if (!std::filesystem::exists(fsp, ec)) {
        if (err_out) *err_out = "Файл не найден";
        return false;
    }

    Gdiplus::Bitmap bmp(wpath.c_str());
    if (bmp.GetLastStatus() != Gdiplus::Ok) {
        if (err_out) *err_out = "Не удалось декодировать изображение (поддерживаются PNG/JPG/BMP/GIF/TIFF)";
        return false;
    }

    const UINT w = bmp.GetWidth();
    const UINT h = bmp.GetHeight();
    if (w == 0 || h == 0 || w > 16000 || h > 16000) {
        if (err_out) *err_out = "Некорректный размер изображения";
        return false;
    }

    Gdiplus::Rect rect(0, 0, static_cast<INT>(w), static_cast<INT>(h));
    Gdiplus::BitmapData bd{};
    if (bmp.LockBits(&rect, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &bd) != Gdiplus::Ok) {
        if (err_out) *err_out = "Ошибка чтения пикселей изображения";
        return false;
    }

    out.file_path = std::string(utf8_path);
    out.file_name = utils::WideToUtf8(fsp.filename().wstring());
    out.file_size_bytes = static_cast<size_t>(std::filesystem::file_size(fsp, ec));
    out.width = static_cast<int>(w);
    out.height = static_cast<int>(h);
    out.rgba.resize(static_cast<size_t>(w) * static_cast<size_t>(h) * 4);

    for (UINT y = 0; y < h; ++y) {
        const uint8_t* src = static_cast<const uint8_t*>(bd.Scan0) + static_cast<std::ptrdiff_t>(y) * bd.Stride;
        uint8_t* dst = out.rgba.data() + static_cast<size_t>(y) * w * 4;
        for (UINT x = 0; x < w; ++x) {
            dst[x * 4 + 0] = src[x * 4 + 2];
            dst[x * 4 + 1] = src[x * 4 + 1];
            dst[x * 4 + 2] = src[x * 4 + 0];
            dst[x * 4 + 3] = src[x * 4 + 3];
        }
    }

    bmp.UnlockBits(&bd);
    return true;
}

std::vector<uint8_t> EncodeRgbaRegionToPng(
    const LoadedImage& img,
    const CropRectNorm& crop,
    int* out_x,
    int* out_y,
    int* out_w,
    int* out_h) {
    EnsureGdiPlus();
    if (img.width <= 0 || img.height <= 0 || img.rgba.empty()) return {};

    int rx = 0, ry = 0, rw = 0, rh = 0;
    ComputeCropPixels(img, crop, rx, ry, rw, rh);
    if (out_x) *out_x = rx;
    if (out_y) *out_y = ry;
    if (out_w) *out_w = rw;
    if (out_h) *out_h = rh;

    Gdiplus::Bitmap out_bmp(rw, rh, PixelFormat32bppARGB);
    Gdiplus::Rect rect(0, 0, rw, rh);
    Gdiplus::BitmapData bd{};
    if (out_bmp.LockBits(&rect, Gdiplus::ImageLockModeWrite, PixelFormat32bppARGB, &bd) != Gdiplus::Ok) {
        return {};
    }

    for (int y = 0; y < rh; ++y) {
        const uint8_t* src = img.rgba.data() + static_cast<size_t>((ry + y) * img.width + rx) * 4;
        uint8_t* dst = static_cast<uint8_t*>(bd.Scan0) + static_cast<std::ptrdiff_t>(y) * bd.Stride;
        for (int x = 0; x < rw; ++x) {
            dst[x * 4 + 0] = src[x * 4 + 2];
            dst[x * 4 + 1] = src[x * 4 + 1];
            dst[x * 4 + 2] = src[x * 4 + 0];
            dst[x * 4 + 3] = src[x * 4 + 3];
        }
    }
    out_bmp.UnlockBits(&bd);

    CLSID png_clsid{};
    if (!GetEncoderClsid(L"image/png", &png_clsid)) return {};

    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) || !stream) return {};

    std::vector<uint8_t> bytes;
    if (out_bmp.Save(stream, &png_clsid, nullptr) == Gdiplus::Ok) {
        HGLOBAL hg = nullptr;
        if (SUCCEEDED(GetHGlobalFromStream(stream, &hg)) && hg) {
            SIZE_T sz = GlobalSize(hg);
            void* ptr = GlobalLock(hg);
            if (ptr && sz > 0) {
                bytes.assign(static_cast<const uint8_t*>(ptr), static_cast<const uint8_t*>(ptr) + sz);
                GlobalUnlock(hg);
            }
        }
    }
    stream->Release();
    return bytes;
}

std::string ComputeDHashRgba(const uint8_t* rgba, int full_w, int full_h, int rx, int ry, int rw, int rh) {
    if (!rgba || full_w <= 0 || full_h <= 0 || rw <= 0 || rh <= 0) return {};
    std::vector<float> g = BuildGrayDownscaled(rgba, full_w, full_h, rx, ry, rw, rh, 9, 8);
    uint64_t hash = 0;
    int bit = 0;
    for (int y = 0; y < 8; ++y) {
        for (int x = 0; x < 8; ++x) {
            if (g[static_cast<size_t>(y * 9 + x)] > g[static_cast<size_t>(y * 9 + x + 1)]) {
                hash |= (1ULL << bit);
            }
            ++bit;
        }
    }
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(hash));
    return std::string(buf);
}

std::vector<FragmentMatch> SearchFragmentInFolder(
    const LoadedImage& template_img,
    const CropRectNorm& crop,
    std::string_view folder_utf8,
    const std::atomic<bool>* cancel_flag) {
    std::vector<FragmentMatch> matches;
    if (folder_utf8.empty() || template_img.rgba.empty()) return matches;

    std::filesystem::path dir(utils::Utf8ToWide(folder_utf8));
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) return matches;

    int rx = 0, ry = 0, rw = 0, rh = 0;
    ComputeCropPixels(template_img, crop, rx, ry, rw, rh);

    const float aspect = static_cast<float>(rw) / static_cast<float>(std::max(1, rh));
    const int base_tw = std::clamp(static_cast<int>(std::round(40.0f * std::sqrt(aspect))), 12, 80);
    const int base_th = std::clamp(static_cast<int>(std::round(static_cast<float>(base_tw) / std::max(0.2f, aspect))), 12, 80);
    std::vector<float> tpl_gray = BuildGrayDownscaled(template_img.rgba.data(), template_img.width, template_img.height, rx, ry, rw, rh, base_tw, base_th);

    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (cancel_flag && cancel_flag->load()) break;
        if (!entry.is_regular_file(ec)) continue;
        std::string ext = utils::ToLowerAscii(utils::WideToUtf8(entry.path().extension().wstring()));
        if (ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".bmp" && ext != ".gif") continue;

        LoadedImage cand;
        if (!LoadImageRgba(utils::WideToUtf8(entry.path().wstring()), cand)) continue;

        const float scale_max = 220.0f;
        const float cand_scale = std::min(1.0f, scale_max / static_cast<float>(std::max(cand.width, cand.height)));
        const int dw = std::max(16, static_cast<int>(cand.width * cand_scale));
        const int dh = std::max(16, static_cast<int>(cand.height * cand_scale));
        std::vector<float> cand_gray = BuildGrayDownscaled(cand.rgba.data(), cand.width, cand.height, 0, 0, cand.width, cand.height, dw, dh);

        double best_zncc = -1.0;
        int best_x = 0, best_y = 0, best_tw = base_tw, best_th = base_th;

        for (float mul : {0.65f, 1.0f, 1.45f}) {
            int tw = static_cast<int>(base_tw * mul);
            int th = static_cast<int>(base_th * mul);
            if (tw < 8 || th < 8 || tw > dw || th > dh) continue;
            std::vector<float> scaled_tpl = BuildGrayDownscaled(template_img.rgba.data(), template_img.width, template_img.height, rx, ry, rw, rh, tw, th);
            int mx = 0, my = 0;
            double z = MatchTemplateZncc(cand_gray, dw, dh, scaled_tpl, tw, th, mx, my);
            if (z > best_zncc) {
                best_zncc = z;
                best_x = mx;
                best_y = my;
                best_tw = tw;
                best_th = th;
            }
        }

        if (best_zncc >= 0.45) {
            FragmentMatch fm;
            fm.file_path = cand.file_path;
            fm.file_name = cand.file_name;
            fm.match_x = static_cast<int>(best_x / cand_scale);
            fm.match_y = static_cast<int>(best_y / cand_scale);
            fm.match_w = static_cast<int>(best_tw / cand_scale);
            fm.match_h = static_cast<int>(best_th / cand_scale);
            fm.similarity_pct = std::clamp(best_zncc * 100.0, 0.0, 100.0);
            matches.push_back(std::move(fm));
        }
    }

    std::sort(matches.begin(), matches.end(), [](const FragmentMatch& a, const FragmentMatch& b) {
        return a.similarity_pct > b.similarity_pct;
    });
    if (matches.size() > 20) matches.resize(20);
    return matches;
}

ImageIntel AnalyzeAndReverseSearchImage(
    const LoadedImage& img,
    const CropRectNorm& crop,
    bool do_upload_reverse_search,
    std::string_view local_search_folder,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag) {
    EnsureGdiPlus();
    ImageIntel out;
    out.file_path = img.file_path;
    out.file_name = img.file_name;
    out.width = img.width;
    out.height = img.height;
    out.file_size_bytes = img.file_size_bytes;

    int rx = 0, ry = 0, rw = 0, rh = 0;
    std::vector<uint8_t> png_bytes = EncodeRgbaRegionToPng(img, crop, &rx, &ry, &rw, &rh);
    out.is_cropped_region = (rx > 0 || ry > 0 || rw != img.width || rh != img.height);
    out.crop_x = rx;
    out.crop_y = ry;
    out.crop_w = rw;
    out.crop_h = rh;

    if (!png_bytes.empty()) {
        std::string_view sv(reinterpret_cast<const char*>(png_bytes.data()), png_bytes.size());
        out.md5_hash = utils::ComputeMd5Hex(sv);
        out.sha256_hash = utils::ComputeSha256Hex(sv);
    }
    out.dhash_hex = ComputeDHashRgba(img.rgba.data(), img.width, img.height, rx, ry, rw, rh);

    std::wstring wpath = utils::Utf8ToWide(img.file_path);
    std::filesystem::path fsp(wpath);
    std::error_code ec;
    if (std::filesystem::exists(fsp, ec)) {
        Gdiplus::Bitmap bmp(wpath.c_str());
        if (bmp.GetLastStatus() == Gdiplus::Ok) {
            ExtractExifFromBitmap(bmp, out);
        }
        std::ifstream ifs(fsp, std::ios::binary);
        if (ifs) {
            std::vector<uint8_t> raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            ExtractPngTextChunks(raw, out);
        }
    }

    if (out.has_gps) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "%.6f,%.6f", out.gps_lat, out.gps_lon);
        out.reverse_links.emplace_back("GPS -> Google Maps", "https://maps.google.com/?q=" + std::string(buf));
        std::snprintf(buf, sizeof(buf), "%.6f%%2C%.6f", out.gps_lon, out.gps_lat);
        out.reverse_links.emplace_back("GPS -> Yandex Maps", "https://yandex.ru/maps/?pt=" + std::string(buf) + "&z=16&l=map");
    }

    if (cancel_flag && cancel_flag->load()) return out;

    if (do_upload_reverse_search && !png_bytes.empty()) {
        std::string up_err;
        out.uploaded_url = UploadTempImageForReverseSearch(png_bytes, settings, cancel_flag, up_err);
        if (!out.uploaded_url.empty()) {
            const std::string enc = utils::UrlEncode(out.uploaded_url);
            out.reverse_links.emplace_back("Yandex Images (Reverse)", "https://yandex.ru/images/search?rpt=imageview&url=" + enc);
            out.reverse_links.emplace_back("Google Lens (Reverse)", "https://lens.google.com/uploadbyurl?url=" + enc);
            out.reverse_links.emplace_back("Bing Visual Search", "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:" + enc);
            out.reverse_links.emplace_back("TinEye Search", "https://tineye.com/search?url=" + enc);
            out.reverse_links.emplace_back("SauceNAO Search", "https://saucenao.com/search.php?url=" + enc);
        } else {
            out.upload_error = up_err;
        }
    }

    if (cancel_flag && cancel_flag->load()) return out;

    if (!local_search_folder.empty()) {
        out.local_matches = SearchFragmentInFolder(img, crop, local_search_folder, cancel_flag);
    }

    return out;
}

bool SaveCroppedPngToFile(
    const LoadedImage& img,
    const CropRectNorm& crop,
    std::string_view dest_utf8,
    std::string* err_out) {
    std::vector<uint8_t> png = EncodeRgbaRegionToPng(img, crop);
    if (png.empty()) {
        if (err_out) *err_out = "Не удалось закодировать фрагмент в PNG";
        return false;
    }
    std::filesystem::path p(utils::Utf8ToWide(dest_utf8));
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err_out) *err_out = "Не удалось открыть файл для сохранения";
        return false;
    }
    ofs.write(reinterpret_cast<const char*>(png.data()), static_cast<std::streamsize>(png.size()));
    return ofs.good();
}

std::string PromptOpenImageFile(HWND owner) {
    wchar_t file_buf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = L"Images (*.jpg;*.jpeg;*.png;*.bmp;*.gif;*.tif)\0*.jpg;*.jpeg;*.png;*.bmp;*.gif;*.tif;*.tiff\0All Files (*.*)\0*.*\0\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return {};
    return utils::WideToUtf8(file_buf);
}

std::string PromptSaveCropFile(HWND owner, std::string_view default_name) {
    wchar_t file_buf[MAX_PATH] = L"crop_fragment.png";
    if (!default_name.empty()) {
        std::wstring wn = utils::Utf8ToWide(default_name);
        wcsncpy_s(file_buf, wn.c_str(), MAX_PATH - 1);
    }
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = L"PNG Image (*.png)\0*.png\0\0";
    ofn.nFilterIndex = 1;
    ofn.lpstrDefExt = L"png";
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return {};
    return utils::WideToUtf8(file_buf);
}

std::string PromptSelectFolder(HWND owner) {
    BROWSEINFOW bi{};
    bi.hwndOwner = owner;
    bi.lpszTitle = L"Выберите папку с изображениями для поиска фрагмента";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return {};
    wchar_t path_buf[MAX_PATH]{};
    std::string res;
    if (SHGetPathFromIDListW(pidl, path_buf)) {
        res = utils::WideToUtf8(path_buf);
    }
    CoTaskMemFree(pidl);
    return res;
}

}
