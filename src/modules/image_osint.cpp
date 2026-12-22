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
#include <shobjidl.h>
#include <shellapi.h>
#include <wincodec.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <thread>
#include <vector>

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

std::string CleanPathString(std::string_view raw) {
    std::string s = utils::Trim(raw);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        s = utils::Trim(s.substr(1, s.size() - 2));
    }
    return s;
}

bool LoadWithWic(const std::wstring& wpath, LoadedImage& out) {
    bool com_inited = false;
    HRESULT hr_com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (hr_com == S_OK || hr_com == S_FALSE) {
        com_inited = true;
    }

    IWICImagingFactory* factory = nullptr;
    IWICBitmapDecoder* decoder = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICFormatConverter* converter = nullptr;

    auto cleanup = [&]() {
        if (converter) converter->Release();
        if (frame) frame->Release();
        if (decoder) decoder->Release();
        if (factory) factory->Release();
        if (com_inited) CoUninitialize();
    };

    HRESULT hr = CoCreateInstance(
        CLSID_WICImagingFactory,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_IWICImagingFactory,
        reinterpret_cast<void**>(&factory));
    if (FAILED(hr) || !factory) {
        cleanup();
        return false;
    }

    hr = factory->CreateDecoderFromFilename(
        wpath.c_str(),
        nullptr,
        GENERIC_READ,
        WICDecodeMetadataCacheOnLoad,
        &decoder);
    if (FAILED(hr) || !decoder) {
        cleanup();
        return false;
    }

    hr = decoder->GetFrame(0, &frame);
    if (FAILED(hr) || !frame) {
        cleanup();
        return false;
    }

    UINT w = 0, h = 0;
    hr = frame->GetSize(&w, &h);
    if (FAILED(hr) || w == 0 || h == 0 || w > 16000 || h > 16000) {
        cleanup();
        return false;
    }

    hr = factory->CreateFormatConverter(&converter);
    if (FAILED(hr) || !converter) {
        cleanup();
        return false;
    }

    hr = converter->Initialize(
        frame,
        GUID_WICPixelFormat32bppRGBA,
        WICBitmapDitherTypeNone,
        nullptr,
        0.0f,
        WICBitmapPaletteTypeCustom);
    if (FAILED(hr)) {
        cleanup();
        return false;
    }

    const UINT stride = w * 4;
    const UINT buf_size = stride * h;
    std::vector<uint8_t> pixels(buf_size);
    hr = converter->CopyPixels(nullptr, stride, buf_size, pixels.data());
    if (FAILED(hr)) {
        cleanup();
        return false;
    }

    out.width = static_cast<int>(w);
    out.height = static_cast<int>(h);
    out.rgba = std::move(pixels);
    cleanup();
    return true;
}

bool LoadWithGdiPlus(const std::wstring& wpath, LoadedImage& out) {
    EnsureGdiPlus();
    Gdiplus::Bitmap bmp(wpath.c_str());
    if (bmp.GetLastStatus() != Gdiplus::Ok) {
        return false;
    }

    const UINT w = bmp.GetWidth();
    const UINT h = bmp.GetHeight();
    if (w == 0 || h == 0 || w > 16000 || h > 16000) {
        return false;
    }

    Gdiplus::Rect rect(0, 0, static_cast<INT>(w), static_cast<INT>(h));
    Gdiplus::BitmapData bd{};
    if (bmp.LockBits(&rect, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &bd) != Gdiplus::Ok) {
        return false;
    }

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

bool ReadSingleRational(const Gdiplus::PropertyItem* item, double& out_val) {
    if (!item || !item->value || item->length < 8) return false;
    const uint32_t* vals = static_cast<const uint32_t*>(item->value);
    if (vals[1] == 0) return false;
    out_val = static_cast<double>(vals[0]) / static_cast<double>(vals[1]);
    return true;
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
    uint8_t alt_ref = 0;
    const Gdiplus::PropertyItem* lat_item = nullptr;
    const Gdiplus::PropertyItem* lon_item = nullptr;
    const Gdiplus::PropertyItem* alt_item = nullptr;
    const Gdiplus::PropertyItem* dir_item = nullptr;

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
            case 0x9011:
            case 0x9010:
                if (out.offset_time.empty()) out.offset_time = ReadPropAscii(&it);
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
            case 0x0005:
                if (it.value && it.length >= 1) alt_ref = static_cast<const uint8_t*>(it.value)[0];
                break;
            case 0x0006: alt_item = &it; break;
            case 0x0011: dir_item = &it; break;
            case 0x829A: {
                double exp_s = 0.0;
                if (ReadSingleRational(&it, exp_s) && exp_s > 0.0) {
                    char eb[48];
                    if (exp_s < 1.0) std::snprintf(eb, sizeof(eb), "1/%.0f s", 1.0 / exp_s);
                    else std::snprintf(eb, sizeof(eb), "%.2f s", exp_s);
                    out.extra_metadata.emplace_back("Exposure", eb);
                }
                break;
            }
            case 0x920A: {
                double fl = 0.0;
                if (ReadSingleRational(&it, fl) && fl > 0.0) {
                    char fb[48];
                    std::snprintf(fb, sizeof(fb), "%.1f mm", fl);
                    out.extra_metadata.emplace_back("FocalLen", fb);
                }
                break;
            }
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
    double alt = 0.0;
    if (ReadSingleRational(alt_item, alt)) {
        out.has_gps_altitude = true;
        out.gps_altitude_m = (alt_ref == 1) ? -alt : alt;
    }
    double dir = 0.0;
    if (ReadSingleRational(dir_item, dir) && dir >= 0.0 && dir <= 360.0) {
        out.has_camera_direction = true;
        out.camera_direction_deg = dir;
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

    rx = std::clamp(static_cast<int>(x0 * img.width), 0, (std::max)(0, img.width - 1));
    ry = std::clamp(static_cast<int>(y0 * img.height), 0, (std::max)(0, img.height - 1));
    int end_x = std::clamp(static_cast<int>(x1 * img.width), rx + 1, img.width);
    int end_y = std::clamp(static_cast<int>(y1 * img.height), ry + 1, img.height);
    rw = end_x - rx;
    rh = end_y - ry;
}

std::vector<float> BuildGrayDownscaled(const uint8_t* rgba, int w, int h, int rx, int ry, int rw, int rh, int dst_w, int dst_h) {
    std::vector<float> gray(static_cast<size_t>(dst_w * dst_h), 0.0f);
    for (int y = 0; y < dst_h; ++y) {
        int sy = std::clamp(ry + (y * rh) / (std::max)(1, dst_h), 0, h - 1);
        for (int x = 0; x < dst_w; ++x) {
            int sx = std::clamp(rx + (x * rw) / (std::max)(1, dst_w), 0, w - 1);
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

std::string UploadTempImageForReverseSearch(
    const std::vector<uint8_t>& image_bytes,
    std::string_view filename,
    std::string_view mime_type,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    std::string& err_out) {
    HttpRequestOptions opts;
    opts.timeout_ms = (std::max)(settings.timeout_ms, 10000);
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;

    HttpResponse u1 = HttpPostMultipart(
        "https://uguu.se/upload",
        {},
        "files[]",
        filename,
        mime_type,
        image_bytes,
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
        filename,
        mime_type,
        image_bytes,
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
    std::string cleaned = CleanPathString(utf8_path);
    std::wstring wpath = utils::Utf8ToWide(cleaned);
    if (wpath.empty()) {
        if (err_out) *err_out = "Пустой путь к файлу";
        return false;
    }

    std::filesystem::path fsp(wpath);
    std::error_code ec;
    if (!std::filesystem::exists(fsp, ec) || std::filesystem::is_directory(fsp, ec)) {
        if (err_out) *err_out = "Файл не найден: " + cleaned;
        return false;
    }

    LoadedImage tmp;
    tmp.file_path = cleaned;
    tmp.file_name = utils::WideToUtf8(fsp.filename().wstring());
    tmp.file_size_bytes = static_cast<size_t>(std::filesystem::file_size(fsp, ec));

    if (!LoadWithWic(wpath, tmp)) {
        if (!LoadWithGdiPlus(wpath, tmp)) {
            if (err_out) *err_out = "Не удалось декодировать изображение (поддерживаются PNG/JPG/WEBP/BMP/GIF/TIFF)";
            return false;
        }
    }

    out = std::move(tmp);
    return true;
}

bool DownloadImageFromUrl(
    std::string_view url,
    std::string_view dest_folder_utf8,
    LoadedImage& out_img,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    std::string* err_out) {
    const std::string clean_url = utils::Trim(url);
    if (clean_url.size() < 10 ||
        (!utils::ToLowerAscii(clean_url.substr(0, 7)).starts_with("http://") &&
         !utils::ToLowerAscii(clean_url.substr(0, 8)).starts_with("https://"))) {
        if (err_out) *err_out = "Ожидается HTTP/HTTPS URL изображения";
        return false;
    }

    HttpRequestOptions opts;
    opts.timeout_ms = (std::max)(settings.timeout_ms, 8000);
    opts.user_agent = settings.user_agent;
    opts.cancel_flag = cancel_flag;
    opts.max_body_bytes = 8 * 1024 * 1024;
    opts.accept = "image/*,*/*;q=0.8";

    HttpResponse resp = HttpGet(clean_url, opts);
    if (!resp.ok || resp.status_code < 200 || resp.status_code >= 400 || resp.body.empty()) {
        if (err_out) *err_out = resp.error_message.empty() ? ("HTTP " + std::to_string(resp.status_code)) : resp.error_message;
        return false;
    }

    std::string ext = ".jpg";
    if (resp.body.size() >= 8 &&
        static_cast<uint8_t>(resp.body[0]) == 0x89 && resp.body[1] == 'P' && resp.body[2] == 'N' && resp.body[3] == 'G') {
        ext = ".png";
    } else if (resp.body.size() >= 12 &&
               resp.body.compare(0, 4, "RIFF") == 0 && resp.body.compare(8, 4, "WEBP") == 0) {
        ext = ".webp";
    } else if (resp.body.size() >= 6 && resp.body.compare(0, 3, "GIF") == 0) {
        ext = ".gif";
    } else if (resp.body.size() >= 2 && resp.body[0] == 'B' && resp.body[1] == 'M') {
        ext = ".bmp";
    } else if (auto it = resp.headers.find("content-type"); it != resp.headers.end()) {
        const std::string ct = utils::ToLowerAscii(it->second);
        if (ct.find("png") != std::string::npos) ext = ".png";
        else if (ct.find("webp") != std::string::npos) ext = ".webp";
        else if (ct.find("gif") != std::string::npos) ext = ".gif";
        else if (ct.find("bmp") != std::string::npos) ext = ".bmp";
    }

    std::filesystem::path dir;
    const std::string clean_dir = CleanPathString(dest_folder_utf8);
    if (!clean_dir.empty()) {
        dir = std::filesystem::path(utils::Utf8ToWide(clean_dir));
    } else {
        wchar_t tmp_buf[MAX_PATH]{};
        DWORD len = GetTempPathW(MAX_PATH, tmp_buf);
        if (len > 0) {
            dir = std::filesystem::path(std::wstring(tmp_buf, len)) / L"osint_avatars";
        } else {
            dir = std::filesystem::temp_directory_path() / L"osint_avatars";
        }
    }

    std::error_code ec;
    std::filesystem::create_directories(dir, ec);

    const std::string digest = utils::ComputeMd5Hex(clean_url);
    const std::string fname = "img_" + (digest.size() >= 12 ? digest.substr(0, 12) : "dl") + ext;
    const std::filesystem::path file_p = dir / utils::Utf8ToWide(fname);
    const std::string utf8_path = utils::WideToUtf8(file_p.wstring());

    {
        std::ofstream ofs(file_p, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            if (err_out) *err_out = "Не удалось сохранить временный файл изображения";
            return false;
        }
        ofs.write(resp.body.data(), static_cast<std::streamsize>(resp.body.size()));
        if (!ofs.good()) {
            std::filesystem::remove(file_p, ec);
            if (err_out) *err_out = "Ошибка записи скачанного изображения";
            return false;
        }
    }

    if (!LoadImageRgba(utf8_path, out_img, err_out)) {
        std::filesystem::remove(file_p, ec);
        return false;
    }
    return true;
}

bool LoadImageFromClipboard(HWND owner, LoadedImage& out, std::string* err_out) {
    EnsureGdiPlus();
    if (!OpenClipboard(owner)) {
        if (err_out) *err_out = "Не удалось открыть буфер обмена";
        return false;
    }

    if (IsClipboardFormatAvailable(CF_HDROP)) {
        HANDLE hDrop = GetClipboardData(CF_HDROP);
        std::string dropped_path;
        if (hDrop) {
            UINT cnt = DragQueryFileW(static_cast<HDROP>(hDrop), 0xFFFFFFFF, nullptr, 0);
            if (cnt > 0) {
                UINT len = DragQueryFileW(static_cast<HDROP>(hDrop), 0, nullptr, 0);
                std::wstring wpath(len + 1, L'\0');
                DragQueryFileW(static_cast<HDROP>(hDrop), 0, wpath.data(), len + 1);
                while (!wpath.empty() && wpath.back() == L'\0') wpath.pop_back();
                dropped_path = utils::WideToUtf8(wpath);
            }
        }
        CloseClipboard();
        if (!dropped_path.empty()) {
            return LoadImageRgba(dropped_path, out, err_out);
        }
        if (err_out) *err_out = "Не удалось прочитать путь файла из буфера";
        return false;
    }

    if (IsClipboardFormatAvailable(CF_BITMAP)) {
        HBITMAP hBmp = static_cast<HBITMAP>(GetClipboardData(CF_BITMAP));
        bool ok = false;
        if (hBmp) {
            Gdiplus::Bitmap bmp(hBmp, nullptr);
            if (bmp.GetLastStatus() == Gdiplus::Ok) {
                const UINT w = bmp.GetWidth();
                const UINT h = bmp.GetHeight();
                if (w > 0 && h > 0 && w <= 16000 && h <= 16000) {
                    Gdiplus::Rect rect(0, 0, static_cast<INT>(w), static_cast<INT>(h));
                    Gdiplus::BitmapData bd{};
                    if (bmp.LockBits(&rect, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &bd) == Gdiplus::Ok) {
                        out = LoadedImage{};
                        out.file_name = "clipboard_image.png";
                        out.file_path = "";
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
                                dst[x * 4 + 3] = 255;
                            }
                        }
                        out.file_size_bytes = out.rgba.size();
                        bmp.UnlockBits(&bd);
                        ok = true;
                    }
                }
            }
        }
        CloseClipboard();
        if (!ok && err_out) *err_out = "Не удалось прочитать изображение из буфера обмена";
        return ok;
    }

    if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        HANDLE hText = GetClipboardData(CF_UNICODETEXT);
        std::string txt;
        if (hText) {
            const wchar_t* ptr = static_cast<const wchar_t*>(GlobalLock(hText));
            if (ptr) {
                txt = utils::WideToUtf8(ptr);
                GlobalUnlock(hText);
            }
        }
        CloseClipboard();
        if (!txt.empty()) {
            return LoadImageRgba(txt, out, err_out);
        }
    } else {
        CloseClipboard();
    }

    if (err_out) *err_out = "В буфере обмена нет изображения или пути к файлу";
    return false;
}

void BuildPreviewRgba(const LoadedImage& img, int max_dim, int& out_w, int& out_h, std::vector<uint8_t>& out_rgba) {
    if (img.width <= 0 || img.height <= 0 || img.rgba.empty()) {
        out_w = 0;
        out_h = 0;
        out_rgba.clear();
        return;
    }
    if (img.width <= max_dim && img.height <= max_dim) {
        out_w = img.width;
        out_h = img.height;
        out_rgba = img.rgba;
        return;
    }

    const float scale = static_cast<float>(max_dim) / static_cast<float>(std::max(img.width, img.height));
    out_w = (std::max)(1, static_cast<int>(std::round(img.width * scale)));
    out_h = (std::max)(1, static_cast<int>(std::round(img.height * scale)));
    out_rgba.resize(static_cast<size_t>(out_w) * static_cast<size_t>(out_h) * 4);

    for (int y = 0; y < out_h; ++y) {
        int sy = std::clamp((y * img.height) / out_h, 0, img.height - 1);
        for (int x = 0; x < out_w; ++x) {
            int sx = std::clamp((x * img.width) / out_w, 0, img.width - 1);
            size_t si = static_cast<size_t>((sy * img.width + sx) * 4);
            size_t di = static_cast<size_t>((y * out_w + x) * 4);
            out_rgba[di + 0] = img.rgba[si + 0];
            out_rgba[di + 1] = img.rgba[si + 1];
            out_rgba[di + 2] = img.rgba[si + 2];
            out_rgba[di + 3] = img.rgba[si + 3];
        }
    }
}

std::unique_ptr<Gdiplus::Bitmap> BuildCropBitmapScaled(
    const LoadedImage& img,
    int rx,
    int ry,
    int rw,
    int rh,
    int out_w,
    int out_h,
    bool with_alpha) {
    if (rw <= 0 || rh <= 0 || out_w <= 0 || out_h <= 0 || img.rgba.empty()) return nullptr;
    const Gdiplus::PixelFormat fmt = with_alpha ? PixelFormat32bppARGB : PixelFormat24bppRGB;
    const int bpp = with_alpha ? 4 : 3;

    auto bmp = std::make_unique<Gdiplus::Bitmap>(out_w, out_h, fmt);
    Gdiplus::Rect rect(0, 0, out_w, out_h);
    Gdiplus::BitmapData bd{};
    if (bmp->LockBits(&rect, Gdiplus::ImageLockModeWrite, fmt, &bd) != Gdiplus::Ok) {
        return nullptr;
    }

    const bool same_size = (out_w == rw && out_h == rh);
    for (int y = 0; y < out_h; ++y) {
        uint8_t* dst = static_cast<uint8_t*>(bd.Scan0) + static_cast<std::ptrdiff_t>(y) * bd.Stride;
        if (same_size) {
            const uint8_t* src = img.rgba.data() + static_cast<size_t>((ry + y) * img.width + rx) * 4;
            for (int x = 0; x < out_w; ++x) {
                dst[x * bpp + 0] = src[x * 4 + 2];
                dst[x * bpp + 1] = src[x * 4 + 1];
                dst[x * bpp + 2] = src[x * 4 + 0];
                if (with_alpha) dst[x * 4 + 3] = src[x * 4 + 3];
            }
        } else {
            const float fy = (static_cast<float>(y) + 0.5f) * static_cast<float>(rh) / static_cast<float>(out_h) - 0.5f;
            const int y0 = std::clamp(static_cast<int>(std::floor(fy)), 0, rh - 1);
            const int y1 = (std::min)(y0 + 1, rh - 1);
            const float wy = std::clamp(fy - static_cast<float>(y0), 0.0f, 1.0f);
            for (int x = 0; x < out_w; ++x) {
                const float fx = (static_cast<float>(x) + 0.5f) * static_cast<float>(rw) / static_cast<float>(out_w) - 0.5f;
                const int x0 = std::clamp(static_cast<int>(std::floor(fx)), 0, rw - 1);
                const int x1 = (std::min)(x0 + 1, rw - 1);
                const float wx = std::clamp(fx - static_cast<float>(x0), 0.0f, 1.0f);

                const uint8_t* p00 = img.rgba.data() + static_cast<size_t>((ry + y0) * img.width + (rx + x0)) * 4;
                const uint8_t* p10 = img.rgba.data() + static_cast<size_t>((ry + y0) * img.width + (rx + x1)) * 4;
                const uint8_t* p01 = img.rgba.data() + static_cast<size_t>((ry + y1) * img.width + (rx + x0)) * 4;
                const uint8_t* p11 = img.rgba.data() + static_cast<size_t>((ry + y1) * img.width + (rx + x1)) * 4;

                auto interp = [&](int ch) -> uint8_t {
                    float top = static_cast<float>(p00[ch]) * (1.0f - wx) + static_cast<float>(p10[ch]) * wx;
                    float bot = static_cast<float>(p01[ch]) * (1.0f - wx) + static_cast<float>(p11[ch]) * wx;
                    return static_cast<uint8_t>(std::clamp(std::lround(top * (1.0f - wy) + bot * wy), 0L, 255L));
                };

                dst[x * bpp + 0] = interp(2);
                dst[x * bpp + 1] = interp(1);
                dst[x * bpp + 2] = interp(0);
                if (with_alpha) dst[x * 4 + 3] = interp(3);
            }
        }
    }
    bmp->UnlockBits(&bd);
    return bmp;
}

std::vector<uint8_t> EncodeBitmapToMemory(Gdiplus::Bitmap& bmp, const wchar_t* mime_type) {
    CLSID clsid{};
    if (!GetEncoderClsid(mime_type, &clsid)) return {};

    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) || !stream) return {};

    std::vector<uint8_t> bytes;
    if (bmp.Save(stream, &clsid, nullptr) == Gdiplus::Ok) {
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

    auto bmp = BuildCropBitmapScaled(img, rx, ry, rw, rh, rw, rh, true);
    if (!bmp) return {};
    return EncodeBitmapToMemory(*bmp, L"image/png");
}

std::vector<uint8_t> EncodeRgbaRegionForUploadJpeg(
    const LoadedImage& img,
    const CropRectNorm& crop,
    int max_dim) {
    EnsureGdiPlus();
    if (img.width <= 0 || img.height <= 0 || img.rgba.empty()) return {};

    int rx = 0, ry = 0, rw = 0, rh = 0;
    ComputeCropPixels(img, crop, rx, ry, rw, rh);
    if (rw <= 0 || rh <= 0) return {};

    int out_w = rw;
    int out_h = rh;
    if (max_dim > 0 && (std::max)(rw, rh) > max_dim) {
        const float scale = static_cast<float>(max_dim) / static_cast<float>(std::max(rw, rh));
        out_w = (std::max)(1, static_cast<int>(std::lround(rw * scale)));
        out_h = (std::max)(1, static_cast<int>(std::lround(rh * scale)));
    }

    auto bmp = BuildCropBitmapScaled(img, rx, ry, rw, rh, out_w, out_h, false);
    if (!bmp) return {};
    return EncodeBitmapToMemory(*bmp, L"image/jpeg");
}

std::vector<FaceCandidate> DetectFaceCandidates(const LoadedImage& img) {
    std::vector<FaceCandidate> out;
    if (img.width < 24 || img.height < 24) return out;
    const size_t expected = static_cast<size_t>(img.width) * static_cast<size_t>(img.height) * 4;
    if (img.rgba.size() < expected) return out;

    const int max_side = 240;
    const float scale = (std::min)(1.0f, static_cast<float>(max_side) / static_cast<float>(std::max(img.width, img.height)));
    const int gw = (std::max)(24, static_cast<int>(std::lround(img.width * scale)));
    const int gh = (std::max)(24, static_cast<int>(std::lround(img.height * scale)));
    const size_t total = static_cast<size_t>(gw) * static_cast<size_t>(gh);

    std::vector<uint8_t> raw_skin(total, 0);
    std::vector<float> luma(total, 0.0f);

    for (int gy = 0; gy < gh; ++gy) {
        const int sy = std::clamp((gy * img.height + img.height / (2 * gh)) / gh, 0, img.height - 1);
        for (int gx = 0; gx < gw; ++gx) {
            const int sx = std::clamp((gx * img.width + img.width / (2 * gw)) / gw, 0, img.width - 1);
            const size_t pi = static_cast<size_t>(sy * img.width + sx) * 4;
            const float r = static_cast<float>(img.rgba[pi + 0]);
            const float g = static_cast<float>(img.rgba[pi + 1]);
            const float b = static_cast<float>(img.rgba[pi + 2]);
            const size_t gi = static_cast<size_t>(gy * gw + gx);

            luma[gi] = 0.299f * r + 0.587f * g + 0.114f * b;
            const float cb = 128.0f - 0.168736f * r - 0.331264f * g + 0.5f * b;
            const float cr = 128.0f + 0.5f * r - 0.418688f * g - 0.081312f * b;
            const float mx = (std::max)(r, (std::max)(g, b));
            const float mn = (std::min)(r, (std::min)(g, b));

            const bool rgb_ok = (r > 65.0f && g > 30.0f && b > 16.0f &&
                                 (mx - mn) > 10.0f && std::abs(r - g) > 8.0f &&
                                 r > g && r > b);
            const bool ycc_ok = (cb >= 74.0f && cb <= 130.0f &&
                                 cr >= 131.0f && cr <= 180.0f &&
                                 r > g && r > 55.0f && g > 25.0f);
            raw_skin[gi] = (rgb_ok || ycc_ok) ? 1 : 0;
        }
    }

    std::vector<uint8_t> skin(total, 0);
    for (int gy = 0; gy < gh; ++gy) {
        for (int gx = 0; gx < gw; ++gx) {
            const size_t gi = static_cast<size_t>(gy * gw + gx);
            if (!raw_skin[gi]) continue;
            int neigh = 0;
            for (int dy = -1; dy <= 1; ++dy) {
                const int ny = gy + dy;
                if (ny < 0 || ny >= gh) continue;
                for (int dx = -1; dx <= 1; ++dx) {
                    const int nx = gx + dx;
                    if ((dx == 0 && dy == 0) || nx < 0 || nx >= gw) continue;
                    if (raw_skin[static_cast<size_t>(ny * gw + nx)]) ++neigh;
                }
            }
            if (neigh >= 2) skin[gi] = 1;
        }
    }

    std::vector<uint8_t> visited(total, 0);
    std::vector<int> q;
    const int min_bw = (std::max)(6, gw / 28);
    const int min_bh = (std::max)(7, gh / 24);
    const int min_area = (std::max)(28, static_cast<int>(total / 900));

    std::vector<FaceCandidate> raw_candidates;
    for (int sy = 0; sy < gh; ++sy) {
        for (int sx = 0; sx < gw; ++sx) {
            const int start = sy * gw + sx;
            if (!skin[static_cast<size_t>(start)] || visited[static_cast<size_t>(start)]) continue;

            q.clear();
            q.push_back(start);
            visited[static_cast<size_t>(start)] = 1;

            int area = 0;
            int min_x = sx, max_x = sx, min_y = sy, max_y = sy;
            for (size_t head = 0; head < q.size(); ++head) {
                const int cur = q[head];
                const int cx = cur % gw;
                const int cy = cur / gw;
                ++area;
                min_x = (std::min)(min_x, cx);
                max_x = (std::max)(max_x, cx);
                min_y = (std::min)(min_y, cy);
                max_y = (std::max)(max_y, cy);

                for (int dy = -1; dy <= 1; ++dy) {
                    const int ny = cy + dy;
                    if (ny < 0 || ny >= gh) continue;
                    for (int dx = -1; dx <= 1; ++dx) {
                        const int nx = cx + dx;
                        if ((dx == 0 && dy == 0) || nx < 0 || nx >= gw) continue;
                        const int nxt = ny * gw + nx;
                        if (skin[static_cast<size_t>(nxt)] && !visited[static_cast<size_t>(nxt)]) {
                            visited[static_cast<size_t>(nxt)] = 1;
                            q.push_back(nxt);
                        }
                    }
                }
            }

            if (area < min_area) continue;
            const int bw = max_x - min_x + 1;
            const int bh = max_y - min_y + 1;
            if (bw < min_bw || bh < min_bh) continue;

            const float raw_fill = static_cast<float>(area) / static_cast<float>(bw * bh);
            if (raw_fill < 0.28f) continue;

            int head_bh = bh;
            if (static_cast<float>(bh) / static_cast<float>(bw) > 1.75f) {
                head_bh = (std::max)(bw, static_cast<int>(std::lround(static_cast<float>(bw) * 1.42f)));
            }
            const int head_max_y = (std::min)(max_y, min_y + head_bh - 1);
            const float aspect = static_cast<float>(head_bh) / static_cast<float>(bw);
            if (aspect < 0.62f || aspect > 2.30f) continue;

            const int box_area = bw * head_bh;
            int detail_hits = 0;
            const int detail_y_end = (std::min)(gh - 2, min_y + (head_bh * 4) / 5);
            double luma_sum = 0.0;
            double luma_sq = 0.0;
            int luma_cnt = 0;
            double sym_diff_sum = 0.0;
            int sym_cnt = 0;

            const int eye_y0 = min_y + head_bh / 5;
            const int eye_y1 = (std::min)(head_max_y, min_y + (head_bh * 3) / 5);

            for (int y = min_y; y <= detail_y_end; ++y) {
                for (int x = min_x; x < (std::min)(gw - 1, max_x); ++x) {
                    const size_t gi = static_cast<size_t>(y * gw + x);
                    const float lval = luma[gi];
                    luma_sum += lval;
                    luma_sq += lval * lval;
                    ++luma_cnt;
                    const float gx_diff = std::abs(lval - luma[gi + 1]);
                    const float gy_diff = std::abs(lval - luma[gi + static_cast<size_t>(gw)]);
                    if (gx_diff + gy_diff > 16.0f) ++detail_hits;

                    if (y >= eye_y0 && y <= eye_y1) {
                        const int mx = max_x - (x - min_x);
                        if (mx > x && mx <= max_x) {
                            const size_t gi_m = static_cast<size_t>(y * gw + mx);
                            sym_diff_sum += std::abs(lval - luma[gi_m]);
                            ++sym_cnt;
                        }
                    }
                }
            }
            const float detail_ratio = static_cast<float>(detail_hits) / static_cast<float>(std::max(1, box_area));
            const float area_frac = static_cast<float>(box_area) / static_cast<float>(total);
            const double luma_mean = luma_cnt > 0 ? (luma_sum / luma_cnt) : 0.0;
            const double luma_var = luma_cnt > 0 ? (std::max)(0.0, (luma_sq / luma_cnt) - luma_mean * luma_mean) : 0.0;
            if (area_frac > 0.70f && detail_ratio < 0.015f) continue;
            if (luma_var < 36.0 && detail_ratio < 0.012f) continue;

            const float avg_sym_diff = sym_cnt > 0 ? static_cast<float>(sym_diff_sum / sym_cnt) : 45.0f;
            const float sym_score = std::clamp(1.0f - (avg_sym_diff / 65.0f), 0.1f, 1.0f);
            const float aspect_score = 1.0f - (std::min)(1.0f, std::abs(aspect - 1.25f) / 1.10f);
            const float density_score = 1.0f - (std::min)(1.0f, std::abs(raw_fill - 0.65f) / 0.55f);
            const float scale_score = (std::min)(1.0f, std::sqrt(area_frac) * 2.5f);
            const float detail_score = (std::min)(1.0f, detail_ratio * 8.0f);
            const float conf = std::clamp(
                0.28f * aspect_score + 0.24f * density_score + 0.18f * scale_score + 0.16f * detail_score + 0.14f * sym_score,
                0.35f,
                0.96f);

            const float pad_x = static_cast<float>(bw) * 0.16f;
            const float pad_top = static_cast<float>(head_bh) * 0.18f;
            const float pad_bot = static_cast<float>(head_bh) * 0.12f;

            FaceCandidate cand;
            cand.x0 = std::clamp((static_cast<float>(min_x) - pad_x) / static_cast<float>(gw), 0.0f, 1.0f);
            cand.y0 = std::clamp((static_cast<float>(min_y) - pad_top) / static_cast<float>(gh), 0.0f, 1.0f);
            cand.x1 = std::clamp((static_cast<float>(max_x + 1) + pad_x) / static_cast<float>(gw), 0.0f, 1.0f);
            cand.y1 = std::clamp((static_cast<float>(head_max_y + 1) + pad_bot) / static_cast<float>(gh), 0.0f, 1.0f);
            cand.confidence = conf;
            if (cand.x1 - cand.x0 > 0.02f && cand.y1 - cand.y0 > 0.02f) {
                raw_candidates.push_back(cand);
            }
        }
    }

    std::sort(raw_candidates.begin(), raw_candidates.end(), [](const FaceCandidate& a, const FaceCandidate& b) {
        return a.confidence > b.confidence;
    });

    auto calc_iou = [](const FaceCandidate& a, const FaceCandidate& b) -> float {
        const float ix0 = (std::max)(a.x0, b.x0);
        const float iy0 = (std::max)(a.y0, b.y0);
        const float ix1 = (std::min)(a.x1, b.x1);
        const float iy1 = (std::min)(a.y1, b.y1);
        if (ix1 <= ix0 || iy1 <= iy0) return 0.0f;
        const float inter = (ix1 - ix0) * (iy1 - iy0);
        const float ua = (a.x1 - a.x0) * (a.y1 - a.y0);
        const float ub = (b.x1 - b.x0) * (b.y1 - b.y0);
        const float denom = ua + ub - inter;
        return denom > 1e-6f ? (inter / denom) : 0.0f;
    };

    for (const auto& c : raw_candidates) {
        bool suppressed = false;
        for (const auto& kept : out) {
            if (calc_iou(c, kept) > 0.42f) {
                suppressed = true;
                break;
            }
        }
        if (!suppressed) {
            out.push_back(c);
            if (out.size() >= 6) break;
        }
    }
    return out;
}

bool CopyCropToClipboard(
    HWND owner,
    const LoadedImage& img,
    const CropRectNorm& crop,
    std::string* err_out) {
    if (img.width <= 0 || img.height <= 0 || img.rgba.empty()) {
        if (err_out) *err_out = "Изображение не загружено";
        return false;
    }

    int rx = 0, ry = 0, rw = 0, rh = 0;
    ComputeCropPixels(img, crop, rx, ry, rw, rh);
    if (rw <= 0 || rh <= 0) {
        if (err_out) *err_out = "Пустая область выделения";
        return false;
    }

    const size_t pixel_bytes = static_cast<size_t>(rw) * static_cast<size_t>(rh) * 4;
    const size_t total_bytes = sizeof(BITMAPINFOHEADER) + pixel_bytes;
    HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, total_bytes);
    if (!hmem) {
        if (err_out) *err_out = "Не удалось выделить память для буфера обмена";
        return false;
    }

    void* ptr = GlobalLock(hmem);
    if (!ptr) {
        GlobalFree(hmem);
        if (err_out) *err_out = "Ошибка блокировки памяти буфера обмена";
        return false;
    }

    std::memset(ptr, 0, sizeof(BITMAPINFOHEADER));
    auto* bih = static_cast<BITMAPINFOHEADER*>(ptr);
    bih->biSize = sizeof(BITMAPINFOHEADER);
    bih->biWidth = rw;
    bih->biHeight = rh;
    bih->biPlanes = 1;
    bih->biBitCount = 32;
    bih->biCompression = BI_RGB;
    bih->biSizeImage = static_cast<DWORD>(pixel_bytes);

    uint8_t* dst = static_cast<uint8_t*>(ptr) + sizeof(BITMAPINFOHEADER);
    for (int y = 0; y < rh; ++y) {
        const int sy = ry + (rh - 1 - y);
        const uint8_t* src_row = img.rgba.data() + static_cast<size_t>(sy * img.width + rx) * 4;
        uint8_t* dst_row = dst + static_cast<size_t>(y) * static_cast<size_t>(rw) * 4;
        for (int x = 0; x < rw; ++x) {
            dst_row[x * 4 + 0] = src_row[x * 4 + 2];
            dst_row[x * 4 + 1] = src_row[x * 4 + 1];
            dst_row[x * 4 + 2] = src_row[x * 4 + 0];
            dst_row[x * 4 + 3] = src_row[x * 4 + 3];
        }
    }
    GlobalUnlock(hmem);

    bool opened = false;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (OpenClipboard(owner)) {
            opened = true;
            break;
        }
        Sleep(10);
    }
    if (!opened) {
        GlobalFree(hmem);
        if (err_out) *err_out = "Буфер обмена занят другим процессом";
        return false;
    }

    EmptyClipboard();
    if (!SetClipboardData(CF_DIB, hmem)) {
        CloseClipboard();
        GlobalFree(hmem);
        if (err_out) *err_out = "Не удалось записать изображение в буфер обмена";
        return false;
    }
    CloseClipboard();
    return true;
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
    std::string clean_folder = CleanPathString(folder_utf8);
    if (clean_folder.empty() || template_img.rgba.empty()) return matches;

    std::filesystem::path dir(utils::Utf8ToWide(clean_folder));
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) return matches;

    int rx = 0, ry = 0, rw = 0, rh = 0;
    ComputeCropPixels(template_img, crop, rx, ry, rw, rh);

    const float aspect = static_cast<float>(rw) / static_cast<float>(std::max(1, rh));
    const int base_tw = std::clamp(static_cast<int>(std::round(40.0f * std::sqrt(aspect))), 12, 80);
    const int base_th = std::clamp(static_cast<int>(std::round(static_cast<float>(base_tw) / (std::max)(0.2f, aspect))), 12, 80);

    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (cancel_flag && cancel_flag->load()) break;
        if (!entry.is_regular_file(ec)) continue;
        std::string ext = utils::ToLowerAscii(utils::WideToUtf8(entry.path().extension().wstring()));
        if (ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".webp" && ext != ".bmp" && ext != ".gif") continue;

        LoadedImage cand;
        if (!LoadImageRgba(utils::WideToUtf8(entry.path().wstring()), cand)) continue;

        const float scale_max = 220.0f;
        const float cand_scale = (std::min)(1.0f, scale_max / static_cast<float>(std::max(cand.width, cand.height)));
        const int dw = (std::max)(16, static_cast<int>(cand.width * cand_scale));
        const int dh = (std::max)(16, static_cast<int>(cand.height * cand_scale));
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

namespace {

struct FaceDescriptor {
    std::vector<float> luma_norm;
    std::vector<float> edge_norm;
};

void NormalizeVecZmuvL2(std::vector<float>& v) {
    if (v.empty()) return;
    double mean = 0.0;
    for (float x : v) mean += x;
    mean /= static_cast<double>(v.size());
    double sq = 0.0;
    for (float& x : v) {
        x = static_cast<float>(x - mean);
        sq += static_cast<double>(x) * static_cast<double>(x);
    }
    const float inv = (sq > 1e-8) ? static_cast<float>(1.0 / std::sqrt(sq)) : 0.0f;
    for (float& x : v) x *= inv;
}

FaceDescriptor BuildFaceDescriptor(const LoadedImage& img, const CropRectNorm& crop, bool flip_x) {
    FaceDescriptor fd;
    int rx = 0, ry = 0, rw = 0, rh = 0;
    ComputeCropPixels(img, crop, rx, ry, rw, rh);
    if (rw <= 2 || rh <= 2 || img.rgba.empty()) return fd;

    constexpr int kS = 26;
    constexpr int kOut = 24;
    std::vector<float> g = BuildGrayDownscaled(img.rgba.data(), img.width, img.height, rx, ry, rw, rh, kS, kS);
    if (flip_x) {
        for (int y = 0; y < kS; ++y) {
            for (int x = 0; x < kS / 2; ++x) {
                std::swap(g[static_cast<size_t>(y * kS + x)], g[static_cast<size_t>(y * kS + (kS - 1 - x))]);
            }
        }
    }

    fd.luma_norm.resize(kOut * kOut, 0.0f);
    fd.edge_norm.resize(kOut * kOut, 0.0f);
    for (int y = 0; y < kOut; ++y) {
        for (int x = 0; x < kOut; ++x) {
            const int iy = y + 1;
            const int ix = x + 1;
            const size_t di = static_cast<size_t>(y * kOut + x);
            const size_t si = static_cast<size_t>(iy * kS + ix);
            fd.luma_norm[di] = g[si];
            const float gx = g[si + 1] - g[si - 1];
            const float gy = g[si + kS] - g[si - kS];
            fd.edge_norm[di] = std::sqrt(gx * gx + gy * gy);
        }
    }
    NormalizeVecZmuvL2(fd.luma_norm);
    NormalizeVecZmuvL2(fd.edge_norm);
    return fd;
}

double ScoreFaceDescriptors(const FaceDescriptor& a, const FaceDescriptor& b) {
    if (a.luma_norm.size() != b.luma_norm.size() || a.luma_norm.empty()) return -1.0;
    double dl = 0.0;
    double de = 0.0;
    for (size_t i = 0; i < a.luma_norm.size(); ++i) {
        dl += static_cast<double>(a.luma_norm[i]) * static_cast<double>(b.luma_norm[i]);
        de += static_cast<double>(a.edge_norm[i]) * static_cast<double>(b.edge_norm[i]);
    }
    return 0.65 * dl + 0.35 * de;
}

}

std::vector<FragmentMatch> SearchFaceInFolder(
    const LoadedImage& query_img,
    const CropRectNorm& crop,
    std::string_view folder_utf8,
    const std::atomic<bool>* cancel_flag) {
    std::vector<FragmentMatch> matches;
    std::string clean_folder = CleanPathString(folder_utf8);
    if (clean_folder.empty() || query_img.rgba.empty()) return matches;

    std::filesystem::path dir(utils::Utf8ToWide(clean_folder));
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) return matches;

    CropRectNorm qcrop = crop;
    if ((std::abs(crop.x1 - crop.x0) > 0.96f && std::abs(crop.y1 - crop.y0) > 0.96f) ||
        std::abs(crop.x1 - crop.x0) < 0.02f) {
        auto faces = DetectFaceCandidates(query_img);
        if (!faces.empty()) {
            qcrop.x0 = faces.front().x0;
            qcrop.y0 = faces.front().y0;
            qcrop.x1 = faces.front().x1;
            qcrop.y1 = faces.front().y1;
        }
    }

    const FaceDescriptor q_desc = BuildFaceDescriptor(query_img, qcrop, false);
    const FaceDescriptor q_flip = BuildFaceDescriptor(query_img, qcrop, true);
    if (q_desc.luma_norm.empty()) return matches;

    int inspected = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (cancel_flag && cancel_flag->load()) break;
        if (inspected >= 400) break;
        if (!entry.is_regular_file(ec)) continue;
        std::string ext = utils::ToLowerAscii(utils::WideToUtf8(entry.path().extension().wstring()));
        if (ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".webp" && ext != ".bmp" && ext != ".gif") continue;
        ++inspected;

        LoadedImage cand;
        if (!LoadImageRgba(utils::WideToUtf8(entry.path().wstring()), cand)) continue;

        std::vector<CropRectNorm> probe_boxes;
        auto cand_faces = DetectFaceCandidates(cand);
        for (const auto& fc : cand_faces) {
            probe_boxes.push_back(CropRectNorm{fc.x0, fc.y0, fc.x1, fc.y1});
            const float dx = (fc.x1 - fc.x0) * 0.08f;
            const float dy = (fc.y1 - fc.y0) * 0.08f;
            probe_boxes.push_back(CropRectNorm{fc.x0 + dx, fc.y0 + dy, fc.x1 - dx, fc.y1 - dy});
        }
        const float aspect = static_cast<float>(cand.width) / static_cast<float>(std::max(1, cand.height));
        if (probe_boxes.empty() || (aspect >= 0.6f && aspect <= 1.5f)) {
            probe_boxes.push_back(CropRectNorm{0.12f, 0.06f, 0.88f, 0.86f});
            probe_boxes.push_back(CropRectNorm{0.0f, 0.0f, 1.0f, 1.0f});
        }

        double best_score = -1.0;
        CropRectNorm best_box{0.0f, 0.0f, 1.0f, 1.0f};
        for (const auto& box : probe_boxes) {
            const FaceDescriptor c_desc = BuildFaceDescriptor(cand, box, false);
            const double s1 = ScoreFaceDescriptors(q_desc, c_desc);
            const double s2 = ScoreFaceDescriptors(q_flip, c_desc);
            const double sc = (std::max)(s1, s2);
            if (sc > best_score) {
                best_score = sc;
                best_box = box;
            }
        }

        if (best_score >= 0.50) {
            FragmentMatch fm;
            fm.file_path = cand.file_path;
            fm.file_name = cand.file_name;
            ComputeCropPixels(cand, best_box, fm.match_x, fm.match_y, fm.match_w, fm.match_h);
            fm.similarity_pct = std::clamp(best_score * 100.0, 0.0, 100.0);
            matches.push_back(std::move(fm));
        }
    }

    std::sort(matches.begin(), matches.end(), [](const FragmentMatch& a, const FragmentMatch& b) {
        return a.similarity_pct > b.similarity_pct;
    });
    if (matches.size() > 20) matches.resize(20);
    return matches;
}

bool ExtractFileMetadataOnly(std::string_view utf8_path, ImageIntel& out) {
    EnsureGdiPlus();
    std::string cleaned = CleanPathString(utf8_path);
    if (cleaned.empty()) return false;

    std::wstring wpath = utils::Utf8ToWide(cleaned);
    std::filesystem::path fsp(wpath);
    std::error_code ec;
    if (!std::filesystem::exists(fsp, ec) || std::filesystem::is_directory(fsp, ec)) return false;

    Gdiplus::Bitmap bmp(wpath.c_str());
    if (bmp.GetLastStatus() == Gdiplus::Ok) {
        ExtractExifFromBitmap(bmp, out);
    }
    std::ifstream ifs(fsp, std::ios::binary);
    if (ifs) {
        std::vector<uint8_t> raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        ExtractPngTextChunks(raw, out);
    }
    return true;
}

std::string UploadCropForSearch(
    const LoadedImage& img,
    const CropRectNorm& crop,
    const AppSettings& settings,
    const std::atomic<bool>* cancel_flag,
    std::string* err_out) {
    std::vector<uint8_t> jpeg_bytes = EncodeRgbaRegionForUploadJpeg(img, crop, 1280);
    if (!jpeg_bytes.empty()) {
        std::string up_err;
        std::string url = UploadTempImageForReverseSearch(jpeg_bytes, "osint_fragment.jpg", "image/jpeg", settings, cancel_flag, up_err);
        if (err_out) *err_out = up_err;
        return url;
    }
    std::vector<uint8_t> png_bytes = EncodeRgbaRegionToPng(img, crop);
    if (png_bytes.empty()) {
        if (err_out) *err_out = "Empty image region";
        return {};
    }
    std::string up_err;
    std::string url = UploadTempImageForReverseSearch(png_bytes, "osint_fragment.png", "image/png", settings, cancel_flag, up_err);
    if (err_out) *err_out = up_err;
    return url;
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
    out.face_candidates = DetectFaceCandidates(img);
    if (!out.face_candidates.empty()) {
        out.has_face_crop = true;
        out.face_crop_x0 = out.face_candidates.front().x0;
        out.face_crop_y0 = out.face_candidates.front().y0;
        out.face_crop_x1 = out.face_candidates.front().x1;
        out.face_crop_y1 = out.face_candidates.front().y1;
    }

    if (!png_bytes.empty()) {
        std::string_view sv(reinterpret_cast<const char*>(png_bytes.data()), png_bytes.size());
        out.md5_hash = utils::ComputeMd5Hex(sv);
        out.sha256_hash = utils::ComputeSha256Hex(sv);
    }
    out.dhash_hex = ComputeDHashRgba(img.rgba.data(), img.width, img.height, rx, ry, rw, rh);

    if (!img.file_path.empty()) {
        ExtractFileMetadataOnly(img.file_path, out);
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
        const float primary_face_area = out.has_face_crop
            ? ((out.face_crop_x1 - out.face_crop_x0) * (out.face_crop_y1 - out.face_crop_y0))
            : 1.0f;
        const bool upload_separate_face = out.has_face_crop && !out.is_cropped_region && primary_face_area < 0.62f;

        std::string up_err;
        std::string face_up_url;
        std::thread t_face;
        if (upload_separate_face) {
            CropRectNorm fc{out.face_crop_x0, out.face_crop_y0, out.face_crop_x1, out.face_crop_y1};
            t_face = std::thread([&]() {
                std::string ferr;
                face_up_url = UploadCropForSearch(img, fc, settings, cancel_flag, &ferr);
            });
        }

        std::vector<uint8_t> upload_bytes = EncodeRgbaRegionForUploadJpeg(img, crop, 1280);
        if (!upload_bytes.empty()) {
            out.uploaded_url = UploadTempImageForReverseSearch(upload_bytes, "osint_fragment.jpg", "image/jpeg", settings, cancel_flag, up_err);
        } else {
            out.uploaded_url = UploadTempImageForReverseSearch(png_bytes, "osint_fragment.png", "image/png", settings, cancel_flag, up_err);
        }
        if (t_face.joinable()) t_face.join();

        if (!out.uploaded_url.empty()) {
            const std::string enc = utils::UrlEncode(out.uploaded_url);
            out.reverse_links.emplace_back("Yandex Images (Reverse)", "https://yandex.ru/images/search?rpt=imageview&url=" + enc);
            out.reverse_links.emplace_back("Yandex Similar (Faces/Objects)", "https://yandex.ru/images/search?rpt=imagelike&url=" + enc);
            out.reverse_links.emplace_back("Google Lens (Reverse)", "https://lens.google.com/uploadbyurl?url=" + enc);
            out.reverse_links.emplace_back("Bing Visual Search", "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:" + enc);
            out.reverse_links.emplace_back("TinEye Search", "https://tineye.com/search?url=" + enc);
            out.reverse_links.emplace_back("SauceNAO Search", "https://saucenao.com/search.php?url=" + enc);
            if (out.has_face_crop && face_up_url.empty()) {
                out.face_search_url = out.uploaded_url;
            }
        } else {
            out.upload_error = up_err;
        }
        if (!face_up_url.empty()) {
            out.face_search_url = face_up_url;
            const std::string fenc = utils::UrlEncode(face_up_url);
            out.reverse_links.emplace_back("Yandex Faces (Кроп лица)", "https://yandex.ru/images/search?rpt=imagelike&url=" + fenc);
            out.reverse_links.emplace_back("Google Lens (Кроп лица)", "https://lens.google.com/uploadbyurl?url=" + fenc);
        }
    }

    out.reverse_links.emplace_back("Search4Faces (VK / OK / TikTok)", "https://search4faces.com/");
    out.reverse_links.emplace_back("FaceCheck.ID (Face DB)", "https://facecheck.id/");
    out.reverse_links.emplace_back("PimEyes (Face Search)", "https://pimeyes.com/en");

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
    IFileOpenDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_IFileOpenDialog, reinterpret_cast<void**>(&dlg));
    if (SUCCEEDED(hr) && dlg) {
        DWORD opts = 0;
        if (SUCCEEDED(dlg->GetOptions(&opts))) {
            dlg->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST);
        }
        static const COMDLG_FILTERSPEC filters[] = {
            {L"Images (*.jpg;*.jpeg;*.png;*.webp;*.bmp;*.gif;*.tif)", L"*.jpg;*.jpeg;*.png;*.webp;*.bmp;*.gif;*.tif;*.tiff;*.heic"},
            {L"All Files (*.*)", L"*.*"}
        };
        dlg->SetFileTypes(2, filters);
        dlg->SetFileTypeIndex(1);
        dlg->SetTitle(L"Выберите изображение для анализа");

        std::string result;
        if (SUCCEEDED(dlg->Show(owner))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    result = utils::WideToUtf8(path);
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
        return result;
    }

    wchar_t file_buf[1024]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = sizeof(file_buf) / sizeof(wchar_t);
    ofn.lpstrFilter = L"Images (*.jpg;*.jpeg;*.png;*.webp;*.bmp;*.gif;*.tif)\0*.jpg;*.jpeg;*.png;*.webp;*.bmp;*.gif;*.tif;*.tiff\0All Files (*.*)\0*.*\0\0";
    ofn.nFilterIndex = 1;
    ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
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
    ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return {};
    return utils::WideToUtf8(file_buf);
}

std::string PromptSelectFolder(HWND owner) {
    IFileOpenDialog* dlg = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_IFileOpenDialog, reinterpret_cast<void**>(&dlg));
    if (SUCCEEDED(hr) && dlg) {
        DWORD opts = 0;
        if (SUCCEEDED(dlg->GetOptions(&opts))) {
            dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        }
        dlg->SetTitle(L"Выберите папку с изображениями для поиска фрагмента");

        std::string result;
        if (SUCCEEDED(dlg->Show(owner))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    result = utils::WideToUtf8(path);
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
        return result;
    }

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
