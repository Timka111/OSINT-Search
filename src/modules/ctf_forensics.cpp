#include "modules/ctf_forensics.hpp"
#include "core/crypto_utils.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <regex>

namespace osint::ctf_forensics {

namespace {

constexpr size_t kMaxForensicsFileBytes = 64 * 1024 * 1024;

uint32_t ReadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint32_t ReadLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint16_t ReadBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

void AppendUnique(std::vector<std::string>& v, std::string s, size_t cap) {
    s = utils::Trim(s);
    if (s.empty() || v.size() >= cap) return;
    for (const auto& ex : v) {
        if (ex == s) return;
    }
    v.push_back(std::move(s));
}

void ScanFlagsAndIocs(
    const std::string& text,
    std::vector<std::string>& flag_hits,
    std::vector<std::string>* ioc_hits) {
    if (text.empty()) return;
    try {
        std::regex flag_re(R"((?:^|[^A-Za-z0-9])((?:flag|ctf|htb|picoctf|ductf|thm|cybr|uctf|byuctf|seccon)\{[^\}\r\n]{2,140}\}))", std::regex::icase);
        for (std::sregex_iterator it(text.begin(), text.end(), flag_re), end; it != end; ++it) {
            AppendUnique(flag_hits, (*it)[1].str(), 64);
        }
        if (ioc_hits) {
            std::regex url_re(R"(https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,180})");
            for (std::sregex_iterator it(text.begin(), text.end(), url_re), end; it != end; ++it) {
                AppendUnique(*ioc_hits, "URL: " + (*it)[0].str(), 60);
            }
            std::regex ip_re(R"(\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b)");
            for (std::sregex_iterator it(text.begin(), text.end(), ip_re), end; it != end; ++it) {
                AppendUnique(*ioc_hits, "IP: " + (*it)[0].str(), 60);
            }
            std::regex mail_re(R"(\b[A-Za-z0-9._%+-]{2,48}@[A-Za-z0-9.-]{2,64}\.[A-Za-z]{2,12}\b)");
            for (std::sregex_iterator it(text.begin(), text.end(), mail_re), end; it != end; ++it) {
                AppendUnique(*ioc_hits, "EMAIL: " + (*it)[0].str(), 60);
            }
        }
    } catch (...) {
    }
}

void ParsePngChunks(const std::vector<uint8_t>& b, ForensicsReport& rep) {
    if (b.size() < 24) return;
    static constexpr uint8_t kPngSig[8] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    if (std::memcmp(b.data(), kPngSig, 8) != 0) return;

    size_t pos = 8;
    while (pos + 12 <= b.size() && rep.png_chunks.size() < 256) {
        const uint32_t len = ReadBe32(b.data() + pos);
        std::string type(reinterpret_cast<const char*>(b.data() + pos + 4), 4);
        if (pos + 12 + static_cast<size_t>(len) > b.size()) {
            PngChunkInfo ci;
            ci.offset = pos;
            ci.type = type;
            ci.length = len;
            ci.details = "Truncated chunk (exceeds EOF)";
            rep.png_chunks.push_back(std::move(ci));
            break;
        }
        const uint32_t crc_stored = ReadBe32(b.data() + pos + 8 + len);
        const uint32_t crc_comp = ComputeCrc32(b.data() + pos + 4, 4 + static_cast<size_t>(len));

        PngChunkInfo ci;
        ci.offset = pos;
        ci.type = type;
        ci.length = len;
        ci.crc_stored = crc_stored;
        ci.crc_computed = crc_comp;
        ci.crc_ok = (crc_stored == crc_comp);

        const uint8_t* data = b.data() + pos + 8;
        if (type == "IHDR" && len >= 13) {
            const uint32_t w = ReadBe32(data);
            const uint32_t h = ReadBe32(data + 4);
            char buf[128];
            std::snprintf(buf, sizeof(buf), "%ux%u px, depth=%u, colorType=%u%s",
                          w, h, data[8], data[9], ci.crc_ok ? "" : " [CRC MISMATCH — CHECK MODIFIED HEIGHT/WIDTH]");
            ci.details = buf;
        } else if (type == "tEXt" && len > 0) {
            const uint8_t* nul = static_cast<const uint8_t*>(std::memchr(data, 0, len));
            if (nul) {
                std::string k(reinterpret_cast<const char*>(data), static_cast<size_t>(nul - data));
                std::string v(reinterpret_cast<const char*>(nul + 1), static_cast<size_t>((data + len) - (nul + 1)));
                ci.details = k + " = " + utils::SanitizeSingleLine(v, 180);
                rep.png_text_meta.emplace_back(k, v);
                ScanFlagsAndIocs(v, rep.flag_hits, &rep.ioc_hits);
            }
        } else if (type == "iTXt" && len > 4) {
            const uint8_t* nul = static_cast<const uint8_t*>(std::memchr(data, 0, len));
            if (nul && static_cast<size_t>(nul - data) + 5 < len) {
                std::string k(reinterpret_cast<const char*>(data), static_cast<size_t>(nul - data));
                const uint8_t* p = nul + 3;
                const uint8_t* end = data + len;
                const uint8_t* n2 = static_cast<const uint8_t*>(std::memchr(p, 0, static_cast<size_t>(end - p)));
                if (n2 && n2 + 1 < end) {
                    const uint8_t* n3 = static_cast<const uint8_t*>(std::memchr(n2 + 1, 0, static_cast<size_t>(end - (n2 + 1))));
                    if (n3 && n3 + 1 < end) {
                        std::string v(reinterpret_cast<const char*>(n3 + 1), static_cast<size_t>(end - (n3 + 1)));
                        ci.details = k + " = " + utils::SanitizeSingleLine(v, 180);
                        rep.png_text_meta.emplace_back(k, v);
                        ScanFlagsAndIocs(v, rep.flag_hits, &rep.ioc_hits);
                    }
                }
            }
        } else if (!ci.crc_ok) {
            ci.details = "CRC mismatch";
        }

        rep.png_chunks.push_back(std::move(ci));
        pos += 12 + static_cast<size_t>(len);
        if (type == "IEND") {
            if (pos < b.size()) {
                rep.trailing_offset = pos;
                rep.trailing_bytes = b.size() - pos;
            }
            break;
        }
    }
}

void DetectJpegTrailing(const std::vector<uint8_t>& b, ForensicsReport& rep) {
    if (b.size() < 8 || b[0] != 0xFF || b[1] != 0xD8 || b[2] != 0xFF) return;
    size_t pos = 2;
    while (pos + 4 <= b.size()) {
        if (b[pos] != 0xFF) break;
        while (pos < b.size() && b[pos] == 0xFF) ++pos;
        if (pos >= b.size()) break;
        const uint8_t marker = b[pos++];
        if (marker == 0xD9) {
            if (pos < b.size()) {
                rep.trailing_offset = pos;
                rep.trailing_bytes = b.size() - pos;
            }
            return;
        }
        if (marker == 0xDA) {
            for (size_t i = pos; i + 1 < b.size(); ++i) {
                if (b[i] == 0xFF && b[i + 1] == 0xD9) {
                    const size_t eoi_end = i + 2;
                    if (eoi_end < b.size()) {
                        rep.trailing_offset = eoi_end;
                        rep.trailing_bytes = b.size() - eoi_end;
                    }
                    return;
                }
            }
            return;
        }
        if ((marker >= 0xD0 && marker <= 0xD7) || marker == 0x01) continue;
        if (pos + 2 > b.size()) break;
        const uint16_t seg_len = ReadBe16(b.data() + pos);
        if (seg_len < 2 || pos + seg_len > b.size()) break;
        pos += seg_len;
    }
}

void ScanEmbeddedSignatures(const std::vector<uint8_t>& b, ForensicsReport& rep) {
    struct SigDef {
        const char* name;
        const char* ext;
        const uint8_t* pat;
        size_t pat_len;
    };
    static constexpr uint8_t kPng[]  = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    static constexpr uint8_t kZip[]  = {'P', 'K', 0x03, 0x04};
    static constexpr uint8_t kPdf[]  = {'%', 'P', 'D', 'F', '-'};
    static constexpr uint8_t kGzip[] = {0x1F, 0x8B, 0x08};
    static constexpr uint8_t k7z[]   = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};
    static constexpr uint8_t kRar[]  = {'R', 'a', 'r', '!', 0x1A, 0x07};
    static constexpr uint8_t kElf[]  = {0x7F, 'E', 'L', 'F'};
    static constexpr uint8_t kSql[]  = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', 0x00};
    static constexpr uint8_t kJpg[]  = {0xFF, 0xD8, 0xFF, 0xE0};
    static constexpr uint8_t kJpg2[] = {0xFF, 0xD8, 0xFF, 0xE1};
    static constexpr uint8_t kOgg[]  = {'O', 'g', 'g', 'S', 0x00};
    static constexpr uint8_t kGif[]  = {'G', 'I', 'F', '8', '9', 'a'};

    static constexpr SigDef kSigs[] = {
        {"PNG Image", "png", kPng, sizeof(kPng)},
        {"ZIP Archive", "zip", kZip, sizeof(kZip)},
        {"PDF Document", "pdf", kPdf, sizeof(kPdf)},
        {"GZIP Stream", "gz", kGzip, sizeof(kGzip)},
        {"7-Zip Archive", "7z", k7z, sizeof(k7z)},
        {"RAR Archive", "rar", kRar, sizeof(kRar)},
        {"ELF Binary", "elf", kElf, sizeof(kElf)},
        {"SQLite3 DB", "sqlite", kSql, sizeof(kSql)},
        {"JPEG (JFIF)", "jpg", kJpg, sizeof(kJpg)},
        {"JPEG (EXIF)", "jpg", kJpg2, sizeof(kJpg2)},
        {"OGG Media", "ogg", kOgg, sizeof(kOgg)},
        {"GIF89a Image", "gif", kGif, sizeof(kGif)}
    };

    const size_t scan_limit = (std::min<size_t>)(b.size(), 16 * 1024 * 1024);
    for (const auto& s : kSigs) {
        if (scan_limit < s.pat_len + 1) continue;
        size_t pos = 1;
        while (pos + s.pat_len <= scan_limit && rep.embedded.size() < 64) {
            const uint8_t* found = static_cast<const uint8_t*>(
                std::memchr(b.data() + pos, s.pat[0], scan_limit - pos - s.pat_len + 1));
            if (!found) break;
            const size_t off = static_cast<size_t>(found - b.data());
            if (std::memcmp(found, s.pat, s.pat_len) == 0) {
                EmbeddedArtifact art;
                art.offset = off;
                art.size_hint = b.size() - off;
                art.signature_name = s.name;
                art.extension = s.ext;
                if (rep.trailing_offset > 0 && off >= rep.trailing_offset) {
                    art.note = "Inside trailing data after EOF marker";
                } else {
                    art.note = "Embedded stream candidate";
                }
                rep.embedded.push_back(std::move(art));
                pos = off + s.pat_len;
            } else {
                pos = off + 1;
            }
        }
    }
    std::sort(rep.embedded.begin(), rep.embedded.end(),
              [](const EmbeddedArtifact& a, const EmbeddedArtifact& b2) { return a.offset < b2.offset; });
}

void ParsePcapQuick(const std::vector<uint8_t>& b, ForensicsReport& rep) {
    if (b.size() < 24) return;
    const uint32_t magic = ReadLe32(b.data());
    bool swapped = false;
    if (magic == 0xA1B2C3D4u || magic == 0xA1B23C4Du) {
        swapped = false;
    } else if (magic == 0xD4C3B2A1u || magic == 0x4D3CB2A1u) {
        swapped = true;
    } else {
        return;
    }
    auto rd32 = [&](const uint8_t* p) -> uint32_t {
        return swapped ? ReadBe32(p) : ReadLe32(p);
    };

    rep.pcap.is_pcap = true;
    size_t pos = 24;
    while (pos + 16 <= b.size() && rep.pcap.total_packets < 10000) {
        const uint32_t incl_len = rd32(b.data() + pos + 8);
        pos += 16;
        if (incl_len == 0 || pos + incl_len > b.size()) break;
        ++rep.pcap.total_packets;

        const uint8_t* pkt = b.data() + pos;
        if (incl_len >= 34 && pkt[12] == 0x08 && pkt[13] == 0x00) {
            ++rep.pcap.ipv4_packets;
            const uint8_t proto = pkt[23];
            if (proto == 6) ++rep.pcap.tcp_packets;
            else if (proto == 17) ++rep.pcap.udp_packets;
            else if (proto == 1) ++rep.pcap.icmp_packets;
        }

        std::string printable;
        printable.reserve(std::min<size_t>(incl_len, 256));
        for (size_t i = 0; i < incl_len; ++i) {
            const uint8_t ch = pkt[i];
            if (ch >= 0x20 && ch <= 0x7E) printable.push_back(static_cast<char>(ch));
            else if (ch == '\r' || ch == '\n' || ch == '\t') printable.push_back(' ');
        }
        if (printable.find("GET ") != std::string::npos ||
            printable.find("POST ") != std::string::npos ||
            printable.find("HTTP/1.") != std::string::npos) {
            AppendUnique(rep.pcap.http_snippets, utils::SanitizeSingleLine(printable, 180), 40);
        }
        ScanFlagsAndIocs(printable, rep.pcap.flag_hits, nullptr);
        pos += incl_len;
    }
    for (const auto& f : rep.pcap.flag_hits) {
        AppendUnique(rep.flag_hits, f, 64);
    }
}

void ExtractStrings(const std::vector<uint8_t>& b, size_t min_len, ForensicsReport& rep) {
    const size_t min_l = std::clamp<size_t>(min_len, 3, 64);
    const size_t limit = (std::min<size_t>)(b.size(), 8 * 1024 * 1024);
    std::string cur;
    cur.reserve(128);
    std::string joined_for_scan;
    joined_for_scan.reserve(std::min<size_t>(limit, 262144));

    auto flush_cur = [&]() {
        if (cur.size() >= min_l) {
            if (rep.ascii_strings.size() < 1500) {
                rep.ascii_strings.push_back(cur.size() > 260 ? cur.substr(0, 260) : cur);
            }
            if (joined_for_scan.size() < 260000) {
                joined_for_scan += cur;
                joined_for_scan.push_back('\n');
            }
        }
        cur.clear();
    };

    for (size_t i = 0; i < limit; ++i) {
        const uint8_t c = b[i];
        if (c >= 0x20 && c <= 0x7E) {
            cur.push_back(static_cast<char>(c));
        } else {
            flush_cur();
        }
    }
    flush_cur();

    ScanFlagsAndIocs(joined_for_scan, rep.flag_hits, &rep.ioc_hits);
}

}

uint32_t ComputeCrc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

double ComputeShannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t freq[256]{};
    for (size_t i = 0; i < len; ++i) ++freq[data[i]];
    double ent = 0.0;
    const double inv = 1.0 / static_cast<double>(len);
    for (size_t c : freq) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) * inv;
        ent -= p * std::log2(p);
    }
    return ent;
}

std::string DetectMagicType(const uint8_t* data, size_t len, std::string* out_ext) {
    auto set_res = [&](const char* type, const char* ext) -> std::string {
        if (out_ext) *out_ext = ext;
        return type;
    };
    if (!data || len < 2) return set_res("Empty / Unknown", "");

    if (len >= 8 && std::memcmp(data, "\x89PNG\r\n\x1A\n", 8) == 0) return set_res("PNG Image", "png");
    if (len >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) return set_res("JPEG Image", "jpg");
    if (len >= 6 && (std::memcmp(data, "GIF87a", 6) == 0 || std::memcmp(data, "GIF89a", 6) == 0)) return set_res("GIF Image", "gif");
    if (len >= 12 && std::memcmp(data, "RIFF", 4) == 0 && std::memcmp(data + 8, "WEBP", 4) == 0) return set_res("WebP Image", "webp");
    if (len >= 12 && std::memcmp(data, "RIFF", 4) == 0 && std::memcmp(data + 8, "WAVE", 4) == 0) return set_res("WAV Audio", "wav");
    if (len >= 2 && data[0] == 'B' && data[1] == 'M') return set_res("BMP Image", "bmp");
    if (len >= 4 && std::memcmp(data, "PK\x03\x04", 4) == 0) return set_res("ZIP Archive (ZIP/DOCX/JAR/APK)", "zip");
    if (len >= 3 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 0x08) return set_res("GZIP Compressed", "gz");
    if (len >= 3 && std::memcmp(data, "BZh", 3) == 0) return set_res("BZIP2 Compressed", "bz2");
    if (len >= 6 && std::memcmp(data, "\xFD" "7zXZ\x00", 6) == 0) return set_res("XZ Archive", "xz");
    if (len >= 6 && std::memcmp(data, "7z\xBC\xAF\x27\x1C", 6) == 0) return set_res("7-Zip Archive", "7z");
    if (len >= 6 && std::memcmp(data, "Rar!\x1A\x07", 6) == 0) return set_res("RAR Archive", "rar");
    if (len >= 5 && std::memcmp(data, "%PDF-", 5) == 0) return set_res("PDF Document", "pdf");
    if (len >= 4 && std::memcmp(data, "\x7F" "ELF", 4) == 0) return set_res("ELF Executable/Shared Object", "elf");
    if (len >= 2 && data[0] == 'M' && data[1] == 'Z') return set_res("Windows PE Executable (EXE/DLL)", "exe");
    if (len >= 16 && std::memcmp(data, "SQLite format 3\0", 16) == 0) return set_res("SQLite 3 Database", "sqlite");
    if (len >= 4) {
        const uint32_t m = ReadLe32(data);
        if (m == 0xA1B2C3D4u || m == 0xD4C3B2A1u || m == 0xA1B23C4Du || m == 0x4D3CB2A1u) {
            return set_res("PCAP Packet Capture", "pcap");
        }
        if (m == 0x0A0D0D0Au) return set_res("PCAPNG Packet Capture", "pcapng");
    }
    if (len >= 4 && std::memcmp(data, "OggS", 4) == 0) return set_res("OGG Audio/Media", "ogg");
    if (len >= 4 && std::memcmp(data, "fLaC", 4) == 0) return set_res("FLAC Audio", "flac");
    if (len >= 3 && std::memcmp(data, "ID3", 3) == 0) return set_res("MP3 Audio (ID3)", "mp3");
    if (len >= 12 && std::memcmp(data + 4, "ftyp", 4) == 0) return set_res("MP4 / ISO Media", "mp4");
    if (len >= 263 && std::memcmp(data + 257, "ustar", 5) == 0) return set_res("TAR Archive", "tar");

    size_t printable = 0;
    const size_t check = (std::min<size_t>)(len, 512);
    for (size_t i = 0; i < check; ++i) {
        const uint8_t c = data[i];
        if ((c >= 0x20 && c <= 0x7E) || c == '\r' || c == '\n' || c == '\t' || c >= 0xC0) ++printable;
    }
    if (printable * 100 >= check * 90) return set_res("Plain Text / Source / Script", "txt");
    return set_res("Raw Binary / Unknown Format", "bin");
}

ForensicsReport AnalyzeBytesForensics(
    std::vector<uint8_t> raw_bytes,
    std::string_view file_name,
    std::string_view file_path,
    size_t min_string_len) {
    ForensicsReport rep;
    rep.file_name = std::string(file_name);
    rep.file_path = std::string(file_path);
    rep.file_size = raw_bytes.size();
    rep.bytes = std::move(raw_bytes);
    rep.loaded = true;

    if (rep.bytes.empty()) {
        rep.detected_type = "Empty File (0 bytes)";
        return rep;
    }

    rep.detected_type = DetectMagicType(rep.bytes.data(), rep.bytes.size(), &rep.expected_ext);
    const size_t dot = rep.file_name.rfind('.');
    if (dot != std::string::npos && !rep.expected_ext.empty() && rep.expected_ext != "txt" && rep.expected_ext != "bin") {
        std::string actual_ext = utils::ToLowerAscii(rep.file_name.substr(dot + 1));
        const bool jpg_alias = (rep.expected_ext == "jpg" && (actual_ext == "jpg" || actual_ext == "jpeg"));
        const bool zip_alias = (rep.expected_ext == "zip" && (actual_ext == "zip" || actual_ext == "docx" || actual_ext == "xlsx" || actual_ext == "apk" || actual_ext == "jar"));
        const bool exe_alias = (rep.expected_ext == "exe" && (actual_ext == "exe" || actual_ext == "dll" || actual_ext == "sys"));
        if (actual_ext != rep.expected_ext && !jpg_alias && !zip_alias && !exe_alias) {
            rep.extension_mismatch = true;
        }
    }

    const std::string_view raw_sv(reinterpret_cast<const char*>(rep.bytes.data()), rep.bytes.size());
    rep.md5_hex = utils::ComputeMd5Hex(raw_sv);
    rep.sha256_hex = utils::ComputeSha256Hex(raw_sv);
    rep.crc32 = ComputeCrc32(rep.bytes.data(), rep.bytes.size());
    rep.shannon_entropy = ComputeShannonEntropy(rep.bytes.data(), rep.bytes.size());

    if (rep.shannon_entropy >= 7.6) rep.entropy_verdict = "Very High (encrypted / compressed / packed)";
    else if (rep.shannon_entropy >= 6.5) rep.entropy_verdict = "High (compressed media / archive)";
    else if (rep.shannon_entropy >= 4.5) rep.entropy_verdict = "Medium (structured text / executable code)";
    else rep.entropy_verdict = "Low (plain text / sparse data)";

    const size_t n = rep.bytes.size();
    for (size_t bi = 0; bi < 64; ++bi) {
        const size_t start = (bi * n) / 64;
        const size_t end = ((bi + 1) * n) / 64;
        if (end > start) {
            rep.entropy_buckets[bi] = static_cast<float>(ComputeShannonEntropy(rep.bytes.data() + start, end - start));
        }
    }

    ParsePngChunks(rep.bytes, rep);
    DetectJpegTrailing(rep.bytes, rep);
    if (rep.trailing_bytes > 0 && rep.trailing_offset < rep.bytes.size()) {
        const size_t prev_len = (std::min<size_t>)(rep.trailing_bytes, 240);
        std::string tp;
        for (size_t i = 0; i < prev_len; ++i) {
            const uint8_t c = rep.bytes[rep.trailing_offset + i];
            tp.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '.');
        }
        rep.trailing_preview = tp;
        ScanFlagsAndIocs(tp, rep.flag_hits, &rep.ioc_hits);
    }

    ScanEmbeddedSignatures(rep.bytes, rep);
    ParsePcapQuick(rep.bytes, rep);
    ExtractStrings(rep.bytes, min_string_len, rep);
    return rep;
}

ForensicsReport AnalyzeFileForensics(std::string_view utf8_path, size_t min_string_len) {
    ForensicsReport rep;
    rep.file_path = std::string(utf8_path);
    std::filesystem::path p(utils::Utf8ToWide(utf8_path));
    rep.file_name = utils::WideToUtf8(p.filename().wstring());

    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec)) {
        rep.error = "File not found or inaccessible";
        return rep;
    }
    const auto fsz = std::filesystem::file_size(p, ec);
    if (ec) {
        rep.error = "Cannot query file size";
        return rep;
    }
    const size_t to_read = static_cast<size_t>(std::min<uintmax_t>(fsz, kMaxForensicsFileBytes));
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        rep.error = "Cannot open file for reading";
        return rep;
    }
    std::vector<uint8_t> buf(to_read);
    if (to_read > 0) {
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(to_read));
        buf.resize(static_cast<size_t>(ifs.gcount()));
    }
    return AnalyzeBytesForensics(std::move(buf), rep.file_name, utf8_path, min_string_len);
}

std::vector<size_t> SearchBytes(
    const std::vector<uint8_t>& haystack,
    std::string_view query,
    bool hex_mode,
    size_t max_hits) {
    std::vector<size_t> hits;
    if (haystack.empty() || query.empty()) return hits;

    std::vector<uint8_t> needle;
    if (hex_mode) {
        std::string cleaned;
        for (char c : query) {
            if (std::isxdigit(static_cast<unsigned char>(c))) cleaned.push_back(c);
        }
        if (cleaned.size() < 2 || (cleaned.size() % 2) != 0) return hits;
        for (size_t i = 0; i < cleaned.size(); i += 2) {
            unsigned int v = 0;
            std::sscanf(cleaned.c_str() + i, "%2x", &v);
            needle.push_back(static_cast<uint8_t>(v & 0xFFu));
        }
    } else {
        needle.assign(query.begin(), query.end());
    }

    if (needle.empty() || needle.size() > haystack.size()) return hits;
    size_t pos = 0;
    while (pos + needle.size() <= haystack.size() && hits.size() < max_hits) {
        const uint8_t* f = static_cast<const uint8_t*>(
            std::memchr(haystack.data() + pos, needle[0], haystack.size() - pos - needle.size() + 1));
        if (!f) break;
        const size_t off = static_cast<size_t>(f - haystack.data());
        if (std::memcmp(f, needle.data(), needle.size()) == 0) {
            hits.push_back(off);
            pos = off + 1;
        } else {
            pos = off + 1;
        }
    }
    return hits;
}

bool ExtractSliceToFile(
    const std::vector<uint8_t>& bytes,
    size_t offset,
    size_t length,
    std::string_view dest_utf8,
    std::string* err_out) {
    if (offset >= bytes.size() || length == 0) {
        if (err_out) *err_out = "Invalid slice bounds";
        return false;
    }
    const size_t take = (std::min)(length, bytes.size() - offset);
    std::filesystem::path p(utils::Utf8ToWide(dest_utf8));
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err_out) *err_out = "Cannot open output file";
        return false;
    }
    ofs.write(reinterpret_cast<const char*>(bytes.data() + offset), static_cast<std::streamsize>(take));
    if (!ofs.good()) {
        if (err_out) *err_out = "Failed writing extracted bytes";
        return false;
    }
    return true;
}

void BuildBitPlanePreviewRgba(
    const image::LoadedImage& img,
    int mode,
    int max_dim,
    int& out_w,
    int& out_h,
    std::vector<uint8_t>& out_rgba) {
    out_w = 0;
    out_h = 0;
    out_rgba.clear();
    if (img.rgba.empty() || img.width <= 0 || img.height <= 0) return;

    const int limit = std::clamp(max_dim, 64, 1024);
    const int step = (std::max)(1, (std::max)((img.width + limit - 1) / limit, (img.height + limit - 1) / limit));
    out_w = (std::max)(1, img.width / step);
    out_h = (std::max)(1, img.height / step);
    out_rgba.resize(static_cast<size_t>(out_w) * static_cast<size_t>(out_h) * 4u);

    for (int y = 0; y < out_h; ++y) {
        const int sy = (std::min)(img.height - 1, y * step);
        for (int x = 0; x < out_w; ++x) {
            const int sx = (std::min)(img.width - 1, x * step);
            const size_t si = (static_cast<size_t>(sy) * static_cast<size_t>(img.width) + static_cast<size_t>(sx)) * 4u;
            const size_t di = (static_cast<size_t>(y) * static_cast<size_t>(out_w) + static_cast<size_t>(x)) * 4u;
            const uint8_t r = img.rgba[si + 0];
            const uint8_t g = img.rgba[si + 1];
            const uint8_t b = img.rgba[si + 2];
            const uint8_t a = img.rgba[si + 3];

            uint8_t or_v = r, og_v = g, ob_v = b;
            switch (mode) {
                case 0: {
                    uint8_t v = (r & 1u) ? 255 : 0;
                    or_v = og_v = ob_v = v;
                    break;
                }
                case 1: {
                    uint8_t v = (g & 1u) ? 255 : 0;
                    or_v = og_v = ob_v = v;
                    break;
                }
                case 2: {
                    uint8_t v = (b & 1u) ? 255 : 0;
                    or_v = og_v = ob_v = v;
                    break;
                }
                case 3: {
                    uint8_t v = (a & 1u) ? 255 : 0;
                    or_v = og_v = ob_v = v;
                    break;
                }
                case 4: {
                    or_v = (r & 1u) ? 255 : 0;
                    og_v = (g & 1u) ? 255 : 0;
                    ob_v = (b & 1u) ? 255 : 0;
                    break;
                }
                case 5: {
                    or_v = (r & 2u) ? 255 : 0;
                    og_v = (g & 2u) ? 255 : 0;
                    ob_v = (b & 2u) ? 255 : 0;
                    break;
                }
                case 6: {
                    or_v = (r & 4u) ? 255 : 0;
                    og_v = (g & 4u) ? 255 : 0;
                    ob_v = (b & 4u) ? 255 : 0;
                    break;
                }
                case 7: {
                    or_v = (r & 128u) ? 255 : 0;
                    og_v = (g & 128u) ? 255 : 0;
                    ob_v = (b & 128u) ? 255 : 0;
                    break;
                }
                case 8: {
                    or_v = static_cast<uint8_t>(255u - r);
                    og_v = static_cast<uint8_t>(255u - g);
                    ob_v = static_cast<uint8_t>(255u - b);
                    break;
                }
                default: {
                    uint8_t v = static_cast<uint8_t>(r ^ g ^ b);
                    or_v = v; og_v = static_cast<uint8_t>((v * 3) & 0xFFu); ob_v = static_cast<uint8_t>(255u - v);
                    break;
                }
            }
            out_rgba[di + 0] = or_v;
            out_rgba[di + 1] = og_v;
            out_rgba[di + 2] = ob_v;
            out_rgba[di + 3] = 255;
        }
    }
}

LsbExtractResult ExtractLsbText(
    const image::LoadedImage& img,
    int channel_mode,
    int bit_index,
    size_t max_out_bytes) {
    LsbExtractResult res;
    if (img.rgba.empty() || img.width <= 0 || img.height <= 0) return res;
    const uint8_t mask = static_cast<uint8_t>(1u << std::clamp(bit_index, 0, 7));

    std::vector<uint8_t> out_bytes;
    out_bytes.reserve(std::min<size_t>(max_out_bytes, 16384));

    uint8_t cur_byte = 0;
    int bit_pos = 0;
    auto push_bit = [&](uint8_t bit) -> bool {
        cur_byte = static_cast<uint8_t>((cur_byte << 1) | (bit & 1u));
        ++bit_pos;
        if (bit_pos == 8) {
            out_bytes.push_back(cur_byte);
            cur_byte = 0;
            bit_pos = 0;
            return out_bytes.size() >= max_out_bytes;
        }
        return false;
    };

    const size_t npx = static_cast<size_t>(img.width) * static_cast<size_t>(img.height);
    for (size_t i = 0; i < npx; ++i) {
        const size_t idx = i * 4u;
        bool stop = false;
        if (channel_mode == 0) {
            stop = push_bit((img.rgba[idx + 0] & mask) ? 1 : 0);
        } else if (channel_mode == 1) {
            stop = push_bit((img.rgba[idx + 1] & mask) ? 1 : 0);
        } else if (channel_mode == 2) {
            stop = push_bit((img.rgba[idx + 2] & mask) ? 1 : 0);
        } else if (channel_mode == 3) {
            stop = push_bit((img.rgba[idx + 3] & mask) ? 1 : 0);
        } else {
            stop = push_bit((img.rgba[idx + 0] & mask) ? 1 : 0) ||
                   push_bit((img.rgba[idx + 1] & mask) ? 1 : 0) ||
                   push_bit((img.rgba[idx + 2] & mask) ? 1 : 0);
        }
        if (stop) break;
    }

    if (!out_bytes.empty()) {
        res.magic_hint = DetectMagicType(out_bytes.data(), out_bytes.size());
        const size_t prev_n = (std::min<size_t>)(out_bytes.size(), 512);
        res.printable_preview.reserve(prev_n);
        for (size_t i = 0; i < prev_n; ++i) {
            const uint8_t c = out_bytes[i];
            res.printable_preview.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '.');
        }

        std::string run;
        std::string all_runs;
        for (uint8_t c : out_bytes) {
            if (c >= 0x20 && c <= 0x7E) {
                run.push_back(static_cast<char>(c));
            } else {
                if (run.size() >= 5) {
                    AppendUnique(res.detected_strings, run.size() > 160 ? run.substr(0, 160) : run, 60);
                    all_runs += run + "\n";
                }
                run.clear();
            }
        }
        if (run.size() >= 5) {
            AppendUnique(res.detected_strings, run.size() > 160 ? run.substr(0, 160) : run, 60);
            all_runs += run + "\n";
        }
        ScanFlagsAndIocs(all_runs, res.flag_hits, nullptr);
    }
    return res;
}

}
