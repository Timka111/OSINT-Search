#include "modules/ctf_misc.hpp"
#include "core/crypto_utils.hpp"
#include "modules/ctf_forensics.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <regex>

namespace osint::ctf_misc {

namespace {

uint16_t RdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t RdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t RdLe64(const uint8_t* p) {
    return static_cast<uint64_t>(RdLe32(p)) | (static_cast<uint64_t>(RdLe32(p + 4)) << 32);
}

void PushUnique(std::vector<std::string>& v, std::string s, size_t cap) {
    s = utils::Trim(s);
    if (s.empty() || v.size() >= cap) return;
    for (const auto& ex : v) {
        if (ex == s) return;
    }
    v.push_back(std::move(s));
}

std::string UnescapeSendPayload(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char n = s[i + 1];
            if (n == 'r') { out.push_back('\r'); ++i; continue; }
            if (n == 'n') { out.push_back('\n'); ++i; continue; }
            if (n == 't') { out.push_back('\t'); ++i; continue; }
            if (n == '\\') { out.push_back('\\'); ++i; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

}

BinaryInspectResult InspectBinaryHeaders(const std::vector<uint8_t>& b) {
    BinaryInspectResult res;
    if (b.size() < 64) {
        res.error = "File too small for PE or ELF header inspection";
        return res;
    }

    if (b[0] == 'M' && b[1] == 'Z') {
        const uint32_t pe_off = RdLe32(b.data() + 0x3C);
        if (pe_off + 24 > b.size() || std::memcmp(b.data() + pe_off, "PE\0\0", 4) != 0) {
            res.error = "MZ stub found, but PE signature missing or invalid";
            return res;
        }
        res.ok = true;
        res.format = "Windows PE";
        const uint8_t* coff = b.data() + pe_off + 4;
        const uint16_t machine = RdLe16(coff);
        const uint16_t num_sec = RdLe16(coff + 2);
        const uint16_t opt_size = RdLe16(coff + 16);
        const uint16_t chars = RdLe16(coff + 18);

        if (machine == 0x8664) res.architecture = "x86-64 (AMD64)";
        else if (machine == 0x014C) res.architecture = "x86 (i386)";
        else if (machine == 0xAA64) res.architecture = "ARM64";
        else res.architecture = "Unknown (0x" + std::to_string(machine) + ")";

        res.binary_type = (chars & 0x2000u) ? "DLL (Dynamic Library)" : "EXE (Executable)";

        const size_t opt_off = pe_off + 24;
        if (opt_off + 24 <= b.size() && opt_size >= 24) {
            const uint16_t opt_magic = RdLe16(b.data() + opt_off);
            res.entry_point = RdLe32(b.data() + opt_off + 16);
            if (opt_magic == 0x20B) res.format = "Windows PE32+ (64-bit)";
            else if (opt_magic == 0x10B) res.format = "Windows PE32 (32-bit)";

            const size_t dll_char_off = opt_off + 70;
            if (opt_size >= 72 && dll_char_off + 2 <= b.size()) {
                const uint16_t dc = RdLe16(b.data() + dll_char_off);
                res.mitigations.push_back(std::string("ASLR (DYNAMIC_BASE): ") + ((dc & 0x0040u) ? "ON" : "OFF"));
                res.mitigations.push_back(std::string("DEP / NX (NX_COMPAT): ") + ((dc & 0x0100u) ? "ON" : "OFF"));
                res.mitigations.push_back(std::string("High-Entropy VA: ") + ((dc & 0x0020u) ? "ON" : "OFF"));
                res.mitigations.push_back(std::string("Control Flow Guard: ") + ((dc & 0x4000u) ? "ON" : "OFF"));
            }
        }

        const size_t sec_table = opt_off + opt_size;
        for (uint16_t i = 0; i < num_sec && i < 64; ++i) {
            const size_t off = sec_table + static_cast<size_t>(i) * 40u;
            if (off + 40 > b.size()) break;
            const uint8_t* sp = b.data() + off;
            char nm[9]{};
            std::memcpy(nm, sp, 8);
            BinarySectionInfo si;
            si.name = nm;
            si.virtual_size = RdLe32(sp + 8);
            si.virtual_addr = RdLe32(sp + 12);
            si.raw_size = RdLe32(sp + 16);
            const uint32_t raw_ptr = RdLe32(sp + 20);
            const uint32_t sc = RdLe32(sp + 36);
            si.permissions += (sc & 0x40000000u) ? 'R' : '-';
            si.permissions += (sc & 0x80000000u) ? 'W' : '-';
            si.permissions += (sc & 0x20000000u) ? 'X' : '-';
            if (raw_ptr < b.size() && si.raw_size > 0) {
                const size_t avail = (std::min<size_t>)(static_cast<size_t>(si.raw_size), b.size() - raw_ptr);
                si.entropy = ctf_forensics::ComputeShannonEntropy(b.data() + raw_ptr, avail);
            }
            if (utils::ToLowerAscii(si.name).find("upx") != std::string::npos || si.entropy >= 7.3) {
                res.notes.push_back("Section " + si.name + " has high entropy / packer marker");
            }
            res.sections.push_back(std::move(si));
        }
        return res;
    }

    if (std::memcmp(b.data(), "\x7F" "ELF", 4) == 0) {
        const uint8_t cls = b[4];
        const uint8_t data_enc = b[5];
        if (data_enc != 1) {
            res.error = "Big-endian ELF detected (header inspection currently supports little-endian ELF)";
            return res;
        }
        res.ok = true;
        const bool is64 = (cls == 2);
        res.format = is64 ? "ELF64 (Little Endian)" : "ELF32 (Little Endian)";
        const uint16_t e_type = RdLe16(b.data() + 16);
        const uint16_t e_mach = RdLe16(b.data() + 18);

        if (e_mach == 0x3E) res.architecture = "x86-64";
        else if (e_mach == 0x03) res.architecture = "x86 (i386)";
        else if (e_mach == 0x28) res.architecture = "ARM";
        else if (e_mach == 0xB7) res.architecture = "AArch64";
        else if (e_mach == 0xF3) res.architecture = "RISC-V";
        else res.architecture = "Machine 0x" + std::to_string(e_mach);

        if (e_type == 2) res.binary_type = "EXEC (Non-PIE Executable)";
        else if (e_type == 3) res.binary_type = "DYN (PIE Executable / Shared Lib)";
        else if (e_type == 1) res.binary_type = "REL (Relocatable Object)";
        else res.binary_type = "ELF Type " + std::to_string(e_type);

        res.mitigations.push_back(std::string("PIE: ") + (e_type == 3 ? "Enabled (ET_DYN)" : "Disabled (ET_EXEC)"));

        if (is64 && b.size() >= 64) {
            res.entry_point = RdLe64(b.data() + 24);
            const uint64_t shoff = RdLe64(b.data() + 40);
            const uint16_t shentsize = RdLe16(b.data() + 58);
            const uint16_t shnum = RdLe16(b.data() + 60);
            const uint16_t shstrndx = RdLe16(b.data() + 62);

            uint64_t strtab_off = 0, strtab_sz = 0;
            if (shoff > 0 && shentsize >= 64 && shstrndx < shnum) {
                const uint64_t str_hdr = shoff + static_cast<uint64_t>(shstrndx) * shentsize;
                if (str_hdr + 64 <= b.size()) {
                    strtab_off = RdLe64(b.data() + str_hdr + 24);
                    strtab_sz = RdLe64(b.data() + str_hdr + 32);
                }
            }
            for (uint16_t i = 0; i < shnum && i < 64; ++i) {
                const uint64_t off = shoff + static_cast<uint64_t>(i) * shentsize;
                if (off + 64 > b.size()) break;
                const uint8_t* sp = b.data() + off;
                const uint32_t nm_off = RdLe32(sp);
                const uint64_t flags = RdLe64(sp + 8);
                const uint64_t addr = RdLe64(sp + 16);
                const uint64_t foff = RdLe64(sp + 24);
                const uint64_t fsz = RdLe64(sp + 32);
                BinarySectionInfo si;
                if (strtab_off > 0 && nm_off < strtab_sz && strtab_off + nm_off < b.size()) {
                    const char* cs = reinterpret_cast<const char*>(b.data() + strtab_off + nm_off);
                    size_t maxl = (std::min<size_t>)(32, b.size() - static_cast<size_t>(strtab_off + nm_off));
                    si.name.assign(cs, strnlen(cs, maxl));
                }
                if (si.name.empty() && fsz == 0) continue;
                si.virtual_addr = addr;
                si.virtual_size = fsz;
                si.raw_size = fsz;
                si.permissions += (flags & 2u) ? 'R' : '-';
                si.permissions += (flags & 1u) ? 'W' : '-';
                si.permissions += (flags & 4u) ? 'X' : '-';
                if (foff < b.size() && fsz > 0) {
                    const size_t avail = (std::min<size_t>)(static_cast<size_t>(fsz), b.size() - static_cast<size_t>(foff));
                    si.entropy = ctf_forensics::ComputeShannonEntropy(b.data() + foff, avail);
                }
                res.sections.push_back(std::move(si));
            }
        } else if (!is64 && b.size() >= 52) {
            res.entry_point = RdLe32(b.data() + 24);
        }
        return res;
    }

    res.error = "Unsupported binary format (expected Windows PE or Linux ELF)";
    return res;
}

PatternExtractResult ExtractPatternsFromText(std::string_view text, std::string_view custom_flag_prefix) {
    PatternExtractResult out;
    if (text.empty()) return out;
    const std::string s(text);

    try {
        std::string flag_pat = R"((?:^|[^A-Za-z0-9])((?:flag|ctf|htb|picoctf|ductf|thm|cybr|uctf|seccon)\{[^\}\r\n]{2,140}\}))";
        std::string pref = utils::Trim(custom_flag_prefix);
        if (!pref.empty()) {
            std::string safe_p;
            for (char c : pref) {
                if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-') safe_p.push_back(c);
            }
            if (!safe_p.empty()) {
                flag_pat = R"((?:^|[^A-Za-z0-9])((?:)" + safe_p + R"(|flag|ctf|htb|picoctf)\{[^\}\r\n]{2,140}\}))";
            }
        }
        std::regex flag_re(flag_pat, std::regex::icase);
        for (std::sregex_iterator it(s.begin(), s.end(), flag_re), end; it != end; ++it) {
            PushUnique(out.flags, (*it)[1].str(), 64);
        }

        std::regex url_re(R"(https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,200})");
        for (std::sregex_iterator it(s.begin(), s.end(), url_re), end; it != end; ++it) {
            PushUnique(out.urls, (*it)[0].str(), 80);
        }

        std::regex ip_re(R"(\b(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)\b)");
        for (std::sregex_iterator it(s.begin(), s.end(), ip_re), end; it != end; ++it) {
            PushUnique(out.ips, (*it)[0].str(), 80);
        }

        std::regex email_re(R"(\b[A-Za-z0-9._%+-]{2,48}@[A-Za-z0-9.-]{2,64}\.[A-Za-z]{2,12}\b)");
        for (std::sregex_iterator it(s.begin(), s.end(), email_re), end; it != end; ++it) {
            PushUnique(out.emails, (*it)[0].str(), 80);
        }

        std::regex jwt_re(R"(\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{0,}\b)");
        for (std::sregex_iterator it(s.begin(), s.end(), jwt_re), end; it != end; ++it) {
            PushUnique(out.jwts, (*it)[0].str(), 40);
        }

        std::regex hash_re(R"(\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b)");
        for (std::sregex_iterator it(s.begin(), s.end(), hash_re), end; it != end; ++it) {
            PushUnique(out.hashes, (*it)[0].str(), 64);
        }

        std::regex b64_re(R"(\b[A-Za-z0-9+/]{16,120}={0,2}\b)");
        for (std::sregex_iterator it(s.begin(), s.end(), b64_re), end; it != end; ++it) {
            std::string tok = (*it)[0].str();
            if ((tok.size() % 4) == 0) PushUnique(out.base64_candidates, tok, 40);
        }
    } catch (...) {
    }
    return out;
}

ServiceBannerResult GrabSingleServiceBanner(
    std::string_view host,
    int port,
    std::string_view send_payload,
    int timeout_ms) {
    ServiceBannerResult res;
    res.host = utils::Trim(host);
    res.port = port;
    if (res.host.empty() || port <= 0 || port > 65535) {
        res.error = "Invalid host or port";
        return res;
    }

    const auto t0 = std::chrono::steady_clock::now();
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        res.error = "WSAStartup failed";
        return res;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* addrs = nullptr;
    const std::string port_s = std::to_string(port);
    if (getaddrinfo(res.host.c_str(), port_s.c_str(), &hints, &addrs) != 0 || !addrs) {
        res.error = "DNS resolution failed";
        WSACleanup();
        return res;
    }

    SOCKET sock = socket(addrs->ai_family, addrs->ai_socktype, addrs->ai_protocol);
    if (sock == INVALID_SOCKET) {
        freeaddrinfo(addrs);
        res.error = "Socket creation failed";
        WSACleanup();
        return res;
    }

    const int to = std::clamp(timeout_ms, 500, 10000);
    u_long nb = 1;
    ioctlsocket(sock, FIONBIO, &nb);
    int rc = connect(sock, addrs->ai_addr, static_cast<int>(addrs->ai_addrlen));
    bool connected = (rc == 0);
    if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(sock, &wfds);
        timeval tv{to / 1000, (to % 1000) * 1000};
        if (select(0, nullptr, &wfds, nullptr, &tv) > 0) {
            int so_err = 0;
            int slen = sizeof(so_err);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen) == 0 && so_err == 0) {
                connected = true;
            }
        }
    }
    freeaddrinfo(addrs);

    if (!connected) {
        closesocket(sock);
        WSACleanup();
        res.error = "Connection timed out or refused";
        return res;
    }

    nb = 0;
    ioctlsocket(sock, FIONBIO, &nb);
    DWORD rto = static_cast<DWORD>(to);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&rto), sizeof(rto));

    if (!send_payload.empty()) {
        const std::string payload = UnescapeSendPayload(send_payload);
        send(sock, payload.data(), static_cast<int>(payload.size()), 0);
    }

    std::string recv_buf;
    char chunk[2048];
    int n = recv(sock, chunk, sizeof(chunk), 0);
    if (n > 0) {
        recv_buf.append(chunk, static_cast<size_t>(n));
    }

    closesocket(sock);
    WSACleanup();

    const auto t1 = std::chrono::steady_clock::now();
    res.latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    res.ok = true;
    res.banner = recv_buf;
    return res;
}

}
