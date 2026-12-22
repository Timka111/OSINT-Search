#include "ui/app_gui.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"
#include "core/json_utils.hpp"
#include "core/report_exporter.hpp"
#include "modules/dataset_intel.hpp"
#include "modules/domain_ip_osint.hpp"
#include "modules/email_osint.hpp"
#include "modules/entity_resolution.hpp"
#include "modules/geoint_osint.hpp"
#include "modules/geointel_engine.hpp"
#include "modules/graph_analytics.hpp"
#include "modules/name_osint.hpp"
#include "modules/phone_osint.hpp"
#include "modules/telegram_osint.hpp"
#include "modules/username_osint.hpp"
#include "ui/cyber_theme.hpp"

#include <d3d11.h>
#include <commdlg.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <map>
#include <unordered_map>

namespace osint::ui {

namespace {

std::string FormatCompactRecords(long long n) {
    if (n <= 0) return {};
    char buf[32];
    if (n >= 1000000) {
        std::snprintf(buf, sizeof(buf), "%.1fM", static_cast<double>(n) / 1000000.0);
    } else if (n >= 1000) {
        std::snprintf(buf, sizeof(buf), "%.0fK", static_cast<double>(n) / 1000.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%lld", n);
    }
    return buf;
}

size_t ComputeSessionGraphSig(const ScanSession& s) {
    size_t h = 1469598103934665603ULL;
    auto mix = [&](size_t v) {
        h ^= v;
        h *= 1099511628211ULL;
    };
    mix(static_cast<size_t>(s.has_phone));
    mix(s.phone.breaches.size());
    mix(s.username_hits.size());
    size_t conf_hits = 0;
    for (const auto& u : s.username_hits) {
        if (u.status == MatchStatus::Confirmed || u.status == MatchStatus::Probable) ++conf_hits;
    }
    mix(conf_hits);
    mix(s.username_breaches.size());
    mix(static_cast<size_t>(s.has_email));
    mix(s.email.breaches.size());
    mix(s.email.gravatar_accounts.size());
    mix(s.email.github_accounts.size());
    mix(s.email.github_gists.size());
    mix(static_cast<size_t>(s.has_network));
    mix(s.network.ipv4_records.size());
    mix(s.network.subdomains.size());
    mix(s.network.shodan_open_ports.size());
    mix(static_cast<size_t>(s.network.domain_stealer_total));
    mix(static_cast<size_t>(s.has_image));
    mix(s.extra_images.size());
    mix(static_cast<size_t>(s.has_telegram && s.telegram.exists));
    mix(s.telegram.extracted_phones.size());
    mix(s.telegram.extracted_emails.size());
    mix(s.telegram.extracted_mentions.size());
    mix(s.telegram.forwarded_from.size());
    mix(s.telegram.linked_chats.size());
    mix(s.telegram.invite_links.size());
    mix(s.telegram.extracted_locations.size());
    mix(static_cast<size_t>(s.has_geoint));
    mix(s.geoint.matched_places.size());
    mix(s.geoint.geointel.locations.size());
    mix(s.geo_clues.size());
    mix(static_cast<size_t>(s.has_city_social));
    mix(s.city_social.github_users.size() + s.city_social.bluesky_users.size() + s.city_social.mastodon_users.size());
    mix(static_cast<size_t>(s.has_fullname));
    mix(s.fullname.github_matches.size() + s.fullname.social_matches.size() + s.fullname.extracted_emails.size() + s.fullname.ranked_matches.size());
    mix(s.candidate_names.size());
    mix(s.dataset_hits.size());
    mix(s.extracted_orgs.size());
    mix(s.resolved_entity.confirmed_ids.size());
    mix(s.resolved_entity.hypotheses.size());
    mix(s.resolved_entity.cross_proofs.size());
    mix(s.unmerged_keys.size());
    mix(s.custom_nodes.size());
    mix(s.pivot_links.size());
    mix(static_cast<size_t>(s.duration_ms != 0));
    return h;
}

bool CreateDxTextureFromRgba(
    ID3D11Device* dev,
    const uint8_t* rgba,
    int w,
    int h,
    ID3D11ShaderResourceView*& out_srv) {
    if (!dev || !rgba || w <= 0 || h <= 0) return false;

    D3D11_TEXTURE2D_DESC desc{};
    desc.Width = static_cast<UINT>(w);
    desc.Height = static_cast<UINT>(h);
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;

    D3D11_SUBRESOURCE_DATA sub{};
    sub.pSysMem = rgba;
    sub.SysMemPitch = static_cast<UINT>(w * 4);

    ID3D11Texture2D* tex = nullptr;
    if (FAILED(dev->CreateTexture2D(&desc, &sub, &tex)) || !tex) return false;

    D3D11_SHADER_RESOURCE_VIEW_DESC srv_desc{};
    srv_desc.Format = desc.Format;
    srv_desc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
    srv_desc.Texture2D.MipLevels = 1;
    const HRESULT hr = dev->CreateShaderResourceView(tex, &srv_desc, &out_srv);
    tex->Release();
    return SUCCEEDED(hr) && out_srv != nullptr;
}

std::string CanonicalCityKey(std::string_view raw, std::string& display_out) {
    std::string trimmed = utils::Trim(raw);
    double lat = 0.0, lon = 0.0;
    std::string canon;
    if (geoint::FindOfflineCityCoordinates(trimmed, lat, lon, canon)) {
        display_out = canon;
        return "city:" + canon;
    }
    const size_t comma = trimmed.find(',');
    if (comma != std::string::npos) {
        std::string head = utils::Trim(trimmed.substr(0, comma));
        if (head.size() >= 2 && geoint::FindOfflineCityCoordinates(head, lat, lon, canon)) {
            display_out = canon;
            return "city:" + canon;
        }
        if (head.size() >= 2) trimmed = head;
    }
    display_out = trimmed;
    return "city:" + utils::ToLowerAscii(trimmed);
}

void AppendUniqueGeoClue(std::vector<GeoLocationClue>& clues, GeoLocationClue clue) {
    if (clue.place_name.empty()) return;
    std::string disp;
    const std::string ckey = CanonicalCityKey(clue.place_name, disp);
    clue.place_name = disp;
    for (auto& ex : clues) {
        std::string ex_disp;
        if (CanonicalCityKey(ex.place_name, ex_disp) == ckey && ex.parent_key == clue.parent_key) {
            if (!ex.has_coord && clue.has_coord) {
                ex.has_coord = true;
                ex.lat = clue.lat;
                ex.lon = clue.lon;
                ex.maps_url = clue.maps_url;
            }
            return;
        }
    }
    double lat = 0.0, lon = 0.0;
    std::string canon;
    if (!clue.has_coord && geoint::FindOfflineCityCoordinates(clue.place_name, lat, lon, canon)) {
        clue.has_coord = true;
        clue.lat = lat;
        clue.lon = lon;
        clue.maps_url = geoint::BuildGoogleMapsUrl(lat, lon);
    }
    if (clues.size() < 32) clues.push_back(std::move(clue));
}

void PopulateSessionGeoClues(
    ScanSession& s,
    const AppSettings& cfg,
    bool resolve_online,
    const std::atomic<bool>* cancel_flag) {
    s.geo_clues.clear();

    if (s.has_phone && !s.phone.region.empty()) {
        std::string pkey = "phone:" + s.phone.normalized_e164;
        auto cities = geoint::ExtractCityMentionsFromText(s.phone.region);
        for (const auto& c : cities) {
            GeoLocationClue gc;
            gc.place_name = c;
            gc.source_label = "Phone (" + s.phone.country_iso + ")";
            gc.parent_key = pkey;
            gc.relation = "Регион номера";
            gc.details = s.phone.region + (s.phone.timezone.empty() ? "" : (" | " + s.phone.timezone));
            AppendUniqueGeoClue(s.geo_clues, std::move(gc));
        }
    }

    for (const auto& h : s.username_hits) {
        if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
        std::string skey = "soc:" + utils::ToLowerAscii(h.platform);
        if (!h.location.empty()) {
            GeoLocationClue gc;
            gc.place_name = h.location;
            gc.source_label = h.platform + " Profile";
            gc.parent_key = skey;
            gc.relation = "Локация профиля";
            gc.details = "Профиль " + h.platform + ": " + h.location;
            AppendUniqueGeoClue(s.geo_clues, std::move(gc));
        }
        for (const auto& c : geoint::ExtractCityMentionsFromText(h.bio)) {
            GeoLocationClue gc;
            gc.place_name = c;
            gc.source_label = h.platform + " Bio";
            gc.parent_key = skey;
            gc.relation = "Город в био";
            gc.details = h.bio;
            AppendUniqueGeoClue(s.geo_clues, std::move(gc));
        }
    }

    if (s.has_telegram && !s.telegram.username.empty()) {
        const std::string tkey = "tg:" + utils::ToLowerAscii(s.telegram.username);
        for (const auto& loc : s.telegram.extracted_locations) {
            GeoLocationClue gc;
            gc.place_name = loc;
            gc.source_label = "Telegram @" + s.telegram.username;
            gc.parent_key = tkey;
            gc.relation = "Локация в TG";
            gc.details = "Упомянуто в профиле/постах @" + s.telegram.username;
            AppendUniqueGeoClue(s.geo_clues, std::move(gc));
        }
    }

    if (s.has_email && !s.email.gravatar_location.empty()) {
        GeoLocationClue gc;
        gc.place_name = s.email.gravatar_location;
        gc.source_label = "Gravatar";
        gc.parent_key = "grav:" + s.email.md5_hash;
        gc.relation = "Локация Gravatar";
        gc.details = s.email.gravatar_location;
        AppendUniqueGeoClue(s.geo_clues, std::move(gc));
    }

    if (s.has_network && s.network.geo_ok && !s.network.city.empty()) {
        GeoLocationClue gc;
        gc.place_name = s.network.city;
        gc.source_label = "GeoIP (" + s.network.geo_ip + ")";
        gc.parent_key = "domain:" + utils::ToLowerAscii(s.network.target);
        gc.relation = "GeoIP сервер";
        gc.lat = s.network.lat;
        gc.lon = s.network.lon;
        gc.has_coord = (std::abs(gc.lat) > 0.0001 || std::abs(gc.lon) > 0.0001);
        gc.maps_url = gc.has_coord ? geoint::BuildGoogleMapsUrl(gc.lat, gc.lon) : "";
        gc.details = s.network.country + ", " + s.network.city + " | " + s.network.asn;
        AppendUniqueGeoClue(s.geo_clues, std::move(gc));
    }

    auto collect_img_geo = [&](const ImageIntel& im, const std::string& pkey) {
        if (im.has_gps) {
            char cb[64];
            std::snprintf(cb, sizeof(cb), "%.4f, %.4f", im.gps_lat, im.gps_lon);
            GeoLocationClue gc;
            gc.place_name = cb;
            gc.source_label = "Photo EXIF (" + im.file_name + ")";
            gc.parent_key = pkey;
            gc.relation = "GPS EXIF";
            gc.lat = im.gps_lat;
            gc.lon = im.gps_lon;
            gc.has_coord = true;
            gc.maps_url = geoint::BuildGoogleMapsUrl(im.gps_lat, im.gps_lon);
            gc.details = "EXIF GPS файла " + im.file_name;
            AppendUniqueGeoClue(s.geo_clues, std::move(gc));
        }
    };
    if (s.has_image) collect_img_geo(s.image, "photo:main");
    for (size_t i = 0; i < s.extra_images.size(); ++i) {
        collect_img_geo(s.extra_images[i], "photo:extra_" + std::to_string(i));
    }

    if (s.has_geoint) {
        const auto& g = s.geoint;
        if (g.geointel.ok) {
            for (size_t i = 0; i < (std::min<size_t>)(g.geointel.locations.size(), 3); ++i) {
                const auto& loc = g.geointel.locations[i];
                GeoLocationClue gc;
                gc.place_name = (loc.city != "Unknown" && !loc.city.empty()) ? loc.city : loc.country;
                gc.source_label = "GeoIntel [" + loc.confidence + "]";
                gc.parent_key = "geo_coord";
                gc.relation = "Визуальная геолокация";
                gc.lat = loc.lat;
                gc.lon = loc.lon;
                gc.has_coord = loc.has_coord;
                gc.maps_url = loc.maps_url;
                gc.details = loc.city + (loc.state.empty() ? "" : (", " + loc.state)) + ", " + loc.country +
                             (loc.explanation.empty() ? "" : (" — " + loc.explanation));
                AppendUniqueGeoClue(s.geo_clues, std::move(gc));
            }
        }
        for (size_t i = 0; i < (std::min<size_t>)(g.matched_places.size(), 3); ++i) {
            const auto& pl = g.matched_places[i];
            GeoLocationClue gc;
            gc.place_name = !pl.city.empty() ? pl.city : pl.name;
            gc.source_label = "GEOINT OSM";
            gc.parent_key = "geo_coord";
            gc.relation = "Ориентир/Город";
            gc.lat = pl.lat;
            gc.lon = pl.lon;
            gc.has_coord = true;
            gc.maps_url = pl.maps_url;
            gc.details = pl.name + (pl.address.empty() ? "" : (" — " + pl.address));
            AppendUniqueGeoClue(s.geo_clues, std::move(gc));
        }
    }

    if (resolve_online && cfg.enable_online_geo) {
        int resolved_budget = 0;
        for (auto& gc : s.geo_clues) {
            if (gc.has_coord || resolved_budget >= 3) continue;
            if (cancel_flag && cancel_flag->load()) break;
            GeoCoordinate coord;
            std::string addr;
            std::vector<GeoPoiPlace> pois;
            if (geoint::ResolvePlaceNameOnline(gc.place_name, cfg.country, cfg, coord, addr, pois, cancel_flag)) {
                gc.has_coord = true;
                gc.lat = coord.lat;
                gc.lon = coord.lon;
                gc.maps_url = coord.maps_url;
                if (!addr.empty()) gc.details += (gc.details.empty() ? "" : "\n") + addr;
            }
            ++resolved_budget;
        }
    }
}

void PopulateSessionNames(ScanSession& s) {
    s.candidate_names.clear();

    auto push_if_valid = [&](std::string_view raw, std::string_view src, std::string_view pkey, int conf,
                             bool allow_single = false, bool structured = false, std::string_view basis = "") {
        NameCandidate cand;
        if (names::ValidateHumanName(raw, cand, allow_single, structured)) {
            cand.source_label = std::string(src);
            cand.parent_key = std::string(pkey);
            cand.confidence_pct = (std::max)(conf, cand.confidence_pct > 0 ? (conf + cand.confidence_pct) / 2 : conf);
            if (!basis.empty()) cand.match_basis = std::string(basis);
            names::MergeCandidateName(s.candidate_names, std::move(cand));
            return true;
        }
        return false;
    };

    auto push_from_blob = [&](std::string_view blob, std::string_view src, std::string_view pkey, int conf) {
        if (blob.empty()) return;
        for (auto& c : names::ExtractValidNamesFromText(blob, src, pkey, conf)) {
            names::MergeCandidateName(s.candidate_names, std::move(c));
        }
    };

    if (s.has_fullname && !s.fullname.query.empty()) {
        const std::string fkey = "fio:" + utils::ToLowerAscii(utils::Trim(s.fullname.query));
        push_if_valid(s.fullname.query, "Запрос ФИО", fkey, 95, false, true, "Исходный запрос ФИО");
        for (size_t i = 0; i < (std::min<size_t>)(s.fullname.ranked_matches.size(), 8); ++i) {
            const auto& rm = s.fullname.ranked_matches[i];
            if (rm.similarity_pct >= 65) {
                push_if_valid(rm.full_name, rm.source_name, fkey, rm.confidence_pct, false, true, rm.match_basis);
            }
        }
    }

    if (s.has_telegram && !s.telegram.username.empty()) {
        const std::string tkey = "tg:" + utils::ToLowerAscii(s.telegram.username);
        const int tg_conf = (s.telegram.entity_type == "Личный аккаунт") ? 88 : 80;
        if (!s.telegram.display_name.empty()) {
            if (!push_if_valid(s.telegram.display_name, "Telegram Profile", tkey, tg_conf, true, true, "Отображаемое имя Telegram")) {
                push_from_blob(s.telegram.display_name, "Telegram Profile", tkey, tg_conf - 6);
            }
        }
        for (const auto& nm : s.telegram.extracted_names) {
            push_if_valid(nm, "Telegram Bio/Posts", tkey, 78, false, true, "Упоминание в bio/постах Telegram");
        }
        if (!s.telegram.bio.empty()) {
            push_from_blob(s.telegram.bio, "Telegram Bio", tkey, 72);
        }
    }

    if (s.has_email && !s.email.email.empty()) {
        const std::string ekey = "email:" + utils::ToLowerAscii(s.email.email);
        if (!s.email.gravatar_name.empty()) {
            const std::string gkey = s.email.gravatar_found ? ("grav:" + s.email.md5_hash) : ekey;
            if (!push_if_valid(s.email.gravatar_name, "Gravatar Profile", gkey, 92, true, true, "Имя профиля Gravatar")) {
                push_from_blob(s.email.gravatar_name, "Gravatar Profile", gkey, 84);
            }
        }
        if (!s.email.gravatar_bio.empty()) {
            push_from_blob(s.email.gravatar_bio, "Gravatar Bio", ekey, 72);
        }
        for (const auto& pk : s.email.pgp_keys) {
            for (const auto& uid : pk.uids) {
                const size_t lt = uid.find('<');
                const std::string_view head = (lt != std::string::npos) ? std::string_view(uid).substr(0, lt) : std::string_view(uid);
                push_if_valid(head, "PGP UID", ekey, 90, false, true, "Владелец открытого PGP-ключа");
                push_from_blob(head, "PGP UID", ekey, 80);
            }
        }
        for (const auto& ghem : s.email.github_event_emails) {
            const size_t bar = ghem.find(" | ");
            if (bar != std::string::npos) {
                push_if_valid(std::string_view(ghem).substr(bar + 3), "GitHub Commit Author", ekey, 88, false, true, "Автор GitHub-коммита");
            }
        }
        if (!s.email.local_part.empty()) {
            NameCandidate inf;
            if (names::InferValidNameFromEmailLocalPart(s.email.local_part, inf)) {
                inf.parent_key = ekey;
                names::MergeCandidateName(s.candidate_names, std::move(inf));
            }
        }
    }

    for (const auto& h : s.username_hits) {
        if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
        const std::string skey = "soc:" + utils::ToLowerAscii(h.platform);
        const int base_c = (h.status == MatchStatus::Confirmed) ? 86 : 70;
        if (!h.display_name.empty()) {
            if (!push_if_valid(h.display_name, h.platform + " Profile", skey, base_c, false, true, "Отображаемое имя профиля " + h.platform)) {
                push_from_blob(h.display_name, h.platform + " Profile", skey, base_c - 6);
                push_if_valid(h.display_name, h.platform + " Profile", skey, 68, true, true, "Имя / фамилия в профиле " + h.platform);
            }
        }
        if (!h.bio.empty()) {
            push_from_blob(h.bio, h.platform + " Bio", skey, 72);
        }
        if (!h.extra_info.empty()) {
            const size_t ca = h.extra_info.find("CommitAuthor: ");
            if (ca != std::string::npos) {
                std::string_view tail = std::string_view(h.extra_info).substr(ca + 14);
                const size_t bar = tail.find(" | ");
                if (bar != std::string::npos) tail = tail.substr(0, bar);
                push_if_valid(tail, h.platform + " Commits", skey, 90, false, true, "Автор публичных коммитов GitHub");
            }
            push_from_blob(h.extra_info, h.platform + " Info", skey, 70);
        }
        for (const auto& em : h.extracted_emails) {
            const size_t at = em.find('@');
            if (at != std::string::npos && at >= 3) {
                NameCandidate inf;
                if (names::InferValidNameFromEmailLocalPart(em.substr(0, at), inf)) {
                    inf.source_label = h.platform + " Email";
                    inf.parent_key = skey;
                    names::MergeCandidateName(s.candidate_names, std::move(inf));
                }
            }
        }
    }

    if (s.has_phone) {
        const std::string pkey = "phone:" + s.phone.normalized_e164;
        for (const auto& mp : s.phone.messenger_probes) {
            if (!mp.public_title.empty()) {
                if (!push_if_valid(mp.public_title, mp.messenger + " Phone Profile", pkey, 86, true, true, "Публичный профиль мессенджера по номеру")) {
                    push_from_blob(mp.public_title, mp.messenger + " Phone Profile", pkey, 78);
                }
            }
            if (!mp.details.empty()) {
                push_from_blob(mp.details, mp.messenger + " Bio", pkey, 72);
            }
        }
        for (const auto& pm : s.phone.public_mentions) {
            push_from_blob(pm, "Упоминание номера", pkey, 78);
        }
        for (const auto& em : s.phone.extracted_emails) {
            const size_t at = em.find('@');
            if (at != std::string::npos && at >= 3) {
                NameCandidate inf;
                if (names::InferValidNameFromEmailLocalPart(em.substr(0, at), inf)) {
                    inf.source_label = "Связанный Email номера";
                    inf.parent_key = pkey;
                    names::MergeCandidateName(s.candidate_names, std::move(inf));
                }
            }
        }
        if (!s.phone.notes.empty()) {
            push_from_blob(s.phone.notes, "Phone Note", pkey, 60);
        }
    }

    if (s.has_geoint && !s.geoint.ocr_lines.empty()) {
        std::string joined;
        for (const auto& l : s.geoint.ocr_lines) joined += l + " ";
        push_from_blob(joined, "Photo OCR", "photo:main", 66);
    }

    if (s.has_telegram && !s.telegram.username.empty()) {
        for (auto& inf_tg : names::InferValidNamesFromHandle(s.telegram.username, "Telegram @handle", "tg:" + utils::ToLowerAscii(s.telegram.username))) {
            inf_tg.obtained_at = s.timestamp;
            names::MergeCandidateName(s.candidate_names, std::move(inf_tg));
        }
    }
    if ((s.kind == TargetKind::Username || !s.username_hits.empty()) && !s.target.empty()) {
        std::string raw_u = s.target;
        if (!raw_u.empty() && raw_u.front() == '@') raw_u.erase(raw_u.begin());
        for (auto& inf_u : names::InferValidNamesFromHandle(raw_u, "Username Handle", "user:" + utils::ToLowerAscii(raw_u))) {
            inf_u.obtained_at = s.timestamp;
            names::MergeCandidateName(s.candidate_names, std::move(inf_u));
        }
    }

    for (auto& nc : s.candidate_names) {
        if (nc.obtained_at.empty()) nc.obtained_at = s.timestamp;
        if (nc.match_basis.empty()) nc.match_basis = "Профиль / метаданные источника";
        if (nc.entity_card_key.empty()) nc.entity_card_key = "name:" + utils::ToLowerAscii(nc.full_name);
    }

    std::sort(s.candidate_names.begin(), s.candidate_names.end(), [](const NameCandidate& a, const NameCandidate& b) {
        if (a.confidence_pct != b.confidence_pct) return a.confidence_pct > b.confidence_pct;
        return a.full_name < b.full_name;
    });
    if (s.candidate_names.size() > 24) s.candidate_names.resize(24);
}

void PopulateSessionEnrichment(
    ScanSession& s,
    const AppSettings& cfg,
    size_t platform_count,
    bool verify_online_backlinks = true,
    const std::atomic<bool>* cancel_flag = nullptr) {
    PopulateSessionNames(s);

    s.dataset_hits.clear();
    auto append_ds_hits = [&](const std::vector<DatasetRecord>& recs, const std::string& pkey) {
        for (const auto& r : recs) {
            bool dup = false;
            for (const auto& ex : s.dataset_hits) {
                if (ex.dataset_name == r.dataset_name && ex.record_id == r.record_id) {
                    dup = true;
                    break;
                }
            }
            if (!dup && s.dataset_hits.size() < 48) {
                s.dataset_hits.push_back(r);
            }
            if (!r.full_name.empty()) {
                NameCandidate cand;
                if (names::ValidateHumanName(r.full_name, cand)) {
                    cand.source_label = "Dataset: " + r.dataset_name;
                    cand.parent_key = pkey;
                    cand.obtained_at = r.observed_date.empty() ? s.timestamp : r.observed_date;
                    cand.match_basis = "Совпадение по идентификатору в наборе данных";
                    cand.confidence_pct = 84;
                    cand.entity_card_key = "name:" + utils::ToLowerAscii(cand.full_name);
                    names::MergeCandidateName(s.candidate_names, std::move(cand));
                }
            }
        }
    };

    if (cfg.enable_local_datasets) {
        if (s.has_phone && !s.phone.normalized_e164.empty()) {
            const std::string pkey = "phone:" + s.phone.normalized_e164;
            append_ds_hits(datasets::SearchDatasetsByIdentifier(s.phone.normalized_e164), pkey);
        }
        if (s.has_email && !s.email.email.empty()) {
            const std::string ekey = "email:" + utils::ToLowerAscii(s.email.email);
            append_ds_hits(datasets::SearchDatasetsByIdentifier(s.email.email), ekey);
        }
        if (s.has_telegram && !s.telegram.username.empty()) {
            const std::string tkey = "tg:" + utils::ToLowerAscii(s.telegram.username);
            append_ds_hits(datasets::SearchDatasetsByIdentifier(s.telegram.username), tkey);
        }
        if (s.kind == TargetKind::Username && !s.target.empty()) {
            std::string u = s.target;
            if (!u.empty() && u.front() == '@') u.erase(u.begin());
            append_ds_hits(datasets::SearchDatasetsByIdentifier(u), "user:" + utils::ToLowerAscii(u));
        }
        if (s.has_network && !s.network.target.empty()) {
            append_ds_hits(datasets::SearchDatasetsByIdentifier(s.network.target), "domain:" + utils::ToLowerAscii(s.network.target));
        }
        if (s.has_fullname && !s.fullname.query.empty()) {
            const std::string fkey = "fio:" + utils::ToLowerAscii(utils::Trim(s.fullname.query));
            auto fio_hits = datasets::SearchDatasetsByFio(s.fullname.query, 50);
            for (const auto& m : fio_hits) {
                NameCandidate cand;
                if (names::ValidateHumanName(m.full_name, cand)) {
                    cand.source_label = m.source_name;
                    cand.parent_key = fkey;
                    cand.obtained_at = m.obtained_at.empty() ? s.timestamp : m.obtained_at;
                    cand.match_basis = m.match_basis;
                    cand.confidence_pct = m.confidence_pct;
                    cand.entity_card_key = "name:" + utils::ToLowerAscii(cand.full_name);
                    names::MergeCandidateName(s.candidate_names, std::move(cand));
                }
            }
        }
    }

    s.extracted_orgs.clear();
    auto push_org = [&](std::string_view raw) {
        std::string clean = utils::Trim(raw);
        if (clean.size() < 2) return;
        for (const auto& ex : s.extracted_orgs) {
            if (utils::ToLowerAscii(ex) == utils::ToLowerAscii(clean)) return;
        }
        if (s.extracted_orgs.size() < 20) s.extracted_orgs.push_back(std::move(clean));
    };
    if (s.has_fullname) {
        for (const auto& org : s.fullname.extracted_orgs) push_org(org);
    }
    if (s.has_phone) {
        for (const auto& org : s.phone.public_orgs) push_org(org);
    }
    if (s.has_telegram) {
        for (const auto& org : s.telegram.extracted_orgs) push_org(org);
    }
    for (const auto& h : s.username_hits) {
        if ((h.status == MatchStatus::Confirmed || h.status == MatchStatus::Probable) && !h.organization.empty()) {
            push_org(h.organization);
        }
    }
    for (const auto& r : s.dataset_hits) {
        if (!r.organization.empty()) push_org(r.organization);
    }
    if (s.has_network && !s.network.isp.empty()) {
        push_org(s.network.isp);
    }

    std::sort(s.candidate_names.begin(), s.candidate_names.end(), [](const NameCandidate& a, const NameCandidate& b) {
        if (a.confidence_pct != b.confidence_pct) return a.confidence_pct > b.confidence_pct;
        return a.full_name < b.full_name;
    });
    if (s.candidate_names.size() > 24) s.candidate_names.resize(24);

    s.source_telemetry = datasets::BuildModularSourceRegistry(s, platform_count);
    s.timeline = graph::BuildSessionTimeline(s);
    s.contradictions = graph::DetectSessionContradictions(s);
    entity::ResolveSessionEntity(s, cfg, verify_online_backlinks, cancel_flag);
}

bool TryAttachRemoteAvatarToSession(
    std::shared_ptr<ScanTask> task,
    const std::string& avatar_url,
    const std::string& from_key,
    const std::string& relation,
    const AppSettings& cfg) {
    const std::string clean = utils::Trim(avatar_url);
    if (clean.size() < 10 || utils::ContainsInsensitive(clean, "d=identicon") ||
        utils::ContainsInsensitive(clean, "d=404")) {
        return false;
    }
    image::LoadedImage dl_img;
    if (!image::DownloadImageFromUrl(clean, "", dl_img, cfg, &task->cancel)) {
        return false;
    }
    ImageIntel intel = image::AnalyzeAndReverseSearchImage(
        dl_img, {0.0f, 0.0f, 1.0f, 1.0f}, false, "", cfg, &task->cancel);

    std::lock_guard<std::mutex> lock(task->mtx);
    auto is_dup_path = [&](const ImageIntel& ex) {
        return (!ex.md5_hash.empty() && ex.md5_hash == intel.md5_hash) ||
               (!ex.file_path.empty() && ex.file_path == intel.file_path);
    };
    if (task->session.has_image && is_dup_path(task->session.image)) return false;
    for (const auto& ex : task->session.extra_images) {
        if (is_dup_path(ex)) return false;
    }

    std::string pkey;
    if (!task->session.has_image) {
        task->session.has_image = true;
        task->session.image = std::move(intel);
        pkey = "photo:main";
    } else {
        pkey = "photo:extra_" + std::to_string(task->session.extra_images.size());
        task->session.extra_images.push_back(std::move(intel));
    }
    if (!from_key.empty() && from_key != pkey) {
        bool exists = false;
        for (const auto& pl : task->session.pivot_links) {
            if (pl.from_key == from_key && pl.to_key == pkey) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            GraphPivotLink pl;
            pl.from_key = from_key;
            pl.to_key = pkey;
            pl.relation = relation;
            task->session.pivot_links.push_back(std::move(pl));
        }
    }
    return true;
}

image::LoadedImage BuildSubImageFromCrop(const image::LoadedImage& src, const image::CropRectNorm& crop, std::string_view suffix) {
    image::LoadedImage out;
    if (src.width <= 0 || src.height <= 0 || src.rgba.empty()) return out;
    const float x0 = std::clamp(std::min(crop.x0, crop.x1), 0.0f, 1.0f);
    const float y0 = std::clamp(std::min(crop.y0, crop.y1), 0.0f, 1.0f);
    const float x1 = std::clamp(std::max(crop.x0, crop.x1), 0.0f, 1.0f);
    const float y1 = std::clamp(std::max(crop.y0, crop.y1), 0.0f, 1.0f);
    const int rx = std::clamp(static_cast<int>(x0 * src.width), 0, (std::max)(0, src.width - 1));
    const int ry = std::clamp(static_cast<int>(y0 * src.height), 0, (std::max)(0, src.height - 1));
    const int ex = std::clamp(static_cast<int>(x1 * src.width), rx + 1, src.width);
    const int ey = std::clamp(static_cast<int>(y1 * src.height), ry + 1, src.height);
    const int rw = ex - rx;
    const int rh = ey - ry;
    if (rw <= 2 || rh <= 2) return src;
    out.width = rw;
    out.height = rh;
    out.file_name = src.file_name + std::string(suffix);
    out.rgba.resize(static_cast<size_t>(rw) * static_cast<size_t>(rh) * 4);
    for (int y = 0; y < rh; ++y) {
        const uint8_t* sp = src.rgba.data() + static_cast<size_t>((ry + y) * src.width + rx) * 4;
        uint8_t* dp = out.rgba.data() + static_cast<size_t>(y * rw) * 4;
        std::memcpy(dp, sp, static_cast<size_t>(rw) * 4);
    }
    out.file_size_bytes = out.rgba.size();
    return out;
}

void AppendUniquePivotLink(
    std::vector<GraphPivotLink>& links,
    std::string from_key,
    std::string to_key,
    std::string relation) {
    if (from_key.empty() || to_key.empty() || from_key == to_key) return;
    for (const auto& ex : links) {
        if (ex.from_key == from_key && ex.to_key == to_key) return;
    }
    GraphPivotLink pl;
    pl.from_key = std::move(from_key);
    pl.to_key = std::move(to_key);
    pl.relation = std::move(relation);
    links.push_back(std::move(pl));
}

std::string ExtractPrimaryHandleFromEmail(const EmailIntel& em) {
    if (!em.gravatar_username.empty() && em.gravatar_username.size() >= 3) {
        return em.gravatar_username;
    }
    auto first_token = [](const std::string& s) -> std::string {
        const size_t sp = s.find(' ');
        return utils::Trim(sp == std::string::npos ? std::string_view(s) : std::string_view(s).substr(0, sp));
    };
    if (!em.github_accounts.empty()) {
        std::string login = first_token(em.github_accounts.front());
        if (login.size() >= 3) return login;
    }
    if (!em.github_commit_handles.empty()) {
        const std::string& first = em.github_commit_handles.front();
        if (first.rfind("commit @", 0) != 0) {
            std::string login = first_token(first);
            if (login.size() >= 3) return login;
        }
    }
    if (!em.is_role_account && em.local_part.size() >= 3) {
        return em.local_part;
    }
    return {};
}

void RenderBreachRecordsSection(
    const char* table_id,
    const char* section_title,
    const std::vector<EmailBreachRecord>& breaches,
    int leakcheck_count,
    const std::vector<std::string>& exposed_fields,
    const std::string& extra_summary,
    int& selected_idx,
    std::string& toast,
    float& toast_timer,
    float ui_scale) {
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(
        breaches.empty() ? colors::NeonGreen : colors::NeonAmber,
        "%s: найдено %zu | Записей LeakCheck: %d%s",
        section_title,
        breaches.size(),
        leakcheck_count,
        extra_summary.c_str());

    if (!exposed_fields.empty()) {
        std::string fstr;
        for (size_t i = 0; i < exposed_fields.size(); ++i) {
            if (i > 0) fstr += ", ";
            fstr += exposed_fields[i];
        }
        ImGui::TextColored(colors::NeonCyan, "Утекшие категории полей: %s", fstr.c_str());
    }
    if (breaches.empty()) return;

    if (selected_idx < 0 || static_cast<size_t>(selected_idx) >= breaches.size()) {
        selected_idx = 0;
    }

    const float tbl_h = (std::min)(220.0f, 40.0f + static_cast<float>(breaches.size()) * 28.0f) * ui_scale;
    if (ImGui::BeginTable(table_id, 5,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
            ImVec2(0.0f, tbl_h))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("База утечки", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale);
        ImGui::TableSetupColumn("Дата", ImGuiTableColumnFlags_WidthFixed, 82.0f * ui_scale);
        ImGui::TableSetupColumn("Объем / Сфера", ImGuiTableColumnFlags_WidthFixed, 125.0f * ui_scale);
        ImGui::TableSetupColumn("Что утекло", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Описание инцидента", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < breaches.size(); ++i) {
            const auto& br = breaches[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));

            ImGui::TableNextColumn();
            const bool is_sel = (selected_idx == static_cast<int>(i));
            if (ImGui::Selectable(br.source.c_str(), is_sel, ImGuiSelectableFlags_SpanAllColumns)) {
                selected_idx = static_cast<int>(i);
            }

            ImGui::TableNextColumn();
            ImGui::TextColored(colors::TextMuted, "%s", br.date.empty() ? "—" : br.date.c_str());

            ImGui::TableNextColumn();
            std::string scope = FormatCompactRecords(br.record_count);
            if (!br.industry.empty()) {
                if (!scope.empty()) scope += " | ";
                scope += br.industry;
            }
            ImGui::TextUnformatted(scope.empty() ? "—" : scope.c_str());

            ImGui::TableNextColumn();
            ImGui::TextWrapped("%s", br.exposed_data.empty() ? "—" : br.exposed_data.c_str());

            ImGui::TableNextColumn();
            ImGui::TextWrapped("%s", br.details.empty() ? "Описание в публичных каталогах отсутствует" : br.details.c_str());

            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    const auto& cur = breaches[static_cast<size_t>(selected_idx)];
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.03f, 0.05f, 0.09f, 0.92f));
    std::string card_id = std::string(table_id) + "_CARD";
    ImGui::BeginChild(card_id.c_str(), ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
    ImGui::TextColored(colors::NeonAmber, "БД: %s", cur.source.c_str());
    if (!cur.date.empty()) {
        ImGui::SameLine();
        ImGui::TextColored(colors::TextMuted, "| Дата: %s", cur.date.c_str());
    }
    if (cur.record_count > 0) {
        ImGui::SameLine();
        ImGui::TextColored(colors::NeonCyan, "| Строк: %s", FormatCompactRecords(cur.record_count).c_str());
    }
    if (!cur.password_risk.empty() && cur.password_risk != "unknown") {
        ImGui::SameLine();
        ImGui::TextColored(colors::NeonRed, "| Пароли: %s", cur.password_risk.c_str());
    }
    if (!cur.industry.empty()) {
        ImGui::SameLine();
        ImGui::TextColored(colors::TextMuted, "| Сфера: %s", cur.industry.c_str());
    }
    if (!cur.exposed_data.empty()) {
        ImGui::TextColored(colors::NeonGreen, "Утекшие данные: %s", cur.exposed_data.c_str());
    }
    if (!cur.details.empty()) {
        ImGui::TextWrapped("%s", cur.details.c_str());
    }
    std::string copy_txt = cur.source + " (" + cur.date + "): " + cur.exposed_data + " — " + cur.details;
    if (ImGui::SmallButton("Копировать справку по БД")) {
        ImGui::SetClipboardText(copy_txt.c_str());
        toast = "Описание БД скопировано";
        toast_timer = 2.0f;
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

ImVec4 StatusColor(MatchStatus st) {
    switch (st) {
        case MatchStatus::Confirmed: return colors::NeonGreen;
        case MatchStatus::Probable: return colors::NeonAmber;
        case MatchStatus::BlockedOrWaf: return colors::NeonPurple;
        case MatchStatus::Error: return colors::NeonRed;
        case MatchStatus::NotFound: return colors::TextMuted;
    }
    return colors::TextMuted;
}

ImVec4 LogColor(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Sys: return colors::NeonCyan;
        case LogLevel::Info: return colors::TextPrimary;
        case LogLevel::Hit: return colors::NeonGreen;
        case LogLevel::Warn: return colors::NeonAmber;
        case LogLevel::Err: return colors::NeonRed;
    }
    return colors::TextPrimary;
}

const char* LogPrefix(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Sys: return "SYS";
        case LogLevel::Info: return "INF";
        case LogLevel::Hit: return "HIT";
        case LogLevel::Warn: return "WRN";
        case LogLevel::Err: return "ERR";
    }
    return "INF";
}

void CopyToClipboard(const std::string& val, std::string& toast, float& timer) {
    if (val.empty()) return;
    ImGui::SetClipboardText(val.c_str());
    toast = "Скопировано в буфер обмена";
    timer = 2.0f;
}

void KeyValueRow(const char* label, const std::string& value, std::string& toast, float& timer, int id_salt, const ImVec4* val_color = nullptr) {
    ImGui::TableNextRow();
    ImGui::TableNextColumn();
    ImGui::TextColored(colors::TextMuted, "%s", label);
    ImGui::TableNextColumn();
    if (val_color) {
        ImGui::TextColored(*val_color, "%s", value.empty() ? "—" : value.c_str());
    } else {
        ImGui::TextWrapped("%s", value.empty() ? "—" : value.c_str());
    }
    ImGui::TableNextColumn();
    if (!value.empty()) {
        ImGui::PushID(id_salt);
        if (ImGui::SmallButton("Copy")) {
            CopyToClipboard(value, toast, timer);
        }
        ImGui::PopID();
    }
}

bool RenderCountryCombo(const char* id, SearchCountry& country, float width) {
    static constexpr SearchCountry kCountries[] = {
        SearchCountry::Auto,
        SearchCountry::Russia,
        SearchCountry::Belarus,
        SearchCountry::Ukraine,
        SearchCountry::Kazakhstan,
        SearchCountry::Uzbekistan,
        SearchCountry::Azerbaijan,
        SearchCountry::Armenia,
        SearchCountry::Georgia,
        SearchCountry::Kyrgyzstan,
        SearchCountry::Moldova,
        SearchCountry::Poland,
        SearchCountry::Germany,
        SearchCountry::Turkey,
        SearchCountry::UK,
        SearchCountry::USA,
    };
    bool changed = false;
    const std::string preview = utils::SearchCountryLabel(country);
    ImGui::SetNextItemWidth(width);
    if (ImGui::BeginCombo(id, preview.c_str())) {
        for (SearchCountry c : kCountries) {
            const bool selected = (c == country);
            const std::string lbl = utils::SearchCountryLabel(c);
            if (ImGui::Selectable(lbl.c_str(), selected)) {
                if (country != c) {
                    country = c;
                    changed = true;
                }
            }
            if (selected) ImGui::SetItemDefaultFocus();
        }
        ImGui::EndCombo();
    }
    return changed;
}

}

AppGui::AppGui(HWND hwnd, ID3D11Device* d3d_device, float ui_scale, ImFont* ui_font, ImFont* mono_font, ImFont* mono_big_font)
    : hwnd_(hwnd),
      d3d_device_(d3d_device),
      ui_scale_(ui_scale > 0.5f ? ui_scale : 1.0f),
      ui_font_(ui_font),
      mono_font_(mono_font),
      mono_big_font_(mono_big_font) {
    platforms_ = username::LoadPlatforms();
    datasets::EnsureSyntheticDemoDatasetLoaded();
    geointel::LoadGeoIntelConfig(settings_);
    SyncGeoIntelBuffersFromSettings();
    std::snprintf(input_buf_, sizeof(input_buf_), "torvalds");
    std::snprintf(web_url_buf_, sizeof(web_url_buf_), "https://example.com");
    std::snprintf(misc_banner_host_buf_, sizeof(misc_banner_host_buf_), "127.0.0.1");
    std::snprintf(cry_rsa_p_buf_, sizeof(cry_rsa_p_buf_), "61");
    std::snprintf(cry_rsa_q_buf_, sizeof(cry_rsa_q_buf_), "53");
    std::snprintf(cry_rsa_e_buf_, sizeof(cry_rsa_e_buf_), "17");
    std::snprintf(cry_rsa_c_buf_, sizeof(cry_rsa_c_buf_), "2790");
    sidebar_width_ = 212.0f * ui_scale_;
    console_height_ = 148.0f * ui_scale_;
    PushLog(LogLevel::Sys, "CORE", "OSINT // CTF Workstation v3.0 initialized. Loaded " + std::to_string(platforms_.size()) + " recon signatures + GeoIntel + CTF Suite.");
}

AppGui::~AppGui() {
    AbortAllTasks();
    for (auto& t : tasks_) {
        if (t && t->worker.joinable()) {
            t->worker.join();
        }
    }
    tasks_.clear();
    if (geointel_probe_thread_.joinable()) {
        geointel_probe_thread_.join();
    }
    if (web_worker_.joinable()) {
        web_worker_.join();
    }
    if (misc_banner_worker_.joinable()) {
        misc_banner_worker_.join();
    }
    ReleasePreviewTexture();
    ReleaseGraphThumbs();
    ReleaseForensicsTexture();
}

void AppGui::ResetWorkspaceLayout() {
    sidebar_visible_ = true;
    sidebar_width_ = 212.0f * ui_scale_;
    console_height_ = 148.0f * ui_scale_;
    user_split_left_w_ = 0.0f;
    photo_split_left_w_ = 0.0f;
    geo_split_left_w_ = 0.0f;
    geo_img_area_h_ = 0.0f;
    graph_canvas_w_ = 0.0f;
    web_split_left_w_ = 0.0f;
    for_split_left_w_ = 0.0f;
    cry_split_left_w_ = 0.0f;
    misc_split_left_w_ = 0.0f;
    status_toast_ = "Разметка панелей сброшена";
    toast_timer_ = 1.8f;
}

void AppGui::SyncGeoIntelBuffersFromSettings() {
    std::snprintf(geointel_key_buf_, sizeof(geointel_key_buf_), "%s", settings_.geointel_api_key.c_str());
    std::snprintf(geointel_model_buf_, sizeof(geointel_model_buf_), "%s", settings_.geointel_model.c_str());
    std::snprintf(geointel_endpoint_buf_, sizeof(geointel_endpoint_buf_), "%s", settings_.geointel_endpoint.c_str());
    std::snprintf(geointel_web_url_buf_, sizeof(geointel_web_url_buf_), "%s", settings_.geointel_web_url.c_str());
    std::snprintf(geointel_cli_buf_, sizeof(geointel_cli_buf_), "%s", settings_.geointel_cli_path.c_str());
}

void AppGui::SyncGeoIntelSettingsFromBuffers() {
    settings_.geointel_api_key = utils::Trim(geointel_key_buf_);
    settings_.geointel_model = utils::Trim(geointel_model_buf_);
    settings_.geointel_endpoint = utils::Trim(geointel_endpoint_buf_);
    settings_.geointel_web_url = utils::Trim(geointel_web_url_buf_);
    settings_.geointel_cli_path = utils::Trim(geointel_cli_buf_);
}

void AppGui::StartGeoIntelProbe() {
    if (geointel_probing_.exchange(true)) return;
    SyncGeoIntelSettingsFromBuffers();
    if (geointel_probe_thread_.joinable()) {
        geointel_probe_thread_.join();
    }
    const AppSettings cfg = settings_;
    geointel_probe_thread_ = std::thread([this, cfg]() {
        geointel::GeoIntelProbeResult res = geointel::ProbeGeoIntelBackend(cfg);
        {
            std::lock_guard<std::mutex> lock(geointel_probe_mtx_);
            geointel_probe_result_ = res;
        }
        PushLog(res.available ? LogLevel::Hit : LogLevel::Warn, "GEOINTEL", res.status_text);
        geointel_probing_.store(false);
    });
}

void AppGui::PushLog(LogLevel level, const std::string& module, const std::string& msg) {
    std::lock_guard<std::mutex> lock(log_mutex_);
    logs_.push_back(LogEntry{utils::NowTimeHms(), level, module, msg});
    while (logs_.size() > 500) {
        logs_.pop_front();
    }
}

void AppGui::AbortTask(int task_id) {
    for (auto& t : tasks_) {
        if (t && t->id == task_id && t->running.load()) {
            t->cancel.store(true);
            PushLog(LogLevel::Warn, "CTRL", "Abort signal sent to task #" + std::to_string(task_id));
        }
    }
}

void AppGui::AbortAllTasks() {
    for (auto& t : tasks_) {
        if (t && t->running.load()) {
            t->cancel.store(true);
        }
    }
}

void AppGui::ReapFinishedTasks() {
    for (auto& t : tasks_) {
        if (!t) continue;
        if (!t->running.load() && t->worker.joinable()) {
            t->worker.join();
        }
        if (!t->running.load() && !t->recorded_in_history.exchange(true)) {
            std::lock_guard<std::mutex> lock(t->mtx);
            history_.insert(history_.begin(), t->session);
            if (history_.size() > 40) history_.resize(40);
        }
    }
    if (tasks_.size() > 10) {
        tasks_.erase(
            std::remove_if(tasks_.begin(), tasks_.end(), [&](const std::shared_ptr<ScanTask>& t) {
                return t && !t->running.load() && t->id != displayed_task_id_;
            }),
            tasks_.end());
    }
}

size_t AppGui::CountRunningTasks() const {
    size_t c = 0;
    for (const auto& t : tasks_) {
        if (t && t->running.load()) ++c;
    }
    return c;
}

std::shared_ptr<ScanTask> AppGui::FindActiveTask() {
    for (auto& t : tasks_) {
        if (t && t->id == displayed_task_id_) return t;
    }
    if (!tasks_.empty()) return tasks_.back();
    return nullptr;
}

ScanSession AppGui::SnapshotDisplayedSession() {
    if (viewing_history_override_) {
        return history_override_session_;
    }
    auto t = FindActiveTask();
    if (!t) return ScanSession{};
    std::lock_guard<std::mutex> lock(t->mtx);
    return t->session;
}

void AppGui::ReleasePreviewTexture() {
    if (image_srv_) {
        image_srv_->Release();
        image_srv_ = nullptr;
    }
}

void AppGui::ReleaseGraphThumbs() {
    for (auto& [k, th] : graph_thumbs_) {
        if (th.srv) th.srv->Release();
    }
    graph_thumbs_.clear();
}

const GraphThumb* AppGui::GetOrCreateGraphThumb(const std::string& file_path) {
    if (file_path.empty() || !d3d_device_) return nullptr;
    auto it = graph_thumbs_.find(file_path);
    if (it != graph_thumbs_.end()) {
        return it->second.srv ? &it->second : nullptr;
    }
    GraphThumb entry;
    image::LoadedImage img;
    if (image::LoadImageRgba(file_path, img)) {
        int tw = 0, th = 0;
        std::vector<uint8_t> rgba;
        image::BuildPreviewRgba(img, 144, tw, th, rgba);
        if (CreateDxTextureFromRgba(d3d_device_, rgba.data(), tw, th, entry.srv)) {
            entry.width = tw;
            entry.height = th;
        }
    }
    auto [ins_it, _] = graph_thumbs_.emplace(file_path, entry);
    return ins_it->second.srv ? &ins_it->second : nullptr;
}

bool AppGui::ApplyLoadedImage(image::LoadedImage img) {
    ReleasePreviewTexture();

    int pw = 0;
    int ph = 0;
    std::vector<uint8_t> preview_rgba;
    image::BuildPreviewRgba(img, 2048, pw, ph, preview_rgba);

    if (!CreateDxTextureFromRgba(d3d_device_, preview_rgba.data(), pw, ph, image_srv_)) {
        image_load_error_ = "Ошибка подготовки DirectX превью изображения";
        PushLog(LogLevel::Err, "PHOTO", image_load_error_);
        return false;
    }

    loaded_image_ = std::move(img);
    if (!loaded_image_.file_path.empty()) {
        std::snprintf(image_path_buf_, sizeof(image_path_buf_), "%s", loaded_image_.file_path.c_str());
    }
    crop_rect_ = {0.0f, 0.0f, 1.0f, 1.0f};
    detected_faces_ = image::DetectFaceCandidates(loaded_image_);
    shadow_pts_count_ = 0;
    image_load_error_.clear();

    ImageIntel meta;
    bool loaded_meta = !loaded_image_.file_path.empty() && image::ExtractFileMetadataOnly(loaded_image_.file_path, meta);
    std::string ts_src = (loaded_meta && !meta.date_taken.empty())
        ? meta.date_taken
        : (!loaded_image_.file_path.empty() ? geoint::GetFileLastWriteExifFormat(loaded_image_.file_path) : std::string{});
    int ey = 0, em = 0, ed = 0, eh = 0, emin = 0, esec = 0;
    if (!ts_src.empty() &&
        (std::sscanf(ts_src.c_str(), "%d:%d:%d %d:%d:%d", &ey, &em, &ed, &eh, &emin, &esec) >= 5 ||
         std::sscanf(ts_src.c_str(), "%d-%d-%d %d:%d:%d", &ey, &em, &ed, &eh, &emin, &esec) >= 5)) {
        geo_date_[0] = ey; geo_date_[1] = em; geo_date_[2] = ed;
        geo_time_[0] = eh; geo_time_[1] = emin; geo_time_[2] = esec;
    }
    if (loaded_meta) {
        if (!meta.offset_time.empty()) {
            int sign = 1;
            std::string os = utils::Trim(meta.offset_time);
            if (!os.empty() && os.front() == '-') { sign = -1; os.erase(os.begin()); }
            else if (!os.empty() && os.front() == '+') { os.erase(os.begin()); }
            int oh = 0, om = 0;
            if (std::sscanf(os.c_str(), "%d:%d", &oh, &om) >= 1) {
                geo_utc_offset_h_ = static_cast<float>(sign * (oh + om / 60.0));
            }
        }
        if (meta.has_camera_direction) {
            geo_shadow_compass_deg_ = static_cast<float>(meta.camera_direction_deg);
        }
    }
    RefreshLiveGeoPreview();

    PushLog(LogLevel::Sys, "PHOTO",
            "Loaded image: " + loaded_image_.file_name + " (" +
            std::to_string(loaded_image_.width) + "x" + std::to_string(loaded_image_.height) + ")");
    return true;
}

geoint::GeoIntRequest AppGui::BuildGeoIntRequest() const {
    geoint::GeoIntRequest req;
    std::tm loc{};
    loc.tm_year = std::clamp(geo_date_[0], 1970, 2100) - 1900;
    loc.tm_mon = std::clamp(geo_date_[1], 1, 12) - 1;
    loc.tm_mday = std::clamp(geo_date_[2], 1, 31);
    loc.tm_hour = std::clamp(geo_time_[0], 0, 23);
    loc.tm_min = std::clamp(geo_time_[1], 0, 59);
    loc.tm_sec = std::clamp(geo_time_[2], 0, 59);

    const long long loc_sec = static_cast<long long>(_mkgmtime(&loc));
    const long long off_sec = static_cast<long long>(std::llround(static_cast<double>(geo_utc_offset_h_) * 3600.0));
    std::time_t utc_t = static_cast<std::time_t>(loc_sec - off_sec);
    std::tm utc_tm{};
    if (loc_sec != -1 && gmtime_s(&utc_tm, &utc_t) == 0) {
        req.year = utc_tm.tm_year + 1900;
        req.month = utc_tm.tm_mon + 1;
        req.day = utc_tm.tm_mday;
        req.utc_hour = utc_tm.tm_hour;
        req.utc_minute = utc_tm.tm_min;
        req.utc_second = utc_tm.tm_sec;
    } else {
        req.year = geo_date_[0];
        req.month = geo_date_[1];
        req.day = geo_date_[2];
        req.utc_hour = geo_time_[0];
        req.utc_minute = geo_time_[1];
        req.utc_second = geo_time_[2];
    }

    if (shadow_pts_count_ >= 3 && loaded_image_.width > 0 && loaded_image_.height > 0) {
        const double w = static_cast<double>(loaded_image_.width);
        const double h = static_cast<double>(loaded_image_.height);
        const double oh = std::hypot(
            (shadow_pts_norm_[1].x - shadow_pts_norm_[0].x) * w,
            (shadow_pts_norm_[1].y - shadow_pts_norm_[0].y) * h);
        const double sl = std::hypot(
            (shadow_pts_norm_[2].x - shadow_pts_norm_[1].x) * w,
            (shadow_pts_norm_[2].y - shadow_pts_norm_[1].y) * h);
        if (oh > 1.0 && sl > 1.0) {
            req.has_shadow_points = true;
            req.object_height_px = oh;
            req.shadow_length_px = sl;
            const double dx = (shadow_pts_norm_[2].x - shadow_pts_norm_[1].x) * w;
            const double dy = (shadow_pts_norm_[2].y - shadow_pts_norm_[1].y) * h;
            double img_ang = std::atan2(dx, -dy) * (180.0 / 3.14159265358979323846);
            if (img_ang < 0.0) img_ang += 360.0;
            req.shadow_image_angle_deg = img_ang;
        }
    }
    req.surface_tilt_factor = geo_tilt_factor_;
    req.use_compass_azimuth = geo_use_compass_;
    req.shadow_compass_deg = geo_shadow_compass_deg_;
    req.has_manual_ratio = geo_use_manual_ratio_;
    req.manual_height_val = geo_manual_h_;
    req.manual_shadow_val = geo_manual_l_;
    req.run_ocr = geo_run_ocr_;
    req.upload_crop_reverse = geo_upload_crop_;
    req.text_clues = geo_clues_buf_;
    req.run_geointel = geo_run_geointel_;
    req.geointel_use_crop = geo_geointel_use_crop_;
    req.geointel_context = geo_context_buf_;
    req.geointel_guess = geo_guess_buf_;
    req.image_url_input = geo_img_url_buf_;
    return req;
}

void AppGui::RefreshLiveGeoPreview() {
    GeoIntIntel tmp;
    tmp.file_path = loaded_image_.file_path;
    tmp.file_name = loaded_image_.file_name;
    tmp.width = loaded_image_.width;
    tmp.height = loaded_image_.height;

    if (!loaded_image_.file_path.empty()) {
        ImageIntel meta;
        if (image::ExtractFileMetadataOnly(loaded_image_.file_path, meta)) {
            tmp.has_exif_gps = meta.has_gps;
            tmp.exif_lat = meta.gps_lat;
            tmp.exif_lon = meta.gps_lon;
            tmp.has_camera_bearing = meta.has_camera_direction;
            tmp.camera_bearing_deg = meta.camera_direction_deg;
            tmp.has_altitude = meta.has_gps_altitude;
            tmp.altitude_m = meta.gps_altitude_m;
            tmp.exif_datetime = meta.date_taken;
            tmp.exif_utc_offset = meta.offset_time;
            if (!meta.camera_make.empty() || !meta.camera_model.empty()) {
                tmp.camera_info = utils::Trim(meta.camera_make + " " + meta.camera_model);
            }
        }
    }
    if (!loaded_image_.rgba.empty()) {
        geoint::AnalyzeImageLighting(loaded_image_, crop_rect_, tmp);
    }
    const geoint::GeoIntRequest req = BuildGeoIntRequest();
    geoint::ComputeSolarModelOnly(req, settings_.country, geo_utc_offset_h_, true, tmp);
    if (tmp.has_exif_gps) {
        tmp.has_solved_coord = true;
        tmp.solved_lat = tmp.exif_lat;
        tmp.solved_lon = tmp.exif_lon;
        tmp.confidence_note = "Точные EXIF GPS координаты файла";
    }
    geo_live_preview_ = std::move(tmp);
}

bool AppGui::LoadPreviewImage(const std::string& utf8_path) {
    const std::string trimmed = utils::Trim(utf8_path);
    const std::string low = utils::ToLowerAscii(trimmed);
    image::LoadedImage img;
    std::string err;
    if (low.rfind("http://", 0) == 0 || low.rfind("https://", 0) == 0) {
        if (!image::DownloadImageFromUrl(trimmed, "", img, settings_, nullptr, &err)) {
            image_load_error_ = err.empty() ? "Не удалось скачать фото по URL" : err;
            PushLog(LogLevel::Err, "PHOTO", image_load_error_);
            return false;
        }
        return ApplyLoadedImage(std::move(img));
    }
    if (!image::LoadImageRgba(trimmed, img, &err)) {
        image_load_error_ = err;
        PushLog(LogLevel::Err, "PHOTO", err);
        return false;
    }
    return ApplyLoadedImage(std::move(img));
}

void AppGui::QueueDroppedFile(const std::string& utf8_path) {
    pending_dropped_path_ = utf8_path;
}

void AppGui::ProcessPendingActions() {
    if (!pending_dropped_path_.empty()) {
        std::string path = std::move(pending_dropped_path_);
        pending_dropped_path_.clear();
        if (active_domain_ == AppDomain::Forensics || active_domain_ == AppDomain::Misc) {
            LoadForensicsFile(path);
        } else if (active_domain_ == AppDomain::Osint && active_tab_ == NavTab::LinkGraph) {
            AttachPhotoToGraph(path, graph_parent_key_, "Фото цели");
        } else if (LoadPreviewImage(path)) {
            active_domain_ = AppDomain::Osint;
            if (active_tab_ != NavTab::GeoInt) active_tab_ = NavTab::PhotoIntel;
            status_toast_ = "Фото загружено";
            toast_timer_ = 2.0f;
        } else {
            active_domain_ = AppDomain::Forensics;
            LoadForensicsFile(path);
        }
    }

    if (pending_dialog_ == PendingDialog::None) return;
    const PendingDialog dlg = pending_dialog_;
    pending_dialog_ = PendingDialog::None;

    if (dlg == PendingDialog::OpenImage) {
        std::string path = image::PromptOpenImageFile(hwnd_);
        if (!path.empty()) {
            if (LoadPreviewImage(path)) {
                status_toast_ = "Фото загружено";
                toast_timer_ = 2.0f;
            }
        }
    } else if (dlg == PendingDialog::AddGraphPhoto) {
        std::string path = image::PromptOpenImageFile(hwnd_);
        if (!path.empty()) {
            AttachPhotoToGraph(path, graph_parent_key_, "Фото цели");
        }
    } else if (dlg == PendingDialog::SaveCrop) {
        if (!loaded_image_.rgba.empty()) {
            std::string dst = image::PromptSaveCropFile(hwnd_, "fragment_" + loaded_image_.file_name + ".png");
            if (!dst.empty()) {
                std::string err;
                if (image::SaveCroppedPngToFile(loaded_image_, crop_rect_, dst, &err)) {
                    status_toast_ = "Фрагмент сохранен";
                    toast_timer_ = 2.0f;
                    PushLog(LogLevel::Sys, "PHOTO", "Saved crop -> " + dst);
                } else {
                    PushLog(LogLevel::Err, "PHOTO", err);
                }
            }
        }
    } else if (dlg == PendingDialog::SelectFolder) {
        std::string folder = image::PromptSelectFolder(hwnd_);
        if (!folder.empty()) {
            std::snprintf(local_folder_buf_, sizeof(local_folder_buf_), "%s", folder.c_str());
        }
    } else if (dlg == PendingDialog::ExportReport) {
        ScanSession snap = SnapshotDisplayedSession();
        if (!snap.target.empty()) {
            std::string err;
            std::string saved = report::PromptAndExportReport(hwnd_, snap, &err);
            if (!saved.empty()) {
                PushLog(LogLevel::Sys, "EXPORT", "Saved dossier -> " + saved);
                status_toast_ = "Отчет сохранен";
                toast_timer_ = 2.5f;
            } else if (!err.empty()) {
                PushLog(LogLevel::Err, "EXPORT", err);
            }
        }
    } else if (dlg == PendingDialog::ImportDataset) {
        std::string path = datasets::PromptOpenDatasetFile(hwnd_);
        if (!path.empty()) {
            std::string err;
            if (datasets::ImportDatasetFromFile(path, dataset_mark_incident_, &err)) {
                PushLog(LogLevel::Hit, "DATA", "Imported dataset -> " + path);
                status_toast_ = "Набор данных импортирован";
                toast_timer_ = 3.0f;
                active_tab_ = NavTab::BreachDatasets;
            } else {
                PushLog(LogLevel::Err, "DATA", err.empty() ? "Import failed" : err);
                status_toast_ = err.empty() ? "Ошибка импорта файла" : err;
                toast_timer_ = 3.0f;
            }
        }
    } else if (dlg == PendingDialog::ExportGraphJson) {
        wchar_t file_buf[MAX_PATH] = L"osint_graph.json";
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFilter = L"Graph JSON (*.json)\0*.json\0All Files\0*.*\0";
        ofn.lpstrFile = file_buf;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrDefExt = L"json";
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
        if (GetSaveFileNameW(&ofn)) {
            std::string path = utils::WideToUtf8(file_buf);
            ExportGraphToJsonFile(path);
        }
    } else if (dlg == PendingDialog::OpenAnyFile) {
        wchar_t file_buf[MAX_PATH]{};
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFilter = L"All Files (*.*)\0*.*\0Images & Archives\0*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.zip;*.pdf;*.pcap;*.exe;*.dll;*.elf\0";
        ofn.lpstrFile = file_buf;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (GetOpenFileNameW(&ofn)) {
            LoadForensicsFile(utils::WideToUtf8(file_buf));
        }
    } else if (dlg == PendingDialog::SaveExtractedSlice) {
        if (!for_report_.bytes.empty() && for_extract_len_ > 0) {
            wchar_t file_buf[MAX_PATH]{};
            std::wstring wdef = utils::Utf8ToWide(for_extract_default_name_.empty() ? "extracted.bin" : for_extract_default_name_);
            wcsncpy_s(file_buf, wdef.c_str(), MAX_PATH - 1);
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd_;
            ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
            ofn.lpstrFile = file_buf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
            if (GetSaveFileNameW(&ofn)) {
                std::string err;
                std::string dst = utils::WideToUtf8(file_buf);
                if (ctf_forensics::ExtractSliceToFile(for_report_.bytes, for_extract_offset_, for_extract_len_, dst, &err)) {
                    status_toast_ = "Фрагмент извлечён";
                    toast_timer_ = 2.0f;
                    PushLog(LogLevel::Hit, "FORENSICS", "Extracted " + std::to_string(for_extract_len_) + " B -> " + dst);
                } else {
                    status_toast_ = err;
                    toast_timer_ = 2.5f;
                }
            }
        }
    }
}

namespace {

std::string CleanHandleString(std::string_view raw) {
    std::string h = utils::Trim(raw);
    if (!h.empty() && h.front() == '@') h.erase(h.begin());
    return h;
}

std::string SessionRootNodeKey(const ScanSession& s) {
    if (s.kind == TargetKind::Phone && s.has_phone && !s.phone.normalized_e164.empty()) {
        return "phone:" + s.phone.normalized_e164;
    }
    if (s.kind == TargetKind::Telegram && s.has_telegram && !s.telegram.username.empty()) {
        return "tg:" + utils::ToLowerAscii(s.telegram.username);
    }
    if (s.kind == TargetKind::Email && s.has_email && !s.email.email.empty()) {
        return "email:" + utils::ToLowerAscii(s.email.email);
    }
    if (s.kind == TargetKind::DomainOrIp && s.has_network && !s.network.target.empty()) {
        return "domain:" + utils::ToLowerAscii(s.network.target);
    }
    if (s.kind == TargetKind::Username && !s.target.empty()) {
        return "user:" + utils::ToLowerAscii(CleanHandleString(s.target));
    }
    if (s.kind == TargetKind::Image && s.has_image) return "photo:main";
    if (s.kind == TargetKind::GeoInt && !s.target.empty()) {
        std::string d;
        return CanonicalCityKey(s.target, d);
    }
    if (s.kind == TargetKind::FullName && !s.target.empty()) {
        return "fio:" + utils::ToLowerAscii(utils::Trim(s.target));
    }
    if (s.has_phone && !s.phone.normalized_e164.empty()) return "phone:" + s.phone.normalized_e164;
    if (s.has_telegram && !s.telegram.username.empty()) return "tg:" + utils::ToLowerAscii(s.telegram.username);
    if (s.has_email && !s.email.email.empty()) return "email:" + utils::ToLowerAscii(s.email.email);
    if (s.has_fullname && !s.fullname.query.empty()) return "fio:" + utils::ToLowerAscii(s.fullname.query);
    return "root:" + s.target;
}

std::string TargetKeyForInput(TargetKind kind, const std::string& target, SearchCountry country) {
    if (kind == TargetKind::Phone) {
        return "phone:" + phone::AnalyzePhoneNumber(target, country).normalized_e164;
    }
    if (kind == TargetKind::Telegram) {
        return "tg:" + utils::ToLowerAscii(telegram::NormalizeTelegramUsername(target));
    }
    if (kind == TargetKind::Email) {
        return "email:" + utils::ToLowerAscii(utils::Trim(target));
    }
    if (kind == TargetKind::DomainOrIp) {
        return "domain:" + utils::ToLowerAscii(network::NormalizeHostTarget(target));
    }
    if (kind == TargetKind::Username) {
        return "user:" + utils::ToLowerAscii(CleanHandleString(target));
    }
    if (kind == TargetKind::GeoInt) {
        std::string disp;
        return CanonicalCityKey(target, disp);
    }
    if (kind == TargetKind::Image) {
        return "photo:" + utils::ToLowerAscii(utils::Trim(target));
    }
    if (kind == TargetKind::FullName) {
        return "fio:" + utils::ToLowerAscii(utils::Trim(target));
    }
    return "root:" + target;
}

}

void AppGui::StartScan(TargetKind forced_kind, const std::string& raw_target) {
    const std::string target = utils::Trim(raw_target);
    if (target.empty()) {
        status_toast_ = "Введите цель (номер, ник, e-mail, домен/IP или путь к фото)";
        toast_timer_ = 2.5f;
        return;
    }

    TargetKind kind = (forced_kind == TargetKind::Auto) ? utils::DetectTargetKind(target) : forced_kind;
    if (kind == TargetKind::Image) {
        const std::string tlow = utils::ToLowerAscii(target);
        if (tlow.rfind("http://", 0) == 0 || tlow.rfind("https://", 0) == 0) {
            AttachPhotoToGraph(target, "", "Фото цели");
            active_tab_ = NavTab::LinkGraph;
            return;
        }
        if (LoadPreviewImage(target)) {
            active_tab_ = NavTab::PhotoIntel;
            StartImageScan(reverse_upload_enabled_, local_folder_buf_);
        }
        return;
    }

    if (settings_.enable_query_cache) {
        ScanSession cached;
        if (datasets::TryGetCachedSession(kind, target, cached)) {
            auto task = std::make_shared<ScanTask>();
            task->id = next_session_id_++;
            task->target = target;
            task->kind = kind;
            task->phase = "CACHE HIT // 0 ms";
            cached.id = task->id;
            task->session = std::move(cached);
            task->running.store(false);
            task->recorded_in_history.store(true);
            tasks_.push_back(task);
            displayed_task_id_ = task->id;
            viewing_history_override_ = false;
            if (active_tab_ != NavTab::FullRecon) {
                if (kind == TargetKind::Phone) active_tab_ = NavTab::PhoneIntel;
                else if (kind == TargetKind::Username) active_tab_ = NavTab::UserHunter;
                else if (kind == TargetKind::Email) active_tab_ = NavTab::EmailIntel;
                else if (kind == TargetKind::DomainOrIp) active_tab_ = NavTab::NetWhois;
                else if (kind == TargetKind::Telegram) active_tab_ = NavTab::TelegramRecon;
                else if (kind == TargetKind::FullName) active_tab_ = NavTab::FullNameSearch;
            }
            status_toast_ = "Загружено из кэша (TTL 10 мин)";
            toast_timer_ = 2.0f;
            PushLog(LogLevel::Sys, "CACHE", "Instant cache hit for [" + target + "]");
            return;
        }
    }

    auto task = std::make_shared<ScanTask>();
    task->id = next_session_id_++;
    task->target = target;
    task->kind = kind;
    task->phase = "RECON ACTIVE // " + utils::TargetKindLabel(kind);
    task->session.id = task->id;
    task->session.timestamp = utils::NowTimestamp();
    task->session.target = target;
    task->session.kind = kind;

    tasks_.push_back(task);
    displayed_task_id_ = task->id;
    viewing_history_override_ = false;
    selected_hit_idx_ = -1;
    selected_email_breach_idx_ = 0;

    if (active_tab_ != NavTab::FullRecon) {
        if (kind == TargetKind::Phone) active_tab_ = NavTab::PhoneIntel;
        else if (kind == TargetKind::Username) active_tab_ = NavTab::UserHunter;
        else if (kind == TargetKind::Email) active_tab_ = NavTab::EmailIntel;
        else if (kind == TargetKind::DomainOrIp) active_tab_ = NavTab::NetWhois;
        else if (kind == TargetKind::Telegram) active_tab_ = NavTab::TelegramRecon;
        else if (kind == TargetKind::FullName) active_tab_ = NavTab::FullNameSearch;
    }

    PushLog(LogLevel::Sys, "TASK#" + std::to_string(task->id),
            "Started [" + target + "] (" + utils::TargetKindLabel(kind) +
            (settings_.country != SearchCountry::Auto ? (" | Region: " + utils::SearchCountryLabel(settings_.country)) : "") + ")");

    const AppSettings cfg = settings_;
    const auto platforms_snapshot = platforms_;

    task->worker = std::thread([this, task, target, kind, cfg, platforms_snapshot]() {
        const auto t0 = std::chrono::steady_clock::now();

        auto run_phone = [&](const std::string& ph_raw) -> PhoneIntel {
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->phase = "ANALYZING PHONE PREFIXES & BREACHES";
            }
            PhoneIntel p = phone::AnalyzePhoneNumber(ph_raw, cfg.country);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_phone = true;
                task->session.phone = p;
            }
            phone::EnrichPhoneBreachesOnline(p, cfg, &task->cancel);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.phone = p;
            }
            PushLog(LogLevel::Hit, "PHONE",
                    "#" + std::to_string(task->id) + " " + p.normalized_e164 + " -> " + p.country_name +
                    " | " + p.operator_name +
                    (p.breaches.empty() ? "" : (" | Breaches: " + std::to_string(p.breaches.size()))));
            return p;
        };

        auto run_username = [&](const std::string& raw_u) {
            const std::string clean_u = CleanHandleString(raw_u);
            if (clean_u.empty()) return;
            size_t active_cnt = 0;
            for (const auto& p : platforms_snapshot) {
                if (p.enabled) ++active_cnt;
            }
            task->total.store(active_cnt);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->phase = "HUNTING @" + clean_u + " ACROSS " + std::to_string(active_cnt) + " SOURCES";
                task->session.username_hits.clear();
            }

            std::vector<UsernameHit> hits;
            std::atomic<bool> exp_checked{false};
            int exp_cnt = 0;
            std::vector<std::string> exp_fields;
            std::vector<EmailBreachRecord> exp_breaches;
            bool exp_st_found = false;
            std::string exp_st_sum;
            std::vector<EmailStealerEntry> exp_st_entries;

            std::thread exp_thr([&]() {
                bool chk = false;
                email::QueryUsernameExposure(
                    clean_u, cfg, &task->cancel,
                    chk, exp_cnt, exp_fields, exp_breaches,
                    exp_st_found, exp_st_sum, exp_st_entries);
                exp_checked.store(chk);
            });

            hits = username::HuntUsername(
                clean_u,
                platforms_snapshot,
                cfg,
                &task->cancel,
                [this, task](const UsernameHit& hit, size_t done, size_t total) {
                    task->done.store(done);
                    task->total.store(total);
                    {
                        std::lock_guard<std::mutex> lock(task->mtx);
                        task->session.username_hits.push_back(hit);
                    }
                    if (hit.status == MatchStatus::Confirmed) {
                        PushLog(LogLevel::Hit, "USER#" + std::to_string(task->id),
                                "[+] " + hit.platform + " (" + std::to_string(hit.latency_ms) + "ms) -> " + hit.profile_url);
                    } else if (hit.status == MatchStatus::Probable) {
                        PushLog(LogLevel::Warn, "USER#" + std::to_string(task->id),
                                "[?] " + hit.platform + " probable -> " + hit.profile_url);
                    }
                });

            if (exp_thr.joinable()) exp_thr.join();

            if (!task->cancel.load()) {
                for (auto& gh : hits) {
                    if (gh.platform == "GitHub" && gh.status == MatchStatus::Confirmed) {
                        HttpRequestOptions ev_opts;
                        ev_opts.timeout_ms = (std::min)(cfg.timeout_ms, 3800);
                        ev_opts.user_agent = cfg.user_agent;
                        ev_opts.cancel_flag = &task->cancel;
                        HttpResponse er = HttpGet("https://api.github.com/users/" + utils::UrlEncode(clean_u) + "/events/public?per_page=10", ev_opts);
                        if (er.ok && er.status_code == 200) {
                            auto je = nlohmann::json::parse(er.body, nullptr, false);
                            if (je.is_array()) {
                                std::string found_author;
                                for (const auto& ev : je) {
                                    if (!ev.is_object() || !ev.contains("payload") || !ev["payload"].is_object()) continue;
                                    const auto& pl = ev["payload"];
                                    if (!pl.contains("commits") || !pl["commits"].is_array()) continue;
                                    for (const auto& cm : pl["commits"]) {
                                        if (!cm.is_object() || !cm.contains("author") || !cm["author"].is_object()) continue;
                                        const std::string an = jutil::GetStr(cm["author"], "name", 80);
                                        const std::string ae = utils::ToLowerAscii(jutil::GetStr(cm["author"], "email", 120));
                                        if (found_author.empty() && !an.empty() && utils::ToLowerAscii(an) != utils::ToLowerAscii(clean_u)) {
                                            found_author = an;
                                        }
                                        if (!ae.empty() && ae.find('@') != std::string::npos && !utils::ContainsInsensitive(ae, "noreply")) {
                                            bool dup_e = false;
                                            for (const auto& ex : gh.extracted_emails) {
                                                if (utils::ToLowerAscii(ex) == ae) dup_e = true;
                                            }
                                            if (!dup_e && gh.extracted_emails.size() < 4) gh.extracted_emails.push_back(ae);
                                        }
                                    }
                                }
                                if (!found_author.empty()) {
                                    gh.extra_info += (gh.extra_info.empty() ? "" : " | ") + std::string("CommitAuthor: ") + found_author;
                                }
                            }
                        }
                        break;
                    }
                }
            }

            std::sort(hits.begin(), hits.end(), [](const UsernameHit& a, const UsernameHit& b) {
                if (a.status != b.status) return static_cast<int>(a.status) < static_cast<int>(b.status);
                return a.platform < b.platform;
            });
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.username_hits = std::move(hits);
                task->session.username_exposure_checked = exp_checked.load();
                task->session.username_leakcheck_count = exp_cnt;
                task->session.username_exposed_fields = std::move(exp_fields);
                task->session.username_breaches = std::move(exp_breaches);
                task->session.username_stealer_found = exp_st_found;
                task->session.username_stealer_summary = std::move(exp_st_sum);
                task->session.username_stealer_entries = std::move(exp_st_entries);
            }
        };

        auto run_telegram = [&](const std::string& raw_tg) -> TelegramIntel {
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->phase = "TELEGRAM PROFILE, BIO & CONTACTS RECON";
            }
            TelegramIntel tg = telegram::AnalyzeTelegramProfile(raw_tg, cfg, &task->cancel);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_telegram = true;
                task->session.telegram = tg;
            }
            PushLog(tg.exists ? LogLevel::Hit : LogLevel::Warn, "TG#" + std::to_string(task->id),
                    "@" + tg.username + " | " + tg.entity_type +
                    " | Phones: " + std::to_string(tg.extracted_phones.size()) +
                    " | Emails: " + std::to_string(tg.extracted_emails.size()));
            return tg;
        };

        auto run_email = [&](const std::string& raw_em) -> EmailIntel {
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->phase = "DNS / BREACHES / STEALERS / PGP / GRAVATAR";
            }
            EmailIntel em = email::AnalyzeEmail(raw_em, cfg, &task->cancel);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_email = true;
                task->session.email = em;
            }
            PushLog(em.syntax_valid ? LogLevel::Hit : LogLevel::Err, "EMAIL",
                    "#" + std::to_string(task->id) + " " + em.email + " | " + em.provider_hint +
                    " | Breaches: " + std::to_string(em.breaches.size()) +
                    " | PGP: " + std::to_string(em.pgp_keys.size()) +
                    (em.stealer_intel_found ? " | STEALER HIT" : ""));
            return em;
        };

        auto run_domain = [&](const std::string& raw_dom) -> NetworkIntel {
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->phase = "DNS / GEOIP / WHOIS / RDAP / CT LOGS";
            }
            NetworkIntel net = network::AnalyzeDomainOrIp(raw_dom, cfg, &task->cancel);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_network = true;
                task->session.network = net;
            }
            PushLog(LogLevel::Hit, "NET",
                    "#" + std::to_string(task->id) + " " + net.target +
                    (net.geo_ok ? (" | " + net.country + " / " + net.asn) : ""));
            return net;
        };

        try {
            if (kind == TargetKind::Phone) {
                task->total.store(5);
                PhoneIntel p = run_phone(target);
                task->done.store(2);
                if (cfg.enable_auto_chain && !task->cancel.load()) {
                    const std::string pkey = "phone:" + p.normalized_e164;
                    if (!p.extracted_handles.empty()) {
                        const std::string h = p.extracted_handles.front();
                        TelegramIntel tg = run_telegram(h);
                        if (!tg.username.empty()) {
                            std::lock_guard<std::mutex> lock(task->mtx);
                            AppendUniquePivotLink(task->session.pivot_links, pkey, "tg:" + utils::ToLowerAscii(tg.username), "Связанный TG");
                        }
                        task->done.store(3);
                        if (!task->cancel.load()) {
                            run_username(h);
                        }
                    }
                    if (!p.extracted_emails.empty() && !task->cancel.load()) {
                        EmailIntel em = run_email(p.extracted_emails.front());
                        std::lock_guard<std::mutex> lock(task->mtx);
                        AppendUniquePivotLink(task->session.pivot_links, pkey, "email:" + utils::ToLowerAscii(em.email), "Связанный Email");
                    }
                }
                task->done.store(task->total.load());
            } else if (kind == TargetKind::Username) {
                const std::string u_clean = CleanHandleString(target);
                const std::string u_key = "user:" + utils::ToLowerAscii(u_clean);
                run_username(u_clean);
                if (!task->cancel.load()) {
                    TelegramIntel tg = run_telegram(u_clean);
                    if (tg.exists && !tg.username.empty()) {
                        const std::string tg_key = "tg:" + utils::ToLowerAscii(tg.username);
                        {
                            std::lock_guard<std::mutex> lock(task->mtx);
                            AppendUniquePivotLink(task->session.pivot_links, u_key, tg_key, "TG профиль");
                        }
                        if (cfg.enable_auto_chain && !task->cancel.load()) {
                            if (!tg.extracted_phones.empty()) {
                                PhoneIntel p = run_phone(tg.extracted_phones.front());
                                std::lock_guard<std::mutex> lock(task->mtx);
                                AppendUniquePivotLink(task->session.pivot_links, tg_key, "phone:" + p.normalized_e164, "Из TG");
                            }
                            if (!tg.extracted_emails.empty() && !task->cancel.load()) {
                                EmailIntel em = run_email(tg.extracted_emails.front());
                                std::lock_guard<std::mutex> lock(task->mtx);
                                AppendUniquePivotLink(task->session.pivot_links, tg_key, "email:" + utils::ToLowerAscii(em.email), "Из TG");
                            }
                        }
                    }
                    if (cfg.enable_auto_chain && !task->cancel.load()) {
                        std::string found_email;
                        std::string found_site;
                        {
                            std::lock_guard<std::mutex> lock(task->mtx);
                            if (!task->session.has_email) {
                                for (const auto& h : task->session.username_hits) {
                                    if (h.status == MatchStatus::Confirmed && !h.extracted_emails.empty()) {
                                        found_email = h.extracted_emails.front();
                                        break;
                                    }
                                }
                            }
                            if (!task->session.has_network) {
                                for (const auto& h : task->session.username_hits) {
                                    if (h.status == MatchStatus::Confirmed && !h.website_url.empty()) {
                                        std::string dom = network::NormalizeHostTarget(h.website_url);
                                        if (!dom.empty() && dom.find("github.com") == std::string::npos &&
                                            dom.find("twitter.com") == std::string::npos && dom.find("x.com") == std::string::npos &&
                                            dom.find("t.me") == std::string::npos) {
                                            found_site = dom;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if (!found_email.empty() && !task->cancel.load()) {
                            EmailIntel em = run_email(found_email);
                            std::lock_guard<std::mutex> lock(task->mtx);
                            AppendUniquePivotLink(task->session.pivot_links, u_key, "email:" + utils::ToLowerAscii(em.email), "Публичный Email");
                        }
                        if (!found_site.empty() && !task->cancel.load()) {
                            NetworkIntel net = run_domain(found_site);
                            std::lock_guard<std::mutex> lock(task->mtx);
                            AppendUniquePivotLink(task->session.pivot_links, u_key, "domain:" + utils::ToLowerAscii(net.target), "Личный сайт");
                        }
                    }
                }
            } else if (kind == TargetKind::Telegram) {
                task->total.store(6);
                TelegramIntel tg = run_telegram(target);
                task->done.store(1);
                if (cfg.enable_auto_chain && !task->cancel.load() && !tg.username.empty()) {
                    const std::string tg_key = "tg:" + utils::ToLowerAscii(tg.username);
                    if (!tg.avatar_url.empty()) {
                        TryAttachRemoteAvatarToSession(task, tg.avatar_url, tg_key, "Аватар TG", cfg);
                    }
                    if (!tg.extracted_phones.empty()) {
                        PhoneIntel p = run_phone(tg.extracted_phones.front());
                        std::lock_guard<std::mutex> lock(task->mtx);
                        AppendUniquePivotLink(task->session.pivot_links, tg_key, "phone:" + p.normalized_e164, "Из TG");
                    }
                    task->done.store(2);
                    if (!tg.extracted_emails.empty() && !task->cancel.load()) {
                        EmailIntel em = run_email(tg.extracted_emails.front());
                        std::lock_guard<std::mutex> lock(task->mtx);
                        AppendUniquePivotLink(task->session.pivot_links, tg_key, "email:" + utils::ToLowerAscii(em.email), "Из TG");
                    }
                    task->done.store(3);
                    if (!tg.external_domains.empty() && !task->cancel.load()) {
                        NetworkIntel net = run_domain(tg.external_domains.front());
                        std::lock_guard<std::mutex> lock(task->mtx);
                        AppendUniquePivotLink(task->session.pivot_links, tg_key, "domain:" + utils::ToLowerAscii(net.target), "Сайт из TG");
                    }
                    task->done.store(4);
                    if (!task->cancel.load()) {
                        const std::string u_low = utils::ToLowerAscii(tg.username);
                        {
                            std::lock_guard<std::mutex> lock(task->mtx);
                            AppendUniquePivotLink(task->session.pivot_links, tg_key, "user:" + u_low, "Юз -> Соцсети");
                        }
                        run_username(tg.username);
                    }
                }
            } else if (kind == TargetKind::Email) {
                task->total.store(7);
                EmailIntel em = run_email(target);
                task->done.store(3);
                if (cfg.enable_auto_chain && em.syntax_valid && !task->cancel.load()) {
                    const std::string em_key = "email:" + utils::ToLowerAscii(em.email);
                    if (em.gravatar_found && !em.md5_hash.empty()) {
                        const std::string g_av = "https://www.gravatar.com/avatar/" + em.md5_hash + "?s=256&d=404";
                        TryAttachRemoteAvatarToSession(task, g_av, "grav:" + em.md5_hash, "Аватар Gravatar", cfg);
                    }
                    if (!em.domain.empty() && !email::IsFreeEmailDomain(em.domain)) {
                        NetworkIntel net = run_domain(em.domain);
                        std::lock_guard<std::mutex> lock(task->mtx);
                        AppendUniquePivotLink(task->session.pivot_links, em_key, "domain:" + utils::ToLowerAscii(net.target), "Почтовый домен");
                    }
                    task->done.store(4);
                    const std::string handle = ExtractPrimaryHandleFromEmail(em);
                    if (!handle.empty() && !task->cancel.load()) {
                        const std::string u_key = "user:" + utils::ToLowerAscii(handle);
                        TelegramIntel tg = run_telegram(handle);
                        if (tg.exists && !tg.username.empty()) {
                            const std::string tg_key = "tg:" + utils::ToLowerAscii(tg.username);
                            {
                                std::lock_guard<std::mutex> lock(task->mtx);
                                AppendUniquePivotLink(task->session.pivot_links, em_key, tg_key, "Логин -> TG");
                            }
                            if (!tg.avatar_url.empty()) {
                                TryAttachRemoteAvatarToSession(task, tg.avatar_url, tg_key, "Аватар TG", cfg);
                            }
                            if (!tg.extracted_phones.empty() && !task->cancel.load()) {
                                PhoneIntel p = run_phone(tg.extracted_phones.front());
                                std::lock_guard<std::mutex> lock(task->mtx);
                                AppendUniquePivotLink(task->session.pivot_links, tg_key, "phone:" + p.normalized_e164, "Из TG");
                            }
                        }
                        task->done.store(5);
                        if (!task->cancel.load()) {
                            {
                                std::lock_guard<std::mutex> lock(task->mtx);
                                AppendUniquePivotLink(task->session.pivot_links, em_key, u_key, "Логин -> Соцсети");
                            }
                            run_username(handle);
                        }
                    }
                }
                task->done.store(task->total.load());
            } else if (kind == TargetKind::DomainOrIp) {
                task->total.store(5);
                run_domain(target);
                task->done.store(5);
            } else if (kind == TargetKind::FullName) {
                task->total.store(4);
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    task->phase = "FULL NAME RECON & HANDLE PERMUTATION";
                }
                FullNameIntel fn = names::AnalyzeFullName(target, cfg, &task->cancel);
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    task->session.has_fullname = true;
                    task->session.fullname = fn;
                }
                task->done.store(2);
                PushLog(LogLevel::Hit, "FIO",
                        "#" + std::to_string(task->id) + " " + fn.query +
                        " | GitHub: " + std::to_string(fn.github_matches.size()) +
                        " | Social: " + std::to_string(fn.social_matches.size()) +
                        " | Emails: " + std::to_string(fn.extracted_emails.size()));
                if (cfg.enable_auto_chain && !task->cancel.load()) {
                    const std::string fio_key = "fio:" + utils::ToLowerAscii(utils::Trim(fn.query));
                    if (!fn.extracted_emails.empty()) {
                        EmailIntel em = run_email(fn.extracted_emails.front());
                        std::lock_guard<std::mutex> lock(task->mtx);
                        AppendUniquePivotLink(task->session.pivot_links, fio_key, "email:" + utils::ToLowerAscii(em.email), "Email из FIO");
                    }
                    if (!fn.github_matches.empty() && !task->cancel.load()) {
                        const size_t sp = fn.github_matches.front().find(' ');
                        std::string login = fn.github_matches.front().substr(0, sp);
                        if (!login.empty()) {
                            run_username(login);
                            std::lock_guard<std::mutex> lock(task->mtx);
                            AppendUniquePivotLink(task->session.pivot_links, fio_key, "user:" + utils::ToLowerAscii(login), "Ник GitHub");
                        }
                    }
                }
                task->done.store(task->total.load());
            }
        } catch (const std::exception& ex) {
            PushLog(LogLevel::Err, "TASK#" + std::to_string(task->id), std::string("Exception: ") + ex.what());
        } catch (...) {
            PushLog(LogLevel::Err, "TASK#" + std::to_string(task->id), "Unknown worker error");
        }

        if (!task->cancel.load()) {
            ScanSession snap_geo;
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                snap_geo = task->session;
            }
            PopulateSessionGeoClues(snap_geo, cfg, true, &task->cancel);
            PopulateSessionEnrichment(snap_geo, cfg, platforms_snapshot.size(), true, &task->cancel);
            std::lock_guard<std::mutex> lock(task->mtx);
            task->session.geo_clues = std::move(snap_geo.geo_clues);
            task->session.candidate_names = std::move(snap_geo.candidate_names);
            task->session.dataset_hits = std::move(snap_geo.dataset_hits);
            task->session.extracted_orgs = std::move(snap_geo.extracted_orgs);
            task->session.source_telemetry = std::move(snap_geo.source_telemetry);
            task->session.timeline = std::move(snap_geo.timeline);
            task->session.contradictions = std::move(snap_geo.contradictions);
            task->session.resolved_entity = std::move(snap_geo.resolved_entity);
            if (cfg.enable_query_cache) {
                datasets::StoreCachedSession(task->session);
            }
        }

        const auto t1 = std::chrono::steady_clock::now();
        const long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        {
            std::lock_guard<std::mutex> lock(task->mtx);
            task->session.duration_ms = elapsed;
            task->phase = task->cancel.load()
                ? "ABORTED"
                : ("COMPLETE // " + std::to_string(elapsed) + " ms");
        }
        PushLog(task->cancel.load() ? LogLevel::Warn : LogLevel::Sys, "DONE",
                "Task #" + std::to_string(task->id) + " finished in " + std::to_string(elapsed) + " ms.");
        task->running.store(false);
    });
}

void AppGui::StartChainPivot(
    TargetKind pivot_kind,
    const std::string& raw_target,
    const std::string& from_key,
    const std::string& relation) {
    const std::string trimmed = utils::Trim(raw_target);
    if (trimmed.empty()) {
        status_toast_ = "Введите цель для продолжения цепочки графа";
        toast_timer_ = 2.0f;
        return;
    }

    ScanSession base = SnapshotDisplayedSession();
    if (base.target.empty()) {
        StartScan(pivot_kind, trimmed);
        return;
    }

    TargetKind kind = (pivot_kind == TargetKind::Auto) ? utils::DetectTargetKind(trimmed) : pivot_kind;
    if (kind == TargetKind::Image) {
        AttachPhotoToGraph(trimmed, from_key, relation);
        return;
    }

    auto task = std::make_shared<ScanTask>();
    task->id = next_session_id_++;
    task->target = trimmed;
    task->kind = base.kind;
    task->phase = "CHAIN PIVOT -> " + utils::TargetKindLabel(kind);

    base.id = task->id;
    base.timestamp = utils::NowTimestamp();
    const std::string src_key = !from_key.empty() ? from_key : SessionRootNodeKey(base);
    const std::string dst_key = TargetKeyForInput(kind, trimmed, settings_.country);
    AppendUniquePivotLink(base.pivot_links, src_key, dst_key, relation.empty() ? "Pivot" : relation);
    task->session = std::move(base);

    tasks_.push_back(task);
    displayed_task_id_ = task->id;
    viewing_history_override_ = false;
    selected_hit_idx_ = -1;

    PushLog(LogLevel::Sys, "CHAIN#" + std::to_string(task->id),
            "Pivot [" + src_key + "] --(" + (relation.empty() ? "Pivot" : relation) + ")--> " + trimmed);

    const AppSettings cfg = settings_;
    const auto platforms_snapshot = platforms_;

    task->worker = std::thread([this, task, trimmed, kind, cfg, platforms_snapshot, dst_key]() {
        const auto t0 = std::chrono::steady_clock::now();
        try {
            if (kind == TargetKind::Phone) {
                PhoneIntel p = phone::AnalyzePhoneNumber(trimmed, cfg.country);
                phone::EnrichPhoneBreachesOnline(p, cfg, &task->cancel);
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_phone = true;
                task->session.phone = p;
            } else if (kind == TargetKind::Email) {
                EmailIntel em = email::AnalyzeEmail(trimmed, cfg, &task->cancel);
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_email = true;
                task->session.email = em;
            } else if (kind == TargetKind::DomainOrIp) {
                NetworkIntel net = network::AnalyzeDomainOrIp(trimmed, cfg, &task->cancel);
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_network = true;
                task->session.network = net;
            } else if (kind == TargetKind::Telegram || kind == TargetKind::Username) {
                const std::string handle = (kind == TargetKind::Telegram)
                    ? telegram::NormalizeTelegramUsername(trimmed)
                    : CleanHandleString(trimmed);

                TelegramIntel tg = telegram::AnalyzeTelegramProfile(handle, cfg, &task->cancel);
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    task->session.has_telegram = true;
                    task->session.telegram = tg;
                }
                const std::string tg_key = "tg:" + utils::ToLowerAscii(tg.username);
                const std::string u_key = "user:" + utils::ToLowerAscii(handle);
                if (!task->cancel.load()) {
                    size_t active_cnt = 0;
                    for (const auto& p : platforms_snapshot) {
                        if (p.enabled) ++active_cnt;
                    }
                    task->total.store(active_cnt);
                    {
                        std::lock_guard<std::mutex> lock(task->mtx);
                        task->phase = "CHAIN: HUNTING @" + handle;
                        task->session.username_hits.clear();
                    }
                    std::atomic<bool> exp_checked{false};
                    int exp_cnt = 0;
                    std::vector<std::string> exp_fields;
                    std::vector<EmailBreachRecord> exp_breaches;
                    bool exp_st_found = false;
                    std::string exp_st_sum;
                    std::vector<EmailStealerEntry> exp_st_entries;

                    std::thread exp_thr([&]() {
                        bool chk = false;
                        email::QueryUsernameExposure(
                            handle, cfg, &task->cancel,
                            chk, exp_cnt, exp_fields, exp_breaches,
                            exp_st_found, exp_st_sum, exp_st_entries);
                        exp_checked.store(chk);
                    });

                    auto hits = username::HuntUsername(
                        handle,
                        platforms_snapshot,
                        cfg,
                        &task->cancel,
                        [task](const UsernameHit& hit, size_t done, size_t total) {
                            task->done.store(done);
                            task->total.store(total);
                            std::lock_guard<std::mutex> lock(task->mtx);
                            task->session.username_hits.push_back(hit);
                        });
                    if (exp_thr.joinable()) exp_thr.join();

                    std::sort(hits.begin(), hits.end(), [](const UsernameHit& a, const UsernameHit& b) {
                        if (a.status != b.status) return static_cast<int>(a.status) < static_cast<int>(b.status);
                        return a.platform < b.platform;
                    });
                    {
                        std::lock_guard<std::mutex> lock(task->mtx);
                        task->session.username_hits = std::move(hits);
                        task->session.username_exposure_checked = exp_checked.load();
                        task->session.username_leakcheck_count = exp_cnt;
                        task->session.username_exposed_fields = std::move(exp_fields);
                        task->session.username_breaches = std::move(exp_breaches);
                        task->session.username_stealer_found = exp_st_found;
                        task->session.username_stealer_summary = std::move(exp_st_sum);
                        task->session.username_stealer_entries = std::move(exp_st_entries);
                        if (kind == TargetKind::Telegram && tg_key != dst_key) {
                            AppendUniquePivotLink(task->session.pivot_links, dst_key, tg_key, "TG");
                        }
                        if (!tg.username.empty() && tg.exists) {
                            AppendUniquePivotLink(task->session.pivot_links, tg_key, u_key, "Юз -> Соцсети");
                        }
                    }

                    if (!tg.extracted_emails.empty() && !task->session.has_email && !task->cancel.load()) {
                        EmailIntel em = email::AnalyzeEmail(tg.extracted_emails.front(), cfg, &task->cancel);
                        std::lock_guard<std::mutex> lock(task->mtx);
                        task->session.has_email = true;
                        task->session.email = em;
                        AppendUniquePivotLink(task->session.pivot_links, tg_key, "email:" + utils::ToLowerAscii(em.email), "Найден в TG");
                    }
                    if (!tg.extracted_phones.empty() && !task->session.has_phone && !task->cancel.load()) {
                        PhoneIntel p = phone::AnalyzePhoneNumber(tg.extracted_phones.front(), cfg.country);
                        phone::EnrichPhoneBreachesOnline(p, cfg, &task->cancel);
                        std::lock_guard<std::mutex> lock(task->mtx);
                        task->session.has_phone = true;
                        task->session.phone = p;
                        AppendUniquePivotLink(task->session.pivot_links, tg_key, "phone:" + p.normalized_e164, "Найден в TG");
                    }
                }
            } else if (kind == TargetKind::GeoInt) {
                std::string handle_hint;
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    if (task->session.has_telegram && !task->session.telegram.username.empty()) {
                        handle_hint = task->session.telegram.username;
                    } else if (task->session.kind == TargetKind::Username && !task->session.target.empty()) {
                        handle_hint = CleanHandleString(task->session.target);
                    } else if (task->session.has_email) {
                        handle_hint = ExtractPrimaryHandleFromEmail(task->session.email);
                    }
                }
                CitySocialResult cs = geoint::SearchSocialsByCity(trimmed, handle_hint, cfg, &task->cancel);
                std::string city_disp;
                const std::string city_key = CanonicalCityKey(
                    cs.resolved_name.empty() ? trimmed : cs.resolved_name, city_disp);

                ScanSession snap_corr;
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    snap_corr = task->session;
                }
                const std::string city_low = utils::ToLowerAscii(city_disp);
                auto city_matches = [&](std::string_view txt) -> bool {
                    if (txt.empty()) return false;
                    for (const auto& tok : geoint::ExtractCityMentionsFromText(txt)) {
                        std::string td;
                        if (CanonicalCityKey(tok, td) == city_key) return true;
                    }
                    return !city_low.empty() && utils::ContainsInsensitive(txt, city_low);
                };

                for (const auto& h : snap_corr.username_hits) {
                    if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
                    if (city_matches(h.location) || city_matches(h.bio)) {
                        cs.correlated_notes.push_back("Совпадение с профилем " + h.platform + " (" + h.location + ")");
                        AppendUniquePivotLink(snap_corr.pivot_links, "soc:" + utils::ToLowerAscii(h.platform), city_key, "Подтв. город");
                    }
                }
                if (snap_corr.has_phone && city_matches(snap_corr.phone.region)) {
                    cs.correlated_notes.push_back("Совпадение с регионом телефона: " + snap_corr.phone.region);
                    AppendUniquePivotLink(snap_corr.pivot_links, "phone:" + snap_corr.phone.normalized_e164, city_key, "Регион номера");
                }
                if (snap_corr.has_telegram) {
                    bool tg_hit = false;
                    for (const auto& l : snap_corr.telegram.extracted_locations) {
                        std::string ld;
                        if (CanonicalCityKey(l, ld) == city_key) tg_hit = true;
                    }
                    if (tg_hit || city_matches(snap_corr.telegram.bio)) {
                        cs.correlated_notes.push_back("Город упоминается в Telegram @" + snap_corr.telegram.username);
                        AppendUniquePivotLink(snap_corr.pivot_links, "tg:" + utils::ToLowerAscii(snap_corr.telegram.username), city_key, "Упомянут в TG");
                    }
                }
                if (snap_corr.has_network && snap_corr.network.geo_ok && city_matches(snap_corr.network.city)) {
                    cs.correlated_notes.push_back("Совпадение с GeoIP хоста (" + snap_corr.network.geo_ip + ")");
                    AppendUniquePivotLink(snap_corr.pivot_links, "domain:" + utils::ToLowerAscii(snap_corr.network.target), city_key, "GeoIP");
                }

                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_city_social = true;
                task->session.city_social = cs;
                task->session.pivot_links = std::move(snap_corr.pivot_links);
                if (!task->session.has_geoint && cs.has_coord) {
                    GeoIntIntel gi;
                    gi.query_used = cs.resolved_name;
                    gi.has_solved_coord = true;
                    gi.solved_lat = cs.lat;
                    gi.solved_lon = cs.lon;
                    gi.resolved_address = cs.resolved_name + (cs.country.empty() ? "" : (", " + cs.country));
                    gi.confidence_note = "GEOINT привязка города по графу";
                    GeoPoiPlace pl;
                    pl.name = cs.resolved_name;
                    pl.city = cs.resolved_name;
                    pl.country = cs.country;
                    pl.lat = cs.lat;
                    pl.lon = cs.lon;
                    pl.maps_url = cs.maps_url;
                    pl.yandex_url = geoint::BuildYandexMapsUrl(cs.lat, cs.lon);
                    pl.street_view_url = geoint::BuildStreetViewUrl(cs.lat, cs.lon);
                    gi.matched_places.push_back(std::move(pl));
                    task->session.has_geoint = true;
                    task->session.geoint = std::move(gi);
                }
            } else if (kind == TargetKind::FullName) {
                FullNameIntel fn = names::AnalyzeFullName(trimmed, cfg, &task->cancel);
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    task->session.has_fullname = true;
                    task->session.fullname = fn;
                }
                if (!fn.extracted_emails.empty() && !task->session.has_email && !task->cancel.load()) {
                    EmailIntel em = email::AnalyzeEmail(fn.extracted_emails.front(), cfg, &task->cancel);
                    std::lock_guard<std::mutex> lock(task->mtx);
                    task->session.has_email = true;
                    task->session.email = em;
                    AppendUniquePivotLink(task->session.pivot_links, dst_key, "email:" + utils::ToLowerAscii(em.email), "Email из FIO");
                }
            }
        } catch (const std::exception& ex) {
            PushLog(LogLevel::Err, "CHAIN#" + std::to_string(task->id), std::string("Exception: ") + ex.what());
        } catch (...) {
            PushLog(LogLevel::Err, "CHAIN#" + std::to_string(task->id), "Unknown pivot error");
        }

        if (!task->cancel.load()) {
            ScanSession snap_geo;
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                snap_geo = task->session;
            }
            if (cfg.enable_auto_chain) {
                if (snap_geo.has_telegram && !snap_geo.telegram.avatar_url.empty()) {
                    TryAttachRemoteAvatarToSession(task, snap_geo.telegram.avatar_url, "tg:" + utils::ToLowerAscii(snap_geo.telegram.username), "Аватар TG", cfg);
                } else if (snap_geo.has_email && snap_geo.email.gravatar_found && !snap_geo.email.md5_hash.empty()) {
                    const std::string g_av = "https://www.gravatar.com/avatar/" + snap_geo.email.md5_hash + "?s=256&d=404";
                    TryAttachRemoteAvatarToSession(task, g_av, "grav:" + snap_geo.email.md5_hash, "Аватар Gravatar", cfg);
                }
                std::lock_guard<std::mutex> lock(task->mtx);
                snap_geo = task->session;
            }
            PopulateSessionGeoClues(snap_geo, cfg, true, &task->cancel);
            PopulateSessionEnrichment(snap_geo, cfg, platforms_snapshot.size(), true, &task->cancel);
            std::lock_guard<std::mutex> lock(task->mtx);
            task->session.geo_clues = std::move(snap_geo.geo_clues);
            task->session.candidate_names = std::move(snap_geo.candidate_names);
            task->session.dataset_hits = std::move(snap_geo.dataset_hits);
            task->session.extracted_orgs = std::move(snap_geo.extracted_orgs);
            task->session.source_telemetry = std::move(snap_geo.source_telemetry);
            task->session.timeline = std::move(snap_geo.timeline);
            task->session.contradictions = std::move(snap_geo.contradictions);
            task->session.resolved_entity = std::move(snap_geo.resolved_entity);
        }

        const auto t1 = std::chrono::steady_clock::now();
        const long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        {
            std::lock_guard<std::mutex> lock(task->mtx);
            task->session.duration_ms = elapsed;
            task->phase = task->cancel.load()
                ? "ABORTED"
                : ("CHAIN COMPLETE // " + std::to_string(elapsed) + " ms");
        }
        PushLog(LogLevel::Hit, "CHAIN#" + std::to_string(task->id),
                "Chain updated in " + std::to_string(elapsed) + " ms.");
        task->running.store(false);
    });
}

void AppGui::StartImageScan(bool upload_reverse_search, const std::string& local_folder, bool face_mode) {
    if (loaded_image_.rgba.empty()) {
        status_toast_ = "Сначала откройте изображение";
        toast_timer_ = 2.0f;
        return;
    }

    auto task = std::make_shared<ScanTask>();
    task->id = next_session_id_++;
    task->target = loaded_image_.file_name;
    task->kind = TargetKind::Image;
    task->phase = face_mode ? "FACE RECON & BIOMETRIC CROP SEARCH" : "PHOTO FORENSICS & REVERSE SEARCH";
    task->total.store(3);
    task->session.id = task->id;
    task->session.timestamp = utils::NowTimestamp();
    task->session.target = loaded_image_.file_name;
    task->session.kind = TargetKind::Image;

    const image::LoadedImage img_copy = loaded_image_;
    image::CropRectNorm crop_copy = crop_rect_;
    if (face_mode && (crop_copy.x1 - crop_copy.x0) > 0.96f && (crop_copy.y1 - crop_copy.y0) > 0.96f && !detected_faces_.empty()) {
        crop_copy = {detected_faces_[0].x0, detected_faces_[0].y0, detected_faces_[0].x1, detected_faces_[0].y1};
        crop_rect_ = crop_copy;
    }

    tasks_.push_back(task);
    displayed_task_id_ = task->id;
    viewing_history_override_ = false;

    const AppSettings cfg = settings_;

    PushLog(LogLevel::Sys, "PHOTO#" + std::to_string(task->id),
            std::string(face_mode ? "Face Recon: " : "Scanning ") + img_copy.file_name +
            (upload_reverse_search ? " + Reverse Search" : ""));

    task->worker = std::thread([this, task, img_copy, crop_copy, upload_reverse_search, local_folder, face_mode, cfg]() {
        const auto t0 = std::chrono::steady_clock::now();
        try {
            ImageIntel intel = image::AnalyzeAndReverseSearchImage(
                img_copy,
                crop_copy,
                upload_reverse_search,
                face_mode ? std::string_view{} : std::string_view(local_folder),
                cfg,
                &task->cancel);
            if (face_mode && !local_folder.empty() && !task->cancel.load()) {
                intel.local_matches = image::SearchFaceInFolder(img_copy, crop_copy, local_folder, &task->cancel);
            }
            task->done.store(3);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_image = true;
                task->session.image = intel;
            }
            if (!task->cancel.load()) {
                ScanSession snap_geo;
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    snap_geo = task->session;
                }
                PopulateSessionGeoClues(snap_geo, cfg, true, &task->cancel);
                PopulateSessionNames(snap_geo);
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.geo_clues = std::move(snap_geo.geo_clues);
                task->session.candidate_names = std::move(snap_geo.candidate_names);
            }
            PushLog(LogLevel::Hit, "PHOTO#" + std::to_string(task->id),
                    "dHash=" + intel.dhash_hex +
                    (intel.has_gps ? " | GPS FOUND" : "") +
                    (!intel.uploaded_url.empty() ? (" | Upload OK -> " + intel.uploaded_url) : "") +
                    (!intel.local_matches.empty() ? (" | Matches: " + std::to_string(intel.local_matches.size())) : ""));
        } catch (const std::exception& ex) {
            PushLog(LogLevel::Err, "PHOTO#" + std::to_string(task->id), std::string("Exception: ") + ex.what());
        } catch (...) {
            PushLog(LogLevel::Err, "PHOTO#" + std::to_string(task->id), "Unknown image worker error");
        }
        const auto t1 = std::chrono::steady_clock::now();
        const long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        {
            std::lock_guard<std::mutex> lock(task->mtx);
            task->session.duration_ms = elapsed;
            task->phase = task->cancel.load() ? "ABORTED" : ("COMPLETE // " + std::to_string(elapsed) + " ms");
        }
        task->running.store(false);
    });
}

void AppGui::StartGeoIntScan(const geoint::GeoIntRequest& req) {
    SyncGeoIntelSettingsFromBuffers();
    if (loaded_image_.rgba.empty() && utils::Trim(req.text_clues).empty() && utils::Trim(req.image_url_input).empty()) {
        status_toast_ = "Загрузите фото, укажите URL фото или введите текстовую подсказку";
        toast_timer_ = 2.5f;
        return;
    }

    auto task = std::make_shared<ScanTask>();
    task->id = next_session_id_++;
    if (!loaded_image_.file_name.empty()) {
        task->target = loaded_image_.file_name;
    } else if (!utils::Trim(req.image_url_input).empty()) {
        task->target = utils::Trim(req.image_url_input);
    } else {
        task->target = utils::Trim(req.text_clues);
    }
    task->kind = TargetKind::GeoInt;
    task->phase = req.run_geointel ? "GEOINTEL / SOLAR / OCR / OSM RECON" : "SOLAR / OCR / OSM GEOINT RECON";
    task->total.store(5);
    task->session.id = task->id;
    task->session.timestamp = utils::NowTimestamp();
    task->session.target = task->target;
    task->session.kind = TargetKind::GeoInt;

    tasks_.push_back(task);
    displayed_task_id_ = task->id;
    viewing_history_override_ = false;

    const image::LoadedImage img_copy = loaded_image_;
    const image::CropRectNorm crop_copy = crop_rect_;
    const AppSettings cfg = settings_;

    PushLog(LogLevel::Sys, "GEO#" + std::to_string(task->id),
            "GEOINT analysis started for [" + task->target + "]");

    task->worker = std::thread([this, task, img_copy, crop_copy, req, cfg]() {
        const auto t0 = std::chrono::steady_clock::now();
        try {
            GeoIntIntel gi = geoint::AnalyzeGeoLocation(img_copy, crop_copy, req, cfg, &task->cancel);
            task->done.store(5);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.has_geoint = true;
                task->session.geoint = gi;
            }
            if (!task->cancel.load()) {
                ScanSession snap_geo;
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    snap_geo = task->session;
                }
                PopulateSessionGeoClues(snap_geo, cfg, false, &task->cancel);
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.geo_clues = std::move(snap_geo.geo_clues);
            }
            std::string log_msg = "Places=" + std::to_string(gi.matched_places.size()) +
                                  " | OCR=" + std::to_string(gi.ocr_lines.size());
            if (gi.geointel.attempted) {
                if (gi.geointel.ok) {
                    log_msg += " | GeoIntel=OK (" + std::to_string(gi.geointel.locations.size()) +
                               " locs, " + std::to_string(gi.geointel.latency_ms) + " ms)";
                } else {
                    log_msg += " | GeoIntel=ERR (" + gi.geointel.error_message + ")";
                }
            }
            if (gi.has_solved_coord) {
                char cb[64];
                std::snprintf(cb, sizeof(cb), " | Coord=%.5f,%.5f", gi.solved_lat, gi.solved_lon);
                log_msg += cb;
            }
            if (gi.shadow_measured) {
                char sb[48];
                std::snprintf(sb, sizeof(sb), " | SunEl=%.1f deg", gi.solar_elevation_deg);
                log_msg += sb;
            }
            PushLog(LogLevel::Hit, "GEO#" + std::to_string(task->id), log_msg);
        } catch (const std::exception& ex) {
            PushLog(LogLevel::Err, "GEO#" + std::to_string(task->id), std::string("Exception: ") + ex.what());
        } catch (...) {
            PushLog(LogLevel::Err, "GEO#" + std::to_string(task->id), "Unknown geoint worker error");
        }
        const auto t1 = std::chrono::steady_clock::now();
        const long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        {
            std::lock_guard<std::mutex> lock(task->mtx);
            task->session.duration_ms = elapsed;
            task->phase = task->cancel.load() ? "ABORTED" : ("COMPLETE // " + std::to_string(elapsed) + " ms");
        }
        task->running.store(false);
    });
}

void AppGui::AttachPhotoToGraph(const std::string& file_path_or_url, const std::string& from_key, const std::string& relation) {
    const std::string trimmed = utils::Trim(file_path_or_url);
    const std::string low = utils::ToLowerAscii(trimmed);
    if (low.rfind("http://", 0) == 0 || low.rfind("https://", 0) == 0) {
        ScanSession base = SnapshotDisplayedSession();
        const bool new_root = base.target.empty();
        auto task = std::make_shared<ScanTask>();
        task->id = next_session_id_++;
        task->target = new_root ? trimmed : base.target;
        task->kind = new_root ? TargetKind::Image : base.kind;
        task->phase = "DOWNLOADING PHOTO URL FOR GRAPH";
        task->total.store(2);
        if (new_root) {
            task->session.id = task->id;
            task->session.timestamp = utils::NowTimestamp();
            task->session.target = trimmed;
            task->session.kind = TargetKind::Image;
        } else {
            base.id = task->id;
            base.timestamp = utils::NowTimestamp();
            task->session = std::move(base);
        }
        const std::string photo_key = new_root
            ? std::string("photo:main")
            : (!task->session.has_image ? std::string("photo:main") : ("photo:extra_" + std::to_string(task->session.extra_images.size())));
        const std::string src_key = !from_key.empty() ? from_key : SessionRootNodeKey(task->session);
        if (!new_root && src_key != photo_key) {
            AppendUniquePivotLink(task->session.pivot_links, src_key, photo_key, relation.empty() ? "Фото (URL)" : relation);
        }
        selected_graph_node_key_ = photo_key;
        tasks_.push_back(task);
        displayed_task_id_ = task->id;
        viewing_history_override_ = false;

        const AppSettings cfg = settings_;
        const bool do_rev = reverse_upload_enabled_;
        task->worker = std::thread([this, task, trimmed, new_root, photo_key, do_rev, cfg]() {
            const auto t0 = std::chrono::steady_clock::now();
            image::LoadedImage dl_img;
            std::string err;
            if (image::DownloadImageFromUrl(trimmed, "", dl_img, cfg, &task->cancel, &err)) {
                task->done.store(1);
                ImageIntel intel = image::AnalyzeAndReverseSearchImage(
                    dl_img, {0.0f, 0.0f, 1.0f, 1.0f}, do_rev, "", cfg, &task->cancel);
                std::lock_guard<std::mutex> lock(task->mtx);
                if (new_root || !task->session.has_image) {
                    task->session.has_image = true;
                    task->session.image = intel;
                } else {
                    task->session.extra_images.push_back(intel);
                }
                task->done.store(2);
                PushLog(LogLevel::Hit, "GRAPH#" + std::to_string(task->id),
                        "URL photo attached: " + intel.file_name + " (" + std::to_string(intel.face_candidates.size()) + " faces)");
            } else {
                PushLog(LogLevel::Err, "GRAPH#" + std::to_string(task->id),
                        "Photo URL download failed: " + (err.empty() ? trimmed : err));
            }
            const auto t1 = std::chrono::steady_clock::now();
            const long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.duration_ms = elapsed;
                task->phase = task->cancel.load() ? "ABORTED" : ("COMPLETE // " + std::to_string(elapsed) + " ms");
            }
            task->running.store(false);
        });
        return;
    }

    image::LoadedImage img;
    std::string err;
    if (!image::LoadImageRgba(trimmed, img, &err)) {
        status_toast_ = err.empty() ? "Не удалось открыть фото для графа" : err;
        toast_timer_ = 2.5f;
        PushLog(LogLevel::Err, "GRAPH", status_toast_);
        return;
    }
    AttachLoadedImageToGraph(std::move(img), from_key, relation);
}

void AppGui::AttachLoadedImageToGraph(image::LoadedImage img, const std::string& from_key, const std::string& relation) {
    if (img.rgba.empty()) {
        status_toast_ = "Пустое изображение";
        toast_timer_ = 2.0f;
        return;
    }
    if (img.file_path.empty()) {
        std::error_code ec;
        std::filesystem::path tmp = std::filesystem::temp_directory_path(ec) /
            ("osint_graph_clip_" + std::to_string(GetCurrentProcessId()) + "_" + std::to_string(GetTickCount64()) + ".png");
        if (image::SaveCroppedPngToFile(img, {0.0f, 0.0f, 1.0f, 1.0f}, utils::WideToUtf8(tmp.wstring()))) {
            img.file_path = utils::WideToUtf8(tmp.wstring());
            img.file_name = utils::WideToUtf8(tmp.filename().wstring());
        } else if (img.file_name.empty()) {
            img.file_name = "clipboard_photo.png";
        }
    }

    ScanSession base = SnapshotDisplayedSession();
    const bool new_root = base.target.empty();
    auto task = std::make_shared<ScanTask>();
    task->id = next_session_id_++;
    task->target = new_root ? img.file_name : base.target;
    task->kind = new_root ? TargetKind::Image : base.kind;
    task->phase = "GRAPH PHOTO ANALYSIS & LINKING";
    task->total.store(2);
    if (new_root) {
        task->session.id = task->id;
        task->session.timestamp = utils::NowTimestamp();
        task->session.target = img.file_name;
        task->session.kind = TargetKind::Image;
    } else {
        base.id = task->id;
        base.timestamp = utils::NowTimestamp();
        task->session = std::move(base);
    }

    const std::string photo_key = new_root
        ? std::string("photo:main")
        : (!task->session.has_image ? std::string("photo:main") : ("photo:extra_" + std::to_string(task->session.extra_images.size())));
    const std::string src_key = !from_key.empty() ? from_key : SessionRootNodeKey(task->session);
    if (!new_root && src_key != photo_key) {
        AppendUniquePivotLink(task->session.pivot_links, src_key, photo_key, relation.empty() ? "Фото" : relation);
    }
    selected_graph_node_key_ = photo_key;

    tasks_.push_back(task);
    displayed_task_id_ = task->id;
    viewing_history_override_ = false;

    const AppSettings cfg = settings_;
    const bool do_rev = reverse_upload_enabled_;
    PushLog(LogLevel::Sys, "GRAPH#" + std::to_string(task->id),
            "Adding photo [" + img.file_name + "] -> node " + photo_key);

    task->worker = std::thread([this, task, img_copy = std::move(img), new_root, photo_key, do_rev, cfg]() {
        const auto t0 = std::chrono::steady_clock::now();
        try {
            ImageIntel intel = image::AnalyzeAndReverseSearchImage(
                img_copy, {0.0f, 0.0f, 1.0f, 1.0f}, do_rev, "", cfg, &task->cancel);
            task->done.store(1);
            {
                std::lock_guard<std::mutex> lock(task->mtx);
                if (new_root || !task->session.has_image) {
                    task->session.has_image = true;
                    task->session.image = intel;
                } else {
                    task->session.extra_images.push_back(intel);
                }
            }
            if (!task->cancel.load()) {
                ScanSession snap_geo;
                {
                    std::lock_guard<std::mutex> lock(task->mtx);
                    snap_geo = task->session;
                }
                PopulateSessionGeoClues(snap_geo, cfg, true, &task->cancel);
                PopulateSessionNames(snap_geo);
                std::lock_guard<std::mutex> lock(task->mtx);
                task->session.geo_clues = std::move(snap_geo.geo_clues);
                task->session.candidate_names = std::move(snap_geo.candidate_names);
            }
            task->done.store(2);
            PushLog(LogLevel::Hit, "GRAPH#" + std::to_string(task->id),
                    "Photo added: " + intel.file_name + " (" + std::to_string(intel.face_candidates.size()) + " faces" +
                    (intel.has_gps ? ", GPS EXIF FOUND" : "") + ")");
        } catch (const std::exception& ex) {
            PushLog(LogLevel::Err, "GRAPH#" + std::to_string(task->id), std::string("Exception: ") + ex.what());
        } catch (...) {
            PushLog(LogLevel::Err, "GRAPH#" + std::to_string(task->id), "Photo attach error");
        }
        const auto t1 = std::chrono::steady_clock::now();
        const long long elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        {
            std::lock_guard<std::mutex> lock(task->mtx);
            task->session.duration_ms = elapsed;
            task->phase = task->cancel.load() ? "ABORTED" : ("COMPLETE // " + std::to_string(elapsed) + " ms");
        }
        task->running.store(false);
    });
}

void AppGui::AttachCustomNodeToGraph(
    const std::string& label,
    const std::string& details,
    const std::string& url,
    const std::string& from_key,
    const std::string& relation) {
    const std::string clean_lbl = utils::Trim(label);
    if (clean_lbl.empty()) return;

    auto ensure_active_task = [&]() -> std::shared_ptr<ScanTask> {
        if (!viewing_history_override_) {
            auto t = FindActiveTask();
            if (t && !t->running.load()) return t;
        }
        ScanSession base = SnapshotDisplayedSession();
        auto nt = std::make_shared<ScanTask>();
        nt->id = next_session_id_++;
        if (base.target.empty()) {
            base.target = clean_lbl;
            base.kind = TargetKind::Auto;
        }
        base.id = nt->id;
        base.timestamp = utils::NowTimestamp();
        nt->target = base.target;
        nt->kind = base.kind;
        nt->phase = "GRAPH UPDATED";
        nt->session = std::move(base);
        nt->running.store(false);
        nt->recorded_in_history.store(true);
        tasks_.push_back(nt);
        displayed_task_id_ = nt->id;
        viewing_history_override_ = false;
        return nt;
    };

    auto t = ensure_active_task();
    std::lock_guard<std::mutex> lock(t->mtx);
    CustomGraphNode cn;
    cn.key = "custom:" + std::to_string(GetTickCount64()) + "_" + std::to_string(t->session.custom_nodes.size());
    cn.parent_key = !from_key.empty() ? from_key : SessionRootNodeKey(t->session);
    cn.relation = relation.empty() ? "Заметка / Связь" : relation;
    cn.label = clean_lbl;
    cn.sublabel = "CUSTOM ENTITY";
    cn.details = details;
    cn.url = url;
    selected_graph_node_key_ = cn.key;
    t->session.custom_nodes.push_back(std::move(cn));
    PushLog(LogLevel::Hit, "GRAPH", "Added node [" + clean_lbl + "] -> " + t->session.custom_nodes.back().parent_key);
}

void AppGui::RemoveCustomNodeFromGraph(const std::string& node_key) {
    if (viewing_history_override_) return;
    auto t = FindActiveTask();
    if (!t || t->running.load()) return;
    std::lock_guard<std::mutex> lock(t->mtx);
    auto& vec = t->session.custom_nodes;
    vec.erase(std::remove_if(vec.begin(), vec.end(), [&](const CustomGraphNode& cn) {
        return cn.key == node_key;
    }), vec.end());
    if (selected_graph_node_key_ == node_key) selected_graph_node_key_.clear();
}

void AppGui::SaveEntityNote(const std::string& node_key, const std::string& note) {
    if (node_key.empty() || viewing_history_override_) return;
    auto t = FindActiveTask();
    if (!t || t->running.load()) return;
    std::lock_guard<std::mutex> lock(t->mtx);
    bool updated = false;
    for (auto& kv : t->session.entity_notes) {
        if (kv.first == node_key) {
            kv.second = note;
            updated = true;
            break;
        }
    }
    if (!updated) {
        t->session.entity_notes.emplace_back(node_key, note);
    }
    status_toast_ = "Заметка сохранена";
    toast_timer_ = 2.0f;
}

void AppGui::ToggleEntityMerge(const std::string& identifier_key, bool undo_merge) {
    if (identifier_key.empty()) return;
    if (viewing_history_override_) {
        if (undo_merge) entity::UndoEntityMerge(history_override_session_, identifier_key);
        else entity::RestoreEntityMerge(history_override_session_, identifier_key);
        RebuildLinkGraph(history_override_session_);
        status_toast_ = undo_merge ? "Объединение отменено" : "Объединение восстановлено";
        toast_timer_ = 2.2f;
        return;
    }
    auto t = FindActiveTask();
    if (!t || t->running.load()) return;
    ScanSession updated;
    {
        std::lock_guard<std::mutex> lock(t->mtx);
        if (undo_merge) entity::UndoEntityMerge(t->session, identifier_key);
        else entity::RestoreEntityMerge(t->session, identifier_key);
        updated = t->session;
    }
    RebuildLinkGraph(updated);
    status_toast_ = undo_merge ? "Объединение отменено (вынесен отдельный узел)" : "Объединение восстановлено";
    toast_timer_ = 2.5f;
}

void AppGui::ExportGraphToJsonFile(const std::string& utf8_path) {
    nlohmann::json root;
    root["nodes"] = nlohmann::json::array();
    for (size_t i = 0; i < graph_nodes_.size(); ++i) {
        const auto& n = graph_nodes_[i];
        root["nodes"].push_back({
            {"index", i},
            {"key", n.key},
            {"label", n.label},
            {"sublabel", n.sublabel},
            {"entity_type", n.entity_type},
            {"source", n.source_label},
            {"obtained_at", n.obtained_at},
            {"confidence_pct", n.confidence_pct},
            {"cluster_id", n.cluster_id},
            {"importance_score", n.importance_score},
            {"depth", n.depth},
            {"url", n.url},
            {"details", n.details}
        });
    }
    root["edges"] = nlohmann::json::array();
    for (const auto& e : graph_edges_) {
        if (e.from >= graph_nodes_.size() || e.to >= graph_nodes_.size()) continue;
        root["edges"].push_back({
            {"from_key", graph_nodes_[e.from].key},
            {"to_key", graph_nodes_[e.to].key},
            {"relation", e.relation},
            {"relation_type", e.relation_type},
            {"source", e.source_label},
            {"obtained_at", e.obtained_at},
            {"basis", e.basis},
            {"confidence_pct", e.confidence_pct}
        });
    }
    root["analytics"] = {
        {"total_nodes", graph_analytics_.total_nodes},
        {"total_edges", graph_analytics_.total_edges},
        {"cluster_count", graph_analytics_.cluster_count},
        {"multi_hop_insights", graph_analytics_.multi_hop_insights},
        {"potential_intersections", graph_analytics_.potential_intersections}
    };
    std::ofstream ofs(std::filesystem::path(utils::Utf8ToWide(utf8_path)), std::ios::binary);
    if (ofs) {
        ofs << root.dump(2);
        status_toast_ = "Граф экспортирован в JSON";
        toast_timer_ = 2.5f;
        PushLog(LogLevel::Sys, "GRAPH", "Exported graph JSON -> " + utf8_path);
    } else {
        status_toast_ = "Ошибка записи JSON графа";
        toast_timer_ = 2.5f;
    }
}

void AppGui::RebuildLinkGraph(const ScanSession& s) {
    graph_nodes_.clear();
    graph_edges_.clear();
    graph_session_id_ = s.id;
    graph_data_sig_ = ComputeSessionGraphSig(s);

    if (s.target.empty()) return;

    std::unordered_map<std::string, size_t> key_to_idx;

    auto has_edge = [&](size_t a, size_t b) {
        for (const auto& e : graph_edges_) {
            if ((e.from == a && e.to == b) || (e.from == b && e.to == a)) return true;
        }
        return false;
    };

    auto infer_entity_type = [](const std::string& key, const GraphNode& n) -> std::string {
        if (!n.entity_type.empty() && n.entity_type != "Identifier") return n.entity_type;
        if (key.rfind("fio:", 0) == 0 || key.rfind("name:", 0) == 0 || n.kind_tag == "fio") return "Person";
        if (key.rfind("org:", 0) == 0 || key.rfind("p_op:", 0) == 0 || key.rfind("reg:", 0) == 0 || key.rfind("asn:", 0) == 0) return "Organization";
        if (key.rfind("phone:", 0) == 0) return "Phone";
        if (key.rfind("email:", 0) == 0) return "Email";
        if (key.rfind("domain:", 0) == 0 || key.rfind("sub:", 0) == 0 || key.rfind("ip:", 0) == 0 || n.kind_tag == "domain") return "Domain";
        if (key.rfind("tg:", 0) == 0 || key.rfind("user:", 0) == 0 || key.rfind("soc:", 0) == 0 ||
            key.rfind("grav:", 0) == 0 || key.rfind("gh:", 0) == 0 || key.rfind("fio_gh:", 0) == 0 ||
            key.rfind("fio_soc:", 0) == 0 || key.rfind("tg_", 0) == 0 || n.kind_tag == "tg") return "PublicAccount";
        if (key.rfind("city:", 0) == 0 || key.rfind("geo_", 0) == 0 || key.rfind("p_reg:", 0) == 0 || n.kind_tag == "city") return "Location";
        if (key.rfind("photo:", 0) == 0 || n.kind_tag == "photo") return "Photo";
        if (key.rfind("breach:", 0) == 0 || key.rfind("p_br:", 0) == 0 || key.rfind("u_br:", 0) == 0 ||
            key.rfind("e_br:", 0) == 0 || key.rfind("net_stealer", 0) == 0 || key.rfind("e_stealer", 0) == 0 ||
            key.rfind("u_stealer", 0) == 0 || key.rfind("net_otx", 0) == 0) return "SecurityIncident";
        if (key.rfind("p_lnk:", 0) == 0 || key.rfind("cs_lnk:", 0) == 0 || key.rfind("wf:", 0) == 0 ||
            key.rfind("gist:", 0) == 0 || key.rfind("ds:", 0) == 0) return "WebResource";
        return "Identifier";
    };

    auto infer_relation_type = [](const std::string& rel) -> std::string {
        const std::string low = utils::ToLowerAscii(rel);
        if (low.find("утечк") != std::string::npos || low.find("стиллер") != std::string::npos || low.find("breach") != std::string::npos) return "incident_mention";
        if (low.find("имя") != std::string::npos || low.find("фио") != std::string::npos || low.find("name") != std::string::npos) return "possible_identity";
        if (low.find("город") != std::string::npos || low.find("регион") != std::string::npos || low.find("локац") != std::string::npos || low.find("gps") != std::string::npos) return "location_ref";
        if (low.find("организ") != std::string::npos || low.find("компан") != std::string::npos || low.find("оператор") != std::string::npos) return "org_affiliation";
        if (low.find("пересыл") != std::string::npos || low.find("упомин") != std::string::npos || low.find("сообщ") != std::string::npos) return "social_link";
        if (low.find("набор") != std::string::npos || low.find("dataset") != std::string::npos) return "dataset_cooccurrence";
        return "direct_attribute";
    };

    auto add_edge_col = [&](size_t from, size_t to, const ImVec4& col, const std::string& rel,
                            const std::string& src = "", int conf = 82) {
        if (from >= graph_nodes_.size() || to >= graph_nodes_.size() || from == to) return;
        if (has_edge(from, to)) return;
        GraphEdge ge;
        ge.from = from;
        ge.to = to;
        ge.color = ImVec4(col.x, col.y, col.z, 0.58f);
        ge.relation = rel;
        ge.relation_type = infer_relation_type(rel);
        ge.source_label = src.empty() ? "OSINT Recon" : src;
        ge.obtained_at = s.timestamp;
        ge.basis = rel.empty() ? "Прямой атрибут сессии" : rel;
        ge.confidence_pct = conf;
        graph_edges_.push_back(std::move(ge));
    };

    auto ensure_node = [&](const std::string& key, GraphNode node, size_t parent_idx, const std::string& rel) -> size_t {
        node.entity_type = infer_entity_type(key, node);
        if (node.source_label.empty()) node.source_label = node.sublabel.empty() ? "OSINT Recon" : node.sublabel;
        if (node.obtained_at.empty()) node.obtained_at = s.timestamp;
        if (!key.empty()) {
            auto it = key_to_idx.find(key);
            if (it != key_to_idx.end()) {
                if (graph_nodes_[it->second].details.empty() && !node.details.empty()) {
                    graph_nodes_[it->second].details = node.details;
                }
                if (graph_nodes_[it->second].url.empty() && !node.url.empty()) {
                    graph_nodes_[it->second].url = node.url;
                }
                if (parent_idx < graph_nodes_.size()) {
                    add_edge_col(parent_idx, it->second, node.color, rel, node.source_label, node.confidence_pct);
                }
                return it->second;
            }
        }
        node.key = key;
        const size_t idx = graph_nodes_.size();
        graph_nodes_.push_back(std::move(node));
        if (!key.empty()) key_to_idx[key] = idx;
        if (parent_idx < graph_nodes_.size()) {
            add_edge_col(parent_idx, idx, graph_nodes_[idx].color, rel, graph_nodes_[idx].source_label, graph_nodes_[idx].confidence_pct);
        }
        return idx;
    };

    auto make_breach_details = [](const EmailBreachRecord& br) -> std::string {
        std::string d;
        if (br.record_count > 0) d += "Записей в БД: " + FormatCompactRecords(br.record_count);
        if (!br.industry.empty()) d += (d.empty() ? "" : " | ") + std::string("Сфера: ") + br.industry;
        if (!br.password_risk.empty() && br.password_risk != "unknown") {
            d += (d.empty() ? "" : " | ") + std::string("Пароли: ") + br.password_risk;
        }
        if (!br.exposed_data.empty()) d += (d.empty() ? "" : "\n") + std::string("Утекло: ") + br.exposed_data;
        if (!br.details.empty()) d += (d.empty() ? "" : "\n") + br.details;
        return d;
    };

    const std::string root_key_const = (s.kind == TargetKind::Image && s.has_image) ? std::string("photo:main") : SessionRootNodeKey(s);
    std::string root_key = root_key_const;
    GraphNode root;
    root.key = root_key;
    root.label = s.target;
    root.sublabel = utils::TargetKindLabel(s.kind);
    root.color = colors::NeonGreen;
    root.radius = 25.0f;
    root.is_root = true;
    if (s.kind == TargetKind::Phone && s.has_phone) {
        if (!s.phone.international_format.empty()) root.label = s.phone.international_format;
        root.sublabel = "PHONE // " + s.phone.country_iso;
        root.details = s.phone.country_name + " | " + s.phone.operator_name + " | " + s.phone.region;
    } else if (s.kind == TargetKind::Telegram && s.has_telegram) {
        root.label = "@" + s.telegram.username;
        root.sublabel = "TG // " + s.telegram.entity_type;
        root.url = s.telegram.profile_url;
        root.details = s.telegram.bio;
    } else if (s.kind == TargetKind::Email && s.has_email) {
        root.label = s.email.email;
        root.sublabel = "EMAIL // " + s.email.provider_hint;
    } else if (s.kind == TargetKind::DomainOrIp && s.has_network) {
        root.label = s.network.target;
        root.sublabel = s.network.is_ip ? "IP ADDRESS" : "DOMAIN HOST";
    } else if (s.kind == TargetKind::Username) {
        root.label = "@" + CleanHandleString(s.target);
        root.sublabel = "USERNAME";
    } else if (s.kind == TargetKind::Image && s.has_image) {
        root.label = s.image.file_name;
        root.sublabel = "PHOTO (" + std::to_string(s.image.width) + "x" + std::to_string(s.image.height) + ")";
        root.image_path = s.image.file_path;
        root.kind_tag = "photo";
        root.radius = 28.0f;
        root.details = "dHash: " + s.image.dhash_hex + (s.image.camera_model.empty() ? "" : ("\nКамера: " + s.image.camera_make + " " + s.image.camera_model));
    } else if (s.kind == TargetKind::GeoInt && s.has_geoint) {
        root.label = !s.geoint.query_used.empty() ? s.geoint.query_used : s.target;
        root.sublabel = "GEOINT TARGET";
        root.kind_tag = "city";
        if (s.geoint.has_solved_coord) root.url = geoint::BuildGoogleMapsUrl(s.geoint.solved_lat, s.geoint.solved_lon);
    } else if (s.kind == TargetKind::FullName) {
        root.label = s.has_fullname && !s.fullname.query.empty() ? s.fullname.query : s.target;
        root.sublabel = "FIO / FULL NAME";
        root.kind_tag = "fio";
    }
    root.entity_type = infer_entity_type(root_key, root);
    root.source_label = "Целевой запрос";
    root.obtained_at = s.timestamp;
    root.confidence_pct = 100;
    if (graph_unified_mode_ && s.resolved_entity.confirmed_ids.size() >= 2) {
        root.sublabel = "UNIFIED ENTITY (" + std::to_string(s.resolved_entity.confirmed_ids.size()) + " подтв.)";
        root.radius = 29.0f;
        std::string udet = "Единая подтвержденная сущность (дост. " + std::to_string(s.resolved_entity.overall_confidence_pct) + "%):";
        for (const auto& cid : s.resolved_entity.confirmed_ids) {
            udet += "\n+ [" + cid.kind + "] " + cid.value + " (" + std::to_string(cid.confidence_pct) + "% | " + cid.source + ")";
        }
        if (!root.details.empty()) udet += "\n\n" + root.details;
        root.details = std::move(udet);
    }
    graph_nodes_.push_back(root);
    key_to_idx[root_key] = 0;
    if (graph_unified_mode_ && s.resolved_entity.confirmed_ids.size() >= 2) {
        for (const auto& cid : s.resolved_entity.confirmed_ids) {
            if (!cid.key.empty()) key_to_idx[cid.key] = 0;
        }
    }

    auto find_pivot_parent = [&](const std::string& target_key, size_t fallback_idx, const std::string& fallback_rel)
        -> std::pair<size_t, std::string> {
        for (const auto& pl : s.pivot_links) {
            if (pl.to_key == target_key) {
                auto it = key_to_idx.find(pl.from_key);
                if (it != key_to_idx.end()) return {it->second, pl.relation};
            }
        }
        return {fallback_idx, fallback_rel};
    };

    size_t phone_hub = SIZE_MAX;
    size_t tg_hub = SIZE_MAX;
    size_t user_hub = SIZE_MAX;
    size_t email_hub = SIZE_MAX;
    size_t domain_hub = SIZE_MAX;
    size_t fio_hub = SIZE_MAX;

    if (s.kind == TargetKind::Phone && s.has_phone) phone_hub = 0;
    if (s.kind == TargetKind::Telegram && s.has_telegram) tg_hub = 0;
    if (s.kind == TargetKind::Username) user_hub = 0;
    if (s.kind == TargetKind::Email && s.has_email) email_hub = 0;
    if (s.kind == TargetKind::DomainOrIp && s.has_network) domain_hub = 0;
    if (s.kind == TargetKind::FullName && s.has_fullname) fio_hub = 0;

    for (size_t pass = 0; pass < 3; ++pass) {
        if (s.has_phone && phone_hub == SIZE_MAX) {
            const std::string k = "phone:" + s.phone.normalized_e164;
            auto [pidx, prel] = find_pivot_parent(k, (tg_hub != SIZE_MAX ? tg_hub : 0), "Телефон");
            if (pidx != SIZE_MAX) {
                GraphNode n;
                n.label = s.phone.international_format.empty() ? s.phone.normalized_e164 : s.phone.international_format;
                n.sublabel = "PHONE // " + s.phone.country_iso;
                n.details = s.phone.country_name + " | " + s.phone.operator_name + " | " + s.phone.region;
                n.color = colors::NeonCyan;
                n.radius = 20.0f;
                phone_hub = ensure_node(k, std::move(n), pidx, prel);
            }
        }
        if (s.has_telegram && tg_hub == SIZE_MAX && !s.telegram.username.empty()) {
            const std::string k = "tg:" + utils::ToLowerAscii(s.telegram.username);
            size_t def_parent = (user_hub != SIZE_MAX) ? user_hub : (phone_hub != SIZE_MAX ? phone_hub : 0);
            auto [pidx, prel] = find_pivot_parent(k, def_parent, "Telegram");
            if (pidx != SIZE_MAX) {
                GraphNode n;
                n.label = "@" + s.telegram.username;
                n.sublabel = s.telegram.exists ? ("TG // " + s.telegram.entity_type) : "TG (не найден/закрыт)";
                n.url = s.telegram.profile_url;
                n.details = s.telegram.bio;
                n.color = colors::NeonCyan;
                n.radius = 20.0f;
                tg_hub = ensure_node(k, std::move(n), pidx, prel);
            }
        }
        if (user_hub == SIZE_MAX &&
            (!s.username_hits.empty() || !s.username_breaches.empty() || s.username_stealer_found)) {
            std::string u_name = (s.has_telegram && !s.telegram.username.empty())
                ? s.telegram.username
                : (!s.target.empty() ? CleanHandleString(s.target) : std::string("handle"));
            const std::string k = "user:" + utils::ToLowerAscii(u_name);
            size_t def_parent = (tg_hub != SIZE_MAX) ? tg_hub : (email_hub != SIZE_MAX ? email_hub : 0);
            auto [pidx, prel] = find_pivot_parent(k, def_parent, "Юз -> Соцсети");
            if (pidx != SIZE_MAX) {
                GraphNode n;
                n.label = "@" + u_name;
                n.sublabel = "USER // СОЦСЕТИ";
                n.color = colors::NeonGreen;
                n.radius = 19.0f;
                user_hub = ensure_node(k, std::move(n), pidx, prel);
            }
        }
        if (s.has_email && email_hub == SIZE_MAX && !s.email.email.empty()) {
            const std::string k = "email:" + utils::ToLowerAscii(s.email.email);
            size_t def_parent = (tg_hub != SIZE_MAX) ? tg_hub : (phone_hub != SIZE_MAX ? phone_hub : 0);
            auto [pidx, prel] = find_pivot_parent(k, def_parent, "E-mail");
            if (pidx != SIZE_MAX) {
                GraphNode n;
                n.label = s.email.email;
                n.sublabel = "EMAIL // " + s.email.provider_hint;
                n.color = colors::NeonAmber;
                n.radius = 20.0f;
                email_hub = ensure_node(k, std::move(n), pidx, prel);
            }
        }
        if (s.has_network && domain_hub == SIZE_MAX && !s.network.target.empty()) {
            const std::string k = "domain:" + utils::ToLowerAscii(s.network.target);
            size_t def_parent = (email_hub != SIZE_MAX) ? email_hub : 0;
            auto [pidx, prel] = find_pivot_parent(k, def_parent, "Домен");
            if (pidx != SIZE_MAX) {
                GraphNode n;
                n.label = s.network.target;
                n.sublabel = s.network.is_ip ? "IP" : "DOMAIN";
                n.color = colors::NeonCyan;
                n.radius = 18.0f;
                domain_hub = ensure_node(k, std::move(n), pidx, prel);
            }
        }
        if (s.has_fullname && fio_hub == SIZE_MAX && !s.fullname.query.empty()) {
            const std::string k = "fio:" + utils::ToLowerAscii(utils::Trim(s.fullname.query));
            size_t def_parent = (tg_hub != SIZE_MAX) ? tg_hub : (email_hub != SIZE_MAX ? email_hub : (phone_hub != SIZE_MAX ? phone_hub : 0));
            auto [pidx, prel] = find_pivot_parent(k, def_parent, "ФИО / Имя");
            if (pidx != SIZE_MAX) {
                GraphNode n;
                n.label = s.fullname.query;
                n.sublabel = "FIO // FULL NAME";
                n.details = s.fullname.normalized_en;
                n.color = colors::NeonGreen;
                n.radius = 21.0f;
                n.kind_tag = "fio";
                fio_hub = ensure_node(k, std::move(n), pidx, prel);
            }
        }
    }

    if (s.has_phone && phone_hub != SIZE_MAX) {
        const auto& p = s.phone;
        if (!p.operator_name.empty()) {
            ensure_node("p_op:" + p.operator_name,
                        {"", p.operator_name, "OPERATOR // " + p.country_iso, "", p.region + " | " + p.timezone, {}, colors::NeonAmber, 15.0f, false, 0, "", ""},
                        phone_hub, "Оператор");
        }
        if (!p.region.empty()) {
            ensure_node("p_reg:" + p.region,
                        {"", p.region, "REGION // " + p.country_name, "", p.timezone, {}, colors::NeonCyan, 14.0f, false, 0, "", ""},
                        phone_hub, "Регион");
        }
        for (size_t i = 0; i < (std::min<size_t>)(p.breaches.size(), 8); ++i) {
            const auto& br = p.breaches[i];
            GraphNode bn;
            bn.label = br.source;
            bn.sublabel = "INCIDENT (" + (br.date.empty() ? "?" : br.date) + ")";
            bn.details = make_breach_details(br);
            bn.color = colors::NeonRed;
            bn.radius = 15.0f;
            bn.entity_type = "SecurityIncident";
            bn.source_label = "Breach Index";
            bn.obtained_at = br.date;
            bn.confidence_pct = 80;
            ensure_node("breach:" + utils::ToLowerAscii(br.source), std::move(bn), phone_hub, "Утечка");
        }
        size_t added_links = 0;
        for (const auto& [lbl, url] : p.osint_links) {
            if (added_links >= 4) break;
            ensure_node("p_lnk:" + lbl,
                        {"", lbl, "OSINT LINK", url, url, {}, colors::NeonPurple, 12.0f, false, 0, "", ""},
                        phone_hub, "");
            ++added_links;
        }
    }

    if (s.has_telegram && tg_hub != SIZE_MAX) {
        const auto& tg = s.telegram;
        for (const auto& ph : tg.extracted_phones) {
            const std::string pk = "phone:" + phone::AnalyzePhoneNumber(ph, settings_.country).normalized_e164;
            if (key_to_idx.find(pk) == key_to_idx.end()) {
                ensure_node(pk,
                            {"", ph, "TG EXTRACTED PHONE", "", "", {}, colors::NeonRed, 15.0f, false, 0, "", ""},
                            tg_hub, "Найден в TG");
            }
        }
        for (const auto& em : tg.extracted_emails) {
            const std::string ek = "email:" + utils::ToLowerAscii(em);
            if (key_to_idx.find(ek) == key_to_idx.end()) {
                ensure_node(ek,
                            {"", em, "TG EXTRACTED EMAIL", "", "", {}, colors::NeonGreen, 15.0f, false, 0, "", ""},
                            tg_hub, "Найден в TG");
            }
        }
        for (size_t i = 0; i < (std::min<size_t>)(tg.extracted_mentions.size(), 5); ++i) {
            const std::string& m = tg.extracted_mentions[i];
            GraphNode mn;
            mn.label = m;
            mn.sublabel = "TG MENTION";
            mn.url = "https://t.me/" + CleanHandleString(m);
            mn.color = colors::NeonPurple;
            mn.radius = 13.0f;
            mn.kind_tag = "tg";
            ensure_node("tg_ment:" + utils::ToLowerAscii(m), std::move(mn), tg_hub, "Упоминание");
        }
        for (size_t i = 0; i < (std::min<size_t>)(tg.forwarded_from.size(), 6); ++i) {
            const std::string& f = tg.forwarded_from[i];
            GraphNode fn;
            fn.label = f;
            fn.sublabel = "FORWARDED FROM";
            if (!f.empty() && f.front() == '@') fn.url = "https://t.me/" + CleanHandleString(f);
            fn.color = colors::NeonGreen;
            fn.radius = 14.0f;
            fn.kind_tag = "tg";
            ensure_node("tg_fwd:" + utils::ToLowerAscii(f), std::move(fn), tg_hub, "Пересылка из");
        }
        for (size_t i = 0; i < (std::min<size_t>)(tg.linked_chats.size(), 6); ++i) {
            const std::string& ch = tg.linked_chats[i];
            if (key_to_idx.find("tg_fwd:" + utils::ToLowerAscii(ch)) != key_to_idx.end()) continue;
            GraphNode cn;
            cn.label = ch;
            cn.sublabel = "TG COMMUNITY / CHAT";
            cn.url = "https://t.me/" + CleanHandleString(ch);
            cn.color = colors::NeonCyan;
            cn.radius = 14.0f;
            cn.kind_tag = "tg";
            ensure_node("tg_chat:" + utils::ToLowerAscii(ch), std::move(cn), tg_hub, "Сообщество");
        }
        for (size_t i = 0; i < (std::min<size_t>)(tg.invite_links.size(), 4); ++i) {
            ensure_node("tg_inv:" + tg.invite_links[i],
                        {"", tg.invite_links[i], "TG INVITE LINK", tg.invite_links[i], tg.invite_links[i], {}, colors::NeonAmber, 13.0f, false, 0, "", ""},
                        tg_hub, "Инвайт");
        }
        for (size_t i = 0; i < (std::min<size_t>)(tg.mentioned_bots.size(), 4); ++i) {
            const std::string& bt = tg.mentioned_bots[i];
            ensure_node("tg_bot:" + utils::ToLowerAscii(bt),
                        {"", bt, "TG BOT", "https://t.me/" + CleanHandleString(bt), bt, {}, colors::NeonPurple, 13.0f, false, 0, "", "tg"},
                        tg_hub, "Бот");
        }
        for (size_t i = 0; i < (std::min<size_t>)(tg.crypto_addresses.size(), 4); ++i) {
            ensure_node("tg_cry:" + tg.crypto_addresses[i],
                        {"", tg.crypto_addresses[i], "CRYPTO WALLET", "", tg.crypto_addresses[i], {}, colors::NeonRed, 14.0f, false, 0, "", ""},
                        tg_hub, "Кошелёк");
        }
        for (size_t i = 0; i < (std::min<size_t>)(tg.external_domains.size(), 4); ++i) {
            const std::string& dm = tg.external_domains[i];
            ensure_node("domain:" + utils::ToLowerAscii(dm),
                        {"", dm, "TG EXTERNAL SITE", "https://" + dm, dm, {}, colors::NeonCyan, 13.0f, false, 0, "", "domain"},
                        tg_hub, "Сайт");
        }
    }

    if (user_hub != SIZE_MAX) {
        size_t shown_hits = 0;
        for (const auto& h : s.username_hits) {
            if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
            if (h.platform == "Telegram" && tg_hub != SIZE_MAX) continue;
            if (shown_hits >= 16) break;
            std::string det = h.bio;
            if (!h.extra_info.empty()) det += (det.empty() ? "" : "\n") + h.extra_info;
            ensure_node("soc:" + utils::ToLowerAscii(h.platform),
                        {"", h.platform, h.display_name.empty() ? h.category : h.display_name, h.profile_url, det, {},
                         (h.status == MatchStatus::Confirmed) ? colors::NeonGreen : colors::NeonAmber, 14.0f, false, 0, "", ""},
                        user_hub, h.category);
            ++shown_hits;
        }
        for (size_t i = 0; i < (std::min<size_t>)(s.username_breaches.size(), 8); ++i) {
            const auto& br = s.username_breaches[i];
            GraphNode bn;
            bn.label = br.source;
            bn.sublabel = "INCIDENT (" + (br.date.empty() ? "?" : br.date) + ")";
            bn.details = make_breach_details(br);
            bn.color = colors::NeonRed;
            bn.radius = 15.0f;
            bn.entity_type = "SecurityIncident";
            bn.source_label = "Breach Index";
            bn.obtained_at = br.date;
            bn.confidence_pct = 78;
            ensure_node("breach:" + utils::ToLowerAscii(br.source), std::move(bn), user_hub, "Утечка");
        }
        if (s.username_stealer_found) {
            ensure_node("u_stealer",
                        {"", "Stealer Logs (Ник)", s.username_stealer_summary, "", s.username_stealer_summary, {}, colors::NeonRed, 15.0f, false, 0, "", ""},
                        user_hub, "Инфостиллер");
        }
    }

    if (s.has_email && email_hub != SIZE_MAX) {
        const auto& e = s.email;
        if (!e.domain.empty()) {
            const std::string dk = "domain:" + utils::ToLowerAscii(e.domain);
            if (key_to_idx.find(dk) == key_to_idx.end()) {
                ensure_node(dk,
                            {"", e.domain, "MAIL DOMAIN", "", e.provider_hint, {}, colors::NeonCyan, 15.0f, false, 0, "", ""},
                            email_hub, "Домен");
            }
        }
        if (e.gravatar_found) {
            const std::string g_title = e.gravatar_name.empty() ? e.gravatar_username : e.gravatar_name;
            const size_t g_idx = ensure_node(
                "grav:" + e.md5_hash,
                {"", "Gravatar: " + g_title, "VERIFIED PROFILE", e.gravatar_url, e.gravatar_bio, {}, colors::NeonGreen, 16.0f, false, 0, "", ""},
                email_hub, "Gravatar");
            for (const auto& [acc_lbl, acc_url] : e.gravatar_accounts) {
                ensure_node("grav_acc:" + acc_url,
                            {"", acc_lbl, "LINKED PROFILE", acc_url, acc_url, {}, colors::NeonGreen, 14.0f, false, 0, "", ""},
                            g_idx, "Профиль");
            }
        }
        for (const auto& [wf_lbl, wf_url] : e.webfinger_links) {
            ensure_node("wf:" + wf_url,
                        {"", wf_lbl, "WEBFINGER", wf_url, wf_url, {}, colors::NeonCyan, 13.0f, false, 0, "", ""},
                        email_hub, "WebFinger");
        }
        for (const auto& gh : e.github_accounts) {
            ensure_node("gh:" + gh,
                        {"", "GitHub: " + gh, "PUBLIC USER", "", gh, {}, colors::NeonGreen, 15.0f, false, 0, "", ""},
                        email_hub, "GitHub");
        }
        for (size_t i = 0; i < (std::min<size_t>)(e.github_commit_handles.size(), 4); ++i) {
            ensure_node("ghc:" + e.github_commit_handles[i],
                        {"", e.github_commit_handles[i], "GITHUB COMMIT", "", "", {}, colors::NeonGreen, 14.0f, false, 0, "", ""},
                        email_hub, "Коммит");
        }
        if (e.proton_account_found) {
            ensure_node("proton_hkp",
                        {"", "Proton Account", e.proton_key_created, "", "Найден ключ Proton HKP", {}, colors::NeonGreen, 14.0f, false, 0, "", ""},
                        email_hub, "Proton HKP");
        }
        for (size_t i = 0; i < (std::min<size_t>)(e.pgp_keys.size(), 4); ++i) {
            ensure_node("pgp:" + e.pgp_keys[i].key_id,
                        {"", "PGP " + e.pgp_keys[i].key_id, e.pgp_keys[i].keyserver, "", "", {}, colors::NeonPurple, 13.0f, false, 0, "", ""},
                        email_hub, "PGP");
        }
        for (size_t i = 0; i < (std::min<size_t>)(e.breaches.size(), 12); ++i) {
            const auto& br = e.breaches[i];
            GraphNode bn;
            bn.label = br.source;
            bn.sublabel = "INCIDENT (" + (br.date.empty() ? "?" : br.date) + ")";
            bn.details = make_breach_details(br);
            bn.color = colors::NeonRed;
            bn.radius = 15.0f;
            bn.entity_type = "SecurityIncident";
            bn.source_label = "Breach Index";
            bn.obtained_at = br.date;
            bn.confidence_pct = 82;
            ensure_node("breach:" + utils::ToLowerAscii(br.source), std::move(bn), email_hub, "Утечка");
        }
        if (e.stealer_intel_found) {
            ensure_node("e_stealer",
                        {"", "Stealer Logs Match", e.stealer_intel_summary, "", e.stealer_intel_summary, {}, colors::NeonRed, 16.0f, false, 0, "", ""},
                        email_hub, "Инфостиллер");
        }
        if (e.domain_stealer_checked && e.domain_stealer_total > 0) {
            ensure_node("e_dom_stealer",
                        {"", "Corporate Stealers (" + std::to_string(e.domain_stealer_total) + ")", e.domain_stealer_summary, "", e.domain_stealer_summary, {}, colors::NeonRed, 15.0f, false, 0, "", ""},
                        email_hub, "Стиллеры домена");
        }
        for (size_t i = 0; i < (std::min<size_t>)(e.github_gists.size(), 4); ++i) {
            ensure_node("gist:" + e.github_gists[i],
                        {"", "GitHub Gist", e.github_gists[i], "", e.github_gists[i], {}, colors::NeonGreen, 13.0f, false, 0, "", ""},
                        email_hub, "Gist");
        }
    }

    if (s.has_network && domain_hub != SIZE_MAX) {
        const auto& n = s.network;
        for (const auto& ip : n.ipv4_records) {
            ensure_node("ip:" + ip, {"", ip, "IPv4 A-RECORD", "", "", {}, colors::NeonCyan, 14.0f, false, 0, "", ""}, domain_hub, "IP");
        }
        if (n.geo_ok) {
            if (!n.asn.empty()) {
                ensure_node("asn:" + n.asn, {"", n.asn, "ASN / ISP", "", n.isp, {}, colors::NeonAmber, 14.0f, false, 0, "", ""}, domain_hub, "ASN");
            }
        }
        if (!n.registrar.empty()) {
            ensure_node("reg:" + n.registrar, {"", n.registrar, "WHOIS REGISTRAR", "", n.creation_date, {}, colors::NeonPurple, 14.0f, false, 0, "", ""}, domain_hub, "WHOIS");
        }
        for (size_t i = 0; i < (std::min<size_t>)(n.subdomains.size(), 6); ++i) {
            ensure_node("sub:" + n.subdomains[i], {"", n.subdomains[i], "SUBDOMAIN (CT/HT)", "", "", {}, colors::NeonCyan, 12.0f, false, 0, "", ""}, domain_hub, "Поддомен");
        }
        if (!n.shodan_open_ports.empty() || !n.shodan_vulns.empty()) {
            std::string p_det = "Ports: ";
            for (size_t i = 0; i < n.shodan_open_ports.size(); ++i) {
                if (i > 0) p_det += ", ";
                p_det += std::to_string(n.shodan_open_ports[i]);
            }
            if (!n.shodan_vulns.empty()) {
                p_det += "\nCVEs: ";
                for (size_t i = 0; i < (std::min<size_t>)(n.shodan_vulns.size(), 6); ++i) {
                    if (i > 0) p_det += ", ";
                    p_det += n.shodan_vulns[i];
                }
            }
            ensure_node("net_shodan",
                        {"", "Shodan (" + std::to_string(n.shodan_open_ports.size()) + " ports)",
                         n.shodan_vulns.empty() ? "INTERNETDB" : (std::to_string(n.shodan_vulns.size()) + " CVEs"),
                         "", p_det, {}, n.shodan_vulns.empty() ? colors::NeonAmber : colors::NeonRed, 15.0f, false, 0, "", ""},
                        domain_hub, "Порты / CVE");
        }
        if (n.otx_pulse_count > 0) {
            ensure_node("net_otx",
                        {"", "OTX Pulses: " + std::to_string(n.otx_pulse_count), "ALIENVAULT THREAT", "", n.otx_summary, {}, colors::NeonRed, 14.0f, false, 0, "", ""},
                        domain_hub, "Threat Intel");
        }
        if (n.domain_stealer_checked && n.domain_stealer_total > 0) {
            std::string ds_det = "Total: " + std::to_string(n.domain_stealer_total) +
                                 " | Employees: " + std::to_string(n.domain_stealer_employees) +
                                 " | Users: " + std::to_string(n.domain_stealer_users);
            ensure_node("net_stealer",
                        {"", "Domain Stealers (" + std::to_string(n.domain_stealer_total) + ")",
                         "CAVALIER DOMAIN", "", ds_det, {}, colors::NeonRed, 16.0f, false, 0, "", ""},
                        domain_hub, "Инфостиллеры");
        }
    }

    auto append_image_subtree = [&](const ImageIntel& im, const std::string& pkey, size_t default_parent, const std::string& def_rel) {
        size_t pidx = default_parent;
        std::string prel = def_rel;
        std::tie(pidx, prel) = find_pivot_parent(pkey, default_parent, def_rel);
        size_t img_idx = 0;
        if (key_to_idx.find(pkey) != key_to_idx.end()) {
            img_idx = key_to_idx[pkey];
            graph_nodes_[img_idx].image_path = im.file_path;
            graph_nodes_[img_idx].kind_tag = "photo";
        } else {
            GraphNode pn;
            pn.label = im.file_name.empty() ? "Photo" : im.file_name;
            pn.sublabel = "PHOTO (" + std::to_string(im.width) + "x" + std::to_string(im.height) + ")";
            pn.url = im.uploaded_url;
            pn.image_path = im.file_path;
            pn.kind_tag = "photo";
            pn.color = colors::NeonAmber;
            pn.radius = 23.0f;
            pn.details = "dHash: " + im.dhash_hex;
            if (!im.camera_model.empty()) pn.details += "\nКамера: " + im.camera_make + " " + im.camera_model;
            if (!im.date_taken.empty()) pn.details += "\nДата: " + im.date_taken;
            if (!im.face_candidates.empty()) pn.details += "\nЛица: " + std::to_string(im.face_candidates.size());
            img_idx = ensure_node(pkey, std::move(pn), pidx, prel);
        }

        if (!im.camera_model.empty()) {
            ensure_node(pkey + "_cam",
                        {"", im.camera_make + " " + im.camera_model, "CAMERA EXIF", "", im.date_taken, {}, colors::NeonAmber, 14.0f, false, 0, "", ""},
                        img_idx, "EXIF");
        }
        if (im.has_gps) {
            char gbuf[64];
            std::snprintf(gbuf, sizeof(gbuf), "%.5f, %.5f", im.gps_lat, im.gps_lon);
            ensure_node(pkey + "_gps",
                        {"", "GPS EXIF", gbuf, geoint::BuildGoogleMapsUrl(im.gps_lat, im.gps_lon), gbuf, {}, colors::NeonRed, 15.0f, false, 0, "", "city"},
                        img_idx, "GPS");
        }
        for (size_t i = 0; i < (std::min<size_t>)(im.reverse_links.size(), 4); ++i) {
            ensure_node(pkey + "_rev:" + im.reverse_links[i].first,
                        {"", im.reverse_links[i].first, "IMAGE SEARCH", im.reverse_links[i].second, im.reverse_links[i].second, {}, colors::NeonCyan, 12.0f, false, 0, "", ""},
                        img_idx, "Reverse");
        }
    };

    if (s.has_image) {
        append_image_subtree(s.image, "photo:main", 0, "Фото");
    }
    for (size_t i = 0; i < s.extra_images.size(); ++i) {
        append_image_subtree(s.extra_images[i], "photo:extra_" + std::to_string(i), 0, "Фото #" + std::to_string(i + 1));
    }

    if (s.has_geoint) {
        const auto& g = s.geoint;
        if (g.has_solved_coord) {
            char cb[64];
            std::snprintf(cb, sizeof(cb), "%.5f, %.5f", g.solved_lat, g.solved_lon);
            GraphNode cn;
            cn.label = cb;
            cn.sublabel = g.has_exif_gps ? "EXIF GPS" : "SOLVED COORD";
            cn.url = geoint::BuildGoogleMapsUrl(g.solved_lat, g.solved_lon);
            cn.details = g.resolved_address;
            cn.color = colors::NeonGreen;
            cn.radius = 17.0f;
            cn.kind_tag = "city";
            ensure_node("geo_coord", std::move(cn), 0, "Координата");
        }
        if (g.geointel.ok) {
            for (size_t i = 0; i < (std::min<size_t>)(g.geointel.locations.size(), 3); ++i) {
                const auto& loc = g.geointel.locations[i];
                GraphNode gn;
                gn.label = loc.city + (loc.country.empty() ? "" : (", " + loc.country));
                gn.sublabel = "GEOINTEL [" + loc.confidence + "]";
                gn.url = loc.maps_url;
                char cb[64]{};
                if (loc.has_coord) std::snprintf(cb, sizeof(cb), "%.5f, %.5f\n", loc.lat, loc.lon);
                gn.details = std::string(cb) +
                             (!loc.osm_verified_address.empty() ? (loc.osm_verified_address + "\n") : "") +
                             loc.explanation;
                gn.color = (loc.confidence == "High") ? colors::NeonGreen
                         : (loc.confidence == "Medium" ? colors::NeonAmber : colors::NeonCyan);
                gn.radius = (i == 0) ? 18.0f : 15.0f;
                gn.kind_tag = "city";
                gn.entity_type = "Location";
                gn.source_label = g.geointel.backend_used;
                gn.confidence_pct = loc.confidence_pct;
                ensure_node("geointel_loc:" + std::to_string(i), std::move(gn), 0, "GeoIntel [" + loc.confidence + "]");
            }
        }
        for (size_t i = 0; i < (std::min<size_t>)(g.matched_places.size(), 5); ++i) {
            const auto& p = g.matched_places[i];
            GraphNode pln;
            pln.label = p.name;
            pln.sublabel = p.city.empty() ? p.category : p.city;
            pln.url = p.maps_url;
            pln.details = p.address;
            pln.color = colors::NeonGreen;
            pln.radius = 14.0f;
            pln.kind_tag = "city";
            ensure_node("geo_poi:" + p.name, std::move(pln), 0, "Локация");
        }
    }

    std::unordered_map<std::string, int> city_sources;
    for (const auto& gc : s.geo_clues) {
        std::string disp;
        const std::string ckey = CanonicalCityKey(gc.place_name, disp);
        ++city_sources[ckey];
        size_t pidx = 0;
        if (!gc.parent_key.empty()) {
            auto itp = key_to_idx.find(gc.parent_key);
            if (itp != key_to_idx.end()) pidx = itp->second;
        }
        GraphNode cn;
        cn.label = disp;
        const int cnt = city_sources[ckey];
        cn.sublabel = cnt >= 2 ? ("CITY (" + std::to_string(cnt) + " источн.)") : ("CITY // " + gc.source_label);
        cn.url = gc.maps_url;
        cn.details = gc.details;
        cn.color = (cnt >= 2) ? colors::NeonGreen : colors::NeonCyan;
        cn.radius = (cnt >= 2) ? 20.0f : 16.0f;
        cn.kind_tag = "city";
        const size_t cidx = ensure_node(ckey, std::move(cn), pidx, gc.relation);
        graph_nodes_[cidx].sublabel = (city_sources[ckey] >= 2)
            ? ("CITY (" + std::to_string(city_sources[ckey]) + " источн.)")
            : graph_nodes_[cidx].sublabel;
        if (city_sources[ckey] >= 2) {
            graph_nodes_[cidx].color = colors::NeonGreen;
            graph_nodes_[cidx].radius = 20.0f;
        }
        if (!gc.details.empty() && graph_nodes_[cidx].details.find(gc.details) == std::string::npos) {
            graph_nodes_[cidx].details += "\n[" + gc.source_label + "] " + gc.details;
        }
    }

    if (s.has_city_social) {
        const auto& cs = s.city_social;
        std::string disp;
        const std::string ckey = CanonicalCityKey(cs.resolved_name.empty() ? cs.city_query : cs.resolved_name, disp);
        auto [pidx, prel] = find_pivot_parent(ckey, 0, "Город (GEOINT)");
        GraphNode chub;
        chub.label = disp;
        chub.sublabel = "GEOINT CITY // " + (cs.country.empty() ? "OSINT" : cs.country);
        chub.url = cs.maps_url;
        chub.color = colors::NeonGreen;
        chub.radius = 21.0f;
        chub.kind_tag = "city";
        if (!cs.correlated_notes.empty()) {
            for (const auto& note : cs.correlated_notes) chub.details += "\n" + note;
        }
        const size_t cidx = ensure_node(ckey, std::move(chub), pidx, prel);
        for (size_t i = 0; i < (std::min<size_t>)(cs.github_users.size(), 5); ++i) {
            std::string u_line = cs.github_users[i];
            std::string url;
            const size_t lp = u_line.find(" (");
            if (lp != std::string::npos && u_line.back() == ')') {
                url = u_line.substr(lp + 2, u_line.size() - lp - 3);
                u_line = u_line.substr(0, lp);
            }
            ensure_node("cs_gh:" + u_line, {"", "GH: " + u_line, "GITHUB IN CITY", url, cs.github_users[i], {}, colors::NeonGreen, 13.0f, false, 0, "", ""}, cidx, "GitHub город");
        }
        for (size_t i = 0; i < (std::min<size_t>)(cs.bluesky_users.size(), 4); ++i) {
            ensure_node("cs_bs:" + cs.bluesky_users[i], {"", "BSky: " + cs.bluesky_users[i], "BLUESKY MATCH", "", cs.bluesky_users[i], {}, colors::NeonCyan, 13.0f, false, 0, "", ""}, cidx, "Bluesky");
        }
        for (size_t i = 0; i < (std::min<size_t>)(cs.mastodon_users.size(), 4); ++i) {
            ensure_node("cs_ma:" + cs.mastodon_users[i], {"", "Mast: " + cs.mastodon_users[i], "MASTODON MATCH", "", cs.mastodon_users[i], {}, colors::NeonPurple, 13.0f, false, 0, "", ""}, cidx, "Mastodon");
        }
        for (size_t i = 0; i < (std::min<size_t>)(cs.osint_links.size(), 4); ++i) {
            ensure_node("cs_lnk:" + cs.osint_links[i].first,
                        {"", cs.osint_links[i].first, "CITY SOCIAL DORK", cs.osint_links[i].second, cs.osint_links[i].second, {}, colors::NeonAmber, 12.0f, false, 0, "", ""},
                        cidx, "Поиск");
        }
    }

    if (s.has_fullname && fio_hub != SIZE_MAX) {
        const auto& fn = s.fullname;
        for (size_t i = 0; i < (std::min<size_t>)(fn.github_matches.size(), 4); ++i) {
            std::string gh_line = fn.github_matches[i];
            std::string url;
            const size_t lp = gh_line.find(" (");
            if (lp != std::string::npos && gh_line.back() == ')') {
                url = gh_line.substr(lp + 2, gh_line.size() - lp - 3);
                gh_line = gh_line.substr(0, lp);
            }
            ensure_node("fio_gh:" + gh_line,
                        {"", "GH: " + gh_line, "GITHUB MATCH", url, fn.github_matches[i], {}, colors::NeonGreen, 14.0f, false, 0, "", ""},
                        fio_hub, "GitHub FIO");
        }
        for (size_t i = 0; i < (std::min<size_t>)(fn.social_matches.size(), 6); ++i) {
            ensure_node("fio_soc:" + std::to_string(i),
                        {"", fn.social_matches[i], "PUBLIC PROFILE", "", fn.social_matches[i], {}, colors::NeonCyan, 13.0f, false, 0, "", ""},
                        fio_hub, "Совпадение");
        }
        for (size_t i = 0; i < (std::min<size_t>)(fn.extracted_emails.size(), 4); ++i) {
            const std::string ek = "email:" + utils::ToLowerAscii(fn.extracted_emails[i]);
            ensure_node(ek,
                        {"", fn.extracted_emails[i], "FIO EMAIL", "", "", {}, colors::NeonAmber, 15.0f, false, 0, "", ""},
                        fio_hub, "Email FIO");
        }
        for (size_t i = 0; i < (std::min<size_t>)(fn.handle_variants.size(), 4); ++i) {
            ensure_node("fio_h:" + fn.handle_variants[i],
                        {"", "@" + fn.handle_variants[i], "PROBABLE HANDLE", "", "Сгенерировано из ФИО", {}, colors::NeonPurple, 12.0f, false, 0, "", "tg"},
                        fio_hub, "Ник из ФИО");
        }
    }

    std::unordered_map<std::string, int> name_sources;
    for (const auto& nc : s.candidate_names) {
        if (!nc.validated || nc.full_name.empty()) continue;
        const std::string nkey = "name:" + utils::ToLowerAscii(nc.full_name);
        ++name_sources[nkey];
        size_t pidx = 0;
        if (!nc.parent_key.empty()) {
            auto itp = key_to_idx.find(nc.parent_key);
            if (itp != key_to_idx.end()) pidx = itp->second;
        }
        GraphNode nn;
        nn.label = nc.full_name;
        const int cnt = name_sources[nkey];
        nn.sublabel = cnt >= 2
            ? ("NAME (" + std::to_string(cnt) + " источн.)")
            : ("NAME " + std::to_string(nc.confidence_pct) + "% // " + nc.source_label);
        nn.details = "Валидированное имя | Источник: " + nc.source_label + " (" + std::to_string(nc.confidence_pct) + "%)";
        nn.color = (cnt >= 2) ? colors::NeonGreen : colors::NeonAmber;
        nn.radius = (cnt >= 2) ? 20.0f : 15.0f;
        nn.kind_tag = "fio";
        const size_t nidx = ensure_node(nkey, std::move(nn), pidx, "Возможное имя");
        if (name_sources[nkey] >= 2) {
            graph_nodes_[nidx].sublabel = "NAME (" + std::to_string(name_sources[nkey]) + " источн.)";
            graph_nodes_[nidx].color = colors::NeonGreen;
            graph_nodes_[nidx].radius = 20.0f;
        }
        if (graph_nodes_[nidx].details.find(nc.source_label) == std::string::npos) {
            graph_nodes_[nidx].details += "\n[" + nc.source_label + "] " + std::to_string(nc.confidence_pct) + "%";
        }
    }

    for (const auto& org : s.extracted_orgs) {
        GraphNode on;
        on.label = org;
        on.sublabel = "ORGANIZATION";
        on.details = "Организация, извлеченная из открытых источников / наборов данных";
        on.color = colors::NeonPurple;
        on.radius = 17.0f;
        on.entity_type = "Organization";
        on.source_label = "Open Org / Dataset";
        on.confidence_pct = 80;
        size_t op = (fio_hub != SIZE_MAX) ? fio_hub : ((email_hub != SIZE_MAX) ? email_hub : 0);
        ensure_node("org:" + utils::ToLowerAscii(org), std::move(on), op, "Организация");
    }

    for (size_t di = 0; di < (std::min<size_t>)(s.dataset_hits.size(), 12); ++di) {
        const auto& r = s.dataset_hits[di];
        GraphNode dsn;
        dsn.label = r.dataset_name + " #" + r.record_id;
        dsn.sublabel = r.security_incident_flag ? "INCIDENT DATASET" : "DATASET RECORD";
        dsn.details = "Источник: " + r.dataset_name + " | Дата: " + r.observed_date;
        if (!r.full_name.empty()) dsn.details += "\nФИО: " + r.full_name;
        if (!r.organization.empty()) dsn.details += "\nОрганизация: " + r.organization;
        if (!r.city.empty()) dsn.details += "\nГород: " + r.city;
        dsn.color = r.security_incident_flag ? colors::NeonRed : colors::NeonCyan;
        dsn.radius = 15.0f;
        dsn.entity_type = r.security_incident_flag ? "SecurityIncident" : "WebResource";
        dsn.source_label = "Dataset: " + r.dataset_name;
        dsn.obtained_at = r.observed_date;
        dsn.confidence_pct = 86;
        const size_t ds_idx = ensure_node("ds:" + r.dataset_name + "_" + r.record_id, std::move(dsn), 0, "Набор данных");

        if (!r.full_name.empty()) {
            GraphNode pn;
            pn.label = r.full_name;
            pn.sublabel = "PERSON (DATASET)";
            pn.color = colors::NeonAmber;
            pn.radius = 16.0f;
            pn.kind_tag = "fio";
            pn.entity_type = "Person";
            pn.source_label = r.dataset_name;
            pn.obtained_at = r.observed_date;
            pn.confidence_pct = 84;
            const size_t pidx = ensure_node("name:" + utils::ToLowerAscii(r.full_name), std::move(pn), ds_idx, "Упомянут в наборе");
            if (!r.organization.empty()) {
                GraphNode on;
                on.label = r.organization;
                on.sublabel = "ORGANIZATION";
                on.color = colors::NeonPurple;
                on.radius = 16.0f;
                on.entity_type = "Organization";
                on.source_label = r.dataset_name;
                ensure_node("org:" + utils::ToLowerAscii(r.organization), std::move(on), pidx, "Организация");
            }
            if (!r.phone.empty()) {
                GraphNode phn;
                phn.label = r.phone;
                phn.sublabel = "PHONE (DATASET)";
                phn.color = colors::NeonCyan;
                phn.radius = 14.0f;
                phn.entity_type = "Phone";
                phn.source_label = r.dataset_name;
                ensure_node("phone:" + r.phone, std::move(phn), pidx, "Телефон в наборе");
            }
            if (!r.email.empty()) {
                GraphNode emn;
                emn.label = r.email;
                emn.sublabel = "EMAIL (DATASET)";
                emn.color = colors::NeonAmber;
                emn.radius = 14.0f;
                emn.entity_type = "Email";
                emn.source_label = r.dataset_name;
                ensure_node("email:" + utils::ToLowerAscii(r.email), std::move(emn), pidx, "Email в наборе");
            }
            if (!r.username.empty()) {
                GraphNode un;
                un.label = "@" + r.username;
                un.sublabel = "ACCOUNT (DATASET)";
                un.color = colors::NeonGreen;
                un.radius = 14.0f;
                un.kind_tag = "tg";
                un.entity_type = "PublicAccount";
                un.source_label = r.dataset_name;
                ensure_node("user:" + utils::ToLowerAscii(r.username), std::move(un), pidx, "Аккаунт в наборе");
            }
            if (!r.domain.empty()) {
                GraphNode dn;
                dn.label = r.domain;
                dn.sublabel = "DOMAIN (DATASET)";
                dn.color = colors::NeonCyan;
                dn.radius = 14.0f;
                dn.kind_tag = "domain";
                dn.entity_type = "Domain";
                dn.source_label = r.dataset_name;
                ensure_node("domain:" + utils::ToLowerAscii(r.domain), std::move(dn), pidx, "Домен в наборе");
            }
            if (!r.city.empty()) {
                std::string cdisp;
                const std::string ck = CanonicalCityKey(r.city, cdisp);
                GraphNode cn;
                cn.label = cdisp;
                cn.sublabel = "CITY (DATASET)";
                cn.color = colors::NeonCyan;
                cn.radius = 15.0f;
                cn.kind_tag = "city";
                cn.entity_type = "Location";
                cn.source_label = r.dataset_name;
                ensure_node(ck, std::move(cn), pidx, "Город в наборе");
            }
        }
    }

    if (phone_hub != SIZE_MAX && tg_hub != SIZE_MAX) {
        add_edge_col(phone_hub, tg_hub, colors::NeonCyan, "Телефон <-> TG", "Корреляция сессии", 78);
    }

    for (const auto& cn : s.custom_nodes) {
        size_t pidx = 0;
        if (!cn.parent_key.empty()) {
            auto itp = key_to_idx.find(cn.parent_key);
            if (itp != key_to_idx.end()) pidx = itp->second;
        }
        GraphNode gcn;
        gcn.label = cn.label;
        gcn.sublabel = cn.sublabel;
        gcn.url = cn.url;
        gcn.details = cn.details;
        gcn.image_path = cn.image_path;
        gcn.kind_tag = cn.image_path.empty() ? "custom" : "photo";
        gcn.color = colors::NeonAmber;
        gcn.radius = 16.0f;
        ensure_node(cn.key, std::move(gcn), pidx, cn.relation);
    }

    for (const auto& hyp : s.resolved_entity.hypotheses) {
        const std::string hkey = "hypo:" + hyp.key;
        GraphNode hn;
        hn.label = hyp.value;
        hn.sublabel = "ПРЕДПОЛАГАЕМОЕ (" + std::to_string(hyp.confidence_pct) + "%)";
        hn.url = hyp.url;
        hn.details = "Предполагаемое совпадение (не объединено в сущность)\nИсточник: " + hyp.source + "\nОснование: " + hyp.reason;
        hn.color = colors::NeonAmber;
        hn.radius = 14.0f;
        hn.entity_type = hyp.kind.empty() ? "Identifier" : hyp.kind;
        hn.source_label = hyp.source;
        hn.confidence_pct = hyp.confidence_pct;
        const size_t hidx = ensure_node(hkey, std::move(hn), 0, "Предполагаемое совпадение");
        for (auto& e : graph_edges_) {
            if ((e.from == 0 && e.to == hidx) || (e.from == hidx && e.to == 0)) {
                e.is_unverified = true;
                e.confidence_pct = hyp.confidence_pct;
                e.color = ImVec4(1.0f, 0.72f, 0.0f, 0.65f);
            }
        }
    }

    for (const auto& pl : s.pivot_links) {
        auto it_a = key_to_idx.find(pl.from_key);
        auto it_b = key_to_idx.find(pl.to_key);
        if (it_a != key_to_idx.end() && it_b != key_to_idx.end()) {
            add_edge_col(it_a->second, it_b->second, colors::NeonCyan, pl.relation);
        }
    }

    const size_t n_nodes = graph_nodes_.size();
    std::vector<std::vector<size_t>> tree_children(n_nodes);
    std::vector<int> bfs_parent(n_nodes, -1);
    std::vector<uint8_t> visited(n_nodes, 0);
    std::vector<size_t> queue;
    queue.push_back(0);
    visited[0] = 1;
    graph_nodes_[0].depth = 0;
    graph_nodes_[0].pos = ImVec2(0.0f, 0.0f);

    for (size_t qi = 0; qi < queue.size(); ++qi) {
        const size_t u = queue[qi];
        for (const auto& e : graph_edges_) {
            const size_t v = (e.from == u) ? e.to : ((e.to == u) ? e.from : SIZE_MAX);
            if (v == SIZE_MAX || visited[v]) continue;
            visited[v] = 1;
            bfs_parent[v] = static_cast<int>(u);
            graph_nodes_[v].depth = graph_nodes_[u].depth + 1;
            tree_children[u].push_back(v);
            queue.push_back(v);
        }
    }

    std::vector<float> weight(n_nodes, 1.0f);
    for (size_t i = queue.size(); i > 0; --i) {
        const size_t u = queue[i - 1];
        if (!tree_children[u].empty()) {
            float sum = 0.0f;
            for (size_t c : tree_children[u]) sum += weight[c];
            weight[u] = (std::max)(1.0f, sum);
        }
    }

    auto assign_sector = [&](auto& self, size_t u, float a0, float a1) -> void {
        if (u != 0) {
            const float mid = 0.5f * (a0 + a1);
            const float r = 155.0f * static_cast<float>(graph_nodes_[u].depth);
            graph_nodes_[u].pos = ImVec2(std::cos(mid) * r, std::sin(mid) * r);
        }
        const auto& kids = tree_children[u];
        if (kids.empty()) return;
        float total_w = 0.0f;
        for (size_t c : kids) total_w += weight[c];
        float cur = a0;
        const float span = a1 - a0;
        for (size_t c : kids) {
            const float share = span * (weight[c] / (std::max)(1.0f, total_w));
            self(self, c, cur, cur + share);
            cur += share;
        }
    };
    assign_sector(assign_sector, 0, 0.0f, 6.2831853f);

    const float min_dist = 82.0f;
    for (int iter = 0; iter < 32; ++iter) {
        for (size_t i = 1; i < n_nodes; ++i) {
            for (size_t j = i + 1; j < n_nodes; ++j) {
                float dx = graph_nodes_[j].pos.x - graph_nodes_[i].pos.x;
                float dy = graph_nodes_[j].pos.y - graph_nodes_[i].pos.y;
                float d2 = dx * dx + dy * dy;
                if (d2 < min_dist * min_dist) {
                    float d = std::sqrt(std::max(1.0f, d2));
                    float push = (min_dist - d) * 0.35f;
                    float nx = dx / d;
                    float ny = dy / d;
                    graph_nodes_[i].pos.x -= nx * push;
                    graph_nodes_[i].pos.y -= ny * push;
                    graph_nodes_[j].pos.x += nx * push;
                    graph_nodes_[j].pos.y += ny * push;
                }
            }
        }
    }

    std::vector<graph::AnalyticsNodeRef> arefs;
    arefs.reserve(graph_nodes_.size());
    for (const auto& n : graph_nodes_) {
        arefs.push_back({n.key, n.label, n.entity_type, n.source_label, n.depth});
    }
    std::vector<graph::AnalyticsEdgeRef> aedges;
    aedges.reserve(graph_edges_.size());
    for (const auto& e : graph_edges_) {
        aedges.push_back({e.from, e.to, e.relation, e.relation_type, e.source_label, e.confidence_pct});
    }
    graph_analytics_ = graph::AnalyzeGraphStructure(arefs, aedges);
    for (size_t i = 0; i < graph_nodes_.size() && i < graph_analytics_.node_clusters.size(); ++i) {
        graph_nodes_[i].cluster_id = graph_analytics_.node_clusters[i];
    }
    for (const auto& tn : graph_analytics_.top_nodes) {
        if (tn.node_idx < graph_nodes_.size()) {
            graph_nodes_[tn.node_idx].importance_score = tn.importance_score;
        }
    }

    graph_shortest_path_ = {};
    graph_comparison_ = {};
    if (!graph_path_start_key_.empty() && !graph_path_end_key_.empty()) {
        auto ita = key_to_idx.find(graph_path_start_key_);
        auto itb = key_to_idx.find(graph_path_end_key_);
        if (ita != key_to_idx.end() && itb != key_to_idx.end()) {
            graph_shortest_path_ = graph::FindShortestPath(graph_nodes_.size(), aedges, ita->second, itb->second);
            graph_comparison_ = graph::CompareGraphEntities(arefs, aedges, ita->second, itb->second);
        }
    }
}

void AppGui::RenderTopCategoryBar(float time_sec) {
    const bool is_busy = CountRunningTasks() > 0 || web_running_.load() || misc_banner_running_.load();

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgPanel);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8.0f, 5.0f));
    ImGui::BeginChild("##TOP_CAT_BAR", ImVec2(0, 42.0f * ui_scale_), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);

    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const float rad = 11.5f * ui_scale_;
    DrawRadarPulse(ImGui::GetWindowDrawList(), ImVec2(p0.x + rad + 2.0f, p0.y + 13.0f * ui_scale_), rad, time_sec, is_busy);
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + rad * 2.0f + 10.0f);

    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::TextPrimary, "OSINT");
    ImGui::SameLine(0.0f, 2.0f);
    ImGui::TextColored(colors::NeonGreen, "//CTF");
    if (mono_font_) ImGui::PopFont();

    ImGui::SameLine(0.0f, 14.0f * ui_scale_);

    struct DomainTab { AppDomain dom; const char* label; };
    constexpr DomainTab kTabs[] = {
        {AppDomain::Osint,     "OSINT"},
        {AppDomain::Web,       "WEB"},
        {AppDomain::Forensics, "FORENSICS"},
        {AppDomain::Crypto,    "CRYPTO"},
        {AppDomain::Misc,      "MISC / NET"},
        {AppDomain::Config,    "CFG / LOG"}
    };

    for (size_t i = 0; i < 6; ++i) {
        if (i > 0) ImGui::SameLine(0.0f, 5.0f * ui_scale_);
        const bool sel = (active_domain_ == kTabs[i].dom);
        const ImVec2 bpos = ImGui::GetCursorScreenPos();
        if (sel) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.105f, 0.105f, 0.125f, 1.00f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.140f, 0.140f, 0.165f, 1.00f));
            ImGui::PushStyleColor(ImGuiCol_Border, colors::NeonGreen);
            ImGui::PushStyleColor(ImGuiCol_Text, colors::NeonGreen);
        } else {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.035f, 0.035f, 0.043f, 1.00f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.110f, 0.110f, 0.130f, 1.00f));
            ImGui::PushStyleColor(ImGuiCol_Border, colors::BorderDim);
            ImGui::PushStyleColor(ImGuiCol_Text, colors::TextMuted);
        }
        if (mono_font_) ImGui::PushFont(mono_font_);
        const float bw = (i == 4 || i == 5 ? 104.0f : (i == 2 ? 102.0f : 82.0f)) * ui_scale_;
        if (ImGui::Button(kTabs[i].label, ImVec2(bw, 28.0f * ui_scale_))) {
            active_domain_ = kTabs[i].dom;
        }
        if (mono_font_) ImGui::PopFont();
        ImGui::PopStyleColor(4);
        if (sel) {
            ImGui::GetWindowDrawList()->AddRectFilled(
                ImVec2(bpos.x + 2.0f, bpos.y + 25.0f * ui_scale_),
                ImVec2(bpos.x + bw - 2.0f, bpos.y + 28.0f * ui_scale_),
                IM_COL32(16, 232, 143, 255), 1.5f);
        }
    }

    const float right_w = 248.0f * ui_scale_;
    const float cur_x = ImGui::GetCursorPosX();
    const float target_x = ImGui::GetWindowWidth() - right_w;
    if (target_x > cur_x + 12.0f) {
        ImGui::SameLine();
        ImGui::SetCursorPosX(target_x);
    } else {
        ImGui::SameLine();
    }

    if (active_domain_ == AppDomain::Osint) {
        if (ImGui::SmallButton(sidebar_visible_ ? "< Панель" : "Панель >")) {
            sidebar_visible_ = !sidebar_visible_;
        }
        ImGui::SameLine();
    }
    if (ImGui::SmallButton(show_console_ ? "Лог [-]" : "Лог [+]")) {
        show_console_ = !show_console_;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Сброс окон")) {
        ResetWorkspaceLayout();
    }

    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

void AppGui::RenderFrame(float time_sec, float display_w, float display_h) {
    ReapFinishedTasks();

    if (toast_timer_ > 0.0f) {
        toast_timer_ -= ImGui::GetIO().DeltaTime;
        if (toast_timer_ <= 0.0f) status_toast_.clear();
    }

    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(ImVec2(display_w, display_h));
    ImGuiWindowFlags root_flags =
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
        ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(6.0f, 6.0f));
    ImGui::Begin("##OSINT_ROOT", nullptr, root_flags);
    ImGui::PopStyleVar();

    DrawCyberBackdrop(
        ImGui::GetWindowDrawList(),
        ImVec2(0, 0),
        ImVec2(display_w, display_h),
        time_sec,
        settings_.enable_matrix_bg,
        settings_.enable_scanlines);

    RenderTopCategoryBar(time_sec);
    if (active_domain_ == AppDomain::Osint) {
        RenderTopHud(time_sec);
        if (!tasks_.empty()) {
            RenderTaskStrip();
        }
    }

    const float total_avail_h = ImGui::GetContentRegionAvail().y;
    const float collapsed_h = 32.0f * ui_scale_;
    float body_h = 0.0f;
    if (show_console_) {
        console_height_ = std::clamp(console_height_, 72.0f * ui_scale_, (std::max)(90.0f * ui_scale_, total_avail_h - 180.0f * ui_scale_));
        body_h = (std::max)(160.0f * ui_scale_, total_avail_h - console_height_ - 9.0f * ui_scale_);
    } else {
        body_h = (std::max)(180.0f * ui_scale_, total_avail_h - collapsed_h - 6.0f * ui_scale_);
    }

    ImGui::BeginChild("##MAIN_BODY", ImVec2(0, body_h), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar);
    if (active_domain_ == AppDomain::Osint && sidebar_visible_) {
        const float body_w = ImGui::GetContentRegionAvail().x;
        sidebar_width_ = std::clamp(sidebar_width_, 150.0f * ui_scale_, (std::max)(170.0f * ui_scale_, body_w - 320.0f * ui_scale_));
        RenderSidebar();
        ImGui::SameLine(0.0f, 0.0f);
        DrawVSplitter("##MAIN_SIDE_SPLIT", sidebar_width_, 150.0f * ui_scale_, 320.0f * ui_scale_, body_w, body_h, 212.0f * ui_scale_);
        ImGui::SameLine(0.0f, 0.0f);
    }
    RenderActiveWorkspace(time_sec);
    ImGui::EndChild();

    if (show_console_) {
        float top_proxy = body_h;
        if (DrawHSplitter("##MAIN_TERM_SPLIT", top_proxy, 160.0f * ui_scale_, 72.0f * ui_scale_, total_avail_h, 0.0f, total_avail_h - 157.0f * ui_scale_)) {
            console_height_ = std::clamp(total_avail_h - top_proxy - 9.0f * ui_scale_, 72.0f * ui_scale_, total_avail_h - 160.0f * ui_scale_);
        }
    }

    RenderBottomConsole();

    ImGui::End();
}

void AppGui::RenderTopHud(float time_sec) {
    (void)time_sec;
    const size_t running_cnt = CountRunningTasks();
    const bool is_busy = running_cnt > 0;
    auto active_t = FindActiveTask();
    std::string phase = "IDLE // AWAITING TARGET";
    size_t done = 0;
    size_t total = 0;
    bool cur_running = false;
    if (active_t) {
        std::lock_guard<std::mutex> lock(active_t->mtx);
        phase = active_t->phase;
        done = active_t->done.load();
        total = active_t->total.load();
        cur_running = active_t->running.load();
    }
    ScanSession snap = SnapshotDisplayedSession();

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(8.0f, 6.0f));
    ImGui::BeginChild("##TOP_HUD", ImVec2(0, 62.0f * ui_scale_), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);

    const float avail_w = ImGui::GetContentRegionAvail().x;
    const float btns_w = (is_busy ? 565.0f : 475.0f) * ui_scale_;
    ImGui::SetNextItemWidth(std::max(140.0f * ui_scale_, avail_w - btns_w));
    bool enter_pressed = ImGui::InputTextWithHint(
        "##GLOBAL_TARGET",
        "Введите ФИО, номер (+7...), @tg, username, e-mail, домен/IP или путь к фото...",
        input_buf_,
        sizeof(input_buf_),
        ImGuiInputTextFlags_EnterReturnsTrue);

    ImGui::SameLine();
    const TargetKind detected = utils::DetectTargetKind(input_buf_);
    DrawStatusPill(utils::TargetKindLabel(detected).c_str(), colors::NeonCyan);

    ImGui::SameLine();
    RenderCountryCombo("##HUD_COUNTRY", settings_.country, 138.0f * ui_scale_);

    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.05f, 0.54f, 0.35f, 0.94f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.07f, 0.72f, 0.48f, 1.00f));
    if (ImGui::Button("SCAN [ENTER]", ImVec2(110.0f * ui_scale_, 0.0f)) || enter_pressed) {
        StartScan(TargetKind::Auto, input_buf_);
    }
    ImGui::PopStyleColor(2);

    if (is_busy) {
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.68f, 0.14f, 0.25f, 0.94f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.86f, 0.20f, 0.33f, 1.00f));
        if (ImGui::Button("ABORT", ImVec2(76.0f * ui_scale_, 0.0f))) {
            AbortAllTasks();
        }
        ImGui::PopStyleColor(2);
    }

    ImGui::SameLine();
    if (ImGui::Button("EXPORT", ImVec2(72.0f * ui_scale_, 0.0f))) {
        if (snap.target.empty()) {
            status_toast_ = "Сначала выполните поиск";
            toast_timer_ = 2.0f;
        } else {
            pending_dialog_ = PendingDialog::ExportReport;
        }
    }

    if (cur_running && total > 0) {
        const float frac = static_cast<float>(done) / static_cast<float>(total);
        char overlay[64];
        std::snprintf(overlay, sizeof(overlay), "%zu / %zu", done, total);
        ImGui::PushStyleColor(ImGuiCol_PlotHistogram, colors::NeonGreen);
        ImGui::ProgressBar(frac, ImVec2(avail_w - 4.0f, 12.0f * ui_scale_), overlay);
        ImGui::PopStyleColor();
    } else if (!status_toast_.empty()) {
        ImGui::TextColored(colors::NeonGreen, "[OK] %s", status_toast_.c_str());
    } else {
        std::string phase_short = phase.size() > 38 ? (phase.substr(0, 35) + "...") : phase;
        ImGui::TextColored(colors::TextMuted, "STATE: %s  |  Tasks: %zu  |  Sources: %zu  |  FIO Cands: %zu",
                           phase_short.c_str(), running_cnt, platforms_.size(), snap.candidate_names.size());
    }

    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

void AppGui::RenderTaskStrip() {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgPanel);
    ImGui::BeginChild("##TASK_STRIP", ImVec2(0, 32.0f * ui_scale_), ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
    ImGui::TextColored(colors::NeonCyan, "TASKS:");
    for (size_t i = 0; i < tasks_.size(); ++i) {
        const auto& t = tasks_[i];
        if (!t) continue;
        ImGui::SameLine();
        ImGui::PushID(t->id);
        const bool is_sel = (!viewing_history_override_ && displayed_task_id_ == t->id);
        const bool is_run = t->running.load();
        ImVec4 col = is_run ? colors::NeonAmber : colors::NeonGreen;
        if (is_sel) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(col.x, col.y, col.z, 0.22f));
            ImGui::PushStyleColor(ImGuiCol_Border, col);
        } else {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.06f, 0.06f, 0.075f, 0.95f));
            ImGui::PushStyleColor(ImGuiCol_Border, colors::BorderDim);
        }
        std::string lbl = "#" + std::to_string(t->id) + " " + t->target;
        if (is_run && t->total.load() > 0) {
            lbl += " (" + std::to_string(t->done.load()) + "/" + std::to_string(t->total.load()) + ")";
        }
        if (ImGui::SmallButton(lbl.c_str())) {
            displayed_task_id_ = t->id;
            viewing_history_override_ = false;
            active_domain_ = AppDomain::Osint;
            if (t->kind == TargetKind::Phone) active_tab_ = NavTab::PhoneIntel;
            else if (t->kind == TargetKind::Username) active_tab_ = NavTab::UserHunter;
            else if (t->kind == TargetKind::Email) active_tab_ = NavTab::EmailIntel;
            else if (t->kind == TargetKind::DomainOrIp) active_tab_ = NavTab::NetWhois;
            else if (t->kind == TargetKind::Image) active_tab_ = NavTab::PhotoIntel;
            else if (t->kind == TargetKind::Telegram) active_tab_ = NavTab::TelegramRecon;
            else if (t->kind == TargetKind::GeoInt) active_tab_ = NavTab::GeoInt;
            else if (t->kind == TargetKind::FullName) active_tab_ = NavTab::FullNameSearch;
        }
        ImGui::PopStyleColor(2);
        if (is_run) {
            ImGui::SameLine(0.0f, 2.0f);
            if (ImGui::SmallButton("x")) {
                AbortTask(t->id);
            }
        }
        ImGui::PopID();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderSidebar() {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgPanel);
    ImGui::BeginChild("##SIDEBAR", ImVec2(sidebar_width_, 0), ImGuiChildFlags_Borders);

    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::TextMuted, "// OSINT RECON");
    if (mono_font_) ImGui::PopFont();
    ImGui::Separator();

    struct NavItem { NavTab tab; const char* code; const char* label; };
    constexpr NavItem recon_items[] = {
        {NavTab::FullRecon,     "01", "FULL RECON"},
        {NavTab::PhoneIntel,    "02", "PHONE INTEL"},
        {NavTab::UserHunter,    "03", "USER HUNTER"},
        {NavTab::EmailIntel,    "04", "EMAIL & HASH"},
        {NavTab::NetWhois,      "05", "NET / WHOIS"},
        {NavTab::PhotoIntel,    "06", "PHOTO / CROP"},
        {NavTab::TelegramRecon, "07", "TG RECON"},
        {NavTab::GeoInt,        "08", "GEOINT / SUN"},
    };
    constexpr NavItem analytics_items[] = {
        {NavTab::LinkGraph,      "09", "LINK GRAPH"},
        {NavTab::FullNameSearch, "10", "FIO / NAME"},
        {NavTab::BreachDatasets, "11", "BREACH & DATA"},
    };

    auto draw_nav_btn = [&](const NavItem& item) {
        const bool selected = (active_tab_ == item.tab);
        const ImVec2 cur_pos = ImGui::GetCursorScreenPos();
        if (selected) {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.063f, 0.910f, 0.560f, 0.12f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.063f, 0.910f, 0.560f, 0.18f));
            ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.063f, 0.910f, 0.560f, 0.42f));
            ImGui::PushStyleColor(ImGuiCol_Text, colors::NeonGreen);
        } else {
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.045f, 0.045f, 0.055f, 0.55f));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.115f, 0.115f, 0.140f, 0.95f));
            ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.0f, 0.0f, 0.0f, 0.0f));
            ImGui::PushStyleColor(ImGuiCol_Text, colors::TextPrimary);
        }
        ImGui::PushStyleVar(ImGuiStyleVar_ButtonTextAlign, ImVec2(0.06f, 0.5f));
        std::string btn_label = std::string(item.code) + "  " + item.label;
        if (ImGui::Button(btn_label.c_str(), ImVec2(-1.0f, 25.0f * ui_scale_))) {
            active_tab_ = item.tab;
        }
        ImGui::PopStyleVar();
        ImGui::PopStyleColor(4);
        if (selected) {
            ImGui::GetWindowDrawList()->AddRectFilled(
                ImVec2(cur_pos.x, cur_pos.y + 3.0f),
                ImVec2(cur_pos.x + 3.0f, cur_pos.y + 22.0f * ui_scale_),
                IM_COL32(16, 232, 143, 255),
                2.0f);
        }
    };

    for (const auto& item : recon_items) draw_nav_btn(item);
    ImGui::Spacing();
    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::TextMuted, "// ANALYTICS");
    if (mono_font_) ImGui::PopFont();
    ImGui::Separator();
    for (const auto& item : analytics_items) draw_nav_btn(item);

    ImGui::Spacing();
    ImGui::Separator();
    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::TextMuted, "// TELEMETRY");
    if (mono_font_) ImGui::PopFont();

    ScanSession snap = SnapshotDisplayedSession();
    int confirmed = 0;
    int probable = 0;
    for (const auto& h : snap.username_hits) {
        if (h.status == MatchStatus::Confirmed) ++confirmed;
        else if (h.status == MatchStatus::Probable) ++probable;
    }

    ImGui::TextColored(colors::TextMuted, "Target:");
    ImGui::TextWrapped("%s", snap.target.empty() ? "<none>" : snap.target.c_str());
    ImGui::TextColored(colors::NeonGreen, "Hits: %d (+%d)", confirmed, probable);
    ImGui::TextColored(colors::TextMuted, "History: %zu | Tasks: %zu", history_.size(), CountRunningTasks());

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderActiveWorkspace(float time_sec) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgPanel);
    ImGui::BeginChild("##WORKSPACE", ImVec2(0, 0), ImGuiChildFlags_Borders);

    if (active_domain_ == AppDomain::Web) {
        RenderDomainWeb();
    } else if (active_domain_ == AppDomain::Forensics) {
        RenderDomainForensics();
    } else if (active_domain_ == AppDomain::Crypto) {
        RenderDomainCrypto();
    } else if (active_domain_ == AppDomain::Misc) {
        RenderDomainMisc();
    } else if (active_domain_ == AppDomain::Config) {
        RenderTabHistoryConfig();
    } else {
        ScanSession snap = SnapshotDisplayedSession();
        auto t = FindActiveTask();
        const bool cur_running = (!viewing_history_override_ && t && t->running.load());
        switch (active_tab_) {
            case NavTab::FullRecon: RenderTabFullRecon(snap, cur_running); break;
            case NavTab::PhoneIntel: RenderTabPhone(snap); break;
            case NavTab::UserHunter: RenderTabUserHunter(snap, cur_running); break;
            case NavTab::EmailIntel: RenderTabEmail(snap); break;
            case NavTab::NetWhois: RenderTabNetWhois(snap); break;
            case NavTab::PhotoIntel: RenderTabPhoto(snap, cur_running); break;
            case NavTab::TelegramRecon: RenderTabTelegram(snap, cur_running); break;
            case NavTab::GeoInt: RenderTabGeoInt(snap, cur_running); break;
            case NavTab::LinkGraph: RenderTabLinkGraph(snap, time_sec); break;
            case NavTab::FullNameSearch: RenderTabFullName(snap, cur_running); break;
            case NavTab::BreachDatasets: RenderTabBreachDatasets(snap); break;
            case NavTab::HistoryConfig: RenderTabHistoryConfig(); break;
        }
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabFullRecon(const ScanSession& s, bool scanning) {
    DrawSectionHeader("01", "UNIFIED RECON COMMAND CENTER", mono_font_);

    if (ImGui::SmallButton(show_full_recon_presets_ ? "Скрыть быстрые примеры ▲" : "Быстрые примеры и модули ▼")) {
        show_full_recon_presets_ = !show_full_recon_presets_;
    }
    ImGui::SameLine();
    ImGui::TextColored(colors::TextMuted, "Потяните нижнюю границу любого блока ниже для изменения высоты.");

    if (show_full_recon_presets_ || s.target.empty()) {
        struct Preset { const char* label; const char* value; TargetKind kind; };
        constexpr Preset presets[] = {
            {"ФИО (Иван Петров)", "Иван Петров", TargetKind::FullName},
            {"ФИО (Павел Дуров)", "Павел Дуров", TargetKind::FullName},
            {"Username (torvalds)", "torvalds", TargetKind::Username},
            {"Username (durov)", "durov", TargetKind::Username},
            {"Phone RU (+7 916)", "+7 (916) 555-01-99", TargetKind::Phone},
            {"Phone BY (+375)", "+375 (29) 555-01-44", TargetKind::Phone},
            {"Email (octocat)", "octocat@github.com", TargetKind::Email},
            {"Domain (github.com)", "github.com", TargetKind::DomainOrIp},
            {"IP (8.8.8.8)", "8.8.8.8", TargetKind::DomainOrIp},
        };
        for (size_t i = 0; i < sizeof(presets) / sizeof(presets[0]); ++i) {
            if (i > 0 && i != 5) ImGui::SameLine();
            if (ImGui::SmallButton(presets[i].label)) {
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", presets[i].value);
                StartScan(presets[i].kind, presets[i].value);
            }
        }
    }

    ImGui::Separator();

    if (s.target.empty()) {
        if (mono_big_font_) ImGui::PushFont(mono_big_font_);
        ImGui::TextColored(colors::NeonGreen, ">> OSINT // CTF WORKSTATION READY");
        if (mono_big_font_) ImGui::PopFont();
        ImGui::Spacing();
        const float col_w = (ImGui::GetContentRegionAvail().x - 10.0f * ui_scale_) * 0.5f;
        const float card_h = 84.0f * ui_scale_;
        auto draw_cap_card = [&](const char* cid, const char* title, const char* desc, const ImVec4& col, AppDomain dom, NavTab dest) {
            ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
            ImGui::BeginChild(cid, ImVec2(col_w, card_h), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);
            const ImVec2 wp = ImGui::GetWindowPos();
            ImGui::GetWindowDrawList()->AddRectFilled(wp, ImVec2(wp.x + 3.0f, wp.y + card_h), ImGui::ColorConvertFloat4ToU32(col), 2.0f);
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 6.0f);
            ImGui::TextColored(col, "%s", title);
            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 6.0f);
            ImGui::TextWrapped("%s", desc);
            if (ImGui::IsWindowHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                active_domain_ = dom;
                active_tab_ = dest;
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
        };
        draw_cap_card("##CAP_FIO", "OSINT // FIO, USER, PHONE, TG & GEOINTEL",
                      "Поиск по ФИО, 95+ соцсетям, телефонам, утечкам, Telegram, фото и встроенному GeoIntel Vision.",
                      colors::NeonGreen, AppDomain::Osint, NavTab::FullNameSearch);
        ImGui::SameLine();
        draw_cap_card("##CAP_WEB", "WEB // HTTP INSPECTOR, HEADERS & JWT LAB",
                      "HTTP-клиент (GET/POST/PUT/DELETE), аудит заголовков безопасности, robots/sitemap, HTML-комментарии и JWT-верификатор.",
                      colors::NeonCyan, AppDomain::Web, NavTab::FullRecon);

        draw_cap_card("##CAP_FOR", "FORENSICS // HEX, ENTROPY, CARVING & STEGO",
                      "Сигнатуры, несоответствие расширений, график энтропии, Hex-поиск, извлечение хвоста, PNG чанки, PCAP и StegSolve LSB.",
                      colors::NeonAmber, AppDomain::Forensics, NavTab::FullRecon);
        ImGui::SameLine();
        draw_cap_card("##CAP_CRY", "CRYPTO // MAGIC DECODE, CIPHERS, XOR & RSA",
                      "Base64/32/58/Hex/Bin/Morse, Magic Auto-Decode цепочки, ROT/Vigenere/XOR-анализ, MD5/SHA/HMAC и RSA-калькулятор.",
                      colors::NeonPurple, AppDomain::Crypto, NavTab::FullRecon);

        draw_cap_card("##CAP_MISC", "MISC / NET // PE-ELF INSPECTOR, IOC & NOTES",
                      "Разбор заголовков и секций PE/ELF, извлечение флагов/URL/IP/хэшей из дампов, TCP-баннер и заметки CTF.",
                      colors::NeonRed, AppDomain::Misc, NavTab::FullRecon);
        ImGui::SameLine();
        draw_cap_card("##CAP_GR", "OSINT // UNIFIED LINK GRAPH & DATASETS",
                      "Интерактивный граф связей, разрешение сущностей, BFS-путь, кластеры, импорт CSV/JSON/SQL/TXT и экспорт отчётов.",
                      colors::NeonGreen, AppDomain::Osint, NavTab::LinkGraph);
        return;
    }

    int conf = 0, prob = 0;
    for (const auto& h : s.username_hits) {
        if (h.status == MatchStatus::Confirmed) ++conf;
        else if (h.status == MatchStatus::Probable) ++prob;
    }

    const float kpi_w = (ImGui::GetContentRegionAvail().x - 24.0f * ui_scale_) * 0.25f;
    const float kpi_h = 88.0f * ui_scale_;
    char k1[32], k2[32], k3[32], k4[32];
    std::snprintf(k1, sizeof(k1), "%d%%", s.resolved_entity.overall_confidence_pct);
    std::snprintf(k2, sizeof(k2), "%zu", s.candidate_names.size());
    std::snprintf(k3, sizeof(k3), "%zu / %d", s.resolved_entity.confirmed_ids.size(), conf);
    const size_t total_br = s.email.breaches.size() + s.phone.breaches.size() + s.username_breaches.size();
    std::snprintf(k4, sizeof(k4), "%zu / %d", total_br, s.resolved_entity.total_sources_checked);

    DrawKpiCard("##KPI1", "ДОСТОВЕРНОСТЬ", k1, utils::TargetKindLabel(s.kind).c_str(), colors::NeonGreen, kpi_w, kpi_h, mono_big_font_);
    ImGui::SameLine();
    DrawKpiCard("##KPI2", "ВОЗМОЖНЫЕ ФИО", k2, s.candidate_names.empty() ? "Не найдены" : s.candidate_names[0].full_name.c_str(),
                s.candidate_names.empty() ? colors::TextMuted : colors::NeonGreen, kpi_w, kpi_h, mono_big_font_);
    ImGui::SameLine();
    DrawKpiCard("##KPI3", "ПОДТВ. ID / ПРОФИЛИ", k3, ("Предпол.: " + std::to_string(s.resolved_entity.hypotheses.size())).c_str(),
                colors::NeonCyan, kpi_w, kpi_h, mono_big_font_);
    ImGui::SameLine();
    DrawKpiCard("##KPI4", "ИНЦИДЕНТЫ / ИСТОЧН.", k4, (std::to_string(s.duration_ms) + " ms").c_str(),
                total_br > 0 ? colors::NeonAmber : colors::NeonPurple, kpi_w, kpi_h, mono_big_font_);

    ImGui::Spacing();

    if (!s.candidate_names.empty()) {
        RenderCandidateNamesCard(s);
    }

    if (!s.resolved_entity.confirmed_ids.empty() || !s.resolved_entity.hypotheses.empty()) {
        RenderUnifiedEntityCard(s);
    }

    if (s.has_phone) {
        RenderPhoneCard(s.phone);
    }

    if (s.has_phone && s.has_telegram) {
        RenderPhoneTgCorrelationCard(s);
    }
    if (!s.dataset_hits.empty()) {
        RenderDatasetHitsCard(s);
    }
    if (s.has_fullname) {
        RenderTabFullName(s, scanning);
    }

    if (!s.username_hits.empty()) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
        ImGui::BeginChild("##SUMMARY_USER", ImVec2(0, 220.0f * ui_scale_), ImGuiChildFlags_Borders | ImGuiChildFlags_ResizeY);
        ImGui::TextColored(colors::NeonGreen, "USERNAME HITS (%d confirmed, %d probable)", conf, prob);
        ImGui::SameLine();
        if (ImGui::SmallButton("Открыть таблицу [03 USER HUNTER]")) {
            active_tab_ = NavTab::UserHunter;
        }
        ImGui::Separator();
        for (size_t i = 0; i < s.username_hits.size(); ++i) {
            const auto& h = s.username_hits[i];
            if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
            ImGui::PushID(static_cast<int>(i));
            ImGui::TextColored(StatusColor(h.status), "[%s]", utils::MatchStatusLabel(h.status).c_str());
            ImGui::SameLine();
            ImGui::Text("%s", h.platform.c_str());
            if (!h.display_name.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(colors::TextMuted, "(%s)", h.display_name.c_str());
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Open")) utils::OpenUrlInBrowser(h.profile_url);
            ImGui::PopID();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    if (s.has_email) {
        RenderTabEmail(s);
    }

    if (s.has_network) {
        RenderTabNetWhois(s);
    }

    if (s.has_image) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
        ImGui::BeginChild("##SUMMARY_IMG", ImVec2(0, 140.0f * ui_scale_), ImGuiChildFlags_Borders | ImGuiChildFlags_ResizeY);
        ImGui::TextColored(colors::NeonGreen, "PHOTO FORENSICS: %s (%dx%d)",
                           s.image.file_name.c_str(), s.image.width, s.image.height);
        if (!s.image.uploaded_url.empty()) {
            ImGui::Text("Reverse URL: %s", s.image.uploaded_url.c_str());
        }
        RenderPivotLinks(s.image.reverse_links);
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    if (s.has_telegram) {
        RenderTabTelegram(s, scanning);
    }

    if (s.has_geoint) {
        RenderTabGeoInt(s, scanning);
    }
}

void AppGui::RenderUnifiedEntityCard(const ScanSession& s) {
    const auto& re = s.resolved_entity;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##UNIFIED_ENTITY_CARD", ImVec2(0, 230.0f * ui_scale_), ImGuiChildFlags_Borders | ImGuiChildFlags_ResizeY);

    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "ЕДИНАЯ КАРТОЧКА СУЩНОСТИ: %s", re.primary_label.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    char cpill[64];
    std::snprintf(cpill, sizeof(cpill), "ДОСТ. %d%% | ИСТОЧН.: %d", re.overall_confidence_pct, re.total_sources_checked);
    DrawStatusPill(cpill, colors::NeonCyan);
    ImGui::SameLine();
    if (ImGui::SmallButton("Открыть граф [09]##UE")) {
        active_tab_ = NavTab::LinkGraph;
    }
    ImGui::Separator();

    if (!re.confirmed_ids.empty()) {
        ImGui::TextColored(colors::NeonGreen, "ПОДТВЕРЖДЕННЫЕ ПУБЛИЧНЫЕ ИДЕНТИФИКАТОРЫ (%zu):", re.confirmed_ids.size());
        const float ch = (std::min)(180.0f, 36.0f + static_cast<float>(re.confirmed_ids.size()) * 27.0f) * ui_scale_;
        if (ImGui::BeginTable("##UE_CONF_TBL", 6,
                ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0.0f, ch))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Тип", ImGuiTableColumnFlags_WidthFixed, 92.0f * ui_scale_);
            ImGui::TableSetupColumn("Идентификатор", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
            ImGui::TableSetupColumn("Источник", ImGuiTableColumnFlags_WidthFixed, 120.0f * ui_scale_);
            ImGui::TableSetupColumn("Дост.", ImGuiTableColumnFlags_WidthFixed, 54.0f * ui_scale_);
            ImGui::TableSetupColumn("Основание объединения", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 130.0f * ui_scale_);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < re.confirmed_ids.size(); ++i) {
                const auto& cid = re.confirmed_ids[i];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(25000 + i));
                ImGui::TableNextColumn();
                ImGui::TextColored(colors::NeonCyan, "%s", cid.kind.c_str());
                ImGui::TableNextColumn();
                ImGui::TextColored(cid.bidirectional_proof ? colors::NeonGreen : colors::TextPrimary, "%s", cid.value.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(cid.source.c_str());
                ImGui::TableNextColumn();
                ImGui::TextColored(cid.confidence_pct >= 90 ? colors::NeonGreen : colors::NeonAmber, "%d%%", cid.confidence_pct);
                ImGui::TableNextColumn();
                ImGui::TextWrapped("%s", cid.merge_reason.c_str());
                ImGui::TableNextColumn();
                if (!cid.url.empty()) {
                    if (ImGui::SmallButton("Open")) utils::OpenUrlInBrowser(cid.url);
                    ImGui::SameLine();
                }
                if (i > 0) {
                    if (ImGui::SmallButton("Отменить")) {
                        ToggleEntityMerge(cid.key, true);
                    }
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }

    if (!re.cross_proofs.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "ПЕРЕКРЕСТНЫЕ ПОДТВЕРЖДЕНИЯ (%zu):", re.cross_proofs.size());
        for (const auto& pr : re.cross_proofs) {
            ImGui::BulletText("[%d%%] %s <-> %s (%s)", pr.confidence_pct, pr.from_label.c_str(), pr.to_label.c_str(), pr.proof_type.c_str());
        }
    }

    if (!re.organizations.empty() || !re.locations.empty() || !re.websites.empty()) {
        ImGui::Spacing();
        if (!re.organizations.empty()) {
            std::string orgs;
            for (size_t i = 0; i < re.organizations.size(); ++i) { if (i > 0) orgs += ", "; orgs += re.organizations[i]; }
            ImGui::TextColored(colors::NeonPurple, "Организации: %s", orgs.c_str());
        }
        if (!re.locations.empty()) {
            std::string locs;
            for (size_t i = 0; i < re.locations.size(); ++i) { if (i > 0) locs += ", "; locs += re.locations[i]; }
            ImGui::TextColored(colors::NeonCyan, "Локации: %s", locs.c_str());
        }
        if (!re.websites.empty()) {
            std::string webs;
            for (size_t i = 0; i < (std::min<size_t>)(re.websites.size(), 5); ++i) { if (i > 0) webs += " | "; webs += re.websites[i]; }
            ImGui::TextColored(colors::TextMuted, "Ресурсы: %s", webs.c_str());
        }
    }

    if (!re.hypotheses.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonAmber, "ПРЕДПОЛАГАЕМЫЕ СОВПАДЕНИЯ (%zu — не объединены автоматически):", re.hypotheses.size());
        for (size_t i = 0; i < (std::min<size_t>)(re.hypotheses.size(), 8); ++i) {
            const auto& hp = re.hypotheses[i];
            ImGui::PushID(static_cast<int>(25500 + i));
            ImGui::TextColored(colors::NeonAmber, "[? %d%%] %s (%s) — %s", hp.confidence_pct, hp.value.c_str(), hp.source.c_str(), hp.reason.c_str());
            if (hp.reason.find("отменено") != std::string::npos) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Восстановить")) {
                    ToggleEntityMerge(hp.key, false);
                }
            }
            ImGui::PopID();
        }
    }

    if (!re.merge_history.empty() && ImGui::CollapsingHeader("История объединений сущности")) {
        for (const auto& mh : re.merge_history) {
            ImGui::BulletText("[%s] %s: %s (%d%%) — %s",
                              mh.timestamp.c_str(), mh.action.c_str(), mh.identifier_label.c_str(),
                              mh.confidence_pct, mh.reason.c_str());
        }
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
    ImGui::Spacing();
}

void AppGui::RenderPhoneCard(const PhoneIntel& p) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##PHONE_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "%s", p.international_format.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill(p.valid_format ? "VALID FORMAT" : "CHECK LENGTH",
                   p.valid_format ? colors::NeonGreen : colors::NeonAmber);
    ImGui::SameLine();
    DrawStatusPill(p.country_iso.c_str(), colors::NeonCyan);

    ImGui::Separator();

    if (ImGui::BeginTable("##PHONE_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        KeyValueRow("E.164", p.normalized_e164, status_toast_, toast_timer_, 101, &colors::NeonGreen);
        KeyValueRow("Страна", p.country_name + " (" + p.country_iso + ", " + p.country_code + ")", status_toast_, toast_timer_, 102);
        KeyValueRow("Регион", p.region, status_toast_, toast_timer_, 103);
        KeyValueRow("Оператор (DEF/ABC)", p.operator_name, status_toast_, toast_timer_, 104, &colors::NeonCyan);
        if (p.online_geo_checked) {
            if (!p.online_operator.empty() && p.online_operator != p.operator_name) {
                KeyValueRow("Оператор (онлайн)", p.online_operator, status_toast_, toast_timer_, 109, &colors::NeonGreen);
            }
            if (!p.online_region.empty() && p.online_region != p.region) {
                KeyValueRow("Регион (онлайн)", p.online_region, status_toast_, toast_timer_, 110);
            }
            if (!p.city.empty()) {
                KeyValueRow("Город (по номеру)", p.city, status_toast_, toast_timer_, 111, &colors::NeonGreen);
            }
            if (p.has_coord) {
                char cbuf[64];
                std::snprintf(cbuf, sizeof(cbuf), "%.4f, %.4f", p.lat, p.lon);
                KeyValueRow("Координаты (htmlweb)", cbuf, status_toast_, toast_timer_, 112);
            }
        }
        KeyValueRow("Тип линии", p.line_type, status_toast_, toast_timer_, 105);
        KeyValueRow("Часовой пояс", p.timezone, status_toast_, toast_timer_, 106);
        KeyValueRow("Национальный вид", p.national_format, status_toast_, toast_timer_, 107);
        KeyValueRow("Примечание", p.notes, status_toast_, toast_timer_, 108, &colors::NeonAmber);
        ImGui::EndTable();
    }

    if (!p.messenger_probes.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "МЕССЕНДЖЕРЫ И ПУБЛИЧНЫЕ ПРОФИЛИ (Telegram / WhatsApp / Viber):");
        for (size_t i = 0; i < p.messenger_probes.size(); ++i) {
            const auto& mp = p.messenger_probes[i];
            ImGui::PushID(static_cast<int>(15800 + i));
            ImGui::TextColored(colors::NeonGreen, "[%s]", mp.messenger.c_str());
            ImGui::SameLine();
            ImGui::TextUnformatted(mp.status.c_str());
            if (!mp.public_title.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(colors::NeonCyan, "| %s", mp.public_title.c_str());
            }
            if (!mp.url.empty()) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Open")) utils::OpenUrlInBrowser(mp.url);
            }
            ImGui::PopID();
        }
    }

    if (!p.public_mentions.empty() || !p.public_orgs.empty()) {
        ImGui::Spacing();
        if (!p.public_orgs.empty()) {
            std::string po;
            for (size_t i = 0; i < p.public_orgs.size(); ++i) { if (i > 0) po += ", "; po += p.public_orgs[i]; }
            ImGui::TextColored(colors::NeonPurple, "Связанные организации: %s", po.c_str());
        }
        for (const auto& m : p.public_mentions) {
            ImGui::BulletText("%s", m.c_str());
        }
    }

    if (p.breach_checked) {
        static int phone_breach_idx = 0;
        RenderBreachRecordsSection(
            "##PHONE_BREACHES",
            "УТЕЧКИ ПО НОМЕРУ ТЕЛЕФОНА (LeakCheck + 1,800+ БД)",
            p.breaches,
            p.leakcheck_count,
            p.exposed_fields,
            "",
            phone_breach_idx,
            status_toast_,
            toast_timer_,
            ui_scale_);
    }

    ImGui::Spacing();
    RenderPivotLinks(p.osint_links);

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(colors::NeonCyan, "ЦЕПОЧКА В ГРАФ (Telegram -> Юз -> Соцсети / Почта):");
    ImGui::SetNextItemWidth(270.0f * ui_scale_);
    bool enter_ph_chain = ImGui::InputTextWithHint(
        "##PHONE_CHAIN_IN",
        "@telegram, ник или e-mail для связки...",
        phone_chain_buf_,
        sizeof(phone_chain_buf_),
        ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button("Привязать в граф ->") || enter_ph_chain) {
        StartChainPivot(TargetKind::Auto, phone_chain_buf_, "phone:" + p.normalized_e164, "Связь с номером");
    }
    ImGui::SameLine();
    if (ImGui::Button("Открыть граф [09]")) {
        active_tab_ = NavTab::LinkGraph;
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderCandidateNamesCard(const ScanSession& s) {
    if (s.candidate_names.empty()) return;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCardAccent);
    ImGui::PushStyleColor(ImGuiCol_Border, colors::BorderBright);
    ImGui::BeginChild("##CAND_NAMES_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
    const ImVec2 wp = ImGui::GetWindowPos();
    const ImVec2 ws = ImGui::GetWindowSize();
    ImGui::GetWindowDrawList()->AddRectFilled(wp, ImVec2(wp.x + 4.0f, wp.y + ws.y), IM_COL32(16, 240, 158, 255), 2.0f);

    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 6.0f);
    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::NeonGreen, "ВОЗМОЖНЫЕ ФИО / ИМЯ ПО ИДЕНТИФИКАТОРУ (%zu)", s.candidate_names.size());
    if (mono_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill("VALIDATED", colors::NeonGreen);
    if (s.candidate_names.size() > 1) {
        ImGui::SameLine();
        ImGui::TextColored(colors::NeonAmber, "Кандидаты не объединяются автоматически по 1 признаку");
    }

    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + 6.0f);
    for (size_t i = 0; i < (std::min<size_t>)(s.candidate_names.size(), 4); ++i) {
        if (i > 0) ImGui::SameLine();
        const auto& nc = s.candidate_names[i];
        ImGui::PushID(static_cast<int>(15800 + i));
        ImVec4 chip_col = nc.confidence_pct >= 82 ? colors::NeonGreen : colors::NeonAmber;
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(chip_col.x, chip_col.y, chip_col.z, 0.16f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(chip_col.x, chip_col.y, chip_col.z, 0.28f));
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(chip_col.x, chip_col.y, chip_col.z, 0.70f));
        ImGui::PushStyleColor(ImGuiCol_Text, chip_col);
        std::string chip_lbl = "[" + std::to_string(nc.confidence_pct) + "%] " + nc.full_name;
        if (ImGui::Button(chip_lbl.c_str())) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", nc.full_name.c_str());
            active_tab_ = NavTab::FullNameSearch;
            StartScan(TargetKind::FullName, nc.full_name);
        }
        if (ImGui::IsItemHovered()) {
            ImGui::SetTooltip("Источник: %s\nОснование: %s\nКлик: запустить глубокий FIO-поиск",
                              nc.source_label.c_str(), nc.match_basis.c_str());
        }
        ImGui::PopStyleColor(4);
        ImGui::PopID();
    }
    ImGui::Separator();

    const float tbl_h = (std::min)(180.0f, 36.0f + static_cast<float>(s.candidate_names.size()) * 27.0f) * ui_scale_;
    if (ImGui::BeginTable("##CAND_NAMES_TBL", 6,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
            ImVec2(0.0f, tbl_h))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Увер.", ImGuiTableColumnFlags_WidthFixed, 54.0f * ui_scale_);
        ImGui::TableSetupColumn("ФИО / Имя", ImGuiTableColumnFlags_WidthFixed, 185.0f * ui_scale_);
        ImGui::TableSetupColumn("Источник", ImGuiTableColumnFlags_WidthFixed, 160.0f * ui_scale_);
        ImGui::TableSetupColumn("Дата", ImGuiTableColumnFlags_WidthFixed, 108.0f * ui_scale_);
        ImGui::TableSetupColumn("Основание", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действия", ImGuiTableColumnFlags_WidthFixed, 215.0f * ui_scale_);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < s.candidate_names.size(); ++i) {
            const auto& nc = s.candidate_names[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(15000 + i));

            ImGui::TableNextColumn();
            ImGui::TextColored(nc.confidence_pct >= 80 ? colors::NeonGreen : colors::NeonAmber, "%d%%", nc.confidence_pct);

            ImGui::TableNextColumn();
            ImGui::TextColored(colors::NeonGreen, "%s", nc.full_name.c_str());

            ImGui::TableNextColumn();
            ImGui::TextColored(colors::NeonCyan, "%s", nc.source_label.c_str());

            ImGui::TableNextColumn();
            ImGui::TextColored(colors::TextMuted, "%s", nc.obtained_at.empty() ? "—" : nc.obtained_at.c_str());

            ImGui::TableNextColumn();
            ImGui::TextWrapped("%s", nc.match_basis.empty() ? "Профиль источника" : nc.match_basis.c_str());

            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Карточка")) {
                selected_graph_node_key_ = nc.entity_card_key.empty() ? ("name:" + utils::ToLowerAscii(nc.full_name)) : nc.entity_card_key;
                active_tab_ = NavTab::LinkGraph;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("FIO")) {
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", nc.full_name.c_str());
                active_tab_ = NavTab::FullNameSearch;
                StartScan(TargetKind::FullName, nc.full_name);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("+Граф")) {
                StartChainPivot(TargetKind::FullName, nc.full_name, nc.parent_key, "ФИО / Имя");
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy")) {
                CopyToClipboard(nc.full_name, status_toast_, toast_timer_);
            }
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);
    ImGui::Spacing();
}

void AppGui::RenderDatasetHitsCard(const ScanSession& s) {
    if (s.dataset_hits.empty()) return;
    ImGui::Spacing();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##DS_HITS_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
    ImGui::TextColored(colors::NeonCyan, "СОВПАДЕНИЯ В ПОДКЛЮЧЕННЫХ НАБОРАХ ДАННЫХ (%zu):", s.dataset_hits.size());
    ImGui::Separator();

    const float tbl_h = (std::min)(190.0f, 36.0f + static_cast<float>(s.dataset_hits.size()) * 26.0f) * ui_scale_;
    if (ImGui::BeginTable("##DS_HITS_TBL", 7,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
            ImVec2(0.0f, tbl_h))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Набор данных", ImGuiTableColumnFlags_WidthFixed, 140.0f * ui_scale_);
        ImGui::TableSetupColumn("ФИО", ImGuiTableColumnFlags_WidthFixed, 155.0f * ui_scale_);
        ImGui::TableSetupColumn("Телефон", ImGuiTableColumnFlags_WidthFixed, 115.0f * ui_scale_);
        ImGui::TableSetupColumn("Email", ImGuiTableColumnFlags_WidthFixed, 155.0f * ui_scale_);
        ImGui::TableSetupColumn("Аккаунт", ImGuiTableColumnFlags_WidthFixed, 100.0f * ui_scale_);
        ImGui::TableSetupColumn("Организация", ImGuiTableColumnFlags_WidthFixed, 130.0f * ui_scale_);
        ImGui::TableSetupColumn("Город / Дата", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < s.dataset_hits.size(); ++i) {
            const auto& r = s.dataset_hits[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextColored(r.security_incident_flag ? colors::NeonRed : colors::NeonCyan, "%s", r.dataset_name.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(r.full_name.empty() ? "—" : r.full_name.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(r.phone.empty() ? "—" : r.phone.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(r.email.empty() ? "—" : r.email.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(r.username.empty() ? "—" : r.username.c_str());
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(r.organization.empty() ? "—" : r.organization.c_str());
            ImGui::TableNextColumn();
            ImGui::TextColored(colors::TextMuted, "%s %s", r.city.c_str(), r.observed_date.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderPhoneTgCorrelationCard(const ScanSession& s) {
    if (!s.has_phone || !s.has_telegram) return;
    ImGui::Spacing();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##PH_TG_CORR", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
    ImGui::TextColored(colors::NeonCyan, "СОВМЕСТНАЯ КОРРЕЛЯЦИЯ: ТЕЛЕФОН + TELEGRAM");
    ImGui::Separator();

    const std::string& e164 = s.phone.normalized_e164;
    const std::string digits = utils::DigitsOnly(e164);
    const std::string& tgu = s.telegram.username;
    ImGui::Text("Связка: %s  <-->  @%s", e164.c_str(), tgu.c_str());

    bool phone_in_tg = false;
    for (const auto& ep : s.telegram.extracted_phones) {
        if (utils::DigitsOnly(ep) == digits) phone_in_tg = true;
    }
    if (phone_in_tg) {
        ImGui::TextColored(colors::NeonGreen, "[+] Номер %s напрямую подтвержден внутри @%s!", e164.c_str(), tgu.c_str());
    }
    if (!s.phone.city.empty() || !s.phone.region.empty()) {
        std::string preg = s.phone.city.empty() ? s.phone.region : s.phone.city;
        bool loc_hit = utils::ContainsInsensitive(s.telegram.bio, preg);
        for (const auto& l : s.telegram.extracted_locations) {
            if (utils::ContainsInsensitive(preg, l) || utils::ContainsInsensitive(l, preg)) loc_hit = true;
        }
        if (loc_hit) {
            ImGui::TextColored(colors::NeonGreen, "[+] Совпадение географии (%s) между номером и TG!", preg.c_str());
        } else {
            ImGui::TextColored(colors::TextMuted, "Регион номера: %s (%s)", preg.c_str(), s.phone.timezone.c_str());
        }
    }

    const std::string ya_dom = utils::SearchCountryYandexDomain(settings_.country);
    const std::string gl = utils::SearchCountryGoogleGl(settings_.country);
    const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
    if (!digits.empty() && !tgu.empty()) {
        if (ImGui::SmallButton("Google: Номер + @TG")) {
            utils::OpenUrlInBrowser(
                "https://www.google.com/search?q=" +
                utils::UrlEncode("(\"" + digits + "\" OR \"" + e164 + "\") (\"@" + tgu + "\" OR \"" + tgu + "\")") +
                gl_param);
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("Yandex: Номер + @TG")) {
            utils::OpenUrlInBrowser(
                "https://" + ya_dom + "/search/?text=" +
                utils::UrlEncode("(" + digits + " | \"" + e164 + "\") (\"@" + tgu + "\" | \"" + tgu + "\")"));
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("Открыть граф [09]")) {
            active_tab_ = NavTab::LinkGraph;
        }
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderPivotLinks(const std::vector<std::pair<std::string, std::string>>& links) {
    if (links.empty()) return;
    ImGui::TextColored(colors::NeonCyan, "OSINT PIVOT LINKS:");
    for (size_t i = 0; i < links.size(); ++i) {
        if (i > 0 && i % 3 != 0) ImGui::SameLine();
        ImGui::PushID(static_cast<int>(5000 + i));
        if (ImGui::Button(links[i].first.c_str())) {
            utils::OpenUrlInBrowser(links[i].second);
        }
        ImGui::PopID();
    }
}

void AppGui::RenderTabPhone(const ScanSession& s) {
    DrawSectionHeader("02", "PHONE NUMBER INTELLIGENCE (DEF / ABC / E.164)", mono_font_);

    static char phone_buf[128] = "+7 (999) 123-45-67";
    ImGui::SetNextItemWidth(275.0f * ui_scale_);
    bool go = ImGui::InputTextWithHint("##PHONE_IN", "+7..., +375..., +380..., 29 123...", phone_buf, sizeof(phone_buf), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    RenderCountryCombo("##PHONE_COUNTRY", settings_.country, 165.0f * ui_scale_);
    ImGui::SameLine();
    if (ImGui::Button("Analyze Phone") || go) {
        std::snprintf(input_buf_, sizeof(input_buf_), "%s", phone_buf);
        StartScan(TargetKind::Phone, phone_buf);
    }

    ImGui::Spacing();
    if (s.has_phone) {
        if (!s.candidate_names.empty()) {
            RenderCandidateNamesCard(s);
        } else {
            ImGui::TextColored(colors::TextMuted,
                               "Подтвержденные ФИО в открытых источниках по этому номеру не опубликованы — проверьте Telegram/WhatsApp ниже или подключите набор данных в [11 BREACH & DATA].");
            ImGui::Spacing();
        }
        RenderPhoneCard(s.phone);
        if (s.has_telegram) {
            RenderPhoneTgCorrelationCard(s);
        }
        if (!s.dataset_hits.empty()) {
            RenderDatasetHitsCard(s);
        }
    } else {
        ImGui::TextColored(colors::TextMuted, "Введите номер телефона выше и нажмите Analyze Phone.");
    }
}

void AppGui::RenderTabUserHunter(const ScanSession& s, bool scanning) {
    char uh_title[96];
    std::snprintf(uh_title, sizeof(uh_title), "USERNAME HUNTER (%zu PLATFORMS & PUBLIC APIs)", platforms_.size());
    DrawSectionHeader("03", uh_title, mono_font_);

    static char u_buf[128] = "torvalds";
    ImGui::SetNextItemWidth(240.0f * ui_scale_);
    bool go = ImGui::InputTextWithHint("##USER_IN", "username (без @)", u_buf, sizeof(u_buf), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button(scanning ? "Running..." : "Hunt Username") || go) {
        std::snprintf(input_buf_, sizeof(input_buf_), "%s", u_buf);
        StartScan(TargetKind::Username, u_buf);
    }

    ImGui::SameLine();
    ImGui::SetNextItemWidth(160.0f * ui_scale_);
    ImGui::InputTextWithHint("##FILTER_U", "Фильтр...", user_filter_buf_, sizeof(user_filter_buf_));

    ImGui::SameLine();
    const char* cats[] = {"All", "Dev", "Social", "Gaming", "Media", "Security"};
    ImGui::SetNextItemWidth(105.0f * ui_scale_);
    ImGui::Combo("##CAT", &selected_category_idx_, cats, 6);

    ImGui::SameLine();
    ImGui::Checkbox("Только найденные", &settings_.show_only_hits);

    ImGui::Spacing();

    int c_conf = 0, c_prob = 0, c_waf = 0, c_miss = 0;
    for (const auto& h : s.username_hits) {
        if (h.status == MatchStatus::Confirmed) ++c_conf;
        else if (h.status == MatchStatus::Probable) ++c_prob;
        else if (h.status == MatchStatus::BlockedOrWaf) ++c_waf;
        else if (h.status == MatchStatus::NotFound) ++c_miss;
    }

    ImGui::TextColored(colors::NeonGreen, "Confirmed: %d", c_conf);
    ImGui::SameLine();
    ImGui::TextColored(colors::NeonAmber, "Probable: %d", c_prob);
    ImGui::SameLine();
    ImGui::TextColored(colors::NeonPurple, "WAF/Limit: %d", c_waf);
    ImGui::SameLine();
    ImGui::TextColored(colors::TextMuted, "Miss: %d", c_miss);

    if (!s.candidate_names.empty()) {
        RenderCandidateNamesCard(s);
    }

    const float avail_h = (std::max)(220.0f * ui_scale_, ImGui::GetContentRegionAvail().y);
    const float total_w = ImGui::GetContentRegionAvail().x;
    if (user_split_left_w_ <= 10.0f) user_split_left_w_ = total_w * 0.64f;
    user_split_left_w_ = std::clamp(user_split_left_w_, 260.0f * ui_scale_, (std::max)(280.0f * ui_scale_, total_w - 220.0f * ui_scale_));

    ImGui::BeginChild("##USER_TBL_PANE", ImVec2(user_split_left_w_, avail_h), ImGuiChildFlags_None);
    if (ImGui::BeginTable("##USER_RESULTS", 5,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Платформа", ImGuiTableColumnFlags_WidthFixed, 120.0f * ui_scale_);
        ImGui::TableSetupColumn("Категория", ImGuiTableColumnFlags_WidthFixed, 80.0f * ui_scale_);
        ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 100.0f * ui_scale_);
        ImGui::TableSetupColumn("Имя / Инфо", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действия", ImGuiTableColumnFlags_WidthFixed, 110.0f * ui_scale_);
        ImGui::TableHeadersRow();

        const std::string filter_low = utils::ToLowerAscii(user_filter_buf_);
        const std::string cat_sel = cats[selected_category_idx_];

        for (size_t i = 0; i < s.username_hits.size(); ++i) {
            const auto& h = s.username_hits[i];
            if (settings_.show_only_hits &&
                h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) {
                continue;
            }
            if (cat_sel != "All" && h.category != cat_sel) continue;
            if (!filter_low.empty() && !utils::ContainsInsensitive(h.platform, filter_low) &&
                !utils::ContainsInsensitive(h.display_name, filter_low)) {
                continue;
            }

            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));

            ImGui::TableNextColumn();
            if (ImGui::Selectable(h.platform.c_str(), selected_hit_idx_ == static_cast<int>(i), ImGuiSelectableFlags_None)) {
                selected_hit_idx_ = static_cast<int>(i);
            }

            ImGui::TableNextColumn();
            ImGui::TextColored(colors::TextMuted, "%s", h.category.c_str());

            ImGui::TableNextColumn();
            ImGui::TextColored(StatusColor(h.status), "%s", utils::MatchStatusLabel(h.status).c_str());

            ImGui::TableNextColumn();
            std::string preview = !h.display_name.empty() ? h.display_name : h.extra_info;
            if (preview.empty()) preview = "HTTP " + std::to_string(h.http_code) + " (" + std::to_string(h.latency_ms) + "ms)";
            ImGui::TextUnformatted(preview.c_str());

            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Open")) {
                utils::OpenUrlInBrowser(h.profile_url);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy")) {
                CopyToClipboard(h.profile_url, status_toast_, toast_timer_);
            }

            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();

    ImGui::SameLine(0.0f, 0.0f);
    DrawVSplitter("##USER_VSPLIT", user_split_left_w_, 260.0f * ui_scale_, 220.0f * ui_scale_, total_w, avail_h, total_w * 0.64f);
    ImGui::SameLine(0.0f, 0.0f);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##USER_INSPECTOR", ImVec2(0, avail_h), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::NeonCyan, "PROFILE INSPECTOR");
    ImGui::Separator();

    if (selected_hit_idx_ >= 0 && static_cast<size_t>(selected_hit_idx_) < s.username_hits.size()) {
        const auto& h = s.username_hits[static_cast<size_t>(selected_hit_idx_)];
        if (mono_big_font_) ImGui::PushFont(mono_big_font_);
        ImGui::TextColored(colors::NeonGreen, "%s", h.platform.c_str());
        if (mono_big_font_) ImGui::PopFont();
        DrawStatusPill(utils::MatchStatusLabel(h.status).c_str(), StatusColor(h.status));
        ImGui::Spacing();

        ImGui::TextColored(colors::TextMuted, "URL:");
        ImGui::TextWrapped("%s", h.profile_url.c_str());
        ImGui::TextColored(colors::TextMuted, "HTTP / Latency: %d / %lld ms", h.http_code, h.latency_ms);
        if (!h.display_name.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::TextMuted, "Display Name:");
            ImGui::TextWrapped("%s", h.display_name.c_str());
        }
        if (!h.location.empty()) {
            ImGui::TextColored(colors::TextMuted, "Location: %s", h.location.c_str());
        }
        if (!h.extra_info.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonCyan, "Telemetry:");
            ImGui::TextWrapped("%s", h.extra_info.c_str());
        }
        if (!h.bio.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::TextMuted, "Bio / Description:");
            ImGui::TextWrapped("%s", h.bio.c_str());
        }
        if (!h.error_detail.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonRed, "Error: %s", h.error_detail.c_str());
        }

        ImGui::Spacing();
        if (ImGui::Button("Открыть в браузере", ImVec2(-1.0f, 0.0f))) {
            utils::OpenUrlInBrowser(h.profile_url);
        }
        if (ImGui::Button("Копировать ссылку", ImVec2(-1.0f, 0.0f))) {
            CopyToClipboard(h.profile_url, status_toast_, toast_timer_);
        }
        if (h.platform == "Telegram") {
            if (ImGui::Button("Открыть TG Recon [07]", ImVec2(-1.0f, 0.0f))) {
                active_tab_ = NavTab::TelegramRecon;
            }
        }
    } else {
        ImGui::TextColored(colors::TextMuted, "Кликните по строке в таблице слева, чтобы просмотреть извлеченные метаданные профиля.");
    }

    std::string pivot_u = utils::Trim(
        (s.kind == TargetKind::Username && !s.target.empty()) ? std::string_view(s.target) : std::string_view(u_buf));
    if (!pivot_u.empty() && pivot_u.front() == '@') pivot_u.erase(pivot_u.begin());
    if (!pivot_u.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        const std::string enc_u = utils::UrlEncode(pivot_u);
        const std::string ya_dom = utils::SearchCountryYandexDomain(settings_.country);
        const std::string gl = utils::SearchCountryGoogleGl(settings_.country);
        const std::string gl_param = gl.empty() ? "" : ("&gl=" + gl);
        std::vector<std::pair<std::string, std::string>> u_links = {
            {"Google: Ник", "https://www.google.com/search?q=" + utils::UrlEncode("\"@" + pivot_u + "\" OR \"" + pivot_u + "\"") + gl_param},
            {"Yandex: Ник", "https://" + ya_dom + "/search/?text=" + utils::UrlEncode("\"" + pivot_u + "\" | \"@" + pivot_u + "\"")},
            {"Bing Search", "https://www.bing.com/search?q=" + utils::UrlEncode("\"" + pivot_u + "\"")},
            {"DuckDuckGo", "https://duckduckgo.com/?q=" + utils::UrlEncode("\"" + pivot_u + "\"")},
            {"VK (Люди)", "https://vk.com/search?c[section]=people&c[q]=" + enc_u},
            {"GitHub Search", "https://github.com/search?q=" + enc_u + "&type=users"}
        };
        RenderPivotLinks(u_links);
    }

    if (s.username_exposure_checked) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(
            s.username_breaches.empty() ? colors::NeonGreen : colors::NeonAmber,
            "УТЕЧКИ ПО НИКУ: %zu БД (Записей: %d)",
            s.username_breaches.size(),
            s.username_leakcheck_count);
        if (!s.username_stealer_summary.empty()) {
            ImGui::TextColored(
                s.username_stealer_found ? colors::NeonRed : colors::TextMuted,
                "Cavalier: %s",
                s.username_stealer_summary.c_str());
        }
        for (size_t i = 0; i < (std::min<size_t>)(s.username_breaches.size(), 8); ++i) {
            const auto& br = s.username_breaches[i];
            ImGui::BulletText("%s (%s)", br.source.c_str(), br.date.empty() ? "?" : br.date.c_str());
            if (!br.exposed_data.empty() && br.exposed_data != "LeakCheck Index") {
                ImGui::TextColored(colors::TextMuted, "  Поля: %s", br.exposed_data.c_str());
            }
            if (!br.details.empty()) {
                ImGui::TextWrapped("  %s", br.details.c_str());
            }
        }
    }
    if (!s.dataset_hits.empty()) {
        RenderDatasetHitsCard(s);
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabEmail(const ScanSession& s) {
    if (active_tab_ == NavTab::EmailIntel) {
        DrawSectionHeader("04", "EMAIL OSINT (DNS, BREACHES, STEALERS, PGP & LINKED ACCOUNTS)", mono_font_);
        static char email_buf[160] = "octocat@github.com";
        ImGui::SetNextItemWidth(275.0f * ui_scale_);
        bool go = ImGui::InputTextWithHint("##EMAIL_IN", "user@domain.com", email_buf, sizeof(email_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        RenderCountryCombo("##EMAIL_COUNTRY", settings_.country, 155.0f * ui_scale_);
        ImGui::SameLine();
        if (ImGui::Button("Analyze Email") || go) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", email_buf);
            StartScan(TargetKind::Email, email_buf);
        }
        ImGui::Spacing();
    }

    if (!s.has_email) {
        ImGui::TextColored(colors::TextMuted, "Введите e-mail адрес для проверки MX/SPF/DMARC/DKIM/BIMI, баз утечек (XposedOrNot + LeakCheck + Cavalier), PGP-ключей и Gravatar.");
        return;
    }

    if (active_tab_ == NavTab::EmailIntel && !s.candidate_names.empty()) {
        RenderCandidateNamesCard(s);
    }

    const auto& e = s.email;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##EMAIL_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);

    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "%s", e.email.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill(e.syntax_valid ? "VALID SYNTAX" : "INVALID", e.syntax_valid ? colors::NeonGreen : colors::NeonRed);
    ImGui::SameLine();
    DrawStatusPill(e.is_disposable ? "DISPOSABLE" : (e.domain_category.empty() ? "STANDARD" : e.domain_category.c_str()),
                   e.is_disposable ? colors::NeonRed : colors::NeonCyan);
    if (e.is_role_account) {
        ImGui::SameLine();
        DrawStatusPill("ROLE / SERVICE", colors::NeonAmber);
    }
    if (e.proton_account_found) {
        ImGui::SameLine();
        DrawStatusPill("PROTON ACTIVE", colors::NeonGreen);
    }
    if (e.pgp_vks_verified) {
        ImGui::SameLine();
        DrawStatusPill("PGP VERIFIED", colors::NeonGreen);
    }
    if (e.breach_checked) {
        const std::string br_lbl = "BREACHES: " + std::to_string(e.breaches.size());
        ImGui::SameLine();
        DrawStatusPill(br_lbl.c_str(), e.breaches.empty() ? colors::NeonGreen : colors::NeonAmber);
    }
    if (e.stealer_intel_found) {
        ImGui::SameLine();
        DrawStatusPill("STEALER HIT", colors::NeonRed);
    }

    ImGui::Separator();

    auto join_vec = [](const std::vector<std::string>& v, const char* sep) {
        std::string res;
        for (size_t i = 0; i < v.size(); ++i) {
            if (i > 0) res += sep;
            res += v[i];
        }
        return res;
    };

    if (ImGui::BeginTable("##EMAIL_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        KeyValueRow("Провайдер", e.provider_hint, status_toast_, toast_timer_, 201, &colors::NeonCyan);
        if (!e.canonical_email.empty() && e.canonical_email != e.email) {
            KeyValueRow("Канонический e-mail", e.canonical_email, status_toast_, toast_timer_, 210, &colors::NeonAmber);
        }
        if (!e.inferred_name_hint.empty()) {
            KeyValueRow("Имя / Маркер (эвр.)", e.inferred_name_hint, status_toast_, toast_timer_, 211, &colors::NeonGreen);
        }
        KeyValueRow("MD5 Hash", e.md5_hash, status_toast_, toast_timer_, 202);
        KeyValueRow("SHA256 Hash", e.sha256_hash, status_toast_, toast_timer_, 203);
        if (!e.domain_ipv4.empty()) {
            KeyValueRow("IP домена (A)", join_vec(e.domain_ipv4, ", "), status_toast_, toast_timer_, 212);
        }
        KeyValueRow("MX Records", join_vec(e.mx_records, "\n"), status_toast_, toast_timer_, 206);
        KeyValueRow("SPF Record", e.spf_record, status_toast_, toast_timer_, 204);
        KeyValueRow("DMARC Record", e.dmarc_record, status_toast_, toast_timer_, 205);
        KeyValueRow("DKIM Selectors", join_vec(e.dkim_selectors, ", "), status_toast_, toast_timer_, 208);

        std::string auth_ext = std::string("BIMI: ") + (e.has_bimi ? "Yes" : "No") +
                               " | MTA-STS: " + (e.has_mta_sts ? "Yes" : "No");
        KeyValueRow("BIMI / MTA-STS", auth_ext, status_toast_, toast_timer_, 213);

        if (e.proton_account_found) {
            KeyValueRow("Proton Mail HKP",
                        "Активный ящик | Дата ключа: " + (e.proton_key_created.empty() ? "—" : e.proton_key_created),
                        status_toast_, toast_timer_, 214, &colors::NeonGreen);
        }

        if (e.stealer_intel_checked) {
            KeyValueRow("Cavalier Stealer DB", e.stealer_intel_summary, status_toast_, toast_timer_, 209,
                        e.stealer_intel_found ? &colors::NeonRed : &colors::NeonGreen);
        }
        if (e.domain_stealer_checked) {
            KeyValueRow("Стиллеры домена", e.domain_stealer_summary, status_toast_, toast_timer_, 215,
                        e.domain_stealer_total > 0 ? &colors::NeonRed : &colors::NeonGreen);
        }
        ImGui::EndTable();
    }

    if (e.gravatar_found || !e.webfinger_links.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(colors::NeonGreen, "ПРОФИЛИ GRAVATAR / WEBFINGER:");
        if (e.gravatar_found) {
            std::string g_summary = e.gravatar_name.empty() ? e.gravatar_username : e.gravatar_name;
            if (!e.gravatar_username.empty() && e.gravatar_name != e.gravatar_username) {
                g_summary += " (@" + e.gravatar_username + ")";
            }
            if (!e.gravatar_job.empty()) g_summary += " | " + e.gravatar_job;
            if (!e.gravatar_location.empty()) g_summary += " | " + e.gravatar_location;
            ImGui::TextWrapped("%s", g_summary.c_str());
            if (!e.gravatar_bio.empty()) {
                ImGui::TextColored(colors::TextMuted, "Bio: %s", e.gravatar_bio.c_str());
            }
            ImGui::TextColored(colors::NeonCyan, "%s", e.gravatar_url.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Open Gravatar")) {
                utils::OpenUrlInBrowser(e.gravatar_url);
            }
            if (!e.md5_hash.empty()) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Аватар -> Фото/Лицо [06] + Граф")) {
                    const std::string g_av = "https://www.gravatar.com/avatar/" + e.md5_hash + "?s=256&d=404";
                    AttachPhotoToGraph(g_av, "grav:" + e.md5_hash, "Аватар Gravatar");
                    if (LoadPreviewImage(g_av)) {
                        active_tab_ = NavTab::PhotoIntel;
                    }
                }
            }
        }
        for (size_t i = 0; i < e.gravatar_accounts.size(); ++i) {
            ImGui::PushID(static_cast<int>(9100 + i));
            ImGui::BulletText("%s -> %s", e.gravatar_accounts[i].first.c_str(), e.gravatar_accounts[i].second.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Open")) {
                utils::OpenUrlInBrowser(e.gravatar_accounts[i].second);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy")) {
                CopyToClipboard(e.gravatar_accounts[i].second, status_toast_, toast_timer_);
            }
            ImGui::PopID();
        }
        for (size_t i = 0; i < e.webfinger_links.size(); ++i) {
            ImGui::PushID(static_cast<int>(9150 + i));
            ImGui::BulletText("WebFinger [%s]: %s", e.webfinger_links[i].first.c_str(), e.webfinger_links[i].second.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Open")) {
                utils::OpenUrlInBrowser(e.webfinger_links[i].second);
            }
            ImGui::PopID();
        }
    }

    if (!e.github_accounts.empty() || !e.github_commit_handles.empty() ||
        !e.github_gists.empty() || !e.github_event_emails.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "GitHub Public Email / Commits / Gists:");
        for (const auto& acc : e.github_accounts) {
            ImGui::BulletText("%s", acc.c_str());
        }
        for (const auto& ch : e.github_commit_handles) {
            ImGui::BulletText("Commit: %s", ch.c_str());
        }
        for (const auto& ge : e.github_event_emails) {
            ImGui::BulletText("Commit Author: %s", ge.c_str());
        }
        for (const auto& gi : e.github_gists) {
            ImGui::BulletText("Gist: %s", gi.c_str());
        }
    }

    if (!e.hn_mentions.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "HACKERNEWS УПОМИНАНИЯ (%zu):", e.hn_mentions.size());
        for (size_t i = 0; i < e.hn_mentions.size(); ++i) {
            const auto& line = e.hn_mentions[i];
            const size_t sep = line.find(" | http");
            const std::string title = (sep != std::string::npos) ? line.substr(0, sep) : line;
            const std::string url = (sep != std::string::npos) ? line.substr(sep + 3) : std::string{};
            ImGui::PushID(static_cast<int>(9450 + i));
            ImGui::BulletText("%s", title.c_str());
            if (!url.empty()) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Open##HN")) utils::OpenUrlInBrowser(url);
            }
            ImGui::PopID();
        }
    }

    if (!e.reputation_summary.empty() || !e.reputation_profiles.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "EmailRep Репутация: %s",
                           e.reputation_summary.empty() ? "—" : e.reputation_summary.c_str());
        if (!e.reputation_profiles.empty()) {
            ImGui::TextWrapped("Связанные сервисы: %s", join_vec(e.reputation_profiles, ", ").c_str());
        }
    }

    if (e.breach_checked) {
        const std::string risk_suffix = e.risk_label.empty()
            ? std::string{}
            : (" | Risk: " + e.risk_label + " (" + std::to_string(e.risk_score) + "/100)");
        RenderBreachRecordsSection(
            "##EMAIL_BREACHES",
            "БАЗЫ УТЕЧЕК (HIBP / XposedOrNot + LeakCheck)",
            e.breaches,
            e.leakcheck_count,
            e.exposed_fields,
            risk_suffix,
            selected_email_breach_idx_,
            status_toast_,
            toast_timer_,
            ui_scale_);
    }

    if (!e.stealer_entries.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(colors::NeonRed, "ЖУРНАЛЫ ИНФОСТИЛЛЕРОВ CAVALIER (%zu):", e.stealer_entries.size());
        const float st_h = (std::min)(165.0f, 38.0f + static_cast<float>(e.stealer_entries.size()) * 26.0f) * ui_scale_;
        if (ImGui::BeginTable("##EMAIL_STEALERS", 5,
                ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0.0f, st_h))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Дата", ImGuiTableColumnFlags_WidthFixed, 92.0f * ui_scale_);
            ImGui::TableSetupColumn("ПК / Пользователь", ImGuiTableColumnFlags_WidthFixed, 165.0f * ui_scale_);
            ImGui::TableSetupColumn("ОС", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Антивирус", ImGuiTableColumnFlags_WidthFixed, 145.0f * ui_scale_);
            ImGui::TableSetupColumn("Сервисы", ImGuiTableColumnFlags_WidthFixed, 100.0f * ui_scale_);
            ImGui::TableHeadersRow();
            for (const auto& st : e.stealer_entries) {
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::TextColored(colors::NeonRed, "%s", st.date_compromised.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(st.computer_name.empty() ? "—" : st.computer_name.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(st.operating_system.empty() ? "—" : st.operating_system.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(st.antiviruses.empty() ? "—" : join_vec(st.antiviruses, ", ").c_str());
                ImGui::TableNextColumn();
                ImGui::Text("%d corp / %d usr", st.corporate_services, st.user_services);
            }
            ImGui::EndTable();
        }
    }

    if (!e.pgp_keys.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(colors::NeonCyan, "ПУБЛИЧНЫЕ PGP-КЛЮЧИ (%zu):", e.pgp_keys.size());
        for (size_t i = 0; i < e.pgp_keys.size(); ++i) {
            const auto& k = e.pgp_keys[i];
            ImGui::BulletText("[%s] ID: %s | Создан: %s",
                              k.keyserver.c_str(),
                              k.key_id.c_str(),
                              k.created_date.empty() ? "—" : k.created_date.c_str());
            for (size_t u = 0; u < k.uids.size(); ++u) {
                ImGui::PushID(static_cast<int>(9200 + i * 20 + u));
                ImGui::Indent(18.0f * ui_scale_);
                ImGui::TextColored(colors::NeonGreen, "UID: %s", k.uids[u].c_str());
                ImGui::SameLine();
                if (ImGui::SmallButton("Copy")) {
                    CopyToClipboard(k.uids[u], status_toast_, toast_timer_);
                }
                ImGui::Unindent(18.0f * ui_scale_);
                ImGui::PopID();
            }
        }
    }

    ImGui::Spacing();
    if (!e.candidate_usernames.empty()) {
        ImGui::TextColored(colors::NeonCyan, "ВАРИАНТЫ НИКНЕЙМОВ ИЗ ЛОГИНА / ПРОФИЛЕЙ:");
        for (size_t i = 0; i < e.candidate_usernames.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(9300 + i));
            std::string btn = "Hunt @" + e.candidate_usernames[i];
            if (ImGui::SmallButton(btn.c_str())) {
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", e.candidate_usernames[i].c_str());
                active_tab_ = NavTab::UserHunter;
                StartScan(TargetKind::Username, e.candidate_usernames[i]);
            }
            ImGui::PopID();
        }
    }
    if (!e.domain.empty()) {
        ImGui::Spacing();
        std::string dom_btn = "Проверить домен \"" + e.domain + "\" (WHOIS/DNS)";
        if (ImGui::Button(dom_btn.c_str())) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", e.domain.c_str());
            active_tab_ = NavTab::NetWhois;
            StartScan(TargetKind::DomainOrIp, e.domain);
        }
    }

    ImGui::Spacing();
    RenderPivotLinks(e.osint_links);
    ImGui::EndChild();
    ImGui::PopStyleColor();

    if (active_tab_ == NavTab::EmailIntel) {
        if (!s.dataset_hits.empty()) RenderDatasetHitsCard(s);
    }
}

void AppGui::RenderTabNetWhois(const ScanSession& s) {
    if (active_tab_ == NavTab::NetWhois) {
        DrawSectionHeader("05", "NETWORK, DNS, GEOIP, WHOIS, RDAP & SUBDOMAINS", mono_font_);
        static char net_buf[160] = "github.com";
        ImGui::SetNextItemWidth(320.0f * ui_scale_);
        bool go = ImGui::InputTextWithHint("##NET_IN", "domain.com или 8.8.8.8", net_buf, sizeof(net_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        if (ImGui::Button("Scan Host / IP") || go) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", net_buf);
            StartScan(TargetKind::DomainOrIp, net_buf);
        }
        ImGui::Spacing();
    }

    if (!s.has_network) {
        ImGui::TextColored(colors::TextMuted, "Введите домен или IPv4/IPv6 для DNS, GeoIP/ASN, WHOIS, RDAP и CT-логов.");
        return;
    }

    const auto& n = s.network;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##NET_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);

    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "%s", n.target.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill(n.is_ip ? "IP ADDRESS" : "DOMAIN HOST", colors::NeonCyan);
    if (n.geo_ok && n.is_proxy) { ImGui::SameLine(); DrawStatusPill("PROXY / VPN", colors::NeonAmber); }
    if (n.geo_ok && n.is_hosting) { ImGui::SameLine(); DrawStatusPill("DATACENTER", colors::NeonPurple); }
    if (n.has_robots_txt) { ImGui::SameLine(); DrawStatusPill("robots.txt", colors::NeonGreen); }
    if (n.has_security_txt) { ImGui::SameLine(); DrawStatusPill("security.txt", colors::NeonGreen); }

    ImGui::Separator();

    if (ImGui::BeginTable("##NET_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        auto join_vec = [](const std::vector<std::string>& v) {
            std::string out;
            for (size_t i = 0; i < v.size(); ++i) {
                if (i > 0) out += ", ";
                out += v[i];
            }
            return out;
        };

        if (!n.ipv4_records.empty()) KeyValueRow("IPv4 (A)", join_vec(n.ipv4_records), status_toast_, toast_timer_, 301, &colors::NeonGreen);
        if (!n.ipv6_records.empty()) KeyValueRow("IPv6 (AAAA)", join_vec(n.ipv6_records), status_toast_, toast_timer_, 302);
        if (!n.ns_records.empty()) KeyValueRow("Nameservers (NS)", join_vec(n.ns_records), status_toast_, toast_timer_, 303);
        if (!n.mx_records.empty()) KeyValueRow("Mail Servers (MX)", join_vec(n.mx_records), status_toast_, toast_timer_, 304);

        if (n.geo_ok) {
            KeyValueRow("Geo Location", n.country + " (" + n.country_code + "), " + n.region + ", " + n.city, status_toast_, toast_timer_, 305, &colors::NeonCyan);
            KeyValueRow("ISP / Org", n.isp + " | " + n.org, status_toast_, toast_timer_, 306);
            KeyValueRow("ASN", n.asn, status_toast_, toast_timer_, 307);
            KeyValueRow("Timezone / Reverse", n.timezone + (n.reverse_dns.empty() ? "" : (" | PTR: " + n.reverse_dns)), status_toast_, toast_timer_, 308);
        }

        if (!n.whois_server.empty()) {
            KeyValueRow("WHOIS Server", n.whois_server, status_toast_, toast_timer_, 309);
            KeyValueRow("Registrar / Org", n.registrar, status_toast_, toast_timer_, 310);
            KeyValueRow("Created / Expires", n.creation_date + "  ->  " + n.expiry_date, status_toast_, toast_timer_, 311);
        }
        if (!n.rdap_handle.empty() || !n.rdap_name.empty()) {
            KeyValueRow("RDAP Handle / Name", n.rdap_handle + " | " + n.rdap_name + " (" + n.rdap_country + ")", status_toast_, toast_timer_, 314);
        }

        if (n.http_status > 0) {
            KeyValueRow("HTTP Status / Server", std::to_string(n.http_status) + " | " + n.http_server, status_toast_, toast_timer_, 312);
            KeyValueRow("Page Title", n.page_title, status_toast_, toast_timer_, 313);
        }
        if (!n.ripe_prefix.empty() || !n.ripe_abuse_email.empty()) {
            KeyValueRow("RIPE Prefix / Abuse",
                        n.ripe_prefix + (n.ripe_abuse_email.empty() ? "" : (" | Abuse: " + n.ripe_abuse_email)),
                        status_toast_, toast_timer_, 315, &colors::NeonCyan);
        }
        if (!n.otx_summary.empty()) {
            KeyValueRow("AlienVault OTX", n.otx_summary, status_toast_, toast_timer_, 316,
                        n.otx_pulse_count > 0 ? &colors::NeonRed : &colors::NeonGreen);
        }
        if (!n.shodan_open_ports.empty() || !n.shodan_vulns.empty()) {
            std::string p_str;
            for (size_t i = 0; i < n.shodan_open_ports.size(); ++i) {
                if (i > 0) p_str += ", ";
                p_str += std::to_string(n.shodan_open_ports[i]);
            }
            if (!n.shodan_vulns.empty()) {
                p_str += " | CVEs: " + std::to_string(n.shodan_vulns.size()) + " (" + join_vec(n.shodan_vulns) + ")";
            }
            KeyValueRow("Shodan InternetDB", p_str, status_toast_, toast_timer_, 317,
                        n.shodan_vulns.empty() ? &colors::NeonAmber : &colors::NeonRed);
        }
        if (n.domain_stealer_checked) {
            std::string ds = "Всего: " + std::to_string(n.domain_stealer_total) +
                             " (Сотрудники: " + std::to_string(n.domain_stealer_employees) +
                             ", Пользователи: " + std::to_string(n.domain_stealer_users) +
                             ", 3rd-party: " + std::to_string(n.domain_stealer_third_parties) + ")";
            if (!n.domain_stealer_last_date.empty()) ds += " | Последний: " + n.domain_stealer_last_date;
            KeyValueRow("Cavalier Stealer Domain", ds, status_toast_, toast_timer_, 318,
                        n.domain_stealer_total > 0 ? &colors::NeonRed : &colors::NeonGreen);
        }
        ImGui::EndTable();
    }

    if (n.geo_ok && !n.city.empty()) {
        ImGui::Spacing();
        if (ImGui::SmallButton(("Город GeoIP \"" + n.city + "\" -> Соцсети / В граф").c_str())) {
            StartChainPivot(TargetKind::GeoInt, n.city, "domain:" + utils::ToLowerAscii(n.target), "GeoIP город");
            active_tab_ = NavTab::LinkGraph;
        }
    }

    if (!n.domain_stealer_urls.empty() || !n.urlscan_hits.empty()) {
        ImGui::Spacing();
        if (!n.domain_stealer_urls.empty()) {
            ImGui::TextColored(colors::NeonRed, "ТОП URL СТИЛЛЕРОВ ПО ДОМЕНУ (%zu):", n.domain_stealer_urls.size());
            for (const auto& u : n.domain_stealer_urls) ImGui::BulletText("%s", u.c_str());
        }
        if (!n.urlscan_hits.empty()) {
            ImGui::TextColored(colors::NeonCyan, "URLScan.io ИНДЕКС (%zu):", n.urlscan_hits.size());
            for (const auto& u : n.urlscan_hits) ImGui::BulletText("%s", u.c_str());
        }
    }

    if (!n.subdomains.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "CT LOG SUBDOMAINS (%zu%s):",
                           n.subdomains.size(),
                           n.certspotter_count > 0 ? (", CertSpotter: " + std::to_string(n.certspotter_count)).c_str() : "");
        ImGui::BeginChild("##SUBDOM_LIST", ImVec2(0, 110.0f * ui_scale_), ImGuiChildFlags_Borders);
        for (const auto& sub : n.subdomains) {
            ImGui::BulletText("%s", sub.c_str());
        }
        ImGui::EndChild();
    }

    if (!n.security_headers.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "HTTP SECURITY HEADERS AUDIT:");
        for (size_t i = 0; i < n.security_headers.size(); ++i) {
            const auto& [k, v] = n.security_headers[i];
            const bool missing = (v == "MISSING");
            ImGui::TextColored(missing ? colors::NeonAmber : colors::NeonGreen, "  [%s] %s:", missing ? "MISS" : "PASS", k.c_str());
            ImGui::SameLine();
            ImGui::TextWrapped("%s", v.c_str());
        }
    }

    if (!n.whois_raw.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "RAW WHOIS RESPONSE:");
        ImGui::SameLine();
        if (ImGui::SmallButton("Copy WHOIS")) {
            CopyToClipboard(n.whois_raw, status_toast_, toast_timer_);
        }
        ImGui::PushStyleColor(ImGuiCol_ChildBg, ImVec4(0.020f, 0.031f, 0.055f, 1.0f));
        ImGui::BeginChild("##WHOIS_BOX", ImVec2(0, 180.0f * ui_scale_), ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
        if (mono_font_) ImGui::PushFont(mono_font_);
        ImGui::TextUnformatted(n.whois_raw.c_str());
        if (mono_font_) ImGui::PopFont();
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    ImGui::Spacing();
    RenderPivotLinks(n.osint_links);

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabPhoto(const ScanSession& s, bool scanning) {
    DrawSectionHeader("06", "PHOTO OSINT & PARTIAL IMAGE / CROP SEARCH", mono_font_);

    if (ImGui::Button("Выбрать фото...")) {
        pending_dialog_ = PendingDialog::OpenImage;
    }
    ImGui::SameLine();
    if (ImGui::Button("Из буфера (Ctrl+V)")) {
        image::LoadedImage clip_img;
        std::string err;
        if (image::LoadImageFromClipboard(hwnd_, clip_img, &err)) {
            if (ApplyLoadedImage(std::move(clip_img))) {
                status_toast_ = "Изображение вставлено";
                toast_timer_ = 2.0f;
            }
        } else {
            image_load_error_ = err;
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Сбросить выделение")) {
        crop_rect_ = {0.0f, 0.0f, 1.0f, 1.0f};
    }
    ImGui::SameLine();
    if (ImGui::Button("Сохранить фрагмент PNG")) {
        if (!loaded_image_.rgba.empty()) {
            pending_dialog_ = PendingDialog::SaveCrop;
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Копировать кроп")) {
        std::string clip_err;
        if (image::CopyCropToClipboard(hwnd_, loaded_image_, crop_rect_, &clip_err)) {
            status_toast_ = "Фрагмент скопирован в буфер (Ctrl+V в поиске лиц)";
            toast_timer_ = 2.6f;
        } else {
            image_load_error_ = clip_err;
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Найти лица")) {
        if (!loaded_image_.rgba.empty()) {
            detected_faces_ = image::DetectFaceCandidates(loaded_image_);
            if (!detected_faces_.empty()) {
                crop_rect_ = {detected_faces_[0].x0, detected_faces_[0].y0, detected_faces_[0].x1, detected_faces_[0].y1};
                status_toast_ = "Найдено кандидатов лиц: " + std::to_string(detected_faces_.size());
            } else {
                status_toast_ = "Лица автоматически не выделены — выберите область ЛКМ";
            }
            toast_timer_ = 2.6f;
        }
    }
    ImGui::SameLine();
    ImGui::Checkbox("Обратный поиск (Yandex/Google/Bing/TinEye)", &reverse_upload_enabled_);

    if (!loaded_image_.rgba.empty() && !detected_faces_.empty()) {
        ImGui::TextColored(colors::NeonCyan, "Лица (%zu):", detected_faces_.size());
        for (size_t i = 0; i < detected_faces_.size(); ++i) {
            ImGui::SameLine();
            const auto& fc = detected_faces_[i];
            char btn_lbl[48];
            std::snprintf(btn_lbl, sizeof(btn_lbl), "Лицо #%zu (%d%%)##FC_%zu", i + 1, static_cast<int>(std::lround(fc.confidence * 100.0f)), i);
            if (ImGui::SmallButton(btn_lbl)) {
                crop_rect_ = {fc.x0, fc.y0, fc.x1, fc.y1};
                status_toast_ = "Выделено лицо #" + std::to_string(i + 1);
                toast_timer_ = 1.8f;
            }
        }
    }

    if (!ImGui::GetIO().WantTextInput && ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_V, false)) {
        image::LoadedImage clip_img;
        std::string err;
        if (image::LoadImageFromClipboard(hwnd_, clip_img, &err)) {
            ApplyLoadedImage(std::move(clip_img));
        }
    }

    ImGui::SetNextItemWidth(340.0f * ui_scale_);
    bool load_path_enter = ImGui::InputTextWithHint("##IMG_PATH_IN", "Путь к фото, URL (https://...) или перетащите файл...", image_path_buf_, sizeof(image_path_buf_), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if (ImGui::Button("Загрузить") || load_path_enter) {
        LoadPreviewImage(image_path_buf_);
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(220.0f * ui_scale_);
    ImGui::InputTextWithHint("##LOCAL_DIR", "Папка лиц / фото БД...", local_folder_buf_, sizeof(local_folder_buf_));
    ImGui::SameLine();
    if (ImGui::Button("Обзор папки...")) {
        pending_dialog_ = PendingDialog::SelectFolder;
    }
    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 0.55f, 0.36f, 0.90f));
    if (ImGui::Button(scanning ? "Сканирование..." : "Искать по фото")) {
        StartImageScan(reverse_upload_enabled_, local_folder_buf_, false);
    }
    ImGui::PopStyleColor();
    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 0.45f, 0.72f, 0.92f));
    if (ImGui::Button(scanning ? "..." : "Поиск по лицу")) {
        if (!loaded_image_.rgba.empty()) {
            if (detected_faces_.empty()) {
                detected_faces_ = image::DetectFaceCandidates(loaded_image_);
            }
            if ((crop_rect_.x1 - crop_rect_.x0) > 0.96f && (crop_rect_.y1 - crop_rect_.y0) > 0.96f && !detected_faces_.empty()) {
                crop_rect_ = {detected_faces_[0].x0, detected_faces_[0].y0, detected_faces_[0].x1, detected_faces_[0].y1};
            }
            StartImageScan(true, local_folder_buf_, true);
        }
    }
    ImGui::PopStyleColor();
    ImGui::SameLine();
    if (ImGui::Button("GEOINT / Солнце [08]")) {
        RefreshLiveGeoPreview();
        active_tab_ = NavTab::GeoInt;
    }
    ImGui::SameLine();
    if (ImGui::Button("+ Лицо в граф")) {
        if (!loaded_image_.rgba.empty()) {
            image::CropRectNorm fcrop = crop_rect_;
            if ((fcrop.x1 - fcrop.x0) > 0.96f && (fcrop.y1 - fcrop.y0) > 0.96f && !detected_faces_.empty()) {
                fcrop = {detected_faces_[0].x0, detected_faces_[0].y0, detected_faces_[0].x1, detected_faces_[0].y1};
            }
            image::LoadedImage sub = BuildSubImageFromCrop(loaded_image_, fcrop, "_face.png");
            AttachLoadedImageToGraph(std::move(sub), graph_parent_key_, "Лицо с фото");
            active_tab_ = NavTab::LinkGraph;
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("+ Фото в граф [09]")) {
        if (!loaded_image_.rgba.empty()) {
            AttachLoadedImageToGraph(loaded_image_, graph_parent_key_, "Фото цели");
            active_tab_ = NavTab::LinkGraph;
        }
    }

    if (!image_load_error_.empty()) {
        ImGui::TextColored(colors::NeonRed, "%s", image_load_error_.c_str());
    }

    ImGui::Spacing();
    const float avail_h = ImGui::GetContentRegionAvail().y;
    const float total_w = ImGui::GetContentRegionAvail().x;
    if (photo_split_left_w_ <= 10.0f) photo_split_left_w_ = total_w * 0.50f;
    photo_split_left_w_ = std::clamp(photo_split_left_w_, 240.0f * ui_scale_, (std::max)(260.0f * ui_scale_, total_w - 240.0f * ui_scale_));

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##PHOTO_CANVAS_PANE", ImVec2(photo_split_left_w_, avail_h), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::NeonCyan, "IMAGE & CROP SELECTOR (ЛКМ: выделить часть изображения)");
    ImGui::Separator();

    if (loaded_image_.rgba.empty() || !image_srv_) {
        ImGui::TextColored(colors::TextMuted, "Нажмите «Выбрать фото...» или вставьте путь к изображению в верхнее поле.");
        ImGui::Spacing();
        ImGui::BulletText("Поддержка PNG, JPG/JPEG, BMP, GIF, TIFF.");
        ImGui::BulletText("Выделите мышью нужную часть фото (лицо, номер авто, вывеску, логотип) для поиска именно по фрагменту.");
        ImGui::BulletText("Извлечение EXIF-тегов, камеры, даты, GPS-координат и перцептивного dHash.");
        ImGui::BulletText("Локальный поиск выделенного фрагмента на других фотографиях в выбранной папке.");
    } else {
        const ImVec2 box_sz = ImGui::GetContentRegionAvail();
        const float max_w = (std::max)(64.0f, box_sz.x - 10.0f);
        const float max_h = (std::max)(64.0f, box_sz.y - 36.0f);
        const float aspect = static_cast<float>(loaded_image_.width) / static_cast<float>(std::max(1, loaded_image_.height));
        float draw_w = max_w;
        float draw_h = draw_w / (std::max)(0.05f, aspect);
        if (draw_h > max_h) {
            draw_h = max_h;
            draw_w = draw_h * aspect;
        }

        const ImVec2 img_p0 = ImGui::GetCursorScreenPos();
        const ImVec2 img_p1(img_p0.x + draw_w, img_p0.y + draw_h);
        ImDrawList* dl = ImGui::GetWindowDrawList();

        ImGui::Image(static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(image_srv_)), ImVec2(draw_w, draw_h));
        ImGui::SetCursorScreenPos(img_p0);
        ImGui::InvisibleButton("##CROP_OVERLAY", ImVec2(draw_w, draw_h), ImGuiButtonFlags_MouseButtonLeft);

        if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
            const ImVec2 m = ImGui::GetIO().MousePos;
            drag_start_norm_.x = std::clamp((m.x - img_p0.x) / draw_w, 0.0f, 1.0f);
            drag_start_norm_.y = std::clamp((m.y - img_p0.y) / draw_h, 0.0f, 1.0f);
            dragging_crop_ = true;
        }
        if (dragging_crop_) {
            if (ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
                const ImVec2 m = ImGui::GetIO().MousePos;
                float cx = std::clamp((m.x - img_p0.x) / draw_w, 0.0f, 1.0f);
                float cy = std::clamp((m.y - img_p0.y) / draw_h, 0.0f, 1.0f);
                crop_rect_.x0 = (std::min)(drag_start_norm_.x, cx);
                crop_rect_.y0 = (std::min)(drag_start_norm_.y, cy);
                crop_rect_.x1 = (std::max)(drag_start_norm_.x, cx);
                crop_rect_.y1 = (std::max)(drag_start_norm_.y, cy);
            } else {
                dragging_crop_ = false;
                if ((crop_rect_.x1 - crop_rect_.x0) < 0.02f || (crop_rect_.y1 - crop_rect_.y0) < 0.02f) {
                    crop_rect_ = {0.0f, 0.0f, 1.0f, 1.0f};
                }
            }
        }

        for (size_t i = 0; i < detected_faces_.size(); ++i) {
            const auto& fc = detected_faces_[i];
            const ImVec2 f0(img_p0.x + fc.x0 * draw_w, img_p0.y + fc.y0 * draw_h);
            const ImVec2 f1(img_p0.x + fc.x1 * draw_w, img_p0.y + fc.y1 * draw_h);
            dl->AddRect(f0, f1, IM_COL32(0, 212, 255, 220), 0.0f, 0, 1.5f);
            char ftag[24];
            std::snprintf(ftag, sizeof(ftag), "F%zu %d%%", i + 1, static_cast<int>(std::lround(fc.confidence * 100.0f)));
            dl->AddRectFilled(f0, ImVec2(f0.x + 52.0f, f0.y + 16.0f), IM_COL32(8, 22, 34, 210));
            dl->AddText(ImVec2(f0.x + 3.0f, f0.y + 1.0f), IM_COL32(0, 229, 255, 255), ftag);
        }

        const bool has_crop = (crop_rect_.x0 > 0.01f || crop_rect_.y0 > 0.01f || crop_rect_.x1 < 0.99f || crop_rect_.y1 < 0.99f);
        if (has_crop) {
            const ImVec2 r0(img_p0.x + crop_rect_.x0 * draw_w, img_p0.y + crop_rect_.y0 * draw_h);
            const ImVec2 r1(img_p0.x + crop_rect_.x1 * draw_w, img_p0.y + crop_rect_.y1 * draw_h);
            dl->AddRectFilled(img_p0, ImVec2(img_p1.x, r0.y), IM_COL32(0, 0, 0, 120));
            dl->AddRectFilled(ImVec2(img_p0.x, r1.y), img_p1, IM_COL32(0, 0, 0, 120));
            dl->AddRectFilled(ImVec2(img_p0.x, r0.y), ImVec2(r0.x, r1.y), IM_COL32(0, 0, 0, 120));
            dl->AddRectFilled(ImVec2(r1.x, r0.y), ImVec2(img_p1.x, r1.y), IM_COL32(0, 0, 0, 120));
            dl->AddRect(r0, r1, IM_COL32(0, 255, 156, 255), 0.0f, 0, 2.0f);
        }

        const int cw = static_cast<int>((crop_rect_.x1 - crop_rect_.x0) * loaded_image_.width);
        const int ch = static_cast<int>((crop_rect_.y1 - crop_rect_.y0) * loaded_image_.height);
        ImGui::TextColored(has_crop ? colors::NeonGreen : colors::TextMuted,
                           has_crop ? "Выделен фрагмент: %d x %d px (из %d x %d)" : "Полное фото: %d x %d px",
                           cw, ch, loaded_image_.width, loaded_image_.height);
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();

    ImGui::SameLine(0.0f, 0.0f);
    DrawVSplitter("##PHOTO_VSPLIT", photo_split_left_w_, 240.0f * ui_scale_, 240.0f * ui_scale_, total_w, avail_h, total_w * 0.50f);
    ImGui::SameLine(0.0f, 0.0f);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##PHOTO_RESULTS_PANE", ImVec2(0, avail_h), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::NeonCyan, "IMAGE METADATA & REVERSE SEARCH");
    ImGui::Separator();

    if (!s.has_image) {
        ImGui::TextColored(colors::TextMuted, "Нажмите «Искать по фото / фрагменту», чтобы извлечь EXIF/GPS, посчитать dHash и выполнить обратный поиск.");
    } else {
        const auto& im = s.image;
        if (ImGui::BeginTable("##IMG_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Поле", ImGuiTableColumnFlags_WidthFixed, 145.0f * ui_scale_);
            ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Copy", ImGuiTableColumnFlags_WidthFixed, 60.0f * ui_scale_);

            KeyValueRow("Файл", im.file_name + " (" + std::to_string(im.width) + "x" + std::to_string(im.height) + ")", status_toast_, toast_timer_, 401);
            if (im.is_cropped_region) {
                KeyValueRow("Область поиска",
                            "x=" + std::to_string(im.crop_x) + " y=" + std::to_string(im.crop_y) +
                            " (" + std::to_string(im.crop_w) + "x" + std::to_string(im.crop_h) + ")",
                            status_toast_, toast_timer_, 402, &colors::NeonGreen);
            }
            KeyValueRow("MD5", im.md5_hash, status_toast_, toast_timer_, 403);
            KeyValueRow("SHA256", im.sha256_hash, status_toast_, toast_timer_, 404);
            KeyValueRow("Perceptual dHash", im.dhash_hex, status_toast_, toast_timer_, 405, &colors::NeonCyan);
            if (!im.camera_make.empty() || !im.camera_model.empty()) {
                KeyValueRow("Камера", im.camera_make + " " + im.camera_model, status_toast_, toast_timer_, 406);
            }
            if (!im.software.empty()) KeyValueRow("ПО / Редактор", im.software, status_toast_, toast_timer_, 407);
            if (!im.date_taken.empty()) KeyValueRow("Дата съемки", im.date_taken, status_toast_, toast_timer_, 408);
            if (im.has_gps) {
                char gps_buf[64];
                std::snprintf(gps_buf, sizeof(gps_buf), "%.6f, %.6f", im.gps_lat, im.gps_lon);
                KeyValueRow("GPS EXIF", gps_buf, status_toast_, toast_timer_, 409, &colors::NeonRed);
            }
            if (!im.uploaded_url.empty()) {
                KeyValueRow("URL фрагмента", im.uploaded_url, status_toast_, toast_timer_, 410, &colors::NeonGreen);
            }
            if (!im.face_search_url.empty() && im.face_search_url != im.uploaded_url) {
                KeyValueRow("URL кропа лица", im.face_search_url, status_toast_, toast_timer_, 411, &colors::NeonCyan);
            }
            ImGui::EndTable();
        }

        if (!im.upload_error.empty()) {
            ImGui::TextColored(colors::NeonAmber, "Ошибка загрузки: %s", im.upload_error.c_str());
        }

        if (!im.extra_metadata.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonCyan, "EXTRA EXIF / PNG TAGS:");
            for (const auto& [k, v] : im.extra_metadata) {
                ImGui::BulletText("%s: %s", k.c_str(), v.c_str());
            }
        }

        if (!im.face_candidates.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonCyan, "ОБНАРУЖЕНО КАНДИДАТОВ ЛИЦ: %zu", im.face_candidates.size());
        }

        ImGui::Spacing();
        RenderPivotLinks(im.reverse_links);
        if (im.reverse_links.size() >= 2) {
            if (ImGui::Button("Открыть URL-поисковики сразу")) {
                for (const auto& [lbl, url] : im.reverse_links) {
                    if (url.find("?url=") != std::string::npos ||
                        url.find("&url=") != std::string::npos ||
                        url.find("imgurl:") != std::string::npos ||
                        url.find("maps.google") != std::string::npos ||
                        url.find("yandex.ru/maps") != std::string::npos) {
                        (void)lbl;
                        utils::OpenUrlInBrowser(url);
                    }
                }
            }
        }

        if (!im.local_matches.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonGreen, "СОВПАДЕНИЯ В ЛОКАЛЬНОЙ ПАПКЕ (ЛИЦО / ФРАГМЕНТ, %zu):", im.local_matches.size());
            for (size_t i = 0; i < im.local_matches.size(); ++i) {
                const auto& m = im.local_matches[i];
                ImGui::PushID(static_cast<int>(7000 + i));
                ImGui::TextColored(colors::NeonGreen, "[%.1f%%]", m.similarity_pct);
                ImGui::SameLine();
                ImGui::Text("%s (%d,%d %dx%d)", m.file_name.c_str(), m.match_x, m.match_y, m.match_w, m.match_h);
                ImGui::SameLine();
                if (ImGui::SmallButton("Open")) {
                    utils::OpenUrlInBrowser(m.file_path);
                }
                ImGui::PopID();
            }
        }
    }

    if (!loaded_image_.rgba.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "БАЗЫ ЛИЦ И СОЦСЕТИ (автокопирование кропа -> Ctrl+V):");
        struct FacePortalItem {
            const char* label;
            const char* url;
        };
        static const FacePortalItem kFacePortals[] = {
            {"Search4Faces (VK/OK/TT)", "https://search4faces.com/"},
            {"FaceCheck.ID", "https://facecheck.id/"},
            {"PimEyes", "https://pimeyes.com/en"},
            {"Yandex Images", "https://yandex.ru/images/"},
            {"Google Lens", "https://lens.google.com/"}
        };
        for (size_t i = 0; i < sizeof(kFacePortals) / sizeof(kFacePortals[0]); ++i) {
            if (i > 0 && i < 4) ImGui::SameLine();
            if (ImGui::Button(kFacePortals[i].label)) {
                std::string clip_err;
                if (image::CopyCropToClipboard(hwnd_, loaded_image_, crop_rect_, &clip_err)) {
                    status_toast_ = "Кроп в буфере обмена — нажмите Ctrl+V на странице";
                    toast_timer_ = 3.2f;
                } else {
                    image_load_error_ = clip_err;
                }
                utils::OpenUrlInBrowser(kFacePortals[i].url);
            }
        }
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabTelegram(const ScanSession& s, bool scanning) {
    if (active_tab_ == NavTab::TelegramRecon) {
        DrawSectionHeader("07", "TELEGRAM RECON (BIO, POSTS & EXTRACTED CONTACTS)", mono_font_);
        static char tg_buf[160] = "@durov";
        ImGui::SetNextItemWidth(275.0f * ui_scale_);
        bool go = ImGui::InputTextWithHint("##TG_IN", "@username или https://t.me/...", tg_buf, sizeof(tg_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        RenderCountryCombo("##TG_COUNTRY", settings_.country, 155.0f * ui_scale_);
        ImGui::SameLine();
        if (ImGui::Button(scanning ? "Сканирование..." : "Scan Telegram") || go) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", tg_buf);
            StartScan(TargetKind::Telegram, tg_buf);
        }
        ImGui::Spacing();
    }

    if (!s.has_telegram) {
        ImGui::TextColored(colors::TextMuted, "Введите @username или t.me/... для извлечения профиля, постов, номеров телефонов и поисковых связок.");
        return;
    }

    if (active_tab_ == NavTab::TelegramRecon && !s.candidate_names.empty()) {
        RenderCandidateNamesCard(s);
    }

    const auto& tg = s.telegram;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##TG_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);

    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "@%s", tg.username.c_str());
    if (mono_big_font_) ImGui::PopFont();
    ImGui::SameLine();
    DrawStatusPill(tg.exists ? "PROFILE FOUND" : "NOT FOUND", tg.exists ? colors::NeonGreen : colors::NeonRed);
    if (!tg.entity_type.empty()) {
        ImGui::SameLine();
        DrawStatusPill(tg.entity_type.c_str(), colors::NeonCyan);
    }
    if (tg.is_verified) {
        ImGui::SameLine();
        DrawStatusPill("VERIFIED", colors::NeonGreen);
    }

    ImGui::Separator();

    if (ImGui::BeginTable("##TG_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        KeyValueRow("Имя / Название", tg.display_name, status_toast_, toast_timer_, 601, &colors::NeonGreen);
        KeyValueRow("Тип / Подписчики", tg.entity_type + (tg.extra_counter.empty() ? "" : (" | " + tg.extra_counter)), status_toast_, toast_timer_, 602, &colors::NeonCyan);
        if (!tg.photos_counter.empty() || !tg.videos_counter.empty() || !tg.files_counter.empty() || !tg.links_counter.empty()) {
            std::string media_cnt =
                "Фото: " + (tg.photos_counter.empty() ? "0" : tg.photos_counter) +
                " | Видео: " + (tg.videos_counter.empty() ? "0" : tg.videos_counter) +
                " | Файлы: " + (tg.files_counter.empty() ? "0" : tg.files_counter) +
                " | Ссылки: " + (tg.links_counter.empty() ? "0" : tg.links_counter);
            KeyValueRow("Медиа / Контент", media_cnt, status_toast_, toast_timer_, 605, &colors::NeonAmber);
        }
        KeyValueRow("Bio / Описание", tg.bio, status_toast_, toast_timer_, 603);
        KeyValueRow("Профиль URL", tg.profile_url, status_toast_, toast_timer_, 604);
        ImGui::EndTable();
    }
    if (!tg.visibility_note.empty()) {
        ImGui::TextColored(colors::TextMuted, "%s", tg.visibility_note.c_str());
    }

    if (!tg.username.empty()) {
        if (ImGui::SmallButton("Искать @username по соцсетям и в граф ->")) {
            StartChainPivot(TargetKind::Username, tg.username, "tg:" + utils::ToLowerAscii(tg.username), "Юз -> Соцсети");
        }
        if (!tg.avatar_url.empty()) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Аватар -> Поиск лиц [06] + Граф")) {
                AttachPhotoToGraph(tg.avatar_url, "tg:" + utils::ToLowerAscii(tg.username), "Аватар TG");
                if (LoadPreviewImage(tg.avatar_url)) {
                    active_tab_ = NavTab::PhotoIntel;
                }
            }
        }
    }

    if (s.has_phone && active_tab_ == NavTab::TelegramRecon) {
        RenderPhoneTgCorrelationCard(s);
    }

    if (!tg.extracted_names.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "ВАЛИДНЫЕ ИМЕНА ИЗ TG (%zu):", tg.extracted_names.size());
        for (size_t i = 0; i < tg.extracted_names.size(); ++i) {
            ImGui::PushID(static_cast<int>(8050 + i));
            ImGui::BulletText("%s", tg.extracted_names[i].c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("FIO Скан ->")) {
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", tg.extracted_names[i].c_str());
                active_tab_ = NavTab::FullNameSearch;
                StartScan(TargetKind::FullName, tg.extracted_names[i]);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("+ В граф")) {
                StartChainPivot(TargetKind::FullName, tg.extracted_names[i], "tg:" + utils::ToLowerAscii(tg.username), "Имя в TG");
            }
            ImGui::PopID();
        }
    }

    if (!tg.extracted_phones.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "НАЙДЕННЫЕ НОМЕРА ТЕЛЕФОНОВ В ОПИСАНИИ / ПОСТАХ (%zu):", tg.extracted_phones.size());
        for (size_t i = 0; i < tg.extracted_phones.size(); ++i) {
            ImGui::PushID(static_cast<int>(8100 + i));
            ImGui::BulletText("%s", tg.extracted_phones[i].c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Phone Intel ->")) {
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", tg.extracted_phones[i].c_str());
                active_tab_ = NavTab::PhoneIntel;
                StartScan(TargetKind::Phone, tg.extracted_phones[i]);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("+ В граф")) {
                StartChainPivot(TargetKind::Phone, tg.extracted_phones[i], "tg:" + utils::ToLowerAscii(tg.username), "Из TG");
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy")) {
                CopyToClipboard(tg.extracted_phones[i], status_toast_, toast_timer_);
            }
            ImGui::PopID();
        }
    } else {
        ImGui::Spacing();
        ImGui::TextColored(colors::TextMuted, "В открытом описании и постах Telegram номера телефонов не указаны — используйте поисковые дорки ниже.");
    }

    if (!tg.extracted_emails.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "НАЙДЕННЫЕ E-MAIL (%zu):", tg.extracted_emails.size());
        for (size_t i = 0; i < tg.extracted_emails.size(); ++i) {
            ImGui::PushID(static_cast<int>(8200 + i));
            ImGui::BulletText("%s", tg.extracted_emails[i].c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Email Intel ->")) {
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", tg.extracted_emails[i].c_str());
                active_tab_ = NavTab::EmailIntel;
                StartScan(TargetKind::Email, tg.extracted_emails[i]);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("+ В граф")) {
                StartChainPivot(TargetKind::Email, tg.extracted_emails[i], "tg:" + utils::ToLowerAscii(tg.username), "Из TG");
            }
            ImGui::PopID();
        }
    }

    if (!tg.extracted_mentions.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "СВЯЗАННЫЕ УПОМИНАНИЯ (%zu):", tg.extracted_mentions.size());
        for (size_t i = 0; i < tg.extracted_mentions.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(8300 + i));
            if (ImGui::SmallButton((tg.extracted_mentions[i] + " +граф").c_str())) {
                StartChainPivot(TargetKind::Telegram, tg.extracted_mentions[i], "tg:" + utils::ToLowerAscii(tg.username), "Упоминание");
            }
            ImGui::PopID();
        }
    }

    if (!tg.forwarded_from.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "ПЕРЕСЫЛКИ ИЗ КАНАЛОВ (FORWARDS, %zu):", tg.forwarded_from.size());
        for (size_t i = 0; i < tg.forwarded_from.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(8340 + i));
            if (ImGui::SmallButton((tg.forwarded_from[i] + " +граф##FWD").c_str())) {
                StartChainPivot(TargetKind::Telegram, tg.forwarded_from[i], "tg:" + utils::ToLowerAscii(tg.username), "Пересылка из");
            }
            ImGui::PopID();
        }
    }

    if (!tg.linked_chats.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "СООБЩЕСТВА, ЧАТЫ И АДМИНЫ (%zu):", tg.linked_chats.size());
        for (size_t i = 0; i < tg.linked_chats.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(8380 + i));
            if (ImGui::SmallButton((tg.linked_chats[i] + " -> Скан + Граф").c_str())) {
                StartChainPivot(TargetKind::Telegram, tg.linked_chats[i], "tg:" + utils::ToLowerAscii(tg.username), "Сообщество");
            }
            ImGui::PopID();
        }
    }

    if (!tg.invite_links.empty() || !tg.mentioned_bots.empty()) {
        ImGui::Spacing();
        if (!tg.invite_links.empty()) {
            ImGui::TextColored(colors::NeonAmber, "ПРИГЛАШЕНИЯ (t.me/+ / joinchat, %zu):", tg.invite_links.size());
            for (size_t i = 0; i < tg.invite_links.size(); ++i) {
                ImGui::PushID(static_cast<int>(8420 + i));
                ImGui::BulletText("%s", tg.invite_links[i].c_str());
                ImGui::SameLine();
                if (ImGui::SmallButton("Open##INV")) utils::OpenUrlInBrowser(tg.invite_links[i]);
                ImGui::SameLine();
                if (ImGui::SmallButton("Copy##INV")) CopyToClipboard(tg.invite_links[i], status_toast_, toast_timer_);
                ImGui::PopID();
            }
        }
        if (!tg.mentioned_bots.empty()) {
            ImGui::TextColored(colors::NeonPurple, "БОТЫ В ОПИСАНИИ/ПОСТАХ (%zu):", tg.mentioned_bots.size());
            for (size_t i = 0; i < tg.mentioned_bots.size(); ++i) {
                if (i > 0 && i % 4 != 0) ImGui::SameLine();
                ImGui::PushID(static_cast<int>(8450 + i));
                if (ImGui::SmallButton((tg.mentioned_bots[i] + " +граф##BOT").c_str())) {
                    StartChainPivot(TargetKind::Telegram, tg.mentioned_bots[i], "tg:" + utils::ToLowerAscii(tg.username), "Бот");
                }
                ImGui::PopID();
            }
        }
    }

    if (!tg.extracted_locations.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "ЛОКАЦИИ / ГОРОДА ИЗ TG (%zu):", tg.extracted_locations.size());
        for (size_t i = 0; i < tg.extracted_locations.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(8480 + i));
            if (ImGui::SmallButton((tg.extracted_locations[i] + " -> GEO граф").c_str())) {
                StartChainPivot(TargetKind::GeoInt, tg.extracted_locations[i], "tg:" + utils::ToLowerAscii(tg.username), "Локация из TG");
                active_tab_ = NavTab::LinkGraph;
            }
            ImGui::PopID();
        }
    }

    if (!tg.crypto_addresses.empty() || !tg.hashtags.empty() || !tg.external_domains.empty()) {
        ImGui::Spacing();
        if (!tg.crypto_addresses.empty()) {
            ImGui::TextColored(colors::NeonRed, "КРИПТОКОШЕЛЬКИ (%zu):", tg.crypto_addresses.size());
            for (const auto& c : tg.crypto_addresses) ImGui::BulletText("%s", c.c_str());
        }
        if (!tg.external_domains.empty()) {
            ImGui::TextColored(colors::NeonCyan, "ВНЕШНИЕ ДОМЕНЫ (%zu):", tg.external_domains.size());
            for (size_t i = 0; i < tg.external_domains.size(); ++i) {
                if (i > 0 && i % 4 != 0) ImGui::SameLine();
                ImGui::PushID(static_cast<int>(8520 + i));
                if (ImGui::SmallButton((tg.external_domains[i] + " -> Net + Граф").c_str())) {
                    StartChainPivot(TargetKind::DomainOrIp, tg.external_domains[i], "tg:" + utils::ToLowerAscii(tg.username), "Сайт в TG");
                }
                ImGui::PopID();
            }
        }
        if (!tg.hashtags.empty()) {
            std::string hline;
            for (size_t i = 0; i < tg.hashtags.size(); ++i) {
                if (i > 0) hline += " ";
                hline += tg.hashtags[i];
            }
            ImGui::TextColored(colors::TextMuted, "Хэштеги: %s", hline.c_str());
        }
    }

    if (!tg.recent_posts.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "ПОСЛЕДНИЕ ПУБЛИКАЦИИ КАНАЛА (%zu):", tg.recent_posts.size());
        ImGui::BeginChild("##TG_POSTS", ImVec2(0, 140.0f * ui_scale_), ImGuiChildFlags_Borders);
        for (const auto& post : tg.recent_posts) {
            ImGui::BulletText("%s", post.c_str());
        }
        ImGui::EndChild();
    }

    ImGui::Spacing();
    RenderPivotLinks(tg.osint_links);
    ImGui::EndChild();
    ImGui::PopStyleColor();

    if (active_tab_ == NavTab::TelegramRecon) {
        if (!s.dataset_hits.empty()) RenderDatasetHitsCard(s);
    }
}

void AppGui::RenderGeoMiniMap(const GeoIntIntel& gi, float width, float height) {
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 sz(std::max(120.0f, width), (std::max)(90.0f, height));
    const ImVec2 p1(p0.x + sz.x, p0.y + sz.y);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(p0, p1, IM_COL32(4, 4, 6, 250), 4.0f);
    dl->AddRect(p0, p1, IM_COL32(42, 42, 52, 220), 4.0f);
    dl->PushClipRect(p0, p1, true);

    auto project = [&](double lat, double lon) -> ImVec2 {
        float nx = static_cast<float>((lon + 180.0) / 360.0);
        float ny = static_cast<float>((82.0 - std::clamp(lat, -72.0, 82.0)) / 154.0);
        return ImVec2(p0.x + nx * sz.x, p0.y + ny * sz.y);
    };

    for (int lon = -150; lon <= 150; lon += 30) {
        float x = project(0.0, static_cast<double>(lon)).x;
        dl->AddLine(ImVec2(x, p0.y), ImVec2(x, p1.y), IM_COL32(25, 42, 65, 110));
    }
    for (int lat = -60; lat <= 60; lat += 30) {
        float y = project(static_cast<double>(lat), 0.0).y;
        dl->AddLine(ImVec2(p0.x, y), ImVec2(p1.x, y),
                    lat == 0 ? IM_COL32(0, 210, 255, 110) : IM_COL32(25, 42, 65, 110));
    }

    if (gi.solar_curve.size() >= 2) {
        for (size_t i = 0; i < gi.solar_curve.size(); ++i) {
            ImVec2 cp = project(gi.solar_curve[i].lat, gi.solar_curve[i].lon);
            dl->AddCircleFilled(cp, 2.0f * ui_scale_, IM_COL32(0, 229, 255, 185));
        }
    }

    for (const auto& rc : gi.regional_candidates) {
        ImVec2 rp = project(rc.lat, rc.lon);
        dl->AddCircle(rp, 5.0f * ui_scale_, IM_COL32(255, 184, 0, 210), 12, 1.3f);
    }

    for (const auto& mc : gi.matched_cities) {
        ImVec2 cp = project(mc.lat, mc.lon);
        dl->AddCircleFilled(cp, 4.0f * ui_scale_, IM_COL32(0, 210, 255, 240));
    }

    for (const auto& mp : gi.matched_places) {
        ImVec2 mpt = project(mp.lat, mp.lon);
        dl->AddCircleFilled(mpt, 4.5f * ui_scale_, IM_COL32(0, 255, 156, 255));
    }

    if (gi.geointel.ok) {
        for (size_t i = 0; i < gi.geointel.locations.size(); ++i) {
            const auto& gl = gi.geointel.locations[i];
            if (!gl.has_coord) continue;
            ImVec2 gp = project(gl.lat, gl.lon);
            ImU32 col = (gl.confidence == "High")
                ? IM_COL32(0, 255, 156, 255)
                : (gl.confidence == "Medium" ? IM_COL32(255, 184, 0, 255) : IM_COL32(255, 95, 118, 255));
            const float r = (i == 0 ? 7.0f : 5.5f) * ui_scale_;
            dl->AddQuadFilled(
                ImVec2(gp.x, gp.y - r),
                ImVec2(gp.x + r, gp.y),
                ImVec2(gp.x, gp.y + r),
                ImVec2(gp.x - r, gp.y),
                col);
            dl->AddQuad(
                ImVec2(gp.x, gp.y - r - 2.0f),
                ImVec2(gp.x + r + 2.0f, gp.y),
                ImVec2(gp.x, gp.y + r + 2.0f),
                ImVec2(gp.x - r - 2.0f, gp.y),
                IM_COL32(255, 255, 255, 200),
                1.2f);
            char tag[64];
            std::snprintf(tag, sizeof(tag), "#%zu %s", i + 1, gl.city.c_str());
            dl->AddText(ImVec2(gp.x + r + 4.0f, gp.y - 6.0f), col, tag);
        }
    }

    if (std::abs(gi.subsolar_lat) > 0.001 || std::abs(gi.subsolar_lon) > 0.001) {
        ImVec2 sun_p = project(gi.subsolar_lat, gi.subsolar_lon);
        dl->AddCircleFilled(sun_p, 6.0f * ui_scale_, IM_COL32(255, 220, 40, 235));
        dl->AddCircle(sun_p, 9.5f * ui_scale_, IM_COL32(255, 220, 40, 120), 16, 1.2f);
        dl->AddText(ImVec2(sun_p.x + 8.0f, sun_p.y - 6.0f), IM_COL32(255, 230, 90, 240), "SUN");
    }

    if (gi.has_solved_coord) {
        ImVec2 tp = project(gi.solved_lat, gi.solved_lon);
        dl->AddCircle(tp, 8.0f * ui_scale_, IM_COL32(255, 65, 108, 255), 16, 2.0f);
        dl->AddLine(ImVec2(tp.x - 11.0f, tp.y), ImVec2(tp.x + 11.0f, tp.y), IM_COL32(255, 65, 108, 255), 1.5f);
        dl->AddLine(ImVec2(tp.x, tp.y - 11.0f), ImVec2(tp.x, tp.y + 11.0f), IM_COL32(255, 65, 108, 255), 1.5f);
        char lbl[48];
        std::snprintf(lbl, sizeof(lbl), "%.2f, %.2f", gi.solved_lat, gi.solved_lon);
        dl->AddText(ImVec2(tp.x + 10.0f, tp.y - 7.0f), IM_COL32(0, 255, 156, 255), lbl);
    }

    dl->PopClipRect();
    ImGui::InvisibleButton("##GEO_MINIMAP_BTN", sz);
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Cyan: дуга Солнца | Amber: зона страны | Ромбы #1..#3: GeoIntel | SUN: зенит | Crosshair: цель");
    }
}

void AppGui::RenderGeoIntelConfigControls(const char* id_suffix) {
    ImGui::PushID(id_suffix);

    static constexpr const char* kModeLabels[] = {
        "Native GeoIntel (Gemini API)",
        "Vision API (Ollama / OpenRouter / LM Studio)",
        "External GeoIntel Web (geointel --web)",
        "External GeoIntel CLI (pip install geointel)",
        "Auto — БЕЗ API (Локальный Ollama / Эвристика / API)"
    };
    const int prev_mode = settings_.geointel_mode;
    ImGui::SetNextItemWidth(340.0f * ui_scale_);
    if (ImGui::Combo("Движок GeoIntel", &settings_.geointel_mode, kModeLabels, 5)) {
        if (settings_.geointel_mode == 0 &&
            (settings_.geointel_endpoint.empty() || settings_.geointel_endpoint.find("googleapis.com") == std::string::npos)) {
            settings_.geointel_endpoint = "https://generativelanguage.googleapis.com/v1beta/models";
            if (settings_.geointel_model.empty() || settings_.geointel_model.find("gemini") == std::string::npos) {
                settings_.geointel_model = "gemini-3-flash-preview";
            }
            SyncGeoIntelBuffersFromSettings();
        } else if (settings_.geointel_mode == 1 && prev_mode != 1 &&
                   settings_.geointel_endpoint.find("googleapis.com") != std::string::npos) {
            settings_.geointel_endpoint = "http://127.0.0.1:11434/v1/chat/completions";
            settings_.geointel_model = "gemma3:4b";
            SyncGeoIntelBuffersFromSettings();
        }
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(100.0f * ui_scale_);
    ImGui::SliderInt("Таймаут (с)", &settings_.geointel_timeout_sec, 15, 180);

    if (settings_.geointel_mode == 4) {
        ImGui::TextColored(colors::NeonGreen,
            "Авторежим БЕЗ API: автоматически ищет локальный Ollama (11434) -> LM Studio (1234) -> geointel --web -> GEMINI_API_KEY -> встроенная эвристика.");
    }

    const std::string env_key = geointel::GetEnvApiKey();
    ImGui::SetNextItemWidth(270.0f * ui_scale_);
    ImGuiInputTextFlags key_flags = geo_show_api_key_ ? ImGuiInputTextFlags_None : ImGuiInputTextFlags_Password;
    if (ImGui::InputTextWithHint(
            "API ключ",
            env_key.empty() ? "AIza... / sk-or-... (или задайте GEMINI_API_KEY)" : "Используется GEMINI_API_KEY из окружения",
            geointel_key_buf_,
            sizeof(geointel_key_buf_),
            key_flags)) {
        settings_.geointel_api_key = utils::Trim(geointel_key_buf_);
    }
    ImGui::SameLine();
    ImGui::Checkbox("Показать", &geo_show_api_key_);
    if (!env_key.empty() && utils::Trim(geointel_key_buf_).empty()) {
        ImGui::SameLine();
        DrawStatusPill("ENV: GEMINI_API_KEY", colors::NeonGreen);
    }

    ImGui::SetNextItemWidth(230.0f * ui_scale_);
    if (ImGui::InputTextWithHint("Модель", "gemini-2.5-flash / qwen2.5vl:7b", geointel_model_buf_, sizeof(geointel_model_buf_))) {
        settings_.geointel_model = utils::Trim(geointel_model_buf_);
    }
    if (settings_.geointel_mode == 0 || settings_.geointel_mode == 2) {
        ImGui::SameLine();
        if (ImGui::SmallButton("3-flash-preview")) {
            settings_.geointel_model = "gemini-3-flash-preview";
            SyncGeoIntelBuffersFromSettings();
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("3.1-flash-lite")) {
            settings_.geointel_model = "gemini-3.1-flash-lite";
            SyncGeoIntelBuffersFromSettings();
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("flash-lite-latest")) {
            settings_.geointel_model = "gemini-flash-lite-latest";
            SyncGeoIntelBuffersFromSettings();
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("3.1-pro-preview")) {
            settings_.geointel_model = "gemini-3.1-pro-preview";
            SyncGeoIntelBuffersFromSettings();
        }
    }

    if (settings_.geointel_mode == 0 || settings_.geointel_mode == 1) {
        ImGui::SetNextItemWidth(350.0f * ui_scale_);
        if (ImGui::InputTextWithHint("API Endpoint", "https://...", geointel_endpoint_buf_, sizeof(geointel_endpoint_buf_))) {
            settings_.geointel_endpoint = utils::Trim(geointel_endpoint_buf_);
        }
        if (settings_.geointel_mode == 1) {
            ImGui::SameLine();
            if (ImGui::SmallButton("OpenRouter")) {
                settings_.geointel_endpoint = "https://openrouter.ai/api/v1/chat/completions";
                settings_.geointel_model = "google/gemini-2.5-flash";
                SyncGeoIntelBuffersFromSettings();
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Ollama Local")) {
                settings_.geointel_endpoint = "http://127.0.0.1:11434/v1/chat/completions";
                settings_.geointel_model = "gemma3:4b";
                SyncGeoIntelBuffersFromSettings();
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("LM Studio")) {
                settings_.geointel_endpoint = "http://127.0.0.1:1234/v1/chat/completions";
                SyncGeoIntelBuffersFromSettings();
            }
        }
    } else if (settings_.geointel_mode == 2) {
        ImGui::SetNextItemWidth(300.0f * ui_scale_);
        if (ImGui::InputTextWithHint("GeoIntel Web URL", "http://127.0.0.1:5000", geointel_web_url_buf_, sizeof(geointel_web_url_buf_))) {
            settings_.geointel_web_url = utils::Trim(geointel_web_url_buf_);
        }
        ImGui::SameLine();
        ImGui::TextColored(colors::TextMuted, "Запуск сервера: geointel --web");
    } else if (settings_.geointel_mode == 3) {
        ImGui::SetNextItemWidth(260.0f * ui_scale_);
        if (ImGui::InputTextWithHint("Команда CLI", "geointel", geointel_cli_buf_, sizeof(geointel_cli_buf_))) {
            settings_.geointel_cli_path = utils::Trim(geointel_cli_buf_);
        }
        ImGui::SameLine();
        ImGui::TextColored(colors::TextMuted, "Fallback: python -m geointel");
    }

    ImGui::Checkbox("Отправлять в GeoIntel только выделенный кроп (иначе всё фото)", &geo_geointel_use_crop_);

    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 0.56f, 0.36f, 0.94f));
    if (ImGui::SmallButton("Автонастройка (setup_geointel.bat)")) {
        const std::string bat = geointel::ResolveSetupScriptPath();
        if (!bat.empty() && utils::OpenUrlInBrowser(bat)) {
            status_toast_ = "Запущен мастер настройки setup_geointel.bat";
        } else {
            status_toast_ = "Запустите setup_geointel.bat в папке проекта OSINT-Search";
        }
        toast_timer_ = 3.0f;
    }
    ImGui::PopStyleColor();
    ImGui::SameLine();
    if (ImGui::SmallButton("Перезагрузить конфиг")) {
        geointel::LoadGeoIntelConfig(settings_);
        SyncGeoIntelBuffersFromSettings();
        StartGeoIntelProbe();
        status_toast_ = "Конфиг GeoIntel перезагружен";
        toast_timer_ = 2.0f;
    }
    ImGui::SameLine();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 0.42f, 0.52f, 0.90f));
    if (ImGui::SmallButton("Сохранить конфиг")) {
        SyncGeoIntelSettingsFromBuffers();
        std::string err;
        if (geointel::SaveGeoIntelConfig(settings_, "", &err)) {
            status_toast_ = "Конфиг GeoIntel сохранён в config/geointel_config.json";
        } else {
            status_toast_ = "Ошибка сохранения: " + err;
        }
        toast_timer_ = 2.5f;
    }
    ImGui::PopStyleColor();
    ImGui::SameLine();
    const bool probing = geointel_probing_.load();
    if (ImGui::SmallButton(probing ? "Проверка..." : "Проверить связь")) {
        StartGeoIntelProbe();
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Ключ AI Studio")) {
        utils::OpenUrlInBrowser("https://aistudio.google.com/apikey");
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("atiilla/GeoIntel")) {
        utils::OpenUrlInBrowser("https://github.com/atiilla/GeoIntel");
    }

    geointel::GeoIntelProbeResult probe_copy;
    {
        std::lock_guard<std::mutex> lock(geointel_probe_mtx_);
        probe_copy = geointel_probe_result_;
    }
    if (!probe_copy.status_text.empty()) {
        ImGui::SameLine();
        DrawStatusPill(probe_copy.available ? "ONLINE" : "CHECK", probe_copy.available ? colors::NeonGreen : colors::NeonAmber);
        ImGui::TextColored(probe_copy.available ? colors::NeonGreen : colors::NeonAmber, "%s", probe_copy.status_text.c_str());
    }

    ImGui::PopID();
}

void AppGui::RenderTabGeoInt(const ScanSession& s, bool scanning) {
    if (active_tab_ == NavTab::GeoInt) {
        DrawSectionHeader("08", "GEOINT, GEOINTEL VISION ENGINE, SOLAR CHRONOLOCATION & POI FINDER", mono_font_);

        if (ImGui::Button("Выбрать фото...##GEO")) {
            pending_dialog_ = PendingDialog::OpenImage;
        }
        ImGui::SameLine();
        if (ImGui::Button("Ctrl+V фото##GEO")) {
            image::LoadedImage clip_img;
            std::string err;
            if (image::LoadImageFromClipboard(hwnd_, clip_img, &err)) {
                ApplyLoadedImage(std::move(clip_img));
            } else {
                image_load_error_ = err;
            }
        }
        ImGui::SameLine();
        ImGui::RadioButton("Кроп (OCR / Lens)", &geo_canvas_mode_, 0);
        ImGui::SameLine();
        ImGui::RadioButton("Тень (3 клика)", &geo_canvas_mode_, 1);
        ImGui::SameLine();
        if (ImGui::Button("Сбросить тень")) {
            shadow_pts_count_ = 0;
            RefreshLiveGeoPreview();
        }
        ImGui::SameLine();
        if (ImGui::Button("Сейчас (Время UTC+)")) {
            std::time_t now_t = std::time(nullptr);
            std::tm tm_loc{};
            localtime_s(&tm_loc, &now_t);
            geo_date_[0] = tm_loc.tm_year + 1900;
            geo_date_[1] = tm_loc.tm_mon + 1;
            geo_date_[2] = tm_loc.tm_mday;
            geo_time_[0] = tm_loc.tm_hour;
            geo_time_[1] = tm_loc.tm_min;
            geo_time_[2] = tm_loc.tm_sec;
            RefreshLiveGeoPreview();
        }
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, geo_show_geointel_cfg_ ? ImVec4(0.06f, 0.36f, 0.48f, 0.92f) : ImVec4(0.10f, 0.16f, 0.24f, 0.90f));
        if (ImGui::Button(geo_show_geointel_cfg_ ? "Скрыть GeoIntel API" : "Настройки GeoIntel")) {
            geo_show_geointel_cfg_ = !geo_show_geointel_cfg_;
        }
        ImGui::PopStyleColor();

        ImGui::SetNextItemWidth(300.0f * ui_scale_);
        bool enter_go = ImGui::InputTextWithHint(
            "##GEO_CLUES",
            "Зацепка: вывеска, улица, здание, ориентир, город...",
            geo_clues_buf_,
            sizeof(geo_clues_buf_),
            ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        bool country_chg = RenderCountryCombo("##GEO_COUNTRY", settings_.country, 140.0f * ui_scale_);
        if (country_chg) RefreshLiveGeoPreview();
        ImGui::SameLine();
        ImGui::Checkbox("GeoIntel", &geo_run_geointel_);
        ImGui::SameLine();
        ImGui::Checkbox("OCR", &geo_run_ocr_);
        ImGui::SameLine();
        ImGui::Checkbox("Reverse", &geo_upload_crop_);
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 0.55f, 0.36f, 0.92f));
        if (ImGui::Button(scanning ? "Анализ..." : "Определить локацию") || enter_go) {
            geoint::GeoIntRequest req = BuildGeoIntRequest();
            req.explicit_geointel_run = geo_run_geointel_;
            StartGeoIntScan(req);
        }
        ImGui::PopStyleColor();
        ImGui::SameLine();
        if (ImGui::Button("Город -> Граф [09]")) {
            std::string city_q = utils::Trim(geo_clues_buf_);
            if (city_q.empty() && s.has_geoint) {
                if (s.geoint.geointel.ok && !s.geoint.geointel.locations.empty()) {
                    city_q = s.geoint.geointel.locations.front().city;
                } else if (!s.geoint.matched_places.empty()) {
                    city_q = !s.geoint.matched_places.front().city.empty()
                        ? s.geoint.matched_places.front().city
                        : s.geoint.matched_places.front().name;
                } else if (!s.geoint.matched_cities.empty()) {
                    city_q = s.geoint.matched_cities.front().label;
                    const size_t sp = city_q.find(" (");
                    if (sp != std::string::npos) city_q.resize(sp);
                }
            }
            if (!city_q.empty()) {
                StartChainPivot(TargetKind::GeoInt, city_q, SessionRootNodeKey(s), "Город GEOINT");
            } else {
                status_toast_ = "Введите город или выполните GEOINT-поиск";
                toast_timer_ = 2.0f;
            }
        }

        ImGui::SetNextItemWidth(250.0f * ui_scale_);
        ImGui::InputTextWithHint("##GEO_CTX", "Контекст GeoIntel (--context): лето 2024, Европа...", geo_context_buf_, sizeof(geo_context_buf_));
        ImGui::SameLine();
        ImGui::SetNextItemWidth(205.0f * ui_scale_);
        ImGui::InputTextWithHint("##GEO_GUESS", "Предположение (--guess): Минск / СНГ", geo_guess_buf_, sizeof(geo_guess_buf_));
        ImGui::SameLine();
        ImGui::SetNextItemWidth(240.0f * ui_scale_);
        ImGui::InputTextWithHint("##GEO_URL", "Или URL фото (https://...)", geo_img_url_buf_, sizeof(geo_img_url_buf_));
        ImGui::SameLine();
        const bool key_ok = !geointel::EffectiveApiKey(settings_).empty() ||
                            settings_.geointel_mode == 1 ||
                            settings_.geointel_mode == 2 ||
                            settings_.geointel_mode == 3 ||
                            settings_.geointel_mode == 4;
        static constexpr const char* kShortMode[] = {"Gemini API", "Vision API", "Web Bridge", "CLI Bridge", "Auto (No API)"};
        DrawStatusPill(
            kShortMode[std::clamp(settings_.geointel_mode, 0, 4)],
            key_ok ? colors::NeonCyan : colors::NeonAmber);

        if (geo_show_geointel_cfg_) {
            ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCardAccent);
            ImGui::BeginChild("##GEOINTEL_CFG_BOX", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
            ImGui::TextColored(colors::NeonCyan, "GEOINTEL ENGINE // НАСТРОЙКИ ПОДКЛЮЧЕНИЯ (atiilla/GeoIntel)");
            ImGui::Separator();
            RenderGeoIntelConfigControls("##GEO_TAB");
            ImGui::EndChild();
            ImGui::PopStyleColor();
        }

        bool solar_dirty = false;
        ImGui::SetNextItemWidth(165.0f * ui_scale_);
        if (ImGui::InputInt3("Дата Г/М/Д", geo_date_)) solar_dirty = true;
        ImGui::SameLine();
        ImGui::SetNextItemWidth(155.0f * ui_scale_);
        if (ImGui::InputInt3("Время Ч/М/С", geo_time_)) solar_dirty = true;
        ImGui::SameLine();
        ImGui::SetNextItemWidth(70.0f * ui_scale_);
        if (ImGui::DragFloat("UTC+", &geo_utc_offset_h_, 0.5f, -12.0f, 14.0f, "%.1f")) solar_dirty = true;
        ImGui::SameLine();
        ImGui::SetNextItemWidth(95.0f * ui_scale_);
        if (ImGui::SliderFloat("Перспектива", &geo_tilt_factor_, 0.6f, 2.2f, "%.2fx")) solar_dirty = true;
        ImGui::SameLine();
        if (ImGui::Checkbox("Азимут тени", &geo_use_compass_)) solar_dirty = true;
        if (geo_use_compass_) {
            ImGui::SameLine();
            ImGui::SetNextItemWidth(135.0f * ui_scale_);
            if (ImGui::SliderFloat("##GEO_AZ", &geo_shadow_compass_deg_, 0.0f, 359.0f, "%.0f deg")) {
                solar_dirty = true;
            }
        }

        if (ImGui::Checkbox("Пропорция H:L", &geo_use_manual_ratio_)) solar_dirty = true;
        if (geo_use_manual_ratio_) {
            ImGui::SameLine();
            ImGui::SetNextItemWidth(65.0f * ui_scale_);
            if (ImGui::DragFloat("H", &geo_manual_h_, 0.1f, 0.1f, 100.0f, "%.1f")) solar_dirty = true;
            ImGui::SameLine();
            ImGui::SetNextItemWidth(65.0f * ui_scale_);
            if (ImGui::DragFloat("L", &geo_manual_l_, 0.1f, 0.1f, 100.0f, "%.1f")) solar_dirty = true;
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("1:1 (45°)")) {
            geo_use_manual_ratio_ = true; geo_manual_h_ = 1.0f; geo_manual_l_ = 1.0f; solar_dirty = true;
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("2:1 (63°)")) {
            geo_use_manual_ratio_ = true; geo_manual_h_ = 2.0f; geo_manual_l_ = 1.0f; solar_dirty = true;
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("1:2 (26.6°)")) {
            geo_use_manual_ratio_ = true; geo_manual_h_ = 1.0f; geo_manual_l_ = 2.0f; solar_dirty = true;
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("1:3 (18.4°)")) {
            geo_use_manual_ratio_ = true; geo_manual_h_ = 1.0f; geo_manual_l_ = 3.0f; solar_dirty = true;
        }
        if (solar_dirty) RefreshLiveGeoPreview();

        ImGui::Spacing();
        const float avail_h = ImGui::GetContentRegionAvail().y;
        const float geo_total_w = ImGui::GetContentRegionAvail().x;
        if (geo_split_left_w_ <= 10.0f) geo_split_left_w_ = geo_total_w * 0.47f;
        geo_split_left_w_ = std::clamp(geo_split_left_w_, 250.0f * ui_scale_, (std::max)(270.0f * ui_scale_, geo_total_w - 260.0f * ui_scale_));

        ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
        ImGui::BeginChild("##GEO_LEFT_PANE", ImVec2(geo_split_left_w_, avail_h), ImGuiChildFlags_Borders);
        if (geo_canvas_mode_ == 1) {
            const char* hint = "Клик [1]: верх любого вертикального объекта (столб, здание, предмет)";
            if (shadow_pts_count_ == 1) hint = "Клик [2]: основание объекта (начало тени)";
            else if (shadow_pts_count_ == 2) hint = "Клик [3]: кончик тени на земле / поверхности";
            else if (shadow_pts_count_ >= 3) hint = "Готово! (клик по фото начнет новую разметку тени)";
            ImGui::TextColored(colors::NeonAmber, "%s", hint);
        } else {
            ImGui::TextColored(colors::NeonCyan, "ВЫДЕЛЕНИЕ ОБЛАСТИ (вывеска, здание, номер авто, логотип, фон)");
        }
        ImGui::Separator();

        const float geo_inner_h = (std::max)(220.0f, ImGui::GetContentRegionAvail().y);
        if (geo_img_area_h_ <= 10.0f) geo_img_area_h_ = (std::max)(140.0f, geo_inner_h - 175.0f * ui_scale_);
        geo_img_area_h_ = std::clamp(geo_img_area_h_, 110.0f * ui_scale_, (std::max)(120.0f * ui_scale_, geo_inner_h - 95.0f * ui_scale_));
        const float img_area_h = geo_img_area_h_;
        if (loaded_image_.rgba.empty() || !image_srv_) {
            ImGui::BeginChild("##GEO_NO_IMG", ImVec2(0, img_area_h), ImGuiChildFlags_None);
            ImGui::TextColored(colors::TextMuted, "Работает для любого места с минимальными данными (даже без EXIF/GPS):");
            ImGui::Spacing();
            ImGui::BulletText("1) GeoIntel Vision (atiilla/GeoIntel): 8 категорий визуальных признаков -> топ-3 локации с координатами.");
            ImGui::BulletText("2) Поддерживаются Native Gemini API, OpenRouter/Ollama, сервер 'geointel --web' и CLI 'geointel'.");
            ImGui::BulletText("3) Кроп-область (вывеска/дом) -> WinRT OCR + Google Lens + OSM, или 3 точки тени -> солнечная дуга.");
            ImGui::BulletText("4) Можно вставить URL фото (https://...), задать --context / --guess или ввести текстовую зацепку.");
            ImGui::EndChild();
        } else {
            const float max_w = (std::max)(64.0f, ImGui::GetContentRegionAvail().x - 8.0f);
            const float max_h = (std::max)(64.0f, img_area_h - 24.0f);
            const float aspect = static_cast<float>(loaded_image_.width) / static_cast<float>(std::max(1, loaded_image_.height));
            float draw_w = max_w;
            float draw_h = draw_w / (std::max)(0.05f, aspect);
            if (draw_h > max_h) {
                draw_h = max_h;
                draw_w = draw_h * aspect;
            }

            const ImVec2 img_p0 = ImGui::GetCursorScreenPos();
            const ImVec2 img_p1(img_p0.x + draw_w, img_p0.y + draw_h);
            ImDrawList* dl = ImGui::GetWindowDrawList();

            ImGui::Image(static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(image_srv_)), ImVec2(draw_w, draw_h));
            ImGui::SetCursorScreenPos(img_p0);
            ImGui::InvisibleButton("##GEO_CANVAS_BTN", ImVec2(draw_w, draw_h), ImGuiButtonFlags_MouseButtonLeft);

            if (geo_canvas_mode_ == 0) {
                if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                    const ImVec2 m = ImGui::GetIO().MousePos;
                    drag_start_norm_.x = std::clamp((m.x - img_p0.x) / draw_w, 0.0f, 1.0f);
                    drag_start_norm_.y = std::clamp((m.y - img_p0.y) / draw_h, 0.0f, 1.0f);
                    dragging_crop_ = true;
                }
                if (dragging_crop_) {
                    if (ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
                        const ImVec2 m = ImGui::GetIO().MousePos;
                        float cx = std::clamp((m.x - img_p0.x) / draw_w, 0.0f, 1.0f);
                        float cy = std::clamp((m.y - img_p0.y) / draw_h, 0.0f, 1.0f);
                        crop_rect_.x0 = (std::min)(drag_start_norm_.x, cx);
                        crop_rect_.y0 = (std::min)(drag_start_norm_.y, cy);
                        crop_rect_.x1 = (std::max)(drag_start_norm_.x, cx);
                        crop_rect_.y1 = (std::max)(drag_start_norm_.y, cy);
                    } else {
                        dragging_crop_ = false;
                        if ((crop_rect_.x1 - crop_rect_.x0) < 0.02f || (crop_rect_.y1 - crop_rect_.y0) < 0.02f) {
                            crop_rect_ = {0.0f, 0.0f, 1.0f, 1.0f};
                        }
                        RefreshLiveGeoPreview();
                    }
                }
                const bool has_crop = (crop_rect_.x0 > 0.01f || crop_rect_.y0 > 0.01f || crop_rect_.x1 < 0.99f || crop_rect_.y1 < 0.99f);
                if (has_crop) {
                    const ImVec2 r0(img_p0.x + crop_rect_.x0 * draw_w, img_p0.y + crop_rect_.y0 * draw_h);
                    const ImVec2 r1(img_p0.x + crop_rect_.x1 * draw_w, img_p0.y + crop_rect_.y1 * draw_h);
                    dl->AddRectFilled(img_p0, ImVec2(img_p1.x, r0.y), IM_COL32(0, 0, 0, 120));
                    dl->AddRectFilled(ImVec2(img_p0.x, r1.y), img_p1, IM_COL32(0, 0, 0, 120));
                    dl->AddRectFilled(ImVec2(img_p0.x, r0.y), ImVec2(r0.x, r1.y), IM_COL32(0, 0, 0, 120));
                    dl->AddRectFilled(ImVec2(r1.x, r0.y), ImVec2(img_p1.x, r1.y), IM_COL32(0, 0, 0, 120));
                    dl->AddRect(r0, r1, IM_COL32(0, 255, 156, 255), 0.0f, 0, 2.0f);
                }
            } else {
                if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                    const ImVec2 m = ImGui::GetIO().MousePos;
                    ImVec2 npt(std::clamp((m.x - img_p0.x) / draw_w, 0.0f, 1.0f),
                               std::clamp((m.y - img_p0.y) / draw_h, 0.0f, 1.0f));
                    if (shadow_pts_count_ >= 3) shadow_pts_count_ = 0;
                    shadow_pts_norm_[shadow_pts_count_++] = npt;
                    geo_use_manual_ratio_ = false;
                    RefreshLiveGeoPreview();
                }
            }

            if (shadow_pts_count_ >= 1) {
                ImVec2 s0(img_p0.x + shadow_pts_norm_[0].x * draw_w, img_p0.y + shadow_pts_norm_[0].y * draw_h);
                dl->AddCircleFilled(s0, 5.0f, IM_COL32(0, 229, 255, 255));
                dl->AddText(ImVec2(s0.x + 7.0f, s0.y - 7.0f), IM_COL32(0, 229, 255, 255), "1:TOP");
                if (shadow_pts_count_ >= 2) {
                    ImVec2 s1(img_p0.x + shadow_pts_norm_[1].x * draw_w, img_p0.y + shadow_pts_norm_[1].y * draw_h);
                    dl->AddLine(s0, s1, IM_COL32(0, 229, 255, 255), 2.5f);
                    dl->AddCircleFilled(s1, 5.0f, IM_COL32(0, 255, 156, 255));
                    dl->AddText(ImVec2(s1.x + 7.0f, s1.y - 7.0f), IM_COL32(0, 255, 156, 255), "2:BASE");
                    if (shadow_pts_count_ >= 3) {
                        ImVec2 s2(img_p0.x + shadow_pts_norm_[2].x * draw_w, img_p0.y + shadow_pts_norm_[2].y * draw_h);
                        dl->AddLine(s1, s2, IM_COL32(255, 184, 0, 255), 2.5f);
                        dl->AddCircleFilled(s2, 5.5f, IM_COL32(255, 65, 108, 255));
                        dl->AddText(ImVec2(s2.x + 7.0f, s2.y - 7.0f), IM_COL32(255, 184, 0, 255), "3:TIP");
                    }
                }
            }

            if (geo_live_preview_.shadow_measured) {
                ImGui::TextColored(colors::NeonGreen,
                                   "Угол Солнца: %.2f deg | H=%.0fpx / L=%.0fpx",
                                   geo_live_preview_.solar_elevation_deg,
                                   geo_live_preview_.object_height_px,
                                   geo_live_preview_.shadow_length_px);
            } else {
                ImGui::TextColored(colors::TextMuted, "Изображение: %d x %d px", loaded_image_.width, loaded_image_.height);
            }
        }

        DrawHSplitter("##GEO_MAP_HSPLIT", geo_img_area_h_, 110.0f * ui_scale_, 90.0f * ui_scale_, geo_inner_h, 0.0f, (std::max)(140.0f, geo_inner_h - 175.0f * ui_scale_));
        const GeoIntIntel& map_gi = s.has_geoint ? s.geoint : geo_live_preview_;
        RenderGeoMiniMap(map_gi, ImGui::GetContentRegionAvail().x, ImGui::GetContentRegionAvail().y);
        ImGui::EndChild();
        ImGui::PopStyleColor();

        ImGui::SameLine(0.0f, 0.0f);
        DrawVSplitter("##GEO_VSPLIT", geo_split_left_w_, 250.0f * ui_scale_, 260.0f * ui_scale_, geo_total_w, avail_h, geo_total_w * 0.47f);
        ImGui::SameLine(0.0f, 0.0f);
    }

    const GeoIntIntel& g = s.has_geoint ? s.geoint : geo_live_preview_;
    const bool has_any = s.has_geoint || g.has_solved_coord || g.shadow_measured || !g.lighting_verdict.empty();

    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##GEO_RESULTS_PANE",
                      active_tab_ == NavTab::GeoInt ? ImVec2(0, ImGui::GetContentRegionAvail().y) : ImVec2(0, 0),
                      ImGuiChildFlags_Borders | (active_tab_ == NavTab::GeoInt ? ImGuiChildFlags_None : ImGuiChildFlags_AutoResizeY));
    ImGui::TextColored(colors::NeonCyan, s.has_geoint ? "GEOINT DOSSIER" : "LIVE SOLAR & LIGHTING TELEMETRY");
    ImGui::Separator();

    if (!has_any) {
        ImGui::TextColored(colors::TextMuted, "Откройте фото (файл, Ctrl+V или URL) или укажите текстовую подсказку, затем нажмите «Определить локацию».");
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "Встроенный движок GeoIntel (методология atiilla/GeoIntel):");
        ImGui::BulletText("Native Gemini API (GEMINI_API_KEY / gemini-2.5-flash / gemini-3-flash-preview)");
        ImGui::BulletText("Vision API (OpenRouter, локальный Ollama qwen2.5vl / LM Studio)");
        ImGui::BulletText("Прямой мост к atiilla/GeoIntel Web (geointel --web) или CLI (pip install geointel)");
        ImGui::BulletText("Автосверка координат с EXIF GPS, солнечной дугой и OpenStreetMap Nominatim");
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.0f, 0.56f, 0.36f, 0.94f));
        if (ImGui::SmallButton("Автонастройка БЕЗ API (setup_geointel.bat)##WELCOME")) {
            const std::string bat = geointel::ResolveSetupScriptPath();
            if (!bat.empty() && utils::OpenUrlInBrowser(bat)) {
                status_toast_ = "Запущен мастер настройки setup_geointel.bat";
            } else {
                status_toast_ = "Запустите setup_geointel.bat в папке проекта OSINT-Search";
            }
            toast_timer_ = 3.0f;
        }
        ImGui::PopStyleColor();
        ImGui::SameLine();
        if (ImGui::SmallButton("Открыть настройки GeoIntel##WELCOME")) {
            geo_show_geointel_cfg_ = true;
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
        return;
    }

        if (g.has_solved_coord) {
            if (mono_big_font_) ImGui::PushFont(mono_big_font_);
            ImGui::TextColored(colors::NeonGreen, "%.5f, %.5f", g.solved_lat, g.solved_lon);
            if (mono_big_font_) ImGui::PopFont();
            ImGui::SameLine();
            const char* pill_lbl = g.has_exif_gps ? "EXIF GPS"
                : (g.geointel.ok ? "GEOINTEL VISION"
                : (g.shadow_measured ? "SOLAR ESTIMATE" : "OSM POI"));
            DrawStatusPill(pill_lbl, (g.has_exif_gps || g.geointel.ok) ? colors::NeonGreen : colors::NeonAmber);
            if (!g.confidence_note.empty()) {
                ImGui::TextColored(colors::TextMuted, "%s", g.confidence_note.c_str());
            }
            char coord_buf[64];
            std::snprintf(coord_buf, sizeof(coord_buf), "%.6f, %.6f", g.solved_lat, g.solved_lon);
            if (ImGui::SmallButton("Открыть в Google Maps")) {
                utils::OpenUrlInBrowser(geoint::BuildGoogleMapsUrl(g.solved_lat, g.solved_lon));
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Street View")) {
                utils::OpenUrlInBrowser(geoint::BuildStreetViewUrl(g.solved_lat, g.solved_lon));
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Yandex Maps")) {
                utils::OpenUrlInBrowser(geoint::BuildYandexMapsUrl(g.solved_lat, g.solved_lon));
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("SunCalc 3D")) {
                utils::OpenUrlInBrowser(geoint::BuildSunCalcUrl(
                    g.solved_lat, g.solved_lon, geo_date_[0], geo_date_[1], geo_date_[2], geo_time_[0], geo_time_[1]));
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy Lat,Lon")) {
                CopyToClipboard(coord_buf, status_toast_, toast_timer_);
            }
        }

        if (g.geointel.attempted) {
            ImGui::Spacing();
            ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCardAccent);
            ImGui::BeginChild("##GEOINTEL_RES_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);
            const ImVec2 cp0 = ImGui::GetWindowPos();
            const ImVec2 csz = ImGui::GetWindowSize();
            ImGui::GetWindowDrawList()->AddRectFilled(
                cp0, ImVec2(cp0.x + 4.0f, cp0.y + csz.y),
                g.geointel.ok ? IM_COL32(0, 232, 150, 255) : IM_COL32(255, 95, 118, 255), 2.0f);

            ImGui::TextColored(colors::NeonCyan, "GEOINTEL ANALYSIS // %s", g.geointel.backend_used.c_str());
            ImGui::SameLine();
            if (g.geointel.ok) {
                char lat_pill[48];
                std::snprintf(lat_pill, sizeof(lat_pill), "OK %.1fs", static_cast<double>(g.geointel.latency_ms) / 1000.0);
                DrawStatusPill(lat_pill, colors::NeonGreen);
                if (ImGui::SmallButton("Copy GeoIntel JSON")) {
                    CopyToClipboard(geointel::FormatGeoIntelJson(g.geointel), status_toast_, toast_timer_);
                }
            } else {
                DrawStatusPill("ERROR", colors::NeonRed);
                if (ImGui::SmallButton("Автонастройка (setup_geointel.bat)##ERR")) {
                    const std::string bat = geointel::ResolveSetupScriptPath();
                    if (!bat.empty()) utils::OpenUrlInBrowser(bat);
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Настройки GeoIntel##ERR")) {
                    geo_show_geointel_cfg_ = true;
                }
            }
            ImGui::Separator();

            if (!g.geointel.ok) {
                ImGui::PushTextWrapPos(0.0f);
                ImGui::TextColored(colors::NeonRed, "%s", g.geointel.error_message.c_str());
                ImGui::Spacing();
                ImGui::TextColored(colors::TextMuted,
                    "Поддерживаются: Native Gemini API (gemini-3-flash-preview / gemini-3.1-flash-lite), локальный Ollama без API, сервер 'geointel --web' или CLI 'geointel'.");
                ImGui::PopTextWrapPos();
            } else {
                if (!g.geointel.interpretation.empty()) {
                    ImGui::TextColored(colors::TextMuted, "Аналитическая сводка (8 категорий визуальных признаков):");
                    ImGui::PushTextWrapPos(0.0f);
                    ImGui::TextUnformatted(g.geointel.interpretation.c_str());
                    ImGui::PopTextWrapPos();
                }
                if (!g.geointel.cross_check_note.empty()) {
                    ImGui::Spacing();
                    ImGui::TextColored(colors::NeonCyan, ">> %s", g.geointel.cross_check_note.c_str());
                }
                ImGui::Spacing();
                for (size_t i = 0; i < g.geointel.locations.size(); ++i) {
                    const auto& loc = g.geointel.locations[i];
                    ImGui::PushID(static_cast<int>(9400 + i));
                    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
                    ImGui::BeginChild("##GILOC_ITEM", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);

                    const ImVec4 ccol = (loc.confidence == "High")
                        ? colors::NeonGreen
                        : (loc.confidence == "Medium" ? colors::NeonAmber : colors::NeonRed);
                    char badge[32];
                    std::snprintf(badge, sizeof(badge), "#%zu %s (%d%%)", i + 1, loc.confidence.c_str(), loc.confidence_pct);
                    DrawStatusPill(badge, ccol);
                    ImGui::SameLine();
                    std::string title = loc.city;
                    if (!loc.state.empty() && loc.state != loc.city) title += ", " + loc.state;
                    if (!loc.country.empty()) title += ", " + loc.country;
                    ImGui::TextColored(colors::TextPrimary, "%s", title.c_str());

                    if (loc.has_coord) {
                        ImGui::SameLine();
                        ImGui::TextColored(colors::NeonCyan, " [%.5f, %.5f]", loc.lat, loc.lon);
                    }
                    if (!loc.osm_verified_address.empty()) {
                        ImGui::TextColored(colors::NeonGreen, "OSM: %s", loc.osm_verified_address.c_str());
                    }
                    if (!loc.explanation.empty()) {
                        ImGui::PushTextWrapPos(0.0f);
                        ImGui::TextColored(colors::TextMuted, "%s", loc.explanation.c_str());
                        ImGui::PopTextWrapPos();
                    }
                    if (loc.has_coord) {
                        if (ImGui::SmallButton("Google Maps")) utils::OpenUrlInBrowser(loc.maps_url);
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Street View")) utils::OpenUrlInBrowser(loc.street_view_url);
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Yandex Maps")) utils::OpenUrlInBrowser(loc.yandex_url);
                        ImGui::SameLine();
                        if (ImGui::SmallButton("SunCalc 3D")) {
                            utils::OpenUrlInBrowser(geoint::BuildSunCalcUrl(
                                loc.lat, loc.lon, geo_date_[0], geo_date_[1], geo_date_[2], geo_time_[0], geo_time_[1]));
                        }
                        ImGui::SameLine();
                        char ctmp[64];
                        std::snprintf(ctmp, sizeof(ctmp), "%.6f, %.6f", loc.lat, loc.lon);
                        if (ImGui::SmallButton("Copy")) {
                            CopyToClipboard(ctmp, status_toast_, toast_timer_);
                        }
                        ImGui::SameLine();
                    }
                    if (ImGui::SmallButton("В граф / Соцсети")) {
                        const std::string city_pivot = (loc.city != "Unknown" && !loc.city.empty()) ? loc.city : loc.country;
                        StartChainPivot(TargetKind::GeoInt, city_pivot, SessionRootNodeKey(s), "GeoIntel локация");
                    }

                    ImGui::EndChild();
                    ImGui::PopStyleColor();
                    ImGui::PopID();
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor();
        } else if (active_tab_ == NavTab::GeoInt && settings_.geointel_mode == 0 && geointel::EffectiveApiKey(settings_).empty()) {
            ImGui::Spacing();
            ImGui::TextColored(colors::NeonAmber,
                "GeoIntel Vision готов: укажите Gemini API ключ, локальный Ollama или сервер 'geointel --web'.");
            ImGui::SameLine();
            if (ImGui::SmallButton("Настроить GeoIntel##HINT")) {
                geo_show_geointel_cfg_ = true;
            }
        }

    ImGui::Spacing();
    if (ImGui::BeginTable("##GEO_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Параметр", ImGuiTableColumnFlags_WidthFixed, 155.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Действие", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        if (!g.resolved_address.empty()) {
            KeyValueRow("Адрес (OSM)", g.resolved_address, status_toast_, toast_timer_, 951, &colors::NeonGreen);
        }
        if (g.shadow_measured) {
            char sbuf[96];
            std::snprintf(sbuf, sizeof(sbuf), "%.2f deg | Зенит Солнца: %.2f, %.2f",
                          g.solar_elevation_deg, g.subsolar_lat, g.subsolar_lon);
            KeyValueRow("Высота Солнца", sbuf, status_toast_, toast_timer_, 952, &colors::NeonCyan);
        } else {
            char sbuf[96];
            std::snprintf(sbuf, sizeof(sbuf), "%.2f, %.2f (склонение %.2f deg)",
                          g.subsolar_lat, g.subsolar_lon, g.solar_declination_deg);
            KeyValueRow("Зенит Солнца (UTC)", sbuf, status_toast_, toast_timer_, 952);
        }
        if (!g.lighting_verdict.empty()) {
            char lbuf[160];
            std::snprintf(lbuf, sizeof(lbuf), "%s (~%.0f K, свет с %.0f deg)",
                          g.lighting_verdict.c_str(), g.color_temp_kelvin, g.estimated_light_dir_deg);
            KeyValueRow("Свет и температура", lbuf, status_toast_, toast_timer_, 953);
        }
        if (!g.exif_datetime.empty()) {
            KeyValueRow("EXIF Дата / Offset", g.exif_datetime + " (" + g.exif_utc_offset + ")", status_toast_, toast_timer_, 954);
        } else if (!g.file_timestamp.empty()) {
            KeyValueRow("Дата файла (ОС)", g.file_timestamp, status_toast_, toast_timer_, 954);
        }
        if (!g.camera_info.empty()) {
            KeyValueRow("Камера", g.camera_info, status_toast_, toast_timer_, 955);
        }
        if (!g.query_used.empty()) {
            KeyValueRow("Поисковый запрос", g.query_used, status_toast_, toast_timer_, 956);
        }
        ImGui::EndTable();
    }

    if (!g.ocr_lines.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "ТЕКСТ С ФОТО (WinRT OCR — клик подставляет в поиск):");
        for (size_t i = 0; i < g.ocr_lines.size(); ++i) {
            if (i > 0 && i % 3 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(9600 + i));
            if (ImGui::SmallButton(g.ocr_lines[i].c_str())) {
                std::snprintf(geo_clues_buf_, sizeof(geo_clues_buf_), "%s", g.ocr_lines[i].c_str());
            }
            ImGui::PopID();
        }
    }

    if (!g.extracted_phone_hints.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "ТЕЛЕФОНЫ / РЕГИОН ИЗ ТЕКСТА:");
        for (const auto& ph : g.extracted_phone_hints) {
            ImGui::BulletText("%s", ph.c_str());
        }
    }

    if (!g.matched_cities.empty() && !g.has_exif_gps) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "ПОДХОДЯЩИЕ ГОРОДА НА СОЛНЕЧНОЙ ДУГЕ (%zu):", g.matched_cities.size());
        for (size_t i = 0; i < g.matched_cities.size(); ++i) {
            const auto& mc = g.matched_cities[i];
            if (i > 0 && i % 2 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(9650 + i));
            if (ImGui::SmallButton(mc.label.c_str())) {
                utils::OpenUrlInBrowser(mc.maps_url);
            }
            ImGui::PopID();
        }
    }

    if (!g.regional_candidates.empty() && !g.has_exif_gps) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonAmber, "ТОЧКИ НА ДУГЕ СОЛНЦА (%zu) ДЛЯ РЕГИОНА:", g.regional_candidates.size());
        for (size_t i = 0; i < g.regional_candidates.size(); ++i) {
            const auto& rc = g.regional_candidates[i];
            if (i > 0 && i % 2 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(9700 + i));
            char btxt[64];
            std::snprintf(btxt, sizeof(btxt), "%.2f, %.2f (Az %.0f°)", rc.lat, rc.lon, rc.azimuth_deg);
            if (ImGui::SmallButton(btxt)) {
                utils::OpenUrlInBrowser(rc.maps_url);
            }
            ImGui::PopID();
        }
    }

    if (!g.matched_places.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(colors::NeonGreen, "НАЙДЕННЫЕ ЛОКАЦИИ, ОРИЕНТИРЫ И АДРЕСА (OSM + Wikipedia) (%zu):", g.matched_places.size());
        const float pt_h = (std::min)(190.0f, 36.0f + static_cast<float>(g.matched_places.size()) * 26.0f) * ui_scale_;
        if (ImGui::BeginTable("##GEO_POIS", 4,
                ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0.0f, pt_h))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Название", ImGuiTableColumnFlags_WidthFixed, 140.0f * ui_scale_);
            ImGui::TableSetupColumn("Тип / Дист.", ImGuiTableColumnFlags_WidthFixed, 95.0f * ui_scale_);
            ImGui::TableSetupColumn("Адрес", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Карты", ImGuiTableColumnFlags_WidthFixed, 145.0f * ui_scale_);
            ImGui::TableHeadersRow();
            for (size_t i = 0; i < g.matched_places.size(); ++i) {
                const auto& p = g.matched_places[i];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(9800 + i));
                ImGui::TableNextColumn();
                ImGui::TextColored(colors::NeonGreen, "%s", p.name.c_str());
                ImGui::TableNextColumn();
                if (p.distance_km >= 0.0) ImGui::Text("%.1f km", p.distance_km);
                else ImGui::TextUnformatted(p.category.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(p.address.c_str());
                ImGui::TableNextColumn();
                if (ImGui::SmallButton("Google")) utils::OpenUrlInBrowser(p.maps_url);
                ImGui::SameLine();
                if (ImGui::SmallButton("Yandex")) utils::OpenUrlInBrowser(p.yandex_url);
                ImGui::SameLine();
                if (ImGui::SmallButton("SV")) utils::OpenUrlInBrowser(p.street_view_url);
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }

    if (!g.osint_links.empty()) {
        ImGui::Spacing();
        RenderPivotLinks(g.osint_links);
    }

    if (s.has_city_social) {
        const auto& cs = s.city_social;
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(colors::NeonGreen, "СОЦСЕТИ И СВЯЗИ ПО ГОРОДУ: %s",
                           cs.resolved_name.empty() ? cs.city_query.c_str() : cs.resolved_name.c_str());
        for (const auto& note : cs.correlated_notes) {
            ImGui::TextColored(colors::NeonAmber, "  * %s", note.c_str());
        }
        if (!cs.github_users.empty()) {
            ImGui::TextColored(colors::NeonCyan, "GitHub (%zu):", cs.github_users.size());
            for (const auto& u : cs.github_users) ImGui::BulletText("%s", u.c_str());
        }
        if (!cs.bluesky_users.empty()) {
            ImGui::TextColored(colors::NeonCyan, "Bluesky (%zu):", cs.bluesky_users.size());
            for (const auto& u : cs.bluesky_users) ImGui::BulletText("%s", u.c_str());
        }
        if (!cs.mastodon_users.empty()) {
            ImGui::TextColored(colors::NeonCyan, "Mastodon (%zu):", cs.mastodon_users.size());
            for (const auto& u : cs.mastodon_users) ImGui::BulletText("%s", u.c_str());
        }
        if (!cs.osint_links.empty()) {
            RenderPivotLinks(cs.osint_links);
        }
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabLinkGraph(const ScanSession& s, float time_sec) {
    DrawSectionHeader("09", "INTERACTIVE OSINT LINK GRAPH (PHOTO, GEOINT & SOCIAL PIVOTS)", mono_font_);

    const size_t sig = ComputeSessionGraphSig(s);
    if (s.id != graph_session_id_ || sig != graph_data_sig_ || (graph_nodes_.empty() && !s.target.empty())) {
        RebuildLinkGraph(s);
    }

    std::string parent_preview = "Корень графа";
    if (!graph_parent_key_.empty()) {
        for (const auto& gn : graph_nodes_) {
            if (gn.key == graph_parent_key_) {
                parent_preview = gn.label;
                break;
            }
        }
    }
    ImGui::SetNextItemWidth(175.0f * ui_scale_);
    if (ImGui::BeginCombo("##GRAPH_PARENT", parent_preview.c_str())) {
        if (ImGui::Selectable("Корень графа", graph_parent_key_.empty())) {
            graph_parent_key_.clear();
        }
        for (size_t i = 0; i < (std::min<size_t>)(graph_nodes_.size(), 30); ++i) {
            const auto& gn = graph_nodes_[i];
            if (gn.key.empty()) continue;
            ImGui::PushID(static_cast<int>(i));
            std::string item_lbl = gn.label + " [" + (gn.sublabel.empty() ? gn.kind_tag : gn.sublabel) + "]";
            if (ImGui::Selectable(item_lbl.c_str(), graph_parent_key_ == gn.key)) {
                graph_parent_key_ = gn.key;
            }
            ImGui::PopID();
        }
        ImGui::EndCombo();
    }
    ImGui::SameLine();

    const char* chain_types[] = {
        "Авто", "ФИО / Имя", "Telegram @", "Username", "Email",
        "Телефон", "Домен / IP", "Город / GEOINT", "Фото (файл/URL)", "Заметка / Факт"
    };
    const TargetKind chain_kinds[] = {
        TargetKind::Auto, TargetKind::FullName, TargetKind::Telegram, TargetKind::Username,
        TargetKind::Email, TargetKind::Phone, TargetKind::DomainOrIp,
        TargetKind::GeoInt, TargetKind::Image, TargetKind::Auto
    };
    ImGui::SetNextItemWidth(145.0f * ui_scale_);
    ImGui::Combo("##GRAPH_CHAIN_TYPE", &graph_chain_kind_idx_, chain_types, 10);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(250.0f * ui_scale_);
    bool enter_gchain = ImGui::InputTextWithHint(
        "##GRAPH_CHAIN_IN",
        "@tg, ФИО, email, +тел, URL/путь фото, город...",
        graph_chain_buf_,
        sizeof(graph_chain_buf_),
        ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(120.0f * ui_scale_);
    ImGui::InputTextWithHint("##GRAPH_REL", "Связь...", graph_relation_buf_, sizeof(graph_relation_buf_));
    ImGui::SameLine();
    if (ImGui::Button("+ В граф") || enter_gchain) {
        const int idx = std::clamp(graph_chain_kind_idx_, 0, 9);
        const std::string from_k = graph_parent_key_.empty() ? SessionRootNodeKey(s) : graph_parent_key_;
        const std::string rel_s = utils::Trim(graph_relation_buf_);
        if (idx == 9) {
            AttachCustomNodeToGraph(graph_chain_buf_, graph_chain_buf_, "", from_k, rel_s.empty() ? "Заметка" : rel_s);
            graph_chain_buf_[0] = '\0';
        } else if (idx == 8) {
            AttachPhotoToGraph(graph_chain_buf_, from_k, rel_s.empty() ? "Фото (URL/файл)" : rel_s);
            graph_chain_buf_[0] = '\0';
        } else {
            const TargetKind ck = chain_kinds[idx];
            std::string def_rel = "Связано";
            if (idx == 7) def_rel = "Город GEOINT";
            else if (idx == 1) def_rel = "ФИО / Имя";
            StartChainPivot(ck, graph_chain_buf_, from_k, rel_s.empty() ? def_rel : rel_s);
        }
    }

    if (ImGui::SmallButton("+ Фото с диска")) {
        pending_dialog_ = PendingDialog::AddGraphPhoto;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("+ Фото Ctrl+V")) {
        image::LoadedImage clip_img;
        std::string err;
        if (image::LoadImageFromClipboard(hwnd_, clip_img, &err)) {
            const std::string from_k = graph_parent_key_.empty() ? SessionRootNodeKey(s) : graph_parent_key_;
            AttachLoadedImageToGraph(std::move(clip_img), from_k, utils::Trim(graph_relation_buf_).empty() ? "Фото (буфер)" : graph_relation_buf_);
        } else {
            status_toast_ = err.empty() ? "Буфер не содержит изображения" : err;
            toast_timer_ = 2.0f;
        }
    }
    if (!loaded_image_.rgba.empty()) {
        ImGui::SameLine();
        if (ImGui::SmallButton("+ Текущее фото [06]")) {
            const std::string from_k = graph_parent_key_.empty() ? SessionRootNodeKey(s) : graph_parent_key_;
            AttachLoadedImageToGraph(loaded_image_, from_k, "Фото [06]");
        }
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Reset View")) {
        graph_pan_ = ImVec2(0, 0);
        graph_zoom_ = 1.0f;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Rebuild")) {
        RebuildLinkGraph(s);
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Экспорт JSON")) {
        pending_dialog_ = PendingDialog::ExportGraphJson;
    }
    ImGui::SameLine();
    ImGui::TextColored(colors::TextMuted, "[%.0f%%] Узлов:%zu Связей:%zu Кластеров:%d",
                       graph_zoom_ * 100.0f, graph_nodes_.size(), graph_edges_.size(), graph_analytics_.cluster_count);

    const char* entity_filters[] = {
        "Все типы", "Person", "Organization", "PublicAccount", "Phone", "Email",
        "Domain", "WebResource", "Location", "Photo", "SecurityIncident", "Identifier"
    };
    const char* rel_filters[] = {
        "Все связи", "direct_attribute", "possible_identity", "incident_mention",
        "org_affiliation", "location_ref", "social_link", "dataset_cooccurrence"
    };
    ImGui::SetNextItemWidth(120.0f * ui_scale_);
    ImGui::Combo("##GF_ENT", &graph_filter_entity_idx_, entity_filters, 12);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(135.0f * ui_scale_);
    ImGui::Combo("##GF_REL", &graph_filter_rel_idx_, rel_filters, 8);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(120.0f * ui_scale_);
    ImGui::InputTextWithHint("##GF_SRC", "Источник...", graph_filter_source_buf_, sizeof(graph_filter_source_buf_));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(135.0f * ui_scale_);
    bool search_jump = ImGui::InputTextWithHint("##GF_SEARCH", "Поиск узла...", graph_search_buf_, sizeof(graph_search_buf_), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(70.0f * ui_scale_);
    ImGui::SliderInt("Глуб.", &graph_max_depth_, 1, 5);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(74.0f * ui_scale_);
    ImGui::SliderInt("Дост.%", &graph_min_confidence_, 0, 100);
    ImGui::SameLine();
    if (ImGui::Checkbox("Единая сущность", &graph_unified_mode_)) {
        RebuildLinkGraph(s);
    }
    ImGui::SameLine();
    ImGui::Checkbox("Скрыть листья", &graph_hide_secondary_);
    ImGui::SameLine();
    ImGui::Checkbox("Стрелки", &graph_show_arrows_);

    const std::string search_q = utils::ToLowerAscii(utils::Trim(graph_search_buf_));
    const std::string src_q = utils::ToLowerAscii(utils::Trim(graph_filter_source_buf_));
    if (search_jump && !search_q.empty()) {
        for (const auto& n : graph_nodes_) {
            if (utils::ContainsInsensitive(n.label, search_q) || utils::ContainsInsensitive(n.sublabel, search_q)) {
                selected_graph_node_key_ = n.key;
                graph_pan_ = ImVec2(-n.pos.x * graph_zoom_, -n.pos.y * graph_zoom_);
                break;
            }
        }
    }

    std::vector<int> node_deg(graph_nodes_.size(), 0);
    for (const auto& e : graph_edges_) {
        if (e.from < node_deg.size() && e.to < node_deg.size()) {
            ++node_deg[e.from];
            ++node_deg[e.to];
        }
    }

    std::vector<uint8_t> collapsed_hidden(graph_nodes_.size(), 0);
    if (!graph_collapsed_keys_.empty()) {
        std::vector<size_t> q;
        for (size_t i = 0; i < graph_nodes_.size(); ++i) {
            if (graph_collapsed_keys_.count(graph_nodes_[i].key)) {
                for (const auto& e : graph_edges_) {
                    if (e.from == i && e.to < graph_nodes_.size() && graph_nodes_[e.to].depth > graph_nodes_[i].depth) {
                        if (!collapsed_hidden[e.to]) {
                            collapsed_hidden[e.to] = 1;
                            q.push_back(e.to);
                        }
                    }
                }
            }
        }
        for (size_t qi = 0; qi < q.size(); ++qi) {
            size_t u = q[qi];
            for (const auto& e : graph_edges_) {
                if (e.from == u && e.to < graph_nodes_.size() && graph_nodes_[e.to].depth > graph_nodes_[u].depth) {
                    if (!collapsed_hidden[e.to]) {
                        collapsed_hidden[e.to] = 1;
                        q.push_back(e.to);
                    }
                }
            }
        }
    }

    std::vector<uint8_t> node_visible(graph_nodes_.size(), 1);
    for (size_t i = 0; i < graph_nodes_.size(); ++i) {
        const auto& n = graph_nodes_[i];
        if (i == 0) continue;
        if (collapsed_hidden[i]) { node_visible[i] = 0; continue; }
        if (n.depth > graph_max_depth_) { node_visible[i] = 0; continue; }
        if (n.confidence_pct < graph_min_confidence_) { node_visible[i] = 0; continue; }
        if (graph_hide_secondary_ && node_deg[i] <= 1 && n.depth >= 2) { node_visible[i] = 0; continue; }
        if (graph_filter_entity_idx_ > 0 && n.entity_type != entity_filters[graph_filter_entity_idx_]) {
            node_visible[i] = 0;
            continue;
        }
        if (!src_q.empty() && !utils::ContainsInsensitive(n.source_label, src_q) && !utils::ContainsInsensitive(n.sublabel, src_q)) {
            node_visible[i] = 0;
            continue;
        }
    }

    std::unordered_set<size_t> path_nodes(graph_shortest_path_.node_indices.begin(), graph_shortest_path_.node_indices.end());
    std::unordered_set<size_t> path_edges(graph_shortest_path_.edge_indices.begin(), graph_shortest_path_.edge_indices.end());

    const ImVec2 avail_sz = ImGui::GetContentRegionAvail();
    if (avail_sz.x < 100.0f || avail_sz.y < 80.0f) return;
    if (graph_canvas_w_ <= 10.0f) graph_canvas_w_ = avail_sz.x * 0.68f;
    graph_canvas_w_ = std::clamp(graph_canvas_w_, 220.0f * ui_scale_, (std::max)(240.0f * ui_scale_, avail_sz.x - 220.0f * ui_scale_));
    const float canvas_w = graph_canvas_w_;

    const ImVec2 canvas_p0 = ImGui::GetCursorScreenPos();
    const ImVec2 canvas_sz(canvas_w, avail_sz.y);
    const ImVec2 canvas_p1(canvas_p0.x + canvas_sz.x, canvas_p0.y + canvas_sz.y);

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(canvas_p0, canvas_p1, IM_COL32(4, 4, 6, 250), 6.0f);
    dl->AddRect(canvas_p0, canvas_p1, IM_COL32(40, 40, 50, 220), 6.0f);
    dl->PushClipRect(canvas_p0, canvas_p1, true);

    ImGui::InvisibleButton("##GRAPH_CANVAS", canvas_sz, ImGuiButtonFlags_MouseButtonLeft);
    const bool hovered = ImGui::IsItemHovered();
    if (hovered) {
        if (ImGui::IsMouseDragging(ImGuiMouseButton_Left)) {
            const ImVec2 delta = ImGui::GetIO().MouseDelta;
            graph_pan_.x += delta.x;
            graph_pan_.y += delta.y;
        }
        const float wheel = ImGui::GetIO().MouseWheel;
        if (std::abs(wheel) > 0.01f) {
            graph_zoom_ = std::clamp(graph_zoom_ + wheel * 0.1f, 0.25f, 2.2f);
        }
    }

    const ImVec2 origin(
        canvas_p0.x + canvas_sz.x * 0.5f + graph_pan_.x,
        canvas_p0.y + canvas_sz.y * 0.5f + graph_pan_.y);

    size_t hovered_idx = SIZE_MAX;
    size_t sel_idx = SIZE_MAX;
    for (size_t i = 0; i < graph_nodes_.size(); ++i) {
        if (!selected_graph_node_key_.empty() && graph_nodes_[i].key == selected_graph_node_key_) {
            sel_idx = i;
            break;
        }
    }

    if (graph_nodes_.empty()) {
        dl->AddText(ImVec2(origin.x - 160.0f, origin.y - 10.0f), IM_COL32(120, 150, 180, 220),
                    "Запустите поиск или добавьте фото / город / заметку сверху");
    } else {
        const ImVec2 mouse = ImGui::GetIO().MousePos;
        for (size_t i = 0; i < graph_nodes_.size(); ++i) {
            if (!node_visible[i]) continue;
            const auto& n = graph_nodes_[i];
            const ImVec2 p(origin.x + n.pos.x * graph_zoom_, origin.y + n.pos.y * graph_zoom_);
            const float r = n.radius * graph_zoom_;
            const float dx = mouse.x - p.x;
            const float dy = mouse.y - p.y;
            if (hovered && (dx * dx + dy * dy) <= (r + 10.0f) * (r + 10.0f)) {
                hovered_idx = i;
            }
        }

        const bool clicked_no_drag = hovered && ImGui::IsMouseReleased(ImGuiMouseButton_Left) &&
                                     ImGui::GetIO().MouseDragMaxDistanceSqr[0] < 25.0f;
        int clicked_edge = -1;

        for (size_t ei = 0; ei < graph_edges_.size(); ++ei) {
            const auto& edge = graph_edges_[ei];
            if (edge.from >= graph_nodes_.size() || edge.to >= graph_nodes_.size()) continue;
            if (!node_visible[edge.from] || !node_visible[edge.to]) continue;
            if (graph_filter_rel_idx_ > 0 && edge.relation_type != rel_filters[graph_filter_rel_idx_]) continue;

            const auto& a = graph_nodes_[edge.from];
            const auto& b = graph_nodes_[edge.to];
            const ImVec2 pa(origin.x + a.pos.x * graph_zoom_, origin.y + a.pos.y * graph_zoom_);
            const ImVec2 pb(origin.x + b.pos.x * graph_zoom_, origin.y + b.pos.y * graph_zoom_);

            const bool on_path = path_edges.count(ei) > 0;
            const bool is_sel_edge = (static_cast<int>(ei) == graph_selected_edge_idx_);
            const bool highlight = on_path || is_sel_edge ||
                                   (hovered_idx != SIZE_MAX && (edge.from == hovered_idx || edge.to == hovered_idx)) ||
                                   (sel_idx != SIZE_MAX && (edge.from == sel_idx || edge.to == sel_idx));
            const ImU32 col = on_path
                ? IM_COL32(255, 220, 40, 255)
                : (highlight ? IM_COL32(0, 240, 255, 225) : ImGui::ColorConvertFloat4ToU32(edge.color));
            const float thickness = on_path ? 3.2f : (highlight ? 2.2f : 1.3f);
            if (edge.is_unverified && !on_path) {
                const float ddx = pb.x - pa.x;
                const float ddy = pb.y - pa.y;
                const float dist = std::sqrt(ddx * ddx + ddy * ddy);
                const int steps = (std::max)(4, static_cast<int>(dist / 10.0f));
                for (int st = 0; st < steps; st += 2) {
                    float t0 = static_cast<float>(st) / static_cast<float>(steps);
                    float t1 = (std::min)(1.0f, static_cast<float>(st + 1) / static_cast<float>(steps));
                    dl->AddLine(ImVec2(pa.x + ddx * t0, pa.y + ddy * t0),
                                ImVec2(pa.x + ddx * t1, pa.y + ddy * t1), col, thickness);
                }
            } else {
                dl->AddLine(pa, pb, col, thickness);
            }

            if (graph_show_arrows_) {
                const float dx = pb.x - pa.x;
                const float dy = pb.y - pa.y;
                const float len = std::sqrt(dx * dx + dy * dy);
                if (len > 24.0f) {
                    const float ux = dx / len;
                    const float uy = dy / len;
                    const float tip_off = (b.radius * graph_zoom_) + 4.0f;
                    const ImVec2 tip(pb.x - ux * tip_off, pb.y - uy * tip_off);
                    const float ah = 7.0f;
                    const ImVec2 p1(tip.x - ux * ah - uy * 3.5f, tip.y - uy * ah + ux * 3.5f);
                    const ImVec2 p2(tip.x - ux * ah + uy * 3.5f, tip.y - uy * ah - ux * 3.5f);
                    dl->AddTriangleFilled(tip, p1, p2, col);
                }
            }

            if (clicked_no_drag && hovered_idx == SIZE_MAX) {
                const float vx = pb.x - pa.x;
                const float vy = pb.y - pa.y;
                const float l2 = vx * vx + vy * vy;
                if (l2 > 1.0f) {
                    float t = std::clamp(((mouse.x - pa.x) * vx + (mouse.y - pa.y) * vy) / l2, 0.0f, 1.0f);
                    float px = pa.x + t * vx;
                    float py = pa.y + t * vy;
                    float d2 = (mouse.x - px) * (mouse.x - px) + (mouse.y - py) * (mouse.y - py);
                    if (d2 <= 49.0f) clicked_edge = static_cast<int>(ei);
                }
            }

            if (highlight && !edge.relation.empty()) {
                const ImVec2 mid(0.5f * (pa.x + pb.x), 0.5f * (pa.y + pb.y));
                const ImVec2 tsz = ImGui::CalcTextSize(edge.relation.c_str());
                dl->AddRectFilled(ImVec2(mid.x - 4.0f, mid.y - 9.0f),
                                  ImVec2(mid.x + tsz.x + 6.0f, mid.y + 8.0f),
                                  IM_COL32(8, 14, 24, 220), 3.0f);
                dl->AddText(ImVec2(mid.x, mid.y - 7.0f), on_path ? IM_COL32(255, 220, 40, 255) : IM_COL32(0, 240, 255, 255), edge.relation.c_str());
            }
        }
        if (clicked_edge >= 0) {
            graph_selected_edge_idx_ = clicked_edge;
        }

        for (size_t i = 0; i < graph_nodes_.size(); ++i) {
            if (!node_visible[i]) continue;
            const auto& n = graph_nodes_[i];
            const ImVec2 p(origin.x + n.pos.x * graph_zoom_, origin.y + n.pos.y * graph_zoom_);
            const float r = n.radius * graph_zoom_;
            const ImU32 col = ImGui::ColorConvertFloat4ToU32(n.color);
            const ImU32 glow = ImGui::ColorConvertFloat4ToU32(ImVec4(n.color.x, n.color.y, n.color.z, 0.22f));
            const bool is_sel = (!selected_graph_node_key_.empty() && selected_graph_node_key_ == n.key);
            const bool is_on_path = path_nodes.count(i) > 0;
            const bool is_search_hit = !search_q.empty() &&
                (utils::ContainsInsensitive(n.label, search_q) || utils::ContainsInsensitive(n.sublabel, search_q));
            const bool is_collapsed = graph_collapsed_keys_.count(n.key) > 0;

            const GraphThumb* thumb = (!n.image_path.empty()) ? GetOrCreateGraphThumb(n.image_path) : nullptr;
            if (thumb && thumb->srv) {
                const float half = (std::max)(14.0f, r * 1.05f);
                const ImVec2 tp0(p.x - half, p.y - half);
                const ImVec2 tp1(p.x + half, p.y + half);
                dl->AddRectFilled(ImVec2(tp0.x - 3.0f, tp0.y - 3.0f), ImVec2(tp1.x + 3.0f, tp1.y + 3.0f), glow, 5.0f);
                dl->AddImage(static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(thumb->srv)), tp0, tp1);
                dl->AddRect(tp0, tp1, is_on_path ? IM_COL32(255, 220, 40, 255) : (is_sel ? IM_COL32(0, 255, 156, 255) : col),
                            4.0f, 0, (i == hovered_idx || is_sel || is_on_path) ? 2.8f : 1.8f);
            } else {
                const float pulse = n.is_root ? (3.0f + std::sin(time_sec * 3.5f) * 2.5f) : (is_sel ? 3.0f : 2.0f);
                dl->AddCircleFilled(p, r + pulse + 4.0f, glow, 28);
                dl->AddCircleFilled(p, r, IM_COL32(10, 18, 30, 245), 28);
                ImU32 ring = is_on_path ? IM_COL32(255, 220, 40, 255) : (is_sel ? IM_COL32(255, 255, 255, 245) : col);
                dl->AddCircle(p, r, ring, 28, (i == hovered_idx || n.is_root || is_sel || is_on_path) ? 2.6f : 1.6f);
                if (is_search_hit) {
                    dl->AddCircle(p, r + 6.0f, IM_COL32(0, 229, 255, 255), 28, 2.0f);
                }
            }

            std::string lbl_txt = n.label + (is_collapsed ? " [+]" : "");
            dl->AddText(ImVec2(p.x + r + 8.0f, p.y - 8.0f), IM_COL32(230, 242, 252, 240), lbl_txt.c_str());
            if (!n.sublabel.empty()) {
                dl->AddText(ImVec2(p.x + r + 8.0f, p.y + 7.0f), IM_COL32(130, 165, 195, 200), n.sublabel.c_str());
            }

            if (i == hovered_idx) {
                if (clicked_no_drag) {
                    selected_graph_node_key_ = n.key;
                    graph_selected_edge_idx_ = -1;
                }
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && !n.url.empty()) {
                    utils::OpenUrlInBrowser(n.url);
                }
            }
        }
    }

    dl->PopClipRect();

    if (hovered_idx < graph_nodes_.size()) {
        const GraphNode& hn = graph_nodes_[hovered_idx];
        ImGui::BeginTooltip();
        ImGui::PushTextWrapPos(340.0f * ui_scale_);
        ImGui::TextColored(hn.color, "%s [%s]", hn.label.c_str(), hn.entity_type.c_str());
        if (!hn.sublabel.empty()) ImGui::Text("%s | Уверенность: %d%%", hn.sublabel.c_str(), hn.confidence_pct);
        if (!hn.source_label.empty()) ImGui::TextColored(colors::TextMuted, "Источник: %s", hn.source_label.c_str());
        if (!hn.details.empty()) {
            ImGui::Separator();
            ImGui::TextWrapped("%s", hn.details.c_str());
        }
        if (!hn.url.empty()) ImGui::TextColored(colors::NeonCyan, "2xClick: %s", hn.url.c_str());
        ImGui::PopTextWrapPos();
        ImGui::EndTooltip();
    }

    ImGui::SameLine(0.0f, 0.0f);
    DrawVSplitter("##GRAPH_VSPLIT", graph_canvas_w_, 220.0f * ui_scale_, 220.0f * ui_scale_, avail_sz.x, avail_sz.y, avail_sz.x * 0.68f);
    ImGui::SameLine(0.0f, 0.0f);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##GRAPH_INSPECTOR", ImVec2(0, avail_sz.y), ImGuiChildFlags_Borders);

    if (ImGui::BeginTabBar("##GRAPH_RIGHT_TABS")) {
        if (ImGui::BeginTabItem("Карточка")) {
            if (graph_selected_edge_idx_ >= 0 && static_cast<size_t>(graph_selected_edge_idx_) < graph_edges_.size()) {
                const auto& se = graph_edges_[static_cast<size_t>(graph_selected_edge_idx_)];
                ImGui::TextColored(colors::NeonAmber, "ИНСПЕКТОР СВЯЗИ");
                ImGui::Separator();
                if (se.from < graph_nodes_.size() && se.to < graph_nodes_.size()) {
                    ImGui::TextWrapped("%s  -->  %s", graph_nodes_[se.from].label.c_str(), graph_nodes_[se.to].label.c_str());
                }
                ImGui::Text("Тип связи: %s", se.relation_type.c_str());
                ImGui::TextWrapped("Описание: %s", se.relation.empty() ? "Прямая связь" : se.relation.c_str());
                ImGui::TextColored(colors::NeonCyan, "Источник: %s", se.source_label.c_str());
                ImGui::TextColored(colors::TextMuted, "Дата: %s | Достоверность: %d%%", se.obtained_at.c_str(), se.confidence_pct);
                if (se.relation_type == "dataset_cooccurrence") {
                    ImGui::TextColored(colors::NeonAmber, "Статистическое совпадение в наборе данных не доказывает личных или родственных связей.");
                }
                if (ImGui::SmallButton("Закрыть связь")) graph_selected_edge_idx_ = -1;
                ImGui::Separator();
            }

            const GraphNode* sel_node = nullptr;
            size_t sel_node_i = SIZE_MAX;
            if (!selected_graph_node_key_.empty()) {
                for (size_t i = 0; i < graph_nodes_.size(); ++i) {
                    if (graph_nodes_[i].key == selected_graph_node_key_) {
                        sel_node = &graph_nodes_[i];
                        sel_node_i = i;
                        break;
                    }
                }
            }
            if (!sel_node && !graph_nodes_.empty()) {
                sel_node = &graph_nodes_[0];
                sel_node_i = 0;
            }

            if (!sel_node) {
                ImGui::TextColored(colors::TextMuted, "Кликните по узлу графа, чтобы открыть карточку сущности.");
            } else {
                if (mono_big_font_) ImGui::PushFont(mono_big_font_);
                ImGui::TextColored(sel_node->color, "%s", sel_node->label.c_str());
                if (mono_big_font_) ImGui::PopFont();
                DrawStatusPill(sel_node->entity_type.c_str(), sel_node->color);
                ImGui::SameLine();
                char c_pill[48];
                std::snprintf(c_pill, sizeof(c_pill), "%d%% | CL#%d", sel_node->confidence_pct, sel_node->cluster_id);
                DrawStatusPill(c_pill, colors::NeonCyan);

                ImGui::TextColored(colors::TextMuted, "Источник: %s | Дата: %s",
                                   sel_node->source_label.c_str(),
                                   sel_node->obtained_at.empty() ? "—" : sel_node->obtained_at.c_str());

                if (!sel_node->image_path.empty()) {
                    if (const GraphThumb* thumb = GetOrCreateGraphThumb(sel_node->image_path)) {
                        const float max_p = (std::min)(ImGui::GetContentRegionAvail().x - 10.0f, 175.0f * ui_scale_);
                        const float asp = static_cast<float>(thumb->width) / static_cast<float>(std::max(1, thumb->height));
                        float pw = max_p;
                        float ph = pw / (std::max)(0.2f, asp);
                        if (ph > 135.0f * ui_scale_) { ph = 135.0f * ui_scale_; pw = ph * asp; }
                        ImGui::Image(static_cast<ImTextureID>(reinterpret_cast<uintptr_t>(thumb->srv)), ImVec2(pw, ph));
                    }
                }

                if (!sel_node->details.empty()) {
                    ImGui::Separator();
                    ImGui::TextWrapped("%s", sel_node->details.c_str());
                }

                std::vector<size_t> direct_nb;
                std::unordered_set<size_t> direct_set;
                for (const auto& e : graph_edges_) {
                    if (e.from == sel_node_i && e.to < graph_nodes_.size()) {
                        direct_nb.push_back(e.to);
                        direct_set.insert(e.to);
                    } else if (e.to == sel_node_i && e.from < graph_nodes_.size()) {
                        direct_nb.push_back(e.from);
                        direct_set.insert(e.from);
                    }
                }
                if (!direct_nb.empty()) {
                    ImGui::Separator();
                    ImGui::TextColored(colors::NeonGreen, "Прямые связи (%zu):", direct_nb.size());
                    for (size_t k = 0; k < (std::min<size_t>)(direct_nb.size(), 8); ++k) {
                        const auto& nb = graph_nodes_[direct_nb[k]];
                        ImGui::PushID(static_cast<int>(19000 + k));
                        if (ImGui::SmallButton(nb.label.c_str())) {
                            selected_graph_node_key_ = nb.key;
                            graph_pan_ = ImVec2(-nb.pos.x * graph_zoom_, -nb.pos.y * graph_zoom_);
                        }
                        ImGui::PopID();
                    }
                }

                std::unordered_set<size_t> second_nb;
                for (size_t d : direct_nb) {
                    for (const auto& e : graph_edges_) {
                        size_t v = (e.from == d) ? e.to : ((e.to == d) ? e.from : SIZE_MAX);
                        if (v != SIZE_MAX && v != sel_node_i && !direct_set.count(v)) {
                            second_nb.insert(v);
                        }
                    }
                }
                if (!second_nb.empty()) {
                    ImGui::TextColored(colors::NeonCyan, "Связи 2-го уровня (%zu):", second_nb.size());
                    int shown2 = 0;
                    for (size_t v : second_nb) {
                        if (shown2 >= 5) break;
                        ImGui::BulletText("%s [%s]", graph_nodes_[v].label.c_str(), graph_nodes_[v].entity_type.c_str());
                        ++shown2;
                    }
                }

                ImGui::Separator();
                ImGui::TextColored(colors::NeonAmber, "Заметка аналитика:");
                if (graph_note_key_ != sel_node->key) {
                    graph_note_key_ = sel_node->key;
                    std::string found_note;
                    for (const auto& kv : s.entity_notes) {
                        if (kv.first == sel_node->key) {
                            found_note = kv.second;
                            break;
                        }
                    }
                    std::snprintf(graph_note_buf_, sizeof(graph_note_buf_), "%s", found_note.c_str());
                }
                ImGui::SetNextItemWidth(-1.0f);
                ImGui::InputTextWithHint("##ENT_NOTE", "Комментарий к сущности...", graph_note_buf_, sizeof(graph_note_buf_));
                if (ImGui::SmallButton("Сохранить заметку")) {
                    SaveEntityNote(sel_node->key, graph_note_buf_);
                }

                ImGui::Separator();
                if (ImGui::SmallButton("Путь: Старт A")) {
                    graph_path_start_key_ = sel_node->key;
                    RebuildLinkGraph(s);
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Путь: Цель B")) {
                    graph_path_end_key_ = sel_node->key;
                    RebuildLinkGraph(s);
                }
                ImGui::SameLine();
                const bool is_col = graph_collapsed_keys_.count(sel_node->key) > 0;
                if (ImGui::SmallButton(is_col ? "Развернуть" : "Свернуть")) {
                    if (is_col) graph_collapsed_keys_.erase(sel_node->key);
                    else graph_collapsed_keys_.insert(sel_node->key);
                }

                if (!sel_node->key.empty()) {
                    if (ImGui::Button("Выбрать родителем (От узла)", ImVec2(-1.0f, 0.0f))) {
                        graph_parent_key_ = sel_node->key;
                        status_toast_ = "Родительский узел: " + sel_node->label;
                        toast_timer_ = 2.0f;
                    }
                }
                if (sel_node->kind_tag == "city") {
                    if (ImGui::Button("Искать соцсети по этому городу ->", ImVec2(-1.0f, 0.0f))) {
                        StartChainPivot(TargetKind::GeoInt, sel_node->label, sel_node->key, "Город GEOINT");
                    }
                } else if (sel_node->kind_tag == "tg") {
                    if (ImGui::Button("Углубленный скан TG + Граф ->", ImVec2(-1.0f, 0.0f))) {
                        StartChainPivot(TargetKind::Telegram, sel_node->label, sel_node->key, "TG Deep");
                    }
                } else if (sel_node->kind_tag == "domain") {
                    if (ImGui::Button("Скан хоста / доменов ->", ImVec2(-1.0f, 0.0f))) {
                        StartChainPivot(TargetKind::DomainOrIp, sel_node->label, sel_node->key, "Host Recon");
                    }
                } else if (sel_node->kind_tag == "fio") {
                    if (ImGui::Button("Глубокий FIO скан + Граф ->", ImVec2(-1.0f, 0.0f))) {
                        StartChainPivot(TargetKind::FullName, sel_node->label, sel_node->key, "ФИО Recon");
                    }
                } else if (sel_node->kind_tag == "photo" && !sel_node->image_path.empty()) {
                    if (ImGui::Button("Поиск по лицу / фото [06] ->", ImVec2(-1.0f, 0.0f))) {
                        if (LoadPreviewImage(sel_node->image_path)) {
                            active_tab_ = NavTab::PhotoIntel;
                        }
                    }
                }
                if (!sel_node->url.empty()) {
                    if (ImGui::Button("Открыть URL", ImVec2(-1.0f, 0.0f))) {
                        utils::OpenUrlInBrowser(sel_node->url);
                    }
                }
                if (ImGui::Button("Копировать инфо", ImVec2(-1.0f, 0.0f))) {
                    std::string full = sel_node->label + "\n" + sel_node->sublabel + "\n" + sel_node->details +
                                       (sel_node->url.empty() ? "" : ("\n" + sel_node->url));
                    CopyToClipboard(full, status_toast_, toast_timer_);
                }
                if (sel_node->key.rfind("custom:", 0) == 0) {
                    if (ImGui::Button("Удалить узел", ImVec2(-1.0f, 0.0f))) {
                        RemoveCustomNodeFromGraph(sel_node->key);
                    }
                }
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Аналитика")) {
            ImGui::TextColored(colors::NeonCyan, "СТРУКТУРА: %d узлов | %d связей | %d класт.",
                               graph_analytics_.total_nodes, graph_analytics_.total_edges, graph_analytics_.cluster_count);
            ImGui::Separator();

            ImGui::TextColored(colors::NeonGreen, "Кратчайший путь и сравнение (A <-> B):");
            ImGui::TextColored(colors::TextMuted, "A: %s", graph_path_start_key_.empty() ? "<не выбран>" : graph_path_start_key_.c_str());
            ImGui::TextColored(colors::TextMuted, "B: %s", graph_path_end_key_.empty() ? "<не выбран>" : graph_path_end_key_.c_str());
            if (!graph_path_start_key_.empty() || !graph_path_end_key_.empty()) {
                if (ImGui::SmallButton("Сбросить A/B")) {
                    graph_path_start_key_.clear();
                    graph_path_end_key_.clear();
                    graph_shortest_path_ = {};
                    graph_comparison_ = {};
                }
            }
            if (graph_shortest_path_.found) {
                std::string chain;
                for (size_t k = 0; k < graph_shortest_path_.node_indices.size(); ++k) {
                    size_t ni = graph_shortest_path_.node_indices[k];
                    if (ni < graph_nodes_.size()) {
                        if (k > 0) chain += " -> ";
                        chain += graph_nodes_[ni].label;
                    }
                }
                ImGui::TextColored(colors::NeonAmber, "Путь (%zu шагов):", graph_shortest_path_.edge_indices.size());
                ImGui::TextWrapped("%s", chain.c_str());
                if (!graph_comparison_.common_neighbors.empty()) {
                    ImGui::TextColored(colors::NeonCyan, "Общие соседи (%zu):", graph_comparison_.common_neighbors.size());
                    for (const auto& cn : graph_comparison_.common_neighbors) ImGui::BulletText("%s", cn.c_str());
                }
            } else if (!graph_path_start_key_.empty() && !graph_path_end_key_.empty()) {
                ImGui::TextColored(colors::NeonRed, "Связующий путь между A и B не найден.");
            }

            if (!graph_analytics_.top_nodes.empty()) {
                ImGui::Separator();
                ImGui::TextColored(colors::NeonCyan, "Наиболее значимые узлы:");
                for (size_t i = 0; i < (std::min<size_t>)(graph_analytics_.top_nodes.size(), 6); ++i) {
                    const auto& tn = graph_analytics_.top_nodes[i];
                    ImGui::PushID(static_cast<int>(19500 + i));
                    char tbuf[128];
                    std::snprintf(tbuf, sizeof(tbuf), "%s (deg:%d, 2-hop:%d)", tn.label.c_str(), tn.degree, tn.second_level_reach);
                    if (ImGui::SmallButton(tbuf)) {
                        selected_graph_node_key_ = tn.key;
                        if (tn.node_idx < graph_nodes_.size()) {
                            graph_pan_ = ImVec2(-graph_nodes_[tn.node_idx].pos.x * graph_zoom_, -graph_nodes_[tn.node_idx].pos.y * graph_zoom_);
                        }
                    }
                    ImGui::PopID();
                }
            }

            if (!graph_analytics_.multi_hop_insights.empty()) {
                ImGui::Separator();
                ImGui::TextColored(colors::NeonGreen, "Цепочки 2-3 уровня:");
                for (const auto& ins : graph_analytics_.multi_hop_insights) {
                    ImGui::BulletText("%s", ins.c_str());
                }
            }

            if (!graph_analytics_.potential_intersections.empty()) {
                ImGui::Separator();
                ImGui::TextColored(colors::NeonAmber, "Статистические пересечения:");
                for (const auto& pi : graph_analytics_.potential_intersections) {
                    ImGui::BulletText("%s", pi.c_str());
                }
            }

            if (!s.contradictions.empty()) {
                ImGui::Separator();
                ImGui::TextColored(colors::NeonRed, "Противоречия источников (%zu):", s.contradictions.size());
                for (const auto& c : s.contradictions) {
                    ImGui::TextWrapped("* %s: %s (%s) vs %s (%s)",
                                       c.topic.c_str(), c.value_a.c_str(), c.source_a.c_str(),
                                       c.value_b.c_str(), c.source_b.c_str());
                }
            }

            auto dups = graph::DetectDuplicateProfiles(s);
            if (!dups.empty()) {
                ImGui::Separator();
                ImGui::TextColored(colors::NeonPurple, "Похожие / дубл. профили (%zu):", dups.size());
                for (const auto& d : dups) ImGui::BulletText("%s", d.c_str());
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Хронология")) {
            if (s.timeline.empty()) {
                ImGui::TextColored(colors::TextMuted, "Хронологические события пока отсутствуют.");
            } else {
                for (const auto& ev : s.timeline) {
                    ImGui::TextColored(colors::NeonCyan, "[%s] %s", ev.date.c_str(), ev.category.c_str());
                    ImGui::TextWrapped("%s (%s, %d%%)", ev.title.c_str(), ev.source.c_str(), ev.confidence_pct);
                    ImGui::Separator();
                }
            }
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void AppGui::RenderTabFullName(const ScanSession& s, bool scanning) {
    if (active_tab_ == NavTab::FullNameSearch) {
        DrawSectionHeader("10", "INTELLIGENT FIO / FULL NAME SEARCH & FUZZY RANKING", mono_font_);
        static char fio_buf[160] = "Иван Петров";
        ImGui::SetNextItemWidth(340.0f * ui_scale_);
        bool go = ImGui::InputTextWithHint("##FIO_IN", "ФИО (Иванов Иван Иванович), инициалы, опечатки или латиница...", fio_buf, sizeof(fio_buf), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.04f, 0.56f, 0.40f, 0.92f));
        if (ImGui::Button(scanning ? "Поиск..." : "Найти ФИО") || go) {
            std::snprintf(input_buf_, sizeof(input_buf_), "%s", fio_buf);
            StartScan(TargetKind::FullName, fio_buf);
        }
        ImGui::PopStyleColor();
        ImGui::SameLine();
        ImGui::SetNextItemWidth(115.0f * ui_scale_);
        ImGui::SliderInt("Мин. %", &fio_min_sim_, 0, 90);

        if (ImGui::CollapsingHeader("Раздельный ввод (Фамилия / Имя / Отчество)")) {
            ImGui::SetNextItemWidth(155.0f * ui_scale_);
            ImGui::InputTextWithHint("##FIO_L", "Фамилия", fio_last_buf_, sizeof(fio_last_buf_));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(155.0f * ui_scale_);
            ImGui::InputTextWithHint("##FIO_F", "Имя", fio_first_buf_, sizeof(fio_first_buf_));
            ImGui::SameLine();
            ImGui::SetNextItemWidth(155.0f * ui_scale_);
            ImGui::InputTextWithHint("##FIO_M", "Отчество", fio_mid_buf_, sizeof(fio_mid_buf_));
            ImGui::SameLine();
            if (ImGui::Button("Собрать и искать")) {
                std::string combined;
                if (fio_last_buf_[0]) combined += utils::Trim(fio_last_buf_);
                if (fio_first_buf_[0]) combined += (combined.empty() ? "" : " ") + utils::Trim(fio_first_buf_);
                if (fio_mid_buf_[0]) combined += (combined.empty() ? "" : " ") + utils::Trim(fio_mid_buf_);
                if (!combined.empty()) {
                    std::snprintf(fio_buf, sizeof(fio_buf), "%s", combined.c_str());
                    std::snprintf(input_buf_, sizeof(input_buf_), "%s", combined.c_str());
                    StartScan(TargetKind::FullName, combined);
                }
            }
        }
        ImGui::Spacing();
    }

    if (!s.has_fullname) {
        ImGui::TextColored(colors::TextMuted, "Многоязычный поиск по ФИО (RU/EN): Habr, StackOverflow RU/EN, GitHub Users+Commits, Telegram-хэндлы, Bluesky, Mastodon, OpenAlex, OpenLibrary, Wikidata, Wikipedia, ORCID, Crossref и локальные БД.");
        if (!s.candidate_names.empty()) {
            RenderCandidateNamesCard(s);
        }
        if (!s.dataset_hits.empty()) {
            RenderDatasetHitsCard(s);
        }
        return;
    }

    const auto& fn = s.fullname;

    if (active_tab_ == NavTab::FullNameSearch) {
        const float kw = (ImGui::GetContentRegionAvail().x - 30.0f * ui_scale_) * 0.25f;
        const float kh = 70.0f * ui_scale_;
        int best_sim = fn.ranked_matches.empty() ? 0 : fn.ranked_matches[0].similarity_pct;
        char v1[32], v2[32], v3[32], v4[32];
        std::snprintf(v1, sizeof(v1), "%zu", fn.ranked_matches.size());
        std::snprintf(v2, sizeof(v2), "%d%%", best_sim);
        std::snprintf(v3, sizeof(v3), "%zu", fn.extracted_emails.size());
        std::snprintf(v4, sizeof(v4), "%zu / %zu", fn.extracted_orgs.size(), fn.extracted_locations.size());
        DrawKpiCard("##FK1", "НАЙДЕНО СОВПАДЕНИЙ", v1, "Ранжировано (RU+EN)", colors::NeonGreen, kw, kh, mono_big_font_);
        ImGui::SameLine();
        DrawKpiCard("##FK2", "ЛУЧШЕЕ СХОДСТВО", v2, fn.normalized_en.c_str(), best_sim >= 80 ? colors::NeonGreen : colors::NeonAmber, kw, kh, mono_big_font_);
        ImGui::SameLine();
        DrawKpiCard("##FK3", "НАЙДЕНО E-MAIL", v3, "Коммиты и профили", colors::NeonCyan, kw, kh, mono_big_font_);
        ImGui::SameLine();
        DrawKpiCard("##FK4", "ОРГ. / ЛОКАЦИИ", v4, "Извлеченные атрибуты", colors::NeonPurple, kw, kh, mono_big_font_);
        ImGui::Spacing();
    }
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgCard);
    ImGui::BeginChild("##FIO_CARD", ImVec2(0, 0), ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY);

    if (mono_big_font_) ImGui::PushFont(mono_big_font_);
    ImGui::TextColored(colors::NeonGreen, "%s", fn.query.c_str());
    if (mono_big_font_) ImGui::PopFont();
    if (!fn.normalized_en.empty()) {
        ImGui::SameLine();
        DrawStatusPill(fn.normalized_en.c_str(), colors::NeonCyan);
    }
    if (!fn.ranked_matches.empty()) {
        ImGui::SameLine();
        char rpill[48];
        std::snprintf(rpill, sizeof(rpill), "RANKED: %zu", fn.ranked_matches.size());
        DrawStatusPill(rpill, colors::NeonGreen);
    }

    ImGui::Separator();

    if (ImGui::BeginTable("##FIO_TBL", 3, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupColumn("Поле", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
        ImGui::TableSetupColumn("Значение", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Copy", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);

        if (!fn.first_name.empty()) KeyValueRow("Имя", fn.first_name, status_toast_, toast_timer_, 1401, &colors::NeonGreen);
        if (!fn.last_name.empty()) KeyValueRow("Фамилия", fn.last_name, status_toast_, toast_timer_, 1402, &colors::NeonGreen);
        if (!fn.middle_name.empty()) KeyValueRow("Отчество", fn.middle_name, status_toast_, toast_timer_, 1403);
        if (!fn.normalized_ru.empty()) KeyValueRow("Кириллица", fn.normalized_ru, status_toast_, toast_timer_, 1404);
        if (!fn.normalized_en.empty()) KeyValueRow("Транслитерация", fn.normalized_en, status_toast_, toast_timer_, 1405, &colors::NeonCyan);
        if (!fn.translit_variants.empty()) {
            std::string tv;
            for (size_t i = 0; i < fn.translit_variants.size(); ++i) {
                if (i > 0) tv += " | ";
                tv += fn.translit_variants[i];
            }
            KeyValueRow("Варианты транслита", tv, status_toast_, toast_timer_, 1406);
        }
        if (!fn.alternate_forms.empty()) {
            std::string af;
            for (size_t i = 0; i < fn.alternate_forms.size(); ++i) {
                if (i > 0) af += ", ";
                af += fn.alternate_forms[i];
            }
            KeyValueRow("Альтернативные формы", af, status_toast_, toast_timer_, 1407, &colors::NeonAmber);
        }
        ImGui::EndTable();
    }

    if (!fn.ranked_matches.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "РАНЖИРОВАННЫЕ СОВПАДЕНИЯ ПО РЕЛЕВАНТНОСТИ (%zu):", fn.ranked_matches.size());
        const float rt_h = (std::min)(240.0f, 38.0f + static_cast<float>(fn.ranked_matches.size()) * 28.0f) * ui_scale_;
        if (ImGui::BeginTable("##FIO_RANKED_TBL", 6,
                ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0.0f, rt_h))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Сход.", ImGuiTableColumnFlags_WidthFixed, 54.0f * ui_scale_);
            ImGui::TableSetupColumn("Имя / Профиль", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
            ImGui::TableSetupColumn("Источник", ImGuiTableColumnFlags_WidthFixed, 130.0f * ui_scale_);
            ImGui::TableSetupColumn("Основание", ImGuiTableColumnFlags_WidthFixed, 155.0f * ui_scale_);
            ImGui::TableSetupColumn("Детали", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Действ.", ImGuiTableColumnFlags_WidthFixed, 118.0f * ui_scale_);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < fn.ranked_matches.size(); ++i) {
                const auto& rm = fn.ranked_matches[i];
                if (rm.similarity_pct < fio_min_sim_) continue;
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(14600 + i));
                ImGui::TableNextColumn();
                ImGui::TextColored(rm.similarity_pct >= 80 ? colors::NeonGreen : (rm.similarity_pct >= 55 ? colors::NeonAmber : colors::TextMuted),
                                   "%d%%", rm.similarity_pct);
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(rm.full_name.c_str());
                ImGui::TableNextColumn();
                ImGui::TextColored(colors::NeonCyan, "%s", rm.source_name.c_str());
                ImGui::TableNextColumn();
                ImGui::TextColored(colors::TextMuted, "%s", rm.match_basis.c_str());
                ImGui::TableNextColumn();
                std::string rm_det = rm.identifier;
                if (!rm.organization.empty()) rm_det += (rm_det.empty() ? "" : " | ") + rm.organization;
                if (!rm.location.empty()) rm_det += (rm_det.empty() ? "" : " | ") + rm.location;
                ImGui::TextWrapped("%s", rm_det.c_str());
                ImGui::TableNextColumn();
                if (!rm.url.empty()) {
                    if (ImGui::SmallButton("Open")) utils::OpenUrlInBrowser(rm.url);
                    ImGui::SameLine();
                }
                if (ImGui::SmallButton("+Граф")) {
                    AttachCustomNodeToGraph(rm.full_name, rm.source_name + ": " + rm_det, rm.url,
                                            "fio:" + utils::ToLowerAscii(utils::Trim(fn.query)), "Совпадение ФИО");
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }

    if (!fn.extracted_orgs.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonPurple, "УПОМЯНУТЫЕ ОРГАНИЗАЦИИ (%zu):", fn.extracted_orgs.size());
        for (size_t i = 0; i < fn.extracted_orgs.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(14550 + i));
            if (ImGui::SmallButton((fn.extracted_orgs[i] + " +граф").c_str())) {
                AttachCustomNodeToGraph(fn.extracted_orgs[i], "Организация из FIO Recon", "",
                                        "fio:" + utils::ToLowerAscii(utils::Trim(fn.query)), "Организация");
            }
            ImGui::PopID();
        }
    }

    if (!fn.handle_variants.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "ВЕРОЯТНЫЕ НИКНЕЙМЫ ИЗ ФИО (%zu — клик запускает User Hunter):", fn.handle_variants.size());
        for (size_t i = 0; i < fn.handle_variants.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(14200 + i));
            if (ImGui::SmallButton(("Hunt @" + fn.handle_variants[i]).c_str())) {
                StartChainPivot(TargetKind::Username, fn.handle_variants[i], "fio:" + utils::ToLowerAscii(utils::Trim(fn.query)), "Ник из ФИО");
            }
            ImGui::PopID();
        }
    }

    if (!fn.email_variants.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonAmber, "ВЕРОЯТНЫЕ МАСКИ E-MAIL (%zu — клик запускает Email Recon):", fn.email_variants.size());
        for (size_t i = 0; i < fn.email_variants.size(); ++i) {
            if (i > 0 && i % 3 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(14300 + i));
            if (ImGui::SmallButton(fn.email_variants[i].c_str())) {
                StartChainPivot(TargetKind::Email, fn.email_variants[i], "fio:" + utils::ToLowerAscii(utils::Trim(fn.query)), "Email из ФИО");
            }
            ImGui::PopID();
        }
    }

    if (!fn.extracted_emails.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonGreen, "НАЙДЕННЫЕ E-MAIL В КОММИТАХ / ПРОФИЛЯХ (%zu):", fn.extracted_emails.size());
        for (size_t i = 0; i < fn.extracted_emails.size(); ++i) {
            ImGui::PushID(static_cast<int>(14400 + i));
            ImGui::BulletText("%s", fn.extracted_emails[i].c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Email Intel ->")) {
                StartChainPivot(TargetKind::Email, fn.extracted_emails[i], "fio:" + utils::ToLowerAscii(utils::Trim(fn.query)), "Найденный Email");
            }
            ImGui::PopID();
        }
    }

    if (!fn.extracted_locations.empty()) {
        ImGui::Spacing();
        ImGui::TextColored(colors::NeonCyan, "ГОРОДА / ЛОКАЦИИ (%zu):", fn.extracted_locations.size());
        for (size_t i = 0; i < fn.extracted_locations.size(); ++i) {
            if (i > 0 && i % 4 != 0) ImGui::SameLine();
            ImGui::PushID(static_cast<int>(14500 + i));
            if (ImGui::SmallButton((fn.extracted_locations[i] + " -> GEO граф").c_str())) {
                StartChainPivot(TargetKind::GeoInt, fn.extracted_locations[i], "fio:" + utils::ToLowerAscii(utils::Trim(fn.query)), "Локация FIO");
                active_tab_ = NavTab::LinkGraph;
            }
            ImGui::PopID();
        }
    }

    if (!fn.github_matches.empty() || !fn.social_matches.empty() || !fn.registry_public_hits.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        if (!fn.github_matches.empty()) {
            ImGui::TextColored(colors::NeonGreen, "GITHUB MATCHES (%zu):", fn.github_matches.size());
            for (const auto& gm : fn.github_matches) ImGui::BulletText("%s", gm.c_str());
        }
        if (!fn.social_matches.empty()) {
            ImGui::TextColored(colors::NeonCyan, "ПУБЛИЧНЫЕ СОЦСЕТИ И ФОРУМЫ (%zu):", fn.social_matches.size());
            for (const auto& sm : fn.social_matches) ImGui::BulletText("%s", sm.c_str());
        }
        if (!fn.registry_public_hits.empty()) {
            ImGui::TextColored(colors::NeonAmber, "ОТКРЫТЫЕ РЕЕСТРЫ / ORCID / WIKI / CROSSREF (%zu):", fn.registry_public_hits.size());
            for (const auto& rm : fn.registry_public_hits) ImGui::BulletText("%s", rm.c_str());
        }
    }

    ImGui::Spacing();
    RenderPivotLinks(fn.osint_links);

    ImGui::EndChild();
    ImGui::PopStyleColor();

    if (active_tab_ == NavTab::FullNameSearch) {
        if (!s.candidate_names.empty()) RenderCandidateNamesCard(s);
        if (!s.dataset_hits.empty()) RenderDatasetHitsCard(s);
    }
}

void AppGui::RenderTabBreachDatasets(const ScanSession& s) {
    DrawSectionHeader("11", "BREACH INCIDENT MONITOR, DATASET ANALYZER & MODULAR SOURCES", mono_font_);

    if (ImGui::BeginTabBar("##BREACH_DS_TABS")) {
        if (ImGui::BeginTabItem("Мониторинг утечек")) {
            if (!breach_incidents_loaded_) {
                breach_incidents_ = datasets::SearchKnownBreachIncidents("", settings_, nullptr);
                breach_incidents_loaded_ = true;
            }
            ImGui::SetNextItemWidth(300.0f * ui_scale_);
            bool filter_enter = ImGui::InputTextWithHint("##BR_FILT", "Поиск по организации, домену или категории данных...", breach_filter_buf_, sizeof(breach_filter_buf_), ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SameLine();
            if (ImGui::Button("Обновить / Искать") || filter_enter) {
                breach_incidents_ = datasets::SearchKnownBreachIncidents(breach_filter_buf_, settings_, nullptr);
            }
            ImGui::SameLine();
            ImGui::TextColored(colors::TextMuted, "Публичных инцидентов: %zu", breach_incidents_.size());

            if (ImGui::BeginTable("##BR_INC_TBL", 7,
                    ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                    ImVec2(0.0f, ImGui::GetContentRegionAvail().y - 8.0f))) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Организация / Инцидент", ImGuiTableColumnFlags_WidthFixed, 165.0f * ui_scale_);
                ImGui::TableSetupColumn("Источник", ImGuiTableColumnFlags_WidthFixed, 115.0f * ui_scale_);
                ImGui::TableSetupColumn("Инцидент / Обнар.", ImGuiTableColumnFlags_WidthFixed, 130.0f * ui_scale_);
                ImGui::TableSetupColumn("Объем", ImGuiTableColumnFlags_WidthFixed, 75.0f * ui_scale_);
                ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 95.0f * ui_scale_);
                ImGui::TableSetupColumn("Категории данных", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Ссылка", ImGuiTableColumnFlags_WidthFixed, 72.0f * ui_scale_);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < breach_incidents_.size(); ++i) {
                    const auto& bi = breach_incidents_[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(21000 + i));
                    ImGui::TableNextColumn();
                    ImGui::TextColored(colors::NeonAmber, "%s", bi.organization.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextColored(colors::NeonCyan, "%s", bi.source_name.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextColored(colors::TextMuted, "%s / %s", bi.incident_date.c_str(), bi.discovered_date.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(FormatCompactRecords(bi.confirmed_records).c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextColored(bi.verification_status == "Verified" ? colors::NeonGreen : colors::NeonAmber,
                                       "%s", bi.verification_status.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextWrapped("%s", bi.categories.c_str());
                    ImGui::TableNextColumn();
                    if (!bi.reference_url.empty() && ImGui::SmallButton("Open")) {
                        utils::OpenUrlInBrowser(bi.reference_url);
                    }
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Анализ наборов данных (CSV/JSON/SQL/TXT)")) {
            if (ImGui::Button("Импорт файла (CSV/JSON/SQL/TXT)...")) {
                pending_dialog_ = PendingDialog::ImportDataset;
            }
            ImGui::SameLine();
            ImGui::Checkbox("Маркировать как инцидент ИБ", &dataset_mark_incident_);
            ImGui::SameLine();
            if (ImGui::Button("Загрузить Demo-базы")) {
                datasets::LoadSyntheticDemoDataset();
                status_toast_ = "Загружены демонстрационные наборы данных (2 БД)";
                toast_timer_ = 2.5f;
            }

            const auto ds_list = datasets::ListImportedDatasets();
            ImGui::SameLine();
            ImGui::TextColored(colors::NeonCyan, "Загружено наборов: %zu", ds_list.size());
            ImGui::Separator();

            if (ds_list.empty()) {
                ImGui::TextColored(colors::TextMuted, "Импортируйте CSV/JSON/SQL/TXT файл или загрузите Demo-базы для анализа пересечений, поиска повторов и интеграции в граф.");
            } else {
                const float top_h = (std::min)(155.0f, 38.0f + static_cast<float>(ds_list.size()) * 28.0f) * ui_scale_;
                if (ImGui::BeginTable("##DS_LIST_TBL", 7,
                        ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                        ImVec2(0.0f, top_h))) {
                    ImGui::TableSetupScrollFreeze(0, 1);
                    ImGui::TableSetupColumn("Набор данных", ImGuiTableColumnFlags_WidthFixed, 170.0f * ui_scale_);
                    ImGui::TableSetupColumn("Формат", ImGuiTableColumnFlags_WidthFixed, 62.0f * ui_scale_);
                    ImGui::TableSetupColumn("Записи / Дубли / Скрыто", ImGuiTableColumnFlags_WidthFixed, 155.0f * ui_scale_);
                    ImGui::TableSetupColumn("SHA-256 (префикс)", ImGuiTableColumnFlags_WidthFixed, 130.0f * ui_scale_);
                    ImGui::TableSetupColumn("Схема колонок", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Загружен", ImGuiTableColumnFlags_WidthFixed, 115.0f * ui_scale_);
                    ImGui::TableSetupColumn("Действ.", ImGuiTableColumnFlags_WidthFixed, 72.0f * ui_scale_);
                    ImGui::TableHeadersRow();

                    for (size_t i = 0; i < ds_list.size(); ++i) {
                        const auto& d = ds_list[i];
                        ImGui::TableNextRow();
                        ImGui::PushID(static_cast<int>(22000 + i));
                        ImGui::TableNextColumn();
                        if (ImGui::Selectable(d.name.c_str(), dataset_selected_idx_ == static_cast<int>(i), ImGuiSelectableFlags_SpanAllColumns)) {
                            dataset_selected_idx_ = static_cast<int>(i);
                            dataset_page_ = 0;
                        }
                        ImGui::TableNextColumn();
                        ImGui::TextColored(colors::NeonCyan, "%s", d.format.c_str());
                        ImGui::TableNextColumn();
                        ImGui::Text("%d / %d / %d", d.normalized_rows, d.duplicate_rows, d.redacted_sensitive_cols);
                        ImGui::TableNextColumn();
                        ImGui::TextColored(colors::TextMuted, "%s", d.sha256_hash.substr(0, 16).c_str());
                        ImGui::TableNextColumn();
                        std::string sch;
                        for (size_t c = 0; c < d.detected_columns.size(); ++c) {
                            if (c > 0) sch += ", ";
                            sch += d.detected_columns[c];
                        }
                        ImGui::TextUnformatted(sch.c_str());
                        ImGui::TableNextColumn();
                        ImGui::TextColored(colors::TextMuted, "%s", d.imported_at.c_str());
                        ImGui::TableNextColumn();
                        if (ImGui::SmallButton("Удалить")) {
                            datasets::RemoveDatasetById(d.id);
                            dataset_selected_idx_ = 0;
                        }
                        ImGui::PopID();
                    }
                    ImGui::EndTable();
                }

                const auto isects = datasets::ComputeDatasetIntersections();
                if (!isects.empty()) {
                    ImGui::Spacing();
                    ImGui::TextColored(colors::NeonGreen, "ПЕРЕСЕЧЕНИЯ МЕЖДУ НАБОРАМИ ДАННЫХ (%zu):", isects.size());
                    for (const auto& is : isects) {
                        ImGui::BulletText("%s <-> %s | Общих Email:%d | Тел:%d | Ников:%d | ФИО:%d",
                                          is.dataset_a.c_str(), is.dataset_b.c_str(),
                                          is.shared_emails, is.shared_phones, is.shared_usernames, is.shared_names);
                    }
                }

                const auto reps = datasets::FindRepeatedIdentifiers(20);
                if (!reps.empty()) {
                    ImGui::TextColored(colors::NeonAmber, "Повторяющиеся идентификаторы (%zu):", reps.size());
                    for (size_t r = 0; r < (std::min<size_t>)(reps.size(), 6); ++r) {
                        if (r > 0 && r % 3 != 0) ImGui::SameLine();
                        ImGui::TextColored(colors::TextMuted, "[%s x%d]", reps[r].first.c_str(), reps[r].second);
                    }
                }

                if (dataset_selected_idx_ >= 0 && static_cast<size_t>(dataset_selected_idx_) < ds_list.size()) {
                    const auto& cur_ds = ds_list[static_cast<size_t>(dataset_selected_idx_)];
                    const int page_size = 25;
                    const int total_pages = (std::max)(1, static_cast<int>((cur_ds.records.size() + page_size - 1) / page_size));
                    dataset_page_ = std::clamp(dataset_page_, 0, total_pages - 1);

                    ImGui::Separator();
                    ImGui::TextColored(colors::NeonCyan, "ЗАПИСИ [%s] (стр. %d / %d, всего %zu):",
                                       cur_ds.name.c_str(), dataset_page_ + 1, total_pages, cur_ds.records.size());
                    ImGui::SameLine();
                    if (ImGui::SmallButton("< Пред") && dataset_page_ > 0) --dataset_page_;
                    ImGui::SameLine();
                    if (ImGui::SmallButton("След >") && dataset_page_ + 1 < total_pages) ++dataset_page_;

                    if (ImGui::BeginTable("##DS_RECS_TBL", 7,
                            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                            ImVec2(0.0f, ImGui::GetContentRegionAvail().y - 6.0f))) {
                        ImGui::TableSetupScrollFreeze(0, 1);
                        ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 38.0f * ui_scale_);
                        ImGui::TableSetupColumn("ФИО", ImGuiTableColumnFlags_WidthFixed, 160.0f * ui_scale_);
                        ImGui::TableSetupColumn("Телефон", ImGuiTableColumnFlags_WidthFixed, 115.0f * ui_scale_);
                        ImGui::TableSetupColumn("Email", ImGuiTableColumnFlags_WidthFixed, 165.0f * ui_scale_);
                        ImGui::TableSetupColumn("Аккаунт", ImGuiTableColumnFlags_WidthFixed, 105.0f * ui_scale_);
                        ImGui::TableSetupColumn("Организация", ImGuiTableColumnFlags_WidthFixed, 130.0f * ui_scale_);
                        ImGui::TableSetupColumn("Город / Дата", ImGuiTableColumnFlags_WidthStretch);
                        ImGui::TableHeadersRow();

                        const size_t start_r = static_cast<size_t>(dataset_page_ * page_size);
                        const size_t end_r = (std::min)(cur_ds.records.size(), start_r + static_cast<size_t>(page_size));
                        for (size_t ri = start_r; ri < end_r; ++ri) {
                            const auto& rec = cur_ds.records[ri];
                            ImGui::TableNextRow();
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(rec.record_id.c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(rec.full_name.empty() ? "—" : rec.full_name.c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(rec.phone.empty() ? "—" : rec.phone.c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(rec.email.empty() ? "—" : rec.email.c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(rec.username.empty() ? "—" : rec.username.c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextUnformatted(rec.organization.empty() ? "—" : rec.organization.c_str());
                            ImGui::TableNextColumn();
                            ImGui::TextColored(colors::TextMuted, "%s %s", rec.city.c_str(), rec.observed_date.c_str());
                        }
                        ImGui::EndTable();
                    }
                }
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Модульные источники (Telemetry)")) {
            const auto telemetry = s.source_telemetry.empty()
                ? datasets::BuildModularSourceRegistry(s, platforms_.size())
                : s.source_telemetry;
            if (ImGui::BeginTable("##MOD_SRC_TBL", 7,
                    ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                    ImVec2(0.0f, ImGui::GetContentRegionAvail().y - 6.0f))) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Источник", ImGuiTableColumnFlags_WidthFixed, 175.0f * ui_scale_);
                ImGui::TableSetupColumn("Категория", ImGuiTableColumnFlags_WidthFixed, 130.0f * ui_scale_);
                ImGui::TableSetupColumn("Статус", ImGuiTableColumnFlags_WidthFixed, 85.0f * ui_scale_);
                ImGui::TableSetupColumn("Обновлен", ImGuiTableColumnFlags_WidthFixed, 120.0f * ui_scale_);
                ImGui::TableSetupColumn("Записей", ImGuiTableColumnFlags_WidthFixed, 68.0f * ui_scale_);
                ImGui::TableSetupColumn("Происхождение", ImGuiTableColumnFlags_WidthFixed, 135.0f * ui_scale_);
                ImGui::TableSetupColumn("Достоверность / Примечание", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();

                for (const auto& t : telemetry) {
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::TextColored(colors::TextPrimary, "%s", t.name.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextColored(colors::NeonCyan, "%s", t.category.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextColored(t.status == "Active" ? colors::NeonGreen : colors::TextMuted, "%s", t.status.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextColored(colors::TextMuted, "%s", t.last_updated.empty() ? "—" : t.last_updated.c_str());
                    ImGui::TableNextColumn();
                    ImGui::Text("%d", t.records_found);
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(t.origin.c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextWrapped("%s", t.reliability_info.c_str());
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }
}

void AppGui::RenderTabHistoryConfig() {
    DrawSectionHeader("12", "SCAN HISTORY, ENGINE SETTINGS, CACHE & SOURCES", mono_font_);

    const float half_w = ImGui::GetContentRegionAvail().x * 0.48f;
    const float avail_h = ImGui::GetContentRegionAvail().y;

    ImGui::BeginChild("##HIST_LEFT", ImVec2(half_w, avail_h), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::NeonCyan, "SESSION HISTORY");
    ImGui::Separator();

    if (history_.empty()) {
        ImGui::TextColored(colors::TextMuted, "История поисков пока пуста.");
    } else {
        for (size_t i = 0; i < history_.size(); ++i) {
            const auto& hs = history_[i];
            ImGui::PushID(static_cast<int>(10000 + i));
            ImGui::TextColored(colors::NeonGreen, "[%s]", utils::TargetKindLabel(hs.kind).c_str());
            ImGui::SameLine();
            ImGui::Text("%s", hs.target.c_str());
            ImGui::SameLine();
            ImGui::TextColored(colors::TextMuted, "(%s)", hs.timestamp.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Load")) {
                history_override_session_ = hs;
                viewing_history_override_ = true;
                std::snprintf(input_buf_, sizeof(input_buf_), "%s", hs.target.c_str());
                active_domain_ = AppDomain::Osint;
                active_tab_ = NavTab::FullRecon;
            }
            ImGui::PopID();
        }
    }
    ImGui::EndChild();

    ImGui::SameLine();
    ImGui::BeginChild("##CFG_RIGHT", ImVec2(0, avail_h), ImGuiChildFlags_Borders);
    ImGui::TextColored(colors::NeonCyan, "ENGINE & VISUAL SETTINGS");
    ImGui::Separator();

    RenderCountryCombo("Search Country##CFG_COUNTRY", settings_.country, 210.0f * ui_scale_);
    ImGui::SliderInt("Worker Threads", &settings_.threads, 1, 24);
    ImGui::SliderInt("HTTP Timeout (ms)", &settings_.timeout_ms, 2000, 15000);
    ImGui::Checkbox("Matrix Rain Backdrop", &settings_.enable_matrix_bg);
    ImGui::Checkbox("CRT Scanlines Overlay", &settings_.enable_scanlines);
    ImGui::Checkbox("Enable GeoIP/ASN Query", &settings_.enable_online_geo);
    ImGui::Checkbox("Enable Port 43 WHOIS & RDAP", &settings_.enable_whois);
    ImGui::Checkbox("Enable CT Subdomains (crt.sh)", &settings_.enable_crt_sh);
    ImGui::Checkbox("Auto-Chain OSINT Pivot (TG -> Socials / Phone / Email)", &settings_.enable_auto_chain);
    ImGui::Checkbox("Enable Query Cache (10 min TTL)", &settings_.enable_query_cache);
    ImGui::Checkbox("Enable Local Dataset Search", &settings_.enable_local_datasets);
    if (ImGui::SmallButton("Clear Query Cache")) {
        datasets::ClearSessionCache();
        status_toast_ = "Кэш запросов очищен";
        toast_timer_ = 2.0f;
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("Сбросить размеры окон")) {
        ResetWorkspaceLayout();
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(colors::NeonCyan, "GEOINTEL ENGINE (atiilla/GeoIntel)");
    RenderGeoIntelConfigControls("##CFG_TAB");

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(colors::NeonCyan, "USERNAME PLATFORMS (%zu)", platforms_.size());

    ImGui::BeginChild("##PLAT_LIST", ImVec2(0, 0), ImGuiChildFlags_None);
    for (size_t i = 0; i < platforms_.size(); ++i) {
        ImGui::PushID(static_cast<int>(20000 + i));
        ImGui::Checkbox(platforms_[i].name.c_str(), &platforms_[i].enabled);
        ImGui::SameLine(180.0f * ui_scale_);
        ImGui::TextColored(colors::TextMuted, "[%s]", platforms_[i].category.c_str());
        ImGui::PopID();
    }
    ImGui::EndChild();

    ImGui::EndChild();
}

void AppGui::RenderBottomConsole() {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, colors::BgPanel);
    ImGui::BeginChild("##BOTTOM_CONSOLE", ImVec2(0, 0), ImGuiChildFlags_Borders, ImGuiWindowFlags_NoScrollbar);

    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::TextColored(colors::NeonGreen, "[LIVE RECON TERMINAL]");
    if (mono_font_) ImGui::PopFont();
    ImGui::SameLine();
    if (ImGui::SmallButton(show_console_ ? "Collapse" : "Expand")) {
        show_console_ = !show_console_;
    }

    if (show_console_) {
        ImGui::SameLine();
        ImGui::Checkbox("Auto-scroll", &auto_scroll_log_);
        ImGui::SameLine();
        if (ImGui::SmallButton("Clear")) {
            std::lock_guard<std::mutex> lock(log_mutex_);
            logs_.clear();
        }

        ImGui::Separator();
        ImGui::BeginChild("##LOG_STREAM", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
        if (mono_font_) ImGui::PushFont(mono_font_);

        std::deque<LogEntry> copy;
        {
            std::lock_guard<std::mutex> lock(log_mutex_);
            copy = logs_;
        }
        for (const auto& entry : copy) {
            ImGui::TextColored(colors::TextMuted, "[%s]", entry.timestamp.c_str());
            ImGui::SameLine();
            ImGui::TextColored(LogColor(entry.level), "[%s][%s]", LogPrefix(entry.level), entry.module.c_str());
            ImGui::SameLine();
            ImGui::TextUnformatted(entry.message.c_str());
        }
        if (auto_scroll_log_ && ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20.0f) {
            ImGui::SetScrollHereY(1.0f);
        }
        if (mono_font_) ImGui::PopFont();
        ImGui::EndChild();
    }

    ImGui::EndChild();
    ImGui::PopStyleColor();
}

}
