#include "core/report_exporter.hpp"
#include "core/crypto_utils.hpp"

#include <nlohmann/json.hpp>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commdlg.h>

#include <fstream>
#include <sstream>

namespace osint::report {

namespace {

std::string HtmlEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '&': out.append("&amp;"); break;
            case '<': out.append("&lt;"); break;
            case '>': out.append("&gt;"); break;
            case '"': out.append("&quot;"); break;
            case '\'': out.append("&#39;"); break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

}

std::string RenderJson(const ScanSession& session) {
    nlohmann::json root;
    root["tool"] = "OSINT-Search v2.0";
    root["timestamp"] = session.timestamp;
    root["target"] = session.target;
    root["kind"] = utils::TargetKindLabel(session.kind);
    root["duration_ms"] = session.duration_ms;

    auto breaches_to_json = [](const std::vector<EmailBreachRecord>& list) {
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& b : list) {
            arr.push_back({
                {"source", b.source},
                {"domain", b.domain},
                {"date", b.date},
                {"record_count", b.record_count},
                {"industry", b.industry},
                {"password_risk", b.password_risk},
                {"exposed_data", b.exposed_data},
                {"details", b.details}
            });
        }
        return arr;
    };

    if (session.has_phone) {
        const auto& p = session.phone;
        nlohmann::json jp;
        jp["raw_input"] = p.raw_input;
        jp["e164"] = p.normalized_e164;
        jp["international"] = p.international_format;
        jp["national"] = p.national_format;
        jp["valid_format"] = p.valid_format;
        jp["country_code"] = p.country_code;
        jp["country_iso"] = p.country_iso;
        jp["country_name"] = p.country_name;
        jp["region"] = p.region;
        jp["operator"] = p.operator_name;
        jp["line_type"] = p.line_type;
        jp["timezone"] = p.timezone;
        jp["notes"] = p.notes;
        jp["online_geo_checked"] = p.online_geo_checked;
        jp["online_region"] = p.online_region;
        jp["online_operator"] = p.online_operator;
        jp["city"] = p.city;
        jp["has_coord"] = p.has_coord;
        jp["lat"] = p.lat;
        jp["lon"] = p.lon;
        jp["leakcheck_count"] = p.leakcheck_count;
        jp["exposed_fields"] = p.exposed_fields;
        jp["breaches"] = breaches_to_json(p.breaches);
        nlohmann::json links = nlohmann::json::array();
        for (const auto& [label, url] : p.osint_links) {
            links.push_back({{"label", label}, {"url", url}});
        }
        jp["osint_links"] = links;
        root["phone_intel"] = jp;
    }

    if (!session.username_hits.empty()) {
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& h : session.username_hits) {
            arr.push_back({
                {"platform", h.platform},
                {"category", h.category},
                {"status", utils::MatchStatusLabel(h.status)},
                {"url", h.profile_url},
                {"http_code", h.http_code},
                {"latency_ms", h.latency_ms},
                {"display_name", h.display_name},
                {"bio", h.bio},
                {"location", h.location},
                {"extra_info", h.extra_info}
            });
        }
        root["username_hits"] = arr;
    }
    if (session.username_exposure_checked) {
        root["username_exposure"] = {
            {"leakcheck_count", session.username_leakcheck_count},
            {"exposed_fields", session.username_exposed_fields},
            {"breaches", breaches_to_json(session.username_breaches)},
            {"stealer_found", session.username_stealer_found},
            {"stealer_summary", session.username_stealer_summary}
        };
    }

    if (session.has_email) {
        const auto& e = session.email;
        nlohmann::json jbreaches = breaches_to_json(e.breaches);
        nlohmann::json jpgp = nlohmann::json::array();
        for (const auto& k : e.pgp_keys) {
            jpgp.push_back({
                {"keyserver", k.keyserver},
                {"key_id", k.key_id},
                {"created_date", k.created_date},
                {"uids", k.uids}
            });
        }
        nlohmann::json jgrav_acc = nlohmann::json::array();
        for (const auto& [lbl, url] : e.gravatar_accounts) {
            jgrav_acc.push_back({{"label", lbl}, {"url", url}});
        }
        root["email_intel"] = {
            {"email", e.email},
            {"canonical_email", e.canonical_email},
            {"domain_category", e.domain_category},
            {"syntax_valid", e.syntax_valid},
            {"is_disposable", e.is_disposable},
            {"is_role_account", e.is_role_account},
            {"provider_hint", e.provider_hint},
            {"inferred_name_hint", e.inferred_name_hint},
            {"candidate_usernames", e.candidate_usernames},
            {"md5", e.md5_hash},
            {"sha256", e.sha256_hash},
            {"domain_ipv4", e.domain_ipv4},
            {"mx_records", e.mx_records},
            {"spf_record", e.spf_record},
            {"dmarc_record", e.dmarc_record},
            {"dkim_selectors", e.dkim_selectors},
            {"has_bimi", e.has_bimi},
            {"has_mta_sts", e.has_mta_sts},
            {"gravatar_found", e.gravatar_found},
            {"gravatar_url", e.gravatar_url},
            {"gravatar_username", e.gravatar_username},
            {"gravatar_name", e.gravatar_name},
            {"gravatar_bio", e.gravatar_bio},
            {"gravatar_job", e.gravatar_job},
            {"gravatar_accounts", jgrav_acc},
            {"risk_label", e.risk_label},
            {"risk_score", e.risk_score},
            {"leakcheck_count", e.leakcheck_count},
            {"exposed_fields", e.exposed_fields},
            {"breaches", jbreaches},
            {"stealer_intel_found", e.stealer_intel_found},
            {"stealer_intel_summary", e.stealer_intel_summary},
            {"pgp_vks_verified", e.pgp_vks_verified},
            {"proton_account_found", e.proton_account_found},
            {"proton_key_created", e.proton_key_created},
            {"pgp_keys", jpgp},
            {"github_accounts", e.github_accounts},
            {"github_commit_handles", e.github_commit_handles},
            {"github_gists", e.github_gists},
            {"github_event_emails", e.github_event_emails},
            {"hn_mentions", e.hn_mentions},
            {"domain_stealer_total", e.domain_stealer_total},
            {"domain_stealer_summary", e.domain_stealer_summary},
            {"reputation_summary", e.reputation_summary},
            {"reputation_profiles", e.reputation_profiles}
        };
    }

    if (!session.pivot_links.empty()) {
        nlohmann::json jpiv = nlohmann::json::array();
        for (const auto& pl : session.pivot_links) {
            jpiv.push_back({{"from", pl.from_key}, {"to", pl.to_key}, {"relation", pl.relation}});
        }
        root["pivot_links"] = jpiv;
    }

    if (session.has_network) {
        const auto& n = session.network;
        nlohmann::json jsec = nlohmann::json::object();
        for (const auto& [k, v] : n.security_headers) jsec[k] = v;

        root["network_intel"] = {
            {"target", n.target},
            {"is_ip", n.is_ip},
            {"ipv4", n.ipv4_records},
            {"ipv6", n.ipv6_records},
            {"mx", n.mx_records},
            {"ns", n.ns_records},
            {"txt", n.txt_records},
            {"subdomains", n.subdomains},
            {"certspotter_count", n.certspotter_count},
            {"geo", {
                {"ok", n.geo_ok},
                {"ip", n.geo_ip},
                {"country", n.country},
                {"city", n.city},
                {"isp", n.isp},
                {"org", n.org},
                {"asn", n.asn},
                {"timezone", n.timezone},
                {"proxy", n.is_proxy},
                {"hosting", n.is_hosting}
            }},
            {"whois", {
                {"server", n.whois_server},
                {"registrar", n.registrar},
                {"creation_date", n.creation_date},
                {"expiry_date", n.expiry_date}
            }},
            {"rdap", {
                {"name", n.rdap_name},
                {"handle", n.rdap_handle},
                {"country", n.rdap_country}
            }},
            {"http_status", n.http_status},
            {"http_server", n.http_server},
            {"page_title", n.page_title},
            {"security_headers", jsec},
            {"shodan_open_ports", n.shodan_open_ports},
            {"shodan_vulns", n.shodan_vulns},
            {"otx_pulse_count", n.otx_pulse_count},
            {"ripe_prefix", n.ripe_prefix},
            {"ripe_abuse_email", n.ripe_abuse_email},
            {"urlscan_hits", n.urlscan_hits},
            {"domain_stealer_total", n.domain_stealer_total},
            {"domain_stealer_employees", n.domain_stealer_employees},
            {"domain_stealer_users", n.domain_stealer_users}
        };
    }

    if (!session.extra_images.empty()) {
        nlohmann::json jex = nlohmann::json::array();
        for (const auto& im : session.extra_images) {
            jex.push_back({
                {"file_path", im.file_path},
                {"width", im.width},
                {"height", im.height},
                {"dhash", im.dhash_hex},
                {"has_gps", im.has_gps},
                {"gps_lat", im.gps_lat},
                {"gps_lon", im.gps_lon},
                {"uploaded_url", im.uploaded_url}
            });
        }
        root["extra_images"] = jex;
    }

    if (!session.geo_clues.empty()) {
        nlohmann::json jgc = nlohmann::json::array();
        for (const auto& gc : session.geo_clues) {
            jgc.push_back({
                {"place_name", gc.place_name},
                {"source", gc.source_label},
                {"relation", gc.relation},
                {"has_coord", gc.has_coord},
                {"lat", gc.lat},
                {"lon", gc.lon},
                {"maps_url", gc.maps_url}
            });
        }
        root["geo_clues"] = jgc;
    }

    if (session.has_city_social) {
        const auto& cs = session.city_social;
        root["city_social"] = {
            {"city_query", cs.city_query},
            {"resolved_name", cs.resolved_name},
            {"country", cs.country},
            {"lat", cs.lat},
            {"lon", cs.lon},
            {"github_users", cs.github_users},
            {"bluesky_users", cs.bluesky_users},
            {"mastodon_users", cs.mastodon_users},
            {"correlated_notes", cs.correlated_notes}
        };
    }

    if (!session.custom_nodes.empty()) {
        nlohmann::json jcn = nlohmann::json::array();
        for (const auto& cn : session.custom_nodes) {
            jcn.push_back({
                {"key", cn.key},
                {"parent", cn.parent_key},
                {"relation", cn.relation},
                {"label", cn.label},
                {"details", cn.details},
                {"url", cn.url}
            });
        }
        root["custom_nodes"] = jcn;
    }

    if (session.has_image) {
        const auto& im = session.image;
        nlohmann::json jmatches = nlohmann::json::array();
        for (const auto& m : im.local_matches) {
            jmatches.push_back({
                {"file", m.file_path},
                {"x", m.match_x},
                {"y", m.match_y},
                {"w", m.match_w},
                {"h", m.match_h},
                {"similarity_pct", m.similarity_pct}
            });
        }
        root["image_intel"] = {
            {"file_path", im.file_path},
            {"width", im.width},
            {"height", im.height},
            {"is_cropped", im.is_cropped_region},
            {"md5", im.md5_hash},
            {"sha256", im.sha256_hash},
            {"dhash", im.dhash_hex},
            {"camera_make", im.camera_make},
            {"camera_model", im.camera_model},
            {"software", im.software},
            {"date_taken", im.date_taken},
            {"has_gps", im.has_gps},
            {"gps_lat", im.gps_lat},
            {"gps_lon", im.gps_lon},
            {"uploaded_url", im.uploaded_url},
            {"has_face_crop", im.has_face_crop},
            {"face_search_url", im.face_search_url},
            {"local_matches", jmatches}
        };
    }

    if (session.has_telegram) {
        const auto& tg = session.telegram;
        root["telegram_intel"] = {
            {"username", tg.username},
            {"profile_url", tg.profile_url},
            {"exists", tg.exists},
            {"is_verified", tg.is_verified},
            {"entity_type", tg.entity_type},
            {"display_name", tg.display_name},
            {"extra_counter", tg.extra_counter},
            {"photos_counter", tg.photos_counter},
            {"videos_counter", tg.videos_counter},
            {"bio", tg.bio},
            {"extracted_phones", tg.extracted_phones},
            {"extracted_emails", tg.extracted_emails},
            {"extracted_mentions", tg.extracted_mentions},
            {"linked_chats", tg.linked_chats},
            {"forwarded_from", tg.forwarded_from},
            {"invite_links", tg.invite_links},
            {"mentioned_bots", tg.mentioned_bots},
            {"hashtags", tg.hashtags},
            {"crypto_addresses", tg.crypto_addresses},
            {"extracted_locations", tg.extracted_locations},
            {"extracted_names", tg.extracted_names},
            {"external_domains", tg.external_domains},
            {"extracted_urls", tg.extracted_urls}
        };
    }

    if (session.has_fullname) {
        const auto& fn = session.fullname;
        nlohmann::json jrm = nlohmann::json::array();
        for (const auto& rm : fn.ranked_matches) {
            jrm.push_back({
                {"full_name", rm.full_name},
                {"source_name", rm.source_name},
                {"source_category", rm.source_category},
                {"identifier", rm.identifier},
                {"url", rm.url},
                {"organization", rm.organization},
                {"location", rm.location},
                {"match_basis", rm.match_basis},
                {"obtained_at", rm.obtained_at},
                {"similarity_pct", rm.similarity_pct},
                {"confidence_pct", rm.confidence_pct}
            });
        }
        root["fullname_intel"] = {
            {"query", fn.query},
            {"first_name", fn.first_name},
            {"last_name", fn.last_name},
            {"middle_name", fn.middle_name},
            {"normalized_ru", fn.normalized_ru},
            {"normalized_en", fn.normalized_en},
            {"translit_variants", fn.translit_variants},
            {"alternate_forms", fn.alternate_forms},
            {"handle_variants", fn.handle_variants},
            {"email_variants", fn.email_variants},
            {"github_matches", fn.github_matches},
            {"social_matches", fn.social_matches},
            {"registry_public_hits", fn.registry_public_hits},
            {"extracted_emails", fn.extracted_emails},
            {"extracted_locations", fn.extracted_locations},
            {"extracted_orgs", fn.extracted_orgs},
            {"ranked_matches", jrm}
        };
    }

    if (!session.candidate_names.empty()) {
        nlohmann::json jcn = nlohmann::json::array();
        for (const auto& nc : session.candidate_names) {
            jcn.push_back({
                {"full_name", nc.full_name},
                {"source", nc.source_label},
                {"parent_key", nc.parent_key},
                {"obtained_at", nc.obtained_at},
                {"match_basis", nc.match_basis},
                {"confidence_pct", nc.confidence_pct},
                {"validated", nc.validated}
            });
        }
        root["candidate_names"] = jcn;
    }

    if (!session.dataset_hits.empty()) {
        nlohmann::json jds = nlohmann::json::array();
        for (const auto& r : session.dataset_hits) {
            jds.push_back({
                {"record_id", r.record_id},
                {"dataset_name", r.dataset_name},
                {"full_name", r.full_name},
                {"phone", r.phone},
                {"email", r.email},
                {"username", r.username},
                {"telegram", r.telegram},
                {"organization", r.organization},
                {"domain", r.domain},
                {"city", r.city},
                {"observed_date", r.observed_date},
                {"security_incident_flag", r.security_incident_flag}
            });
        }
        root["dataset_hits"] = jds;
    }

    if (!session.extracted_orgs.empty()) {
        root["extracted_orgs"] = session.extracted_orgs;
    }

    if (!session.source_telemetry.empty()) {
        nlohmann::json jst = nlohmann::json::array();
        for (const auto& t : session.source_telemetry) {
            jst.push_back({
                {"name", t.name},
                {"category", t.category},
                {"status", t.status},
                {"last_updated", t.last_updated},
                {"records_found", t.records_found},
                {"origin", t.origin},
                {"reliability_info", t.reliability_info}
            });
        }
        root["source_telemetry"] = jst;
    }

    if (!session.timeline.empty()) {
        nlohmann::json jtl = nlohmann::json::array();
        for (const auto& ev : session.timeline) {
            jtl.push_back({
                {"date", ev.date},
                {"title", ev.title},
                {"source", ev.source},
                {"category", ev.category},
                {"entity_key", ev.entity_key},
                {"confidence_pct", ev.confidence_pct}
            });
        }
        root["timeline"] = jtl;
    }

    if (!session.contradictions.empty()) {
        nlohmann::json jct = nlohmann::json::array();
        for (const auto& c : session.contradictions) {
            jct.push_back({
                {"topic", c.topic},
                {"source_a", c.source_a},
                {"value_a", c.value_a},
                {"source_b", c.source_b},
                {"value_b", c.value_b}
            });
        }
        root["contradictions"] = jct;
    }

    if (!session.entity_notes.empty()) {
        nlohmann::json jen = nlohmann::json::object();
        for (const auto& [k, v] : session.entity_notes) {
            jen[k] = v;
        }
        root["entity_notes"] = jen;
    }

    if (!session.resolved_entity.confirmed_ids.empty() || !session.resolved_entity.hypotheses.empty()) {
        const auto& re = session.resolved_entity;
        nlohmann::json jconf = nlohmann::json::array();
        for (const auto& c : re.confirmed_ids) {
            jconf.push_back({
                {"key", c.key}, {"kind", c.kind}, {"value", c.value}, {"source", c.source},
                {"url", c.url}, {"merge_reason", c.merge_reason}, {"confidence_pct", c.confidence_pct},
                {"bidirectional_proof", c.bidirectional_proof}
            });
        }
        nlohmann::json jhyp = nlohmann::json::array();
        for (const auto& h : re.hypotheses) {
            jhyp.push_back({
                {"key", h.key}, {"kind", h.kind}, {"value", h.value}, {"source", h.source},
                {"url", h.url}, {"reason", h.reason}, {"confidence_pct", h.confidence_pct}
            });
        }
        nlohmann::json jpr = nlohmann::json::array();
        for (const auto& p : re.cross_proofs) {
            jpr.push_back({
                {"from", p.from_label}, {"to", p.to_label}, {"proof_type", p.proof_type},
                {"confidence_pct", p.confidence_pct}
            });
        }
        root["resolved_entity"] = {
            {"entity_id", re.entity_id},
            {"primary_label", re.primary_label},
            {"entity_kind", re.entity_kind},
            {"overall_confidence_pct", re.overall_confidence_pct},
            {"total_sources_checked", re.total_sources_checked},
            {"confirmed_ids", jconf},
            {"hypotheses", jhyp},
            {"cross_proofs", jpr},
            {"organizations", re.organizations},
            {"locations", re.locations},
            {"websites", re.websites}
        };
    }

    if (session.has_geoint) {
        const auto& g = session.geoint;
        nlohmann::json jplaces = nlohmann::json::array();
        for (const auto& p : g.matched_places) {
            jplaces.push_back({
                {"name", p.name},
                {"category", p.category},
                {"address", p.address},
                {"lat", p.lat},
                {"lon", p.lon},
                {"distance_km", p.distance_km},
                {"maps_url", p.maps_url}
            });
        }
        nlohmann::json jreg = nlohmann::json::array();
        for (const auto& c : g.regional_candidates) {
            jreg.push_back({
                {"lat", c.lat},
                {"lon", c.lon},
                {"azimuth_deg", c.azimuth_deg},
                {"maps_url", c.maps_url}
            });
        }
        nlohmann::json jcities = nlohmann::json::array();
        for (const auto& c : g.matched_cities) {
            jcities.push_back({
                {"label", c.label},
                {"lat", c.lat},
                {"lon", c.lon},
                {"azimuth_deg", c.azimuth_deg},
                {"maps_url", c.maps_url}
            });
        }
        nlohmann::json jgi_locs = nlohmann::json::array();
        for (const auto& gl : g.geointel.locations) {
            jgi_locs.push_back({
                {"country", gl.country},
                {"state", gl.state},
                {"city", gl.city},
                {"confidence", gl.confidence},
                {"confidence_pct", gl.confidence_pct},
                {"coordinates", {{"latitude", gl.lat}, {"longitude", gl.lon}}},
                {"explanation", gl.explanation},
                {"osm_verified_address", gl.osm_verified_address},
                {"maps_url", gl.maps_url}
            });
        }
        root["geoint_intel"] = {
            {"file_path", g.file_path},
            {"has_exif_gps", g.has_exif_gps},
            {"exif_lat", g.exif_lat},
            {"exif_lon", g.exif_lon},
            {"has_solved_coord", g.has_solved_coord},
            {"solved_lat", g.solved_lat},
            {"solved_lon", g.solved_lon},
            {"resolved_address", g.resolved_address},
            {"confidence_note", g.confidence_note},
            {"solar_elevation_deg", g.solar_elevation_deg},
            {"subsolar_lat", g.subsolar_lat},
            {"subsolar_lon", g.subsolar_lon},
            {"color_temp_kelvin", g.color_temp_kelvin},
            {"lighting_verdict", g.lighting_verdict},
            {"ocr_lines", g.ocr_lines},
            {"extracted_phone_hints", g.extracted_phone_hints},
            {"query_used", g.query_used},
            {"geointel", {
                {"attempted", g.geointel.attempted},
                {"ok", g.geointel.ok},
                {"backend_used", g.geointel.backend_used},
                {"model_used", g.geointel.model_used},
                {"interpretation", g.geointel.interpretation},
                {"cross_check_note", g.geointel.cross_check_note},
                {"latency_ms", g.geointel.latency_ms},
                {"locations", jgi_locs}
            }},
            {"regional_candidates", jreg},
            {"matched_cities", jcities},
            {"matched_places", jplaces}
        };
    }

    return root.dump(2);
}

std::string RenderMarkdown(const ScanSession& session) {
    std::ostringstream os;
    os << "# OSINT-Search // Recon Dossier\n\n";
    os << "- **Target:** `" << session.target << "`\n";
    os << "- **Type:** " << utils::TargetKindLabel(session.kind) << "\n";
    os << "- **Timestamp:** " << session.timestamp << "\n";
    os << "- **Duration:** " << session.duration_ms << " ms\n\n";

    if (session.has_phone) {
        const auto& p = session.phone;
        os << "## Phone Intelligence\n\n";
        os << "| Field | Value |\n|---|---|\n";
        os << "| E.164 | `" << p.normalized_e164 << "` |\n";
        os << "| Country | " << p.country_name << " (" << p.country_iso << ") |\n";
        os << "| Region | " << p.region << " |\n";
        os << "| Operator | " << p.operator_name << " |\n";
        os << "| Line Type | " << p.line_type << " |\n";
        os << "| Timezone | " << p.timezone << " |\n";
        os << "| Notes | " << p.notes << " |\n\n";
        os << "### Pivot Links\n";
        for (const auto& [label, url] : p.osint_links) {
            os << "- [" << label << "](" << url << ")\n";
        }
        if (!p.breaches.empty()) {
            os << "\n### Phone Breaches (" << p.breaches.size() << ")\n";
            for (const auto& b : p.breaches) {
                os << "- **" << b.source << "** (" << (b.date.empty() ? "?" : b.date) << ")";
                if (!b.exposed_data.empty()) os << " — " << b.exposed_data;
                if (!b.details.empty()) os << ": " << b.details;
                os << "\n";
            }
        }
        os << "\n";
    }

    if (!session.username_hits.empty()) {
        os << "## Username Reconnaissance\n\n";
        os << "| Platform | Category | Status | URL | Metadata |\n|---|---|---|---|---|\n";
        for (const auto& h : session.username_hits) {
            if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
            std::string meta = h.display_name;
            if (!h.extra_info.empty()) meta += (meta.empty() ? "" : " | ") + h.extra_info;
            os << "| " << h.platform << " | " << h.category << " | " << utils::MatchStatusLabel(h.status)
               << " | " << h.profile_url << " | " << meta << " |\n";
        }
        os << "\n";
    }

    if (session.has_email) {
        const auto& e = session.email;
        os << "## Email Intelligence\n\n";
        os << "- **Address:** `" << e.email << "`";
        if (!e.canonical_email.empty() && e.canonical_email != e.email) {
            os << " (Canonical: `" << e.canonical_email << "`)";
        }
        os << "\n";
        os << "- **Provider / Category:** " << e.provider_hint << " (" << e.domain_category << ")\n";
        os << "- **Disposable:** " << (e.is_disposable ? "YES" : "NO")
           << " | **Role Account:** " << (e.is_role_account ? "YES" : "NO") << "\n";
        if (!e.inferred_name_hint.empty()) {
            os << "- **Name Hint:** " << e.inferred_name_hint << "\n";
        }
        os << "- **MD5:** `" << e.md5_hash << "`\n";
        os << "- **SHA256:** `" << e.sha256_hash << "`\n";
        os << "- **SPF:** `" << (e.spf_record.empty() ? "None" : e.spf_record) << "`\n";
        os << "- **DMARC:** `" << (e.dmarc_record.empty() ? "None" : e.dmarc_record) << "`\n";
        if (e.proton_account_found) {
            os << "- **Proton Mail Key:** Active (`" << e.proton_key_created << "`)\n";
        }
        if (e.pgp_vks_verified) {
            os << "- **OpenPGP VKS:** Verified key published\n";
        }
        if (e.breach_checked) {
            os << "- **Breaches Found:** " << e.breaches.size()
               << (e.risk_label.empty() ? "" : (" (Risk: " + e.risk_label + " " + std::to_string(e.risk_score) + ")"))
               << "\n";
            if (!e.exposed_fields.empty()) {
                os << "- **Exposed Fields:** ";
                for (size_t i = 0; i < e.exposed_fields.size(); ++i) {
                    if (i > 0) os << ", ";
                    os << "`" << e.exposed_fields[i] << "`";
                }
                os << "\n";
            }
            for (size_t i = 0; i < (std::min<size_t>)(e.breaches.size(), 30); ++i) {
                os << "  - **" << e.breaches[i].source << "**";
                if (!e.breaches[i].date.empty()) os << " (" << e.breaches[i].date << ")";
                if (e.breaches[i].record_count > 0) os << " [" << e.breaches[i].record_count << " records]";
                if (!e.breaches[i].exposed_data.empty()) os << " — " << e.breaches[i].exposed_data;
                if (!e.breaches[i].details.empty()) os << " | " << e.breaches[i].details;
                os << "\n";
            }
        }
        if (e.stealer_intel_checked) {
            os << "- **Cavalier Intel:** " << e.stealer_intel_summary << "\n";
        }
        if (e.gravatar_found) {
            os << "- **Gravatar:** [" << e.gravatar_name << "](" << e.gravatar_url << ") — " << e.gravatar_bio << "\n";
            for (const auto& [acc_lbl, acc_url] : e.gravatar_accounts) {
                os << "  - Linked Account: [" << acc_lbl << "](" << acc_url << ")\n";
            }
        }
        for (const auto& k : e.pgp_keys) {
            os << "- **PGP Key (`" << k.keyserver << "`):** `" << k.key_id << "` (" << k.created_date << ")\n";
        }
        os << "\n";
    }

    if (session.has_network) {
        const auto& n = session.network;
        os << "## Network / Domain / WHOIS\n\n";
        if (n.geo_ok) {
            os << "- **GeoIP:** " << n.country << ", " << n.city << " (`" << n.geo_ip << "`)\n";
            os << "- **ASN / ISP:** " << n.asn << " / " << n.isp << "\n";
        }
        if (!n.registrar.empty()) os << "- **Registrar / Org:** " << n.registrar << "\n";
        if (!n.creation_date.empty()) os << "- **Created:** " << n.creation_date << "\n";
        if (!n.expiry_date.empty()) os << "- **Expires:** " << n.expiry_date << "\n";
        if (!n.subdomains.empty()) {
            os << "- **Subdomains (CT / HackerTarget):** " << n.subdomains.size() << "\n";
        }
        if (!n.ripe_prefix.empty() || !n.ripe_abuse_email.empty()) {
            os << "- **RIPE:** " << n.ripe_prefix << " | Abuse: " << n.ripe_abuse_email << "\n";
        }
        if (!n.shodan_open_ports.empty()) {
            os << "- **Shodan Open Ports:** ";
            for (size_t i = 0; i < n.shodan_open_ports.size(); ++i) {
                if (i > 0) os << ", ";
                os << n.shodan_open_ports[i];
            }
            os << "\n";
        }
        if (!n.otx_summary.empty()) os << "- **AlienVault OTX:** " << n.otx_summary << "\n";
        if (n.domain_stealer_checked) {
            os << "- **Cavalier Domain Stealers:** Total " << n.domain_stealer_total
               << " (Employees " << n.domain_stealer_employees << ", Users " << n.domain_stealer_users << ")\n";
        }
        if (!n.whois_raw.empty()) {
            os << "\n### Raw WHOIS\n```text\n" << n.whois_raw << "\n```\n";
        }
    }

    if (session.has_image) {
        const auto& im = session.image;
        os << "## Photo & Image Forensics\n\n";
        os << "- **File:** `" << im.file_path << "` (" << im.width << "x" << im.height << ")\n";
        os << "- **MD5:** `" << im.md5_hash << "`\n";
        os << "- **dHash:** `" << im.dhash_hex << "`\n";
        if (!im.camera_make.empty() || !im.camera_model.empty()) {
            os << "- **Camera:** " << im.camera_make << " " << im.camera_model << "\n";
        }
        if (im.has_gps) {
            os << "- **GPS:** " << im.gps_lat << ", " << im.gps_lon << "\n";
        }
        if (!im.uploaded_url.empty()) {
            os << "- **Reverse Search Source:** " << im.uploaded_url << "\n";
        }
        if (!im.face_search_url.empty()) {
            os << "- **Face Crop Reverse URL:** " << im.face_search_url << "\n";
        }
        for (const auto& [lbl, url] : im.reverse_links) {
            os << "- [" << lbl << "](" << url << ")\n";
        }
    }

    if (session.has_telegram) {
        const auto& tg = session.telegram;
        os << "\n## Telegram Recon\n\n";
        os << "- **Handle:** `@" << tg.username << "` (" << tg.entity_type << ")\n";
        os << "- **Title:** " << tg.display_name << "\n";
        if (!tg.bio.empty()) os << "- **Bio:** " << tg.bio << "\n";
        if (!tg.extracted_names.empty()) {
            os << "- **Validated Names:** ";
            for (size_t i = 0; i < tg.extracted_names.size(); ++i) {
                if (i > 0) os << ", ";
                os << tg.extracted_names[i];
            }
            os << "\n";
        }
        if (!tg.extracted_phones.empty()) {
            os << "- **Phones in Bio/Posts:** ";
            for (size_t i = 0; i < tg.extracted_phones.size(); ++i) {
                if (i > 0) os << ", ";
                os << "`" << tg.extracted_phones[i] << "`";
            }
            os << "\n";
        }
        if (!tg.extracted_emails.empty()) {
            os << "- **Emails in Bio/Posts:** ";
            for (size_t i = 0; i < tg.extracted_emails.size(); ++i) {
                if (i > 0) os << ", ";
                os << "`" << tg.extracted_emails[i] << "`";
            }
            os << "\n";
        }
        if (!tg.forwarded_from.empty()) {
            os << "- **Forwarded From:** ";
            for (size_t i = 0; i < tg.forwarded_from.size(); ++i) {
                if (i > 0) os << ", ";
                os << tg.forwarded_from[i];
            }
            os << "\n";
        }
        if (!tg.linked_chats.empty()) {
            os << "- **Linked Chats / Communities:** ";
            for (size_t i = 0; i < tg.linked_chats.size(); ++i) {
                if (i > 0) os << ", ";
                os << tg.linked_chats[i];
            }
            os << "\n";
        }
        if (!tg.extracted_locations.empty()) {
            os << "- **Locations in TG:** ";
            for (size_t i = 0; i < tg.extracted_locations.size(); ++i) {
                if (i > 0) os << ", ";
                os << tg.extracted_locations[i];
            }
            os << "\n";
        }
    }

    if (!session.geo_clues.empty() || session.has_city_social) {
        os << "\n## Graph Geo Clues & City Social Correlations\n\n";
        for (const auto& gc : session.geo_clues) {
            os << "- **" << gc.place_name << "** (" << gc.source_label << " -> " << gc.relation << ")";
            if (!gc.maps_url.empty()) os << " [Maps](" << gc.maps_url << ")";
            os << "\n";
        }
        if (session.has_city_social) {
            const auto& cs = session.city_social;
            os << "- **City Social Hub:** " << cs.resolved_name << " (" << cs.country << ")\n";
            for (const auto& note : cs.correlated_notes) os << "  - " << note << "\n";
        }
    }

    if (session.has_geoint) {
        const auto& g = session.geoint;
        os << "\n## GEOINT & Solar Chronolocation\n\n";
        if (g.has_solved_coord) {
            os << "- **Solved Coordinates:** `" << g.solved_lat << ", " << g.solved_lon << "` (" << g.confidence_note << ")\n";
        }
        if (!g.resolved_address.empty()) {
            os << "- **Resolved Address:** " << g.resolved_address << "\n";
        }
        if (g.shadow_measured) {
            os << "- **Solar Elevation:** " << g.solar_elevation_deg << " deg\n";
        }
        if (!g.lighting_verdict.empty()) {
            os << "- **Lighting / Temp:** " << g.lighting_verdict << " (~" << static_cast<int>(g.color_temp_kelvin) << " K)\n";
        }
        if (g.geointel.ok) {
            os << "\n### GeoIntel Visual Geolocation (" << g.geointel.backend_used << ")\n";
            if (!g.geointel.interpretation.empty()) {
                os << "- **Interpretation:** " << g.geointel.interpretation << "\n";
            }
            if (!g.geointel.cross_check_note.empty()) {
                os << "- **Cross-Check:** " << g.geointel.cross_check_note << "\n";
            }
            for (const auto& loc : g.geointel.locations) {
                os << "- **[" << loc.confidence << "] " << loc.city;
                if (!loc.state.empty()) os << ", " << loc.state;
                os << ", " << loc.country << "**";
                if (loc.has_coord) {
                    os << " (`" << loc.lat << ", " << loc.lon << "`) — [Google Maps](" << loc.maps_url << ")";
                }
                if (!loc.explanation.empty()) os << " — " << loc.explanation;
                os << "\n";
            }
        }
        for (const auto& p : g.matched_places) {
            os << "- **POI:** " << p.name << " (" << p.address << ") — [Google Maps](" << p.maps_url << ")\n";
        }
        for (const auto& [lbl, url] : g.osint_links) {
            os << "- [" << lbl << "](" << url << ")\n";
        }
    }

    if (session.has_fullname) {
        const auto& fn = session.fullname;
        os << "\n## Full Name / FIO Recon\n\n";
        os << "- **Query:** " << fn.query << " (`" << fn.normalized_en << "`)\n";
        for (const auto& gm : fn.github_matches) os << "- **GitHub:** " << gm << "\n";
        for (const auto& sm : fn.social_matches) os << "- **Social:** " << sm << "\n";
        for (const auto& rm : fn.registry_public_hits) os << "- **Registry/Wiki:** " << rm << "\n";
        for (const auto& em : fn.extracted_emails) os << "- **Email:** `" << em << "`\n";
    }

    if (!session.candidate_names.empty()) {
        os << "\n## Validated Candidate Names\n\n";
        for (const auto& nc : session.candidate_names) {
            os << "- **" << nc.full_name << "** (" << nc.confidence_pct << "% — " << nc.source_label << ")\n";
        }
    }

    return os.str();
}

std::string RenderHtml(const ScanSession& session) {
    std::ostringstream os;
    os << R"HTML(<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>OSINT-Search Dossier — )HTML" << HtmlEscape(session.target) << R"HTML(</title>
<style>
  body { background:#06090f; color:#d8e6f3; font-family:'Segoe UI',Consolas,monospace; margin:0; padding:32px; }
  .wrap { max-width:1100px; margin:0 auto; }
  .hdr { border:1px solid #00ff9c55; background:#0b121e; padding:20px 24px; border-radius:10px; box-shadow:0 0 24px #00ff9c18; }
  h1 { margin:0 0 8px 0; color:#00ff9c; font-size:22px; letter-spacing:1px; }
  .meta { color:#7ea3be; font-size:13px; }
  .card { margin-top:20px; background:#0b121e; border:1px solid #1b2d42; border-radius:10px; padding:18px 22px; }
  h2 { margin:0 0 14px 0; color:#00e5ff; font-size:16px; border-bottom:1px solid #1b2d42; padding-bottom:8px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:8px 10px; border-bottom:1px solid #162436; vertical-align:top; }
  th { color:#00e5ff; font-weight:600; }
  a { color:#00ff9c; text-decoration:none; }
  a:hover { text-decoration:underline; }
  .badge { display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; }
  .ok { background:#00ff9c22; color:#00ff9c; border:1px solid #00ff9c66; }
  .prob { background:#ffb80022; color:#ffb800; border:1px solid #ffb80066; }
  pre { background:#05080d; border:1px solid #18293b; padding:12px; border-radius:6px; overflow-x:auto; color:#9cc2db; font-size:12px; }
</style>
</head>
<body><div class="wrap">
<div class="hdr">
  <h1>[ OSINT-SEARCH // RECON DOSSIER ]</h1>
  <div class="meta">Target: <b>)HTML" << HtmlEscape(session.target)
       << "</b> &nbsp;|&nbsp; Type: <b>" << HtmlEscape(utils::TargetKindLabel(session.kind))
       << "</b> &nbsp;|&nbsp; Timestamp: " << HtmlEscape(session.timestamp)
       << " &nbsp;|&nbsp; Duration: " << session.duration_ms << " ms</div>\n</div>\n";

    if (session.has_phone) {
        const auto& p = session.phone;
        os << "<div class=\"card\"><h2>PHONE INTELLIGENCE</h2><table>";
        os << "<tr><th>E.164</th><td>" << HtmlEscape(p.normalized_e164) << "</td></tr>";
        os << "<tr><th>Country</th><td>" << HtmlEscape(p.country_name + " (" + p.country_iso + ")") << "</td></tr>";
        os << "<tr><th>Region</th><td>" << HtmlEscape(p.region) << "</td></tr>";
        os << "<tr><th>Operator</th><td>" << HtmlEscape(p.operator_name) << "</td></tr>";
        os << "<tr><th>Line Type</th><td>" << HtmlEscape(p.line_type) << "</td></tr>";
        os << "<tr><th>Timezone</th><td>" << HtmlEscape(p.timezone) << "</td></tr>";
        os << "<tr><th>Notes</th><td>" << HtmlEscape(p.notes) << "</td></tr>";
        os << "</table><p>";
        for (const auto& [label, url] : p.osint_links) {
            os << "<a href=\"" << HtmlEscape(url) << "\" target=\"_blank\">[" << HtmlEscape(label) << "]</a> &nbsp; ";
        }
        os << "</p></div>\n";
    }

    if (!session.username_hits.empty()) {
        os << "<div class=\"card\"><h2>USERNAME HUNTER RESULTS</h2><table>"
           << "<tr><th>Platform</th><th>Category</th><th>Status</th><th>Profile URL</th><th>Details</th></tr>";
        for (const auto& h : session.username_hits) {
            if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
            const char* cls = (h.status == MatchStatus::Confirmed) ? "ok" : "prob";
            os << "<tr><td>" << HtmlEscape(h.platform) << "</td><td>" << HtmlEscape(h.category)
               << "</td><td><span class=\"badge " << cls << "\">" << HtmlEscape(utils::MatchStatusLabel(h.status))
               << "</span></td><td><a href=\"" << HtmlEscape(h.profile_url) << "\" target=\"_blank\">"
               << HtmlEscape(h.profile_url) << "</a></td><td>"
               << HtmlEscape(h.display_name + (h.extra_info.empty() ? "" : " — " + h.extra_info))
               << "</td></tr>";
        }
        os << "</table></div>\n";
    }

    if (session.has_email) {
        const auto& e = session.email;
        os << "<div class=\"card\"><h2>EMAIL INTELLIGENCE</h2><table>";
        os << "<tr><th>Email</th><td>" << HtmlEscape(e.email) << "</td></tr>";
        if (!e.canonical_email.empty() && e.canonical_email != e.email) {
            os << "<tr><th>Canonical</th><td>" << HtmlEscape(e.canonical_email) << "</td></tr>";
        }
        os << "<tr><th>Provider</th><td>" << HtmlEscape(e.provider_hint + " (" + e.domain_category + ")") << "</td></tr>";
        if (!e.inferred_name_hint.empty()) {
            os << "<tr><th>Name Hint</th><td>" << HtmlEscape(e.inferred_name_hint) << "</td></tr>";
        }
        os << "<tr><th>MD5</th><td>" << HtmlEscape(e.md5_hash) << "</td></tr>";
        os << "<tr><th>SHA256</th><td>" << HtmlEscape(e.sha256_hash) << "</td></tr>";
        os << "<tr><th>SPF</th><td>" << HtmlEscape(e.spf_record.empty() ? "None" : e.spf_record) << "</td></tr>";
        os << "<tr><th>DMARC</th><td>" << HtmlEscape(e.dmarc_record.empty() ? "None" : e.dmarc_record) << "</td></tr>";
        if (e.proton_account_found) {
            os << "<tr><th>Proton Mail Key</th><td>Active (" << HtmlEscape(e.proton_key_created) << ")</td></tr>";
        }
        if (e.breach_checked) {
            os << "<tr><th>Breaches (XposedOrNot + LeakCheck)</th><td>" << e.breaches.size()
               << (e.risk_label.empty() ? "" : (" | Risk: " + HtmlEscape(e.risk_label) + " (" + std::to_string(e.risk_score) + "/100)"))
               << "</td></tr>";
        }
        if (e.stealer_intel_checked) {
            os << "<tr><th>Cavalier Intel</th><td>" << HtmlEscape(e.stealer_intel_summary) << "</td></tr>";
        }
        if (e.gravatar_found) {
            os << "<tr><th>Gravatar</th><td><a href=\"" << HtmlEscape(e.gravatar_url) << "\">"
               << HtmlEscape(e.gravatar_name) << "</a> — " << HtmlEscape(e.gravatar_bio) << "</td></tr>";
        }
        os << "</table>";
        if (!e.breaches.empty()) {
            os << "<table><tr><th>Breach DB</th><th>Date</th><th>Records</th><th>Exposed Data</th><th>Details</th></tr>";
            for (size_t i = 0; i < (std::min<size_t>)(e.breaches.size(), 40); ++i) {
                const auto& br = e.breaches[i];
                os << "<tr><td>" << HtmlEscape(br.source) << "</td><td>"
                   << HtmlEscape(br.date.empty() ? "-" : br.date) << "</td><td>"
                   << (br.record_count > 0 ? std::to_string(br.record_count) : "-") << "</td><td>"
                   << HtmlEscape(br.exposed_data.empty() ? "-" : br.exposed_data) << "</td><td>"
                   << HtmlEscape(br.details.empty() ? "-" : br.details) << "</td></tr>";
            }
            os << "</table>";
        }
        if (!e.gravatar_accounts.empty()) {
            os << "<p><b>Linked Profiles:</b> ";
            for (const auto& [lbl, url] : e.gravatar_accounts) {
                os << "<a href=\"" << HtmlEscape(url) << "\" target=\"_blank\">[" << HtmlEscape(lbl) << "]</a> &nbsp; ";
            }
            os << "</p>";
        }
        os << "</div>\n";
    }

    if (session.has_network) {
        const auto& n = session.network;
        os << "<div class=\"card\"><h2>NETWORK / DOMAIN / WHOIS</h2><table>";
        if (n.geo_ok) {
            os << "<tr><th>GeoIP</th><td>" << HtmlEscape(n.country + ", " + n.city + " (" + n.geo_ip + ")") << "</td></tr>";
            os << "<tr><th>ASN / ISP</th><td>" << HtmlEscape(n.asn + " / " + n.isp) << "</td></tr>";
        }
        if (!n.registrar.empty()) os << "<tr><th>Registrar / Org</th><td>" << HtmlEscape(n.registrar) << "</td></tr>";
        if (!n.creation_date.empty()) os << "<tr><th>Created</th><td>" << HtmlEscape(n.creation_date) << "</td></tr>";
        if (!n.expiry_date.empty()) os << "<tr><th>Expires</th><td>" << HtmlEscape(n.expiry_date) << "</td></tr>";
        os << "</table>";
        if (!n.whois_raw.empty()) {
            os << "<pre>" << HtmlEscape(n.whois_raw) << "</pre>";
        }
        os << "</div>\n";
    }

    if (session.has_image) {
        const auto& im = session.image;
        os << "<div class=\"card\"><h2>PHOTO / IMAGE FORENSICS</h2><table>";
        os << "<tr><th>File</th><td>" << HtmlEscape(im.file_path) << "</td></tr>";
        os << "<tr><th>Dimensions</th><td>" << im.width << " x " << im.height << "</td></tr>";
        os << "<tr><th>MD5</th><td>" << HtmlEscape(im.md5_hash) << "</td></tr>";
        os << "<tr><th>dHash</th><td>" << HtmlEscape(im.dhash_hex) << "</td></tr>";
        if (im.has_gps) {
            os << "<tr><th>GPS</th><td>" << im.gps_lat << ", " << im.gps_lon << "</td></tr>";
        }
        os << "</table><p>";
        for (const auto& [label, url] : im.reverse_links) {
            os << "<a href=\"" << HtmlEscape(url) << "\" target=\"_blank\">[" << HtmlEscape(label) << "]</a> &nbsp; ";
        }
        os << "</p></div>\n";
    }

    if (session.has_telegram) {
        const auto& tg = session.telegram;
        os << "<div class=\"card\"><h2>TELEGRAM DEEP RECON</h2><table>";
        os << "<tr><th>Username</th><td>@" << HtmlEscape(tg.username) << "</td></tr>";
        os << "<tr><th>Type</th><td>" << HtmlEscape(tg.entity_type) << "</td></tr>";
        os << "<tr><th>Name</th><td>" << HtmlEscape(tg.display_name) << "</td></tr>";
        os << "<tr><th>Bio</th><td>" << HtmlEscape(tg.bio) << "</td></tr>";
        if (!tg.extracted_phones.empty()) {
            os << "<tr><th>Extracted Phones</th><td>";
            for (size_t i = 0; i < tg.extracted_phones.size(); ++i) {
                if (i > 0) os << ", ";
                os << HtmlEscape(tg.extracted_phones[i]);
            }
            os << "</td></tr>";
        }
        os << "</table><p>";
        for (const auto& [label, url] : tg.osint_links) {
            os << "<a href=\"" << HtmlEscape(url) << "\" target=\"_blank\">[" << HtmlEscape(label) << "]</a> &nbsp; ";
        }
        os << "</p></div>\n";
    }

    if (session.has_geoint) {
        const auto& g = session.geoint;
        os << "<div class=\"card\"><h2>GEOINT & SOLAR CHRONOLOCATION</h2><table>";
        if (g.has_solved_coord) {
            char cb[64];
            std::snprintf(cb, sizeof(cb), "%.6f, %.6f", g.solved_lat, g.solved_lon);
            os << "<tr><th>Coordinates</th><td>" << HtmlEscape(cb) << " (" << HtmlEscape(g.confidence_note) << ")</td></tr>";
        }
        if (!g.resolved_address.empty()) {
            os << "<tr><th>Address</th><td>" << HtmlEscape(g.resolved_address) << "</td></tr>";
        }
        if (g.shadow_measured) {
            os << "<tr><th>Solar Elevation</th><td>" << g.solar_elevation_deg << " deg</td></tr>";
        }
        if (!g.lighting_verdict.empty()) {
            os << "<tr><th>Lighting</th><td>" << HtmlEscape(g.lighting_verdict) << "</td></tr>";
        }
        os << "</table>";
        if (g.geointel.ok) {
            os << "<p><b>GeoIntel (" << HtmlEscape(g.geointel.backend_used) << "):</b> "
               << HtmlEscape(g.geointel.interpretation) << "</p>";
            if (!g.geointel.cross_check_note.empty()) {
                os << "<p><b>Cross-Check:</b> " << HtmlEscape(g.geointel.cross_check_note) << "</p>";
            }
            os << "<table><tr><th>Confidence</th><th>Location</th><th>Coordinates</th><th>Evidence</th></tr>";
            for (const auto& loc : g.geointel.locations) {
                const char* cls = (loc.confidence == "High") ? "ok" : "prob";
                std::string place = loc.city + (loc.state.empty() ? "" : (", " + loc.state)) + ", " + loc.country;
                char cbuf[64]{};
                if (loc.has_coord) std::snprintf(cbuf, sizeof(cbuf), "%.5f, %.5f", loc.lat, loc.lon);
                os << "<tr><td><span class=\"badge " << cls << "\">" << HtmlEscape(loc.confidence) << "</span></td><td>"
                   << HtmlEscape(place) << "</td><td>";
                if (loc.has_coord) {
                    os << "<a href=\"" << HtmlEscape(loc.maps_url) << "\" target=\"_blank\">" << HtmlEscape(cbuf) << "</a>";
                } else {
                    os << "-";
                }
                os << "</td><td>" << HtmlEscape(loc.explanation) << "</td></tr>";
            }
            os << "</table>";
        }
        if (!g.matched_places.empty()) {
            os << "<p><b>Matched POIs:</b><br>";
            for (const auto& p : g.matched_places) {
                os << HtmlEscape(p.name) << " — " << HtmlEscape(p.address)
                   << " <a href=\"" << HtmlEscape(p.maps_url) << "\" target=\"_blank\">[Google Maps]</a><br>";
            }
            os << "</p>";
        }
        os << "<p>";
        for (const auto& [label, url] : g.osint_links) {
            os << "<a href=\"" << HtmlEscape(url) << "\" target=\"_blank\">[" << HtmlEscape(label) << "]</a> &nbsp; ";
        }
        os << "</p></div>\n";
    }

    if (!session.geo_clues.empty() || session.has_city_social) {
        os << "<div class=\"card\"><h2>GEO CLUES & CITY CORRELATIONS</h2><table>";
        os << "<tr><th>Location</th><th>Source</th><th>Relation</th><th>Maps</th></tr>";
        for (const auto& gc : session.geo_clues) {
            os << "<tr><td>" << HtmlEscape(gc.place_name) << "</td><td>" << HtmlEscape(gc.source_label)
               << "</td><td>" << HtmlEscape(gc.relation) << "</td><td>";
            if (!gc.maps_url.empty()) {
                os << "<a href=\"" << HtmlEscape(gc.maps_url) << "\" target=\"_blank\">Google Maps</a>";
            }
            os << "</td></tr>";
        }
        os << "</table>";
        if (session.has_city_social && !session.city_social.correlated_notes.empty()) {
            os << "<p><b>City Correlations (" << HtmlEscape(session.city_social.resolved_name) << "):</b><br>";
            for (const auto& note : session.city_social.correlated_notes) {
                os << HtmlEscape(note) << "<br>";
            }
            os << "</p>";
        }
        os << "</div>\n";
    }

    if (session.has_fullname) {
        const auto& fn = session.fullname;
        os << "<div class=\"card\"><h2>FULL NAME / FIO RECON</h2><table>";
        os << "<tr><th>Query</th><td>" << HtmlEscape(fn.query) << " (" << HtmlEscape(fn.normalized_en) << ")</td></tr>";
        if (!fn.extracted_emails.empty()) {
            os << "<tr><th>Extracted Emails</th><td>";
            for (size_t i = 0; i < fn.extracted_emails.size(); ++i) {
                if (i > 0) os << ", ";
                os << HtmlEscape(fn.extracted_emails[i]);
            }
            os << "</td></tr>";
        }
        os << "</table><ul>";
        for (const auto& gm : fn.github_matches) os << "<li>" << HtmlEscape(gm) << "</li>";
        for (const auto& sm : fn.social_matches) os << "<li>" << HtmlEscape(sm) << "</li>";
        for (const auto& rm : fn.registry_public_hits) os << "<li>" << HtmlEscape(rm) << "</li>";
        os << "</ul></div>\n";
    }

    if (!session.candidate_names.empty()) {
        os << "<div class=\"card\"><h2>VALIDATED CANDIDATE NAMES</h2><table>"
           << "<tr><th>Name</th><th>Confidence</th><th>Source</th></tr>";
        for (const auto& nc : session.candidate_names) {
            os << "<tr><td>" << HtmlEscape(nc.full_name) << "</td><td>" << nc.confidence_pct
               << "%</td><td>" << HtmlEscape(nc.source_label) << "</td></tr>";
        }
        os << "</table></div>\n";
    }

    os << "</div></body></html>\n";
    return os.str();
}

bool WriteReportToFile(
    const std::filesystem::path& path,
    const ScanSession& session,
    ExportFormat fmt,
    std::string* err_out) {
    std::string content;
    switch (fmt) {
        case ExportFormat::Html: content = RenderHtml(session); break;
        case ExportFormat::Json: content = RenderJson(session); break;
        case ExportFormat::Markdown: content = RenderMarkdown(session); break;
    }

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err_out) *err_out = "Cannot open file for writing";
        return false;
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!ofs.good()) {
        if (err_out) *err_out = "Failed writing report bytes";
        return false;
    }
    return true;
}

std::string PromptAndExportReport(HWND owner, const ScanSession& session, std::string* err_out) {
    wchar_t file_buf[MAX_PATH] = L"osint_report";
    std::string clean_target = session.target;
    for (char& c : clean_target) {
        if (c == ':' || c == '/' || c == '\\' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
            c = '_';
        }
    }
    if (!clean_target.empty()) {
        std::wstring def_name = utils::Utf8ToWide("osint_" + clean_target);
        wcsncpy_s(file_buf, def_name.c_str(), MAX_PATH - 1);
    }

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter =
        L"HTML Dossier (*.html)\0*.html\0"
        L"JSON Data (*.json)\0*.json\0"
        L"Markdown Report (*.md)\0*.md\0\0";
    ofn.nFilterIndex = 1;
    ofn.lpstrDefExt = L"html";
    ofn.Flags = OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;

    if (!GetSaveFileNameW(&ofn)) {
        return {};
    }

    ExportFormat fmt = ExportFormat::Html;
    if (ofn.nFilterIndex == 2) fmt = ExportFormat::Json;
    else if (ofn.nFilterIndex == 3) fmt = ExportFormat::Markdown;

    std::filesystem::path out_path(file_buf);
    if (!WriteReportToFile(out_path, session, fmt, err_out)) {
        return {};
    }
    return utils::WideToUtf8(out_path.wstring());
}

}
