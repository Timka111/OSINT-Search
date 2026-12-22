#include "modules/entity_resolution.hpp"
#include "core/crypto_utils.hpp"
#include "core/http_client.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace osint::entity {

namespace {

std::string NormalizeHost(std::string_view url) {
    size_t p = url.find("://");
    std::string_view rest = (p == std::string_view::npos) ? url : url.substr(p + 3);
    size_t cut = rest.find_first_of("/?#:");
    std::string host = utils::ToLowerAscii(cut == std::string_view::npos ? rest : rest.substr(0, cut));
    if (host.rfind("www.", 0) == 0) host = host.substr(4);
    return host;
}

bool IsLargeAggregatorHost(const std::string& host) {
    static const char* kBig[] = {
        "github.com", "gitlab.com", "t.me", "telegram.me", "twitter.com", "x.com",
        "vk.com", "ok.ru", "instagram.com", "facebook.com", "youtube.com",
        "linkedin.com", "reddit.com", "medium.com", "google.com", "yandex.ru",
        "wikipedia.org", "stackoverflow.com", "gravatar.com", "keybase.io"
    };
    for (const char* b : kBig) {
        if (host == b) return true;
    }
    return false;
}

void PushUniqStr(std::vector<std::string>& dst, std::string val, size_t cap) {
    val = utils::Trim(val);
    if (val.size() < 2) return;
    const std::string low = utils::ToLowerAscii(val);
    for (const auto& ex : dst) {
        if (utils::ToLowerAscii(ex) == low) return;
    }
    if (dst.size() < cap) dst.push_back(std::move(val));
}

bool IsUnmerged(const ScanSession& s, std::string_view key) {
    for (const auto& uk : s.unmerged_keys) {
        if (uk == key) return true;
    }
    return false;
}

std::string CleanHandle(std::string_view raw) {
    std::string s = utils::Trim(raw);
    if (!s.empty() && s.front() == '@') s.erase(s.begin());
    return utils::ToLowerAscii(s);
}

}

void ResolveSessionEntity(
    ScanSession& session,
    const AppSettings& settings,
    bool verify_online_backlinks,
    const std::atomic<bool>* cancel_flag) {
    ResolvedEntity res;
    res.entity_id = "entity:" + std::to_string(session.id);
    res.primary_label = session.target.empty() ? "Сущность" : session.target;
    res.entity_kind = utils::TargetKindLabel(session.kind);

    std::unordered_set<std::string> confirmed_keys;
    std::unordered_set<std::string> hypo_keys;
    std::set<std::string> proof_sigs;

    auto add_proof = [&](std::string from_lbl, std::string to_lbl, std::string from_u, std::string to_u,
                         std::string ptype, int conf) {
        std::string sig = utils::ToLowerAscii(from_lbl) + "|" + utils::ToLowerAscii(to_lbl) + "|" + ptype;
        if (proof_sigs.insert(sig).second) {
            res.cross_proofs.push_back({std::move(from_lbl), std::move(to_lbl), std::move(from_u), std::move(to_u), std::move(ptype), conf});
        }
    };

    auto add_confirmed = [&](std::string key, std::string kind, std::string value, std::string source,
                             std::string url, std::string reason, int conf, bool bidir = false) {
        if (key.empty() || value.empty()) return;
        if (IsUnmerged(session, key)) {
            if (hypo_keys.insert(key).second) {
                res.hypotheses.push_back({key, kind, value, source, url, "Объединение отменено пользователем", (std::min)(conf, 45)});
            }
            res.merge_history.push_back({session.timestamp, key, value, "Отменено", reason, conf, true});
            return;
        }
        if (confirmed_keys.insert(key).second) {
            res.confirmed_ids.push_back({key, kind, value, source, url, reason, conf, bidir});
            res.merge_history.push_back({session.timestamp, key, value, "Объединено", reason, conf, false});
        } else {
            for (auto& ex : res.confirmed_ids) {
                if (ex.key == key) {
                    if (conf > ex.confidence_pct) {
                        ex.confidence_pct = conf;
                        ex.merge_reason = reason;
                    }
                    if (bidir) ex.bidirectional_proof = true;
                    break;
                }
            }
        }
    };

    auto add_candidate_link = [&](std::string key, std::string kind, std::string value, std::string source,
                              std::string url, std::string reason, int conf) {
        if (key.empty() || value.empty()) return;
        if (confirmed_keys.count(key)) return;
        if (hypo_keys.insert(key).second) {
            res.hypotheses.push_back({std::move(key), std::move(kind), std::move(value), std::move(source), std::move(url), std::move(reason), conf});
        }
    };

    if (session.has_phone && !session.phone.normalized_e164.empty()) {
        const std::string pkey = "phone:" + session.phone.normalized_e164;
        const bool is_root = (session.kind == TargetKind::Phone);
        add_confirmed(pkey, "Phone", session.phone.international_format.empty() ? session.phone.normalized_e164 : session.phone.international_format,
                      is_root ? "Исходный запрос" : "Связанный модуль", "",
                      is_root ? "Исходный идентификатор поиска" : "Извлечен из подтвержденного источника",
                      is_root ? 100 : 88);
        if (!session.phone.region.empty()) PushUniqStr(res.locations, session.phone.region, 12);
        if (!session.phone.city.empty()) PushUniqStr(res.locations, session.phone.city, 12);
        for (const auto& org : session.phone.public_orgs) PushUniqStr(res.organizations, org, 16);
    }

    if (session.has_telegram && !session.telegram.username.empty()) {
        const std::string tkey = "tg:" + utils::ToLowerAscii(session.telegram.username);
        const bool is_root = (session.kind == TargetKind::Telegram);
        bool phone_backref = false;
        if (session.has_phone) {
            const std::string pd = utils::DigitsOnly(session.phone.normalized_e164);
            for (const auto& ep : session.telegram.extracted_phones) {
                if (utils::DigitsOnly(ep) == pd && !pd.empty()) phone_backref = true;
            }
        }
        if (is_root || session.telegram.exists || phone_backref) {
            std::string reason = is_root ? "Исходный идентификатор поиска"
                                         : (phone_backref ? "Взаимное подтверждение: номер указан внутри Telegram"
                                                          : "Подтвержденный публичный профиль Telegram");
            add_confirmed(tkey, "Telegram", "@" + session.telegram.username, "Telegram", session.telegram.profile_url,
                          reason, is_root ? 100 : (phone_backref ? 96 : 86), phone_backref);
            if (phone_backref) {
                add_proof(session.phone.normalized_e164, "@" + session.telegram.username,
                          "", session.telegram.profile_url, "Подтвержденный телефон в TG", 96);
            }
        }
        for (const auto& loc : session.telegram.extracted_locations) PushUniqStr(res.locations, loc, 12);
        for (const auto& org : session.telegram.extracted_orgs) PushUniqStr(res.organizations, org, 16);
        for (const auto& dom : session.telegram.external_domains) PushUniqStr(res.websites, "https://" + dom, 16);
        for (const auto& ph : session.telegram.extracted_phones) {
            add_confirmed("phone:" + ph, "Phone", ph, "Telegram @" + session.telegram.username,
                          session.telegram.profile_url, "Опубликован в профиле/постах Telegram", 88);
        }
        for (const auto& em : session.telegram.extracted_emails) {
            add_confirmed("email:" + utils::ToLowerAscii(em), "Email", em, "Telegram @" + session.telegram.username,
                          session.telegram.profile_url, "Опубликован в профиле/постах Telegram", 88);
        }
    }

    if (session.has_email && !session.email.email.empty()) {
        const std::string ekey = "email:" + utils::ToLowerAscii(session.email.email);
        const bool is_root = (session.kind == TargetKind::Email);
        add_confirmed(ekey, "Email", session.email.email, is_root ? "Исходный запрос" : "Email Intel", "",
                      is_root ? "Исходный идентификатор поиска" : "Подтвержденный контактный e-mail",
                      is_root ? 100 : 90);
        if (session.email.gravatar_found) {
            add_confirmed("grav:" + session.email.md5_hash, "PublicAccount",
                          "Gravatar: " + (session.email.gravatar_name.empty() ? session.email.gravatar_username : session.email.gravatar_name),
                          "Gravatar", session.email.gravatar_url, "Хеш MD5 e-mail совпадает с Gravatar", 95, true);
            add_proof(session.email.email, "Gravatar", "", session.email.gravatar_url, "MD5-привязка Gravatar", 95);
            for (const auto& [lbl, url] : session.email.gravatar_accounts) {
                add_confirmed("grav_acc:" + url, "PublicAccount", lbl, "Gravatar Verified", url,
                              "Верифицированный связанный аккаунт в Gravatar", 92, true);
                add_proof("Gravatar", lbl, session.email.gravatar_url, url, "Связанный профиль Gravatar", 92);
            }
        }
        for (const auto& gh : session.email.github_accounts) {
            add_confirmed("gh:" + gh, "PublicAccount", "GitHub: " + gh, "GitHub API", "",
                          "Публичный аккаунт GitHub привязан к e-mail", 93, true);
            add_proof(session.email.email, "GitHub: " + gh, "", "", "Email -> GitHub Account", 93);
        }
        if (!session.email.gravatar_location.empty()) PushUniqStr(res.locations, session.email.gravatar_location, 12);
    }

    if (session.has_network && !session.network.target.empty()) {
        const std::string dkey = "domain:" + utils::ToLowerAscii(session.network.target);
        const bool is_root = (session.kind == TargetKind::DomainOrIp);
        add_confirmed(dkey, "Domain", session.network.target, is_root ? "Исходный запрос" : "Net / WHOIS",
                      session.network.is_ip ? "" : ("https://" + session.network.target),
                      is_root ? "Исходный идентификатор поиска" : "Связанный веб-домен / корпоративная почта",
                      is_root ? 100 : 86);
        if (!session.network.org.empty()) PushUniqStr(res.organizations, session.network.org, 16);
        if (!session.network.isp.empty()) PushUniqStr(res.organizations, session.network.isp, 16);
        if (!session.network.city.empty()) PushUniqStr(res.locations, session.network.city, 12);
    }

    std::vector<const UsernameHit*> confirmed_hits;
    for (const auto& h : session.username_hits) {
        if (h.status == MatchStatus::Confirmed) confirmed_hits.push_back(&h);
    }

    std::unordered_map<std::string, const UsernameHit*> host_to_hit;
    for (const auto* h : confirmed_hits) {
        if (!h->profile_url.empty()) {
            host_to_hit[utils::ToLowerAscii(h->profile_url)] = h;
        }
    }

    for (size_t i = 0; i < confirmed_hits.size(); ++i) {
        const auto* ha = confirmed_hits[i];
        const std::string ka = "soc:" + utils::ToLowerAscii(ha->platform);
        bool has_cross_proof = false;
        std::string proof_reason;

        if (!ha->organization.empty()) PushUniqStr(res.organizations, ha->organization, 16);
        if (!ha->location.empty()) PushUniqStr(res.locations, ha->location, 12);
        if (!ha->website_url.empty()) PushUniqStr(res.websites, ha->website_url, 16);

        if (utils::ToLowerAscii(ha->platform) == "keybase" && !ha->extracted_links.empty()) {
            has_cross_proof = true;
            proof_reason = "Криптографические доказательства Keybase Proofs";
            for (const auto& lnk : ha->extracted_links) {
                add_proof("Keybase", lnk, ha->profile_url, lnk, "Keybase Crypto Proof", 96);
            }
        }

        for (size_t j = 0; j < confirmed_hits.size(); ++j) {
            if (i == j) continue;
            const auto* hb = confirmed_hits[j];
            bool a_links_b = false;
            bool b_links_a = false;
            const std::string b_plat_low = utils::ToLowerAscii(hb->platform);
            const std::string a_plat_low = utils::ToLowerAscii(ha->platform);

            for (const auto& lnk : ha->extracted_links) {
                if (utils::ContainsInsensitive(lnk, hb->profile_url) ||
                    (!b_plat_low.empty() && utils::ContainsInsensitive(lnk, b_plat_low) &&
                     !hb->display_name.empty() && utils::ContainsInsensitive(lnk, CleanHandle(session.target)))) {
                    a_links_b = true;
                }
            }
            for (const auto& lnk : hb->extracted_links) {
                if (utils::ContainsInsensitive(lnk, ha->profile_url) ||
                    (!a_plat_low.empty() && utils::ContainsInsensitive(lnk, a_plat_low) &&
                     !ha->display_name.empty() && utils::ContainsInsensitive(lnk, CleanHandle(session.target)))) {
                    b_links_a = true;
                }
            }
            if (a_links_b && b_links_a) {
                has_cross_proof = true;
                proof_reason = "Взаимное подтверждение ссылок (" + ha->platform + " <-> " + hb->platform + ")";
                add_proof(ha->platform, hb->platform, ha->profile_url, hb->profile_url, "Взаимная ссылка (A <-> B)", 96);
            } else if (a_links_b) {
                has_cross_proof = true;
                if (proof_reason.empty()) proof_reason = "Прямая ссылка из профиля " + ha->platform + " -> " + hb->platform;
                add_proof(ha->platform, hb->platform, ha->profile_url, hb->profile_url, "Прямая ссылка профиля", 90);
            }
        }

        for (const auto& em : ha->extracted_emails) {
            const std::string ek = "email:" + utils::ToLowerAscii(em);
            add_confirmed(ek, "Email", em, ha->platform, ha->profile_url,
                          "Публичный e-mail из профиля " + ha->platform, 90);
            if (session.has_email && utils::ToLowerAscii(session.email.email) == utils::ToLowerAscii(em)) {
                has_cross_proof = true;
                proof_reason = "Подтвержденный общий e-mail с профилем " + ha->platform;
                add_proof(ha->platform, session.email.email, ha->profile_url, "", "Общий подтвержденный e-mail", 95);
            }
        }

        const bool rich_profile = !ha->display_name.empty() && (!ha->bio.empty() || !ha->location.empty() || !ha->organization.empty() || !ha->website_url.empty());
        if (has_cross_proof) {
            add_confirmed(ka, "PublicAccount", ha->platform + (ha->display_name.empty() ? "" : (" (" + ha->display_name + ")")),
                          ha->platform, ha->profile_url, proof_reason, 94, true);
        } else if (rich_profile && (session.kind == TargetKind::Username || session.kind == TargetKind::Telegram)) {
            add_confirmed(ka, "PublicAccount", ha->platform + " (" + ha->display_name + ")",
                          ha->platform, ha->profile_url, "Подтвержденный API-профиль с публичными метаданными", 82, false);
        } else {
            add_candidate_link(ka, "PublicAccount", ha->platform + (ha->display_name.empty() ? "" : (" (" + ha->display_name + ")")),
                           ha->platform, ha->profile_url, "Совпадение только по username (без перекрестного подтверждения)", 55);
        }
    }

    for (const auto& h : session.username_hits) {
        if (h.status == MatchStatus::Probable) {
            add_candidate_link("soc:" + utils::ToLowerAscii(h.platform), "PublicAccount", h.platform,
                           h.platform, h.profile_url, "Вероятное совпадение профиля (требует ручной проверки)", 45);
        }
    }

    if (verify_online_backlinks && !(cancel_flag && cancel_flag->load())) {
        int probe_budget = 0;
        const std::string target_clean = CleanHandle(session.target);
        for (const auto& site : res.websites) {
            if (probe_budget >= 2 || (cancel_flag && cancel_flag->load())) break;
            const std::string host = NormalizeHost(site);
            if (host.empty() || IsLargeAggregatorHost(host)) continue;
            HttpRequestOptions opts;
            opts.timeout_ms = (std::min)(settings.timeout_ms, 3500);
            opts.user_agent = settings.user_agent;
            opts.cancel_flag = cancel_flag;
            HttpResponse hr = HttpGet(site, opts);
            ++probe_budget;
            if (!hr.ok || hr.status_code != 200 || hr.body.empty()) continue;

            bool backlink_ok = false;
            std::string matched_ref;
            for (const auto* h : confirmed_hits) {
                if (!h->profile_url.empty() && utils::ContainsInsensitive(hr.body, h->profile_url)) {
                    backlink_ok = true;
                    matched_ref = h->platform;
                    break;
                }
            }
            if (!backlink_ok && !target_clean.empty() && target_clean.size() >= 4 &&
                (utils::ContainsInsensitive(hr.body, "rel=\"me\"") || utils::ContainsInsensitive(hr.body, "rel='me'")) &&
                utils::ContainsInsensitive(hr.body, target_clean)) {
                backlink_ok = true;
                matched_ref = "@" + target_clean;
            }
            if (backlink_ok) {
                add_confirmed("domain:" + host, "Domain", host, "Web Backlink Verify", site,
                              "Взаимное подтверждение: сайт ссылается обратно на " + matched_ref, 95, true);
                add_proof(matched_ref, host, "", site, "Обратная ссылка (rel=me / backlink)", 95);
            }
        }
    }

    for (const auto& r : session.dataset_hits) {
        if (!r.organization.empty()) PushUniqStr(res.organizations, r.organization, 16);
        if (!r.city.empty()) PushUniqStr(res.locations, r.city, 12);
        if (!r.domain.empty()) PushUniqStr(res.websites, "https://" + r.domain, 16);
        int matched_fields = 0;
        if (!r.phone.empty()) ++matched_fields;
        if (!r.email.empty()) ++matched_fields;
        if (!r.username.empty() || !r.telegram.empty()) ++matched_fields;
        if (!r.full_name.empty()) ++matched_fields;
        if (matched_fields >= 2) {
            if (!r.email.empty()) {
                add_confirmed("email:" + utils::ToLowerAscii(r.email), "Email", r.email,
                              "Dataset: " + r.dataset_name, "", "Связанный идентификатор в наборе данных (2+ поля)", 84);
            }
            if (!r.phone.empty()) {
                add_confirmed("phone:" + r.phone, "Phone", r.phone,
                              "Dataset: " + r.dataset_name, "", "Связанный идентификатор в наборе данных (2+ поля)", 84);
            }
        }
    }

    std::unordered_set<std::string> distinct_surnames;
    for (const auto& nc : session.candidate_names) {
        if (!nc.last_name.empty()) distinct_surnames.insert(utils::ToLowerAscii(nc.last_name));
    }
    const bool conflicting_names = (distinct_surnames.size() >= 2);
    for (const auto& nc : session.candidate_names) {
        if (!nc.validated || nc.full_name.empty()) continue;
        const std::string nkey = "name:" + utils::ToLowerAscii(nc.full_name);
        if (!conflicting_names && nc.confidence_pct >= 86) {
            add_confirmed(nkey, "Person", nc.full_name, nc.source_label, "",
                          nc.match_basis.empty() ? "Подтвержденное имя из профиля" : nc.match_basis, nc.confidence_pct);
        } else {
            add_candidate_link(nkey, "Person", nc.full_name, nc.source_label, "",
                           conflicting_names ? "Несколько разных ФИО — не объединяются автоматически"
                                             : "Предполагаемое ФИО по открытому источнику",
                           nc.confidence_pct);
        }
    }

    for (const auto& org : session.extracted_orgs) {
        PushUniqStr(res.organizations, org, 16);
    }

    res.total_sources_checked = static_cast<int>(session.source_telemetry.size() + session.username_hits.size());
    if (!res.confirmed_ids.empty()) {
        int sum_c = 0;
        for (const auto& cid : res.confirmed_ids) sum_c += cid.confidence_pct;
        res.overall_confidence_pct = std::clamp(sum_c / static_cast<int>(res.confirmed_ids.size()), 1, 100);
    }

    session.resolved_entity = std::move(res);
}

bool UndoEntityMerge(ScanSession& session, std::string_view identifier_key) {
    if (identifier_key.empty()) return false;
    for (const auto& uk : session.unmerged_keys) {
        if (uk == identifier_key) return false;
    }
    session.unmerged_keys.emplace_back(identifier_key);
    AppSettings dummy;
    ResolveSessionEntity(session, dummy, false, nullptr);
    return true;
}

bool RestoreEntityMerge(ScanSession& session, std::string_view identifier_key) {
    auto it = std::remove(session.unmerged_keys.begin(), session.unmerged_keys.end(), std::string(identifier_key));
    if (it == session.unmerged_keys.end()) return false;
    session.unmerged_keys.erase(it, session.unmerged_keys.end());
    AppSettings dummy;
    ResolveSessionEntity(session, dummy, false, nullptr);
    return true;
}

}
