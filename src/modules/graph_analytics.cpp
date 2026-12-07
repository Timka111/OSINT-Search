#include "modules/graph_analytics.hpp"
#include "core/crypto_utils.hpp"

#include <algorithm>
#include <queue>
#include <set>
#include <unordered_map>

namespace osint::graph {

namespace {

void PushUniqueStr(std::vector<std::string>& dst, std::string val, size_t cap) {
    if (val.empty()) return;
    for (const auto& ex : dst) {
        if (ex == val) return;
    }
    if (dst.size() < cap) dst.push_back(std::move(val));
}

}

GraphAnalyticsReport AnalyzeGraphStructure(
    const std::vector<AnalyticsNodeRef>& nodes,
    const std::vector<AnalyticsEdgeRef>& edges) {
    GraphAnalyticsReport rep;
    const size_t n = nodes.size();
    rep.total_nodes = static_cast<int>(n);
    rep.total_edges = static_cast<int>(edges.size());
    rep.node_clusters.assign(n, -1);
    if (n == 0) return rep;

    std::vector<std::vector<size_t>> adj(n);
    for (const auto& e : edges) {
        if (e.from < n && e.to < n && e.from != e.to) {
            adj[e.from].push_back(e.to);
            adj[e.to].push_back(e.from);
        }
    }

    int cur_cluster = 0;
    for (size_t i = 0; i < n; ++i) {
        if (rep.node_clusters[i] != -1) continue;
        std::queue<size_t> q;
        q.push(i);
        rep.node_clusters[i] = cur_cluster;
        while (!q.empty()) {
            const size_t u = q.front();
            q.pop();
            for (size_t v : adj[u]) {
                if (rep.node_clusters[v] == -1) {
                    rep.node_clusters[v] = cur_cluster;
                    q.push(v);
                }
            }
        }
        ++cur_cluster;
    }
    rep.cluster_count = cur_cluster;

    std::vector<NodeImportance> imp;
    imp.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        std::set<size_t> hop1(adj[i].begin(), adj[i].end());
        std::set<size_t> hop2;
        for (size_t nb : hop1) {
            for (size_t nb2 : adj[nb]) {
                if (nb2 != i && !hop1.count(nb2)) hop2.insert(nb2);
            }
        }
        NodeImportance ni;
        ni.node_idx = i;
        ni.key = nodes[i].key;
        ni.label = nodes[i].label;
        ni.degree = static_cast<int>(hop1.size());
        ni.second_level_reach = static_cast<int>(hop2.size());
        ni.cluster_id = rep.node_clusters[i];
        ni.importance_score = static_cast<double>(ni.degree) * 2.2 + static_cast<double>(ni.second_level_reach) * 0.75;
        if (nodes[i].entity_type == "person" || nodes[i].entity_type == "org" || nodes[i].entity_type == "breach") {
            ni.importance_score += 0.8;
        }
        imp.push_back(std::move(ni));

        if (hop1.size() >= 2 && i != 0) {
            std::string bridge_msg = "Мостовой узел «" + nodes[i].label + "» (" + nodes[i].entity_type +
                                     ") связывает " + std::to_string(hop1.size()) + " сущностей";
            if (!hop2.empty()) {
                bridge_msg += " и дает выход 2-го уровня на " + std::to_string(hop2.size()) + " узл.";
            }
            PushUniqueStr(rep.multi_hop_insights, std::move(bridge_msg), 12);
        }
    }

    for (size_t i = 1; i < n; ++i) {
        if (adj[i].size() >= 2 &&
            (nodes[i].entity_type == "breach" || nodes[i].entity_type == "org" ||
             nodes[i].entity_type == "city" || nodes[i].entity_type == "person")) {
            std::string inter = "Пересечение через «" + nodes[i].label + "»: " +
                                nodes[adj[i][0]].label + " <-> " + nodes[adj[i][1]].label +
                                " (статистическое пересечение, требует проверки)";
            PushUniqueStr(rep.potential_intersections, std::move(inter), 10);
        }
    }

    std::sort(imp.begin(), imp.end(), [](const NodeImportance& a, const NodeImportance& b) {
        if (a.importance_score != b.importance_score) return a.importance_score > b.importance_score;
        return a.degree > b.degree;
    });
    if (imp.size() > 10) imp.resize(10);
    rep.top_nodes = std::move(imp);
    return rep;
}

ShortestPathResult FindShortestPath(
    size_t node_count,
    const std::vector<AnalyticsEdgeRef>& edges,
    size_t start_idx,
    size_t end_idx) {
    ShortestPathResult res;
    if (start_idx >= node_count || end_idx >= node_count) return res;
    if (start_idx == end_idx) {
        res.found = true;
        res.node_indices.push_back(start_idx);
        return res;
    }

    std::vector<std::vector<std::pair<size_t, size_t>>> adj(node_count);
    for (size_t ei = 0; ei < edges.size(); ++ei) {
        const auto& e = edges[ei];
        if (e.from < node_count && e.to < node_count && e.from != e.to) {
            adj[e.from].push_back({e.to, ei});
            adj[e.to].push_back({e.from, ei});
        }
    }

    std::vector<size_t> prev_node(node_count, SIZE_MAX);
    std::vector<size_t> prev_edge(node_count, SIZE_MAX);
    std::vector<uint8_t> vis(node_count, 0);
    std::queue<size_t> q;
    q.push(start_idx);
    vis[start_idx] = 1;

    while (!q.empty()) {
        const size_t u = q.front();
        q.pop();
        if (u == end_idx) break;
        for (const auto& [v, ei] : adj[u]) {
            if (!vis[v]) {
                vis[v] = 1;
                prev_node[v] = u;
                prev_edge[v] = ei;
                q.push(v);
            }
        }
    }

    if (!vis[end_idx]) return res;
    res.found = true;
    for (size_t cur = end_idx; cur != SIZE_MAX; cur = prev_node[cur]) {
        res.node_indices.push_back(cur);
        if (prev_edge[cur] != SIZE_MAX) res.edge_indices.push_back(prev_edge[cur]);
    }
    std::reverse(res.node_indices.begin(), res.node_indices.end());
    std::reverse(res.edge_indices.begin(), res.edge_indices.end());
    return res;
}

EntityComparisonResult CompareGraphEntities(
    const std::vector<AnalyticsNodeRef>& nodes,
    const std::vector<AnalyticsEdgeRef>& edges,
    size_t idx_a,
    size_t idx_b) {
    EntityComparisonResult res;
    const size_t n = nodes.size();
    if (idx_a >= n || idx_b >= n) return res;
    res.key_a = nodes[idx_a].key;
    res.key_b = nodes[idx_b].key;

    std::set<size_t> nb_a;
    for (const auto& e : edges) {
        if (e.from == idx_a) nb_a.insert(e.to);
        else if (e.to == idx_a) nb_a.insert(e.from);
    }
    for (const auto& e : edges) {
        size_t other = SIZE_MAX;
        if (e.from == idx_b) other = e.to;
        else if (e.to == idx_b) other = e.from;
        if (other != SIZE_MAX && nb_a.count(other) && other < n) {
            PushUniqueStr(res.common_neighbors, nodes[other].label + " [" + nodes[other].entity_type + "]", 20);
        }
    }
    res.shortest_path = FindShortestPath(n, edges, idx_a, idx_b);
    auto rep = AnalyzeGraphStructure(nodes, edges);
    if (idx_a < rep.node_clusters.size() && idx_b < rep.node_clusters.size() &&
        rep.node_clusters[idx_a] == rep.node_clusters[idx_b]) {
        res.shared_cluster = rep.node_clusters[idx_a];
    }
    return res;
}

std::vector<TimelineEvent> BuildSessionTimeline(const ScanSession& s) {
    std::vector<TimelineEvent> evs;
    auto push_ev = [&](std::string date, std::string cat, std::string title, std::string src, std::string key, int conf) {
        date = utils::SanitizeSingleLine(date, 24);
        if (date.size() < 4) return;
        for (const auto& ex : evs) {
            if (ex.date == date && ex.title == title) return;
        }
        evs.push_back({std::move(date), std::move(cat), std::move(title), std::move(src), std::move(key), conf});
    };

    if (s.has_network) {
        if (!s.network.creation_date.empty()) {
            push_ev(s.network.creation_date.substr(0, 10), "WHOIS", "Регистрация домена " + s.network.target,
                    "WHOIS", "domain:" + utils::ToLowerAscii(s.network.target), 92);
        }
        if (!s.network.expiry_date.empty()) {
            push_ev(s.network.expiry_date.substr(0, 10), "WHOIS", "Срок действия домена " + s.network.target,
                    "WHOIS", "domain:" + utils::ToLowerAscii(s.network.target), 90);
        }
    }
    if (s.has_email) {
        const std::string ek = "email:" + utils::ToLowerAscii(s.email.email);
        for (const auto& br : s.email.breaches) {
            if (!br.date.empty()) {
                push_ev(br.date, "Инцидент ИБ", "Упоминание в инциденте: " + br.source, "Каталог утечек", "breach:" + utils::ToLowerAscii(br.source), 85);
            }
        }
        for (const auto& st : s.email.stealer_entries) {
            if (!st.date_compromised.empty()) {
                push_ev(st.date_compromised.substr(0, 10), "Инцидент ИБ", "Запись инфостиллера (" + st.operating_system + ")", "Cavalier", ek, 82);
            }
        }
        for (const auto& pk : s.email.pgp_keys) {
            if (!pk.created_date.empty()) {
                push_ev(pk.created_date.substr(0, 10), "Криптография", "Создание PGP-ключа " + pk.key_id, pk.keyserver, "pgp:" + pk.key_id, 94);
            }
        }
    }
    if (s.has_phone) {
        for (const auto& br : s.phone.breaches) {
            if (!br.date.empty()) {
                push_ev(br.date, "Инцидент ИБ", "Упоминание номера в инциденте: " + br.source, "LeakCheck", "breach:" + utils::ToLowerAscii(br.source), 82);
            }
        }
    }
    if (s.has_image && !s.image.date_taken.empty()) {
        push_ev(s.image.date_taken.substr(0, 10), "Медиа / EXIF", "Дата съемки фото " + s.image.file_name, "EXIF", "photo:main", 90);
    }
    for (const auto& r : s.dataset_hits) {
        if (!r.observed_date.empty()) {
            push_ev(r.observed_date.substr(0, 10), r.security_incident_flag ? "Инцидент ИБ" : "Набор данных",
                    r.full_name + (r.organization.empty() ? "" : (" (" + r.organization + ")")),
                    r.dataset_name, "ds:" + r.record_id, r.reliability_pct);
        }
    }

    std::sort(evs.begin(), evs.end(), [](const TimelineEvent& a, const TimelineEvent& b) {
        return a.date < b.date;
    });
    if (evs.size() > 60) evs.resize(60);
    return evs;
}

std::vector<SourceContradiction> DetectSessionContradictions(const ScanSession& s) {
    std::vector<SourceContradiction> out;

    std::vector<std::pair<std::string, std::string>> cities;
    for (const auto& gc : s.geo_clues) {
        if (!gc.place_name.empty()) cities.emplace_back(gc.place_name, gc.source_label);
    }
    if (cities.size() >= 2) {
        for (size_t i = 0; i < cities.size() && out.size() < 6; ++i) {
            for (size_t j = i + 1; j < cities.size() && out.size() < 6; ++j) {
                if (utils::ToLowerAscii(cities[i].first) != utils::ToLowerAscii(cities[j].first) &&
                    cities[i].second != cities[j].second) {
                    out.push_back({
                        "Расхождение геолокации",
                        cities[i].first, cities[i].second,
                        cities[j].first, cities[j].second,
                        "Средняя"
                    });
                    break;
                }
            }
        }
    }

    if (s.candidate_names.size() >= 2) {
        const auto& top = s.candidate_names[0];
        for (size_t i = 1; i < s.candidate_names.size() && out.size() < 8; ++i) {
            const auto& other = s.candidate_names[i];
            if (!top.last_name.empty() && !other.last_name.empty() &&
                utils::ToLowerAscii(top.last_name) != utils::ToLowerAscii(other.last_name) &&
                top.parent_key == other.parent_key && !top.parent_key.empty()) {
                out.push_back({
                    "Разные фамилии по одному идентификатору",
                    top.full_name, top.source_label,
                    other.full_name, other.source_label,
                    "Высокая (не объединять автоматически)"
                });
            }
        }
    }
    return out;
}

std::vector<std::string> DetectDuplicateProfiles(const ScanSession& s) {
    std::vector<std::string> dups;
    std::unordered_map<std::string, std::vector<std::string>> by_name;
    for (const auto& h : s.username_hits) {
        if (h.status != MatchStatus::Confirmed && h.status != MatchStatus::Probable) continue;
        if (h.display_name.size() >= 4) {
            by_name[utils::ToLowerAscii(h.display_name)].push_back(h.platform);
        }
    }
    for (const auto& [dn, plats] : by_name) {
        if (plats.size() >= 2) {
            std::string joined;
            for (size_t i = 0; i < plats.size(); ++i) {
                if (i > 0) joined += ", ";
                joined += plats[i];
            }
            PushUniqueStr(dups, "Совпадающее имя профиля «" + dn + "» на площадках: " + joined, 12);
        }
    }
    return dups;
}

}
