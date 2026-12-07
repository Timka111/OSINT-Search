#pragma once

#include "core/types.hpp"

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

namespace osint::graph {

struct AnalyticsNodeRef {
    std::string key;
    std::string label;
    std::string entity_type;
    std::string source;
    int depth = 0;
};

struct AnalyticsEdgeRef {
    size_t from = 0;
    size_t to = 0;
    std::string relation;
    std::string relation_type;
    std::string source;
    int confidence_pct = 80;
};

struct NodeImportance {
    size_t node_idx = 0;
    std::string key;
    std::string label;
    int degree = 0;
    int second_level_reach = 0;
    int cluster_id = 0;
    double importance_score = 0.0;
};

struct GraphAnalyticsReport {
    int total_nodes = 0;
    int total_edges = 0;
    int cluster_count = 0;
    std::vector<int> node_clusters;
    std::vector<NodeImportance> top_nodes;
    std::vector<std::string> multi_hop_insights;
    std::vector<std::string> potential_intersections;
};

struct ShortestPathResult {
    bool found = false;
    std::vector<size_t> node_indices;
    std::vector<size_t> edge_indices;
};

struct EntityComparisonResult {
    std::string key_a;
    std::string key_b;
    std::vector<std::string> common_neighbors;
    ShortestPathResult shortest_path;
    int shared_cluster = -1;
};

GraphAnalyticsReport AnalyzeGraphStructure(
    const std::vector<AnalyticsNodeRef>& nodes,
    const std::vector<AnalyticsEdgeRef>& edges);

ShortestPathResult FindShortestPath(
    size_t node_count,
    const std::vector<AnalyticsEdgeRef>& edges,
    size_t start_idx,
    size_t end_idx);

EntityComparisonResult CompareGraphEntities(
    const std::vector<AnalyticsNodeRef>& nodes,
    const std::vector<AnalyticsEdgeRef>& edges,
    size_t idx_a,
    size_t idx_b);

std::vector<TimelineEvent> BuildSessionTimeline(const ScanSession& s);
std::vector<SourceContradiction> DetectSessionContradictions(const ScanSession& s);
std::vector<std::string> DetectDuplicateProfiles(const ScanSession& s);

}
