#pragma once

#include "core/crypto_utils.hpp"
#include <nlohmann/json.hpp>
#include <string>

namespace osint::jutil {

inline std::string GetStr(const nlohmann::json& obj, const char* key, size_t max_len = 180) {
    if (!obj.is_object() || !obj.contains(key)) return {};
    const auto& v = obj.at(key);
    if (v.is_string()) return utils::SanitizeSingleLine(v.get<std::string>(), max_len);
    if (v.is_number_integer()) return std::to_string(v.get<long long>());
    if (v.is_number_unsigned()) return std::to_string(v.get<unsigned long long>());
    if (v.is_number_float()) return std::to_string(v.get<double>());
    if (v.is_boolean()) return v.get<bool>() ? "true" : "false";
    return {};
}

inline long long GetInt(const nlohmann::json& obj, const char* key, long long fallback = 0) {
    if (!obj.is_object() || !obj.contains(key)) return fallback;
    const auto& v = obj.at(key);
    if (v.is_number_integer()) return v.get<long long>();
    if (v.is_number_unsigned()) return static_cast<long long>(v.get<unsigned long long>());
    if (v.is_number_float()) return static_cast<long long>(v.get<double>());
    return fallback;
}

inline double GetDouble(const nlohmann::json& obj, const char* key, double fallback = 0.0) {
    if (!obj.is_object() || !obj.contains(key)) return fallback;
    const auto& v = obj.at(key);
    if (v.is_number()) return v.get<double>();
    return fallback;
}

inline bool GetBool(const nlohmann::json& obj, const char* key, bool fallback = false) {
    if (!obj.is_object() || !obj.contains(key)) return fallback;
    const auto& v = obj.at(key);
    if (v.is_boolean()) return v.get<bool>();
    return fallback;
}

}
