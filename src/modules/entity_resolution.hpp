#pragma once

#include "core/types.hpp"

#include <atomic>
#include <string_view>

namespace osint::entity {

void ResolveSessionEntity(
    ScanSession& session,
    const AppSettings& settings,
    bool verify_online_backlinks = true,
    const std::atomic<bool>* cancel_flag = nullptr);

bool UndoEntityMerge(ScanSession& session, std::string_view identifier_key);
bool RestoreEntityMerge(ScanSession& session, std::string_view identifier_key);

}
