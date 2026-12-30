// Copyright (c) 2026 The BTX developers. MIT license.
#ifndef BTX_SWAPNET_DIRECTORY_CANDIDATES_H
#define BTX_SWAPNET_DIRECTORY_CANDIDATES_H

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace swapnet {

// A directory endpoint is a candidate, not a manual connection.
// Admit() only queues. Nothing in this type opens a socket.
class DirectoryCandidates {
public:
    static constexpr std::size_t kMaxPending = 256;
    static constexpr std::size_t kPerGroup = 16;
    static constexpr int kMaxConcurrent = 1;
    static constexpr int kProbesPerWindow = 4;
    static constexpr std::int64_t kWindowSeconds = 600;
    static constexpr std::int64_t kInitialCooldown = 600;
    static constexpr std::int64_t kMaxCooldown = 24 * 60 * 60;

    bool Admit(const std::string& endpoint, const std::string& dest_group, const std::string& source_group, std::int64_t now)
    {
        if (endpoint.empty() || dest_group.empty() || source_group.empty()) return false;
        if (auto it = m_pending.find(endpoint); it != m_pending.end()) {
            if (it->second.dest_group != dest_group && Count(dest_group, true) >= kPerGroup) return false;
            if (it->second.source_group != source_group && Count(source_group, false) >= kPerGroup) return false;
            it->second.dest_group = dest_group;
            it->second.source_group = source_group;
            return true;
        }
        if (m_pending.size() >= kMaxPending) return false;
        if (Count(dest_group, true) >= kPerGroup) return false;
        if (Count(source_group, false) >= kPerGroup) return false;
        Row row;
        row.dest_group = dest_group;
        row.source_group = source_group;
        row.next_attempt = now;
        m_pending.emplace(endpoint, row);
        return true;
    }

    // Reserves one probe. The caller must not dial from a test, and production
    // does not call this until the feeler integration has been accepted.
    bool ReserveProbe(std::int64_t now, std::string& endpoint)
    {
        if (m_inflight) return false;
        PruneWindow(now);
        if (m_window.size() >= static_cast<std::size_t>(kProbesPerWindow)) return false;
        const std::string* chosen = nullptr;
        for (const auto& item : m_pending) {
            if (item.second.next_attempt > now) continue;
            if (!chosen || item.first < *chosen) chosen = &item.first;
        }
        if (!chosen) return false;
        endpoint = *chosen;
        m_inflight = true;
        m_inflight_endpoint = endpoint;
        m_window.push_back(now);
        return true;
    }

    void ProbeFinished(const std::string& endpoint, bool reached, std::int64_t now)
    {
        if (m_inflight && m_inflight_endpoint == endpoint) m_inflight = false;
        auto it = m_pending.find(endpoint);
        if (it == m_pending.end()) return;
        if (reached) {
            m_pending.erase(it);
            return;
        }
        it->second.failures += 1;
        std::int64_t delay = kInitialCooldown;
        for (int i = 1; i < it->second.failures && delay < kMaxCooldown; ++i) {
            if (delay > kMaxCooldown / 2) { delay = kMaxCooldown; break; }
            delay *= 2;
        }
        it->second.next_attempt = now + delay;
    }

    std::size_t Pending() const { return m_pending.size(); }
    bool Inflight() const { return m_inflight; }

private:
    struct Row {
        std::string dest_group;
        std::string source_group;
        std::int64_t next_attempt{0};
        int failures{0};
    };
    std::size_t Count(const std::string& group, bool dest) const
    {
        return static_cast<std::size_t>(std::count_if(m_pending.begin(), m_pending.end(), [&](const auto& item) {
            return (dest ? item.second.dest_group : item.second.source_group) == group;
        }));
    }
    void PruneWindow(std::int64_t now)
    {
        m_window.erase(std::remove_if(m_window.begin(), m_window.end(), [&](std::int64_t stamp) {
            return now - stamp >= kWindowSeconds;
        }), m_window.end());
    }
    std::map<std::string, Row> m_pending;
    std::vector<std::int64_t> m_window;
    bool m_inflight{false};
    std::string m_inflight_endpoint;
};

} // namespace swapnet

#endif
