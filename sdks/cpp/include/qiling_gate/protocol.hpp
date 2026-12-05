#pragma once
// QilingGate C++20 SDK — Protocol v2 core primitives (Apache-2.0)
// Fixes: local wall-clock signing failures (tracks server_unix offset),
// non-length-prefixed canonical input, and <= vs >= expiry boundary mismatch.

#include <chrono>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace qiling_gate {

inline constexpr int64_t kDefaultMaxClockSkewSeconds = 60;

/// Unified expiry boundary matching Server, Edge, TS, and Python SDKs: expired iff expires_at <= now.
[[nodiscard]] constexpr bool is_expired(int64_t expires_at_unix, int64_t now_unix) noexcept {
    return expires_at_unix <= now_unix;
}

[[nodiscard]] constexpr bool is_active_window(
    int64_t not_before_unix,
    int64_t expires_at_unix,
    int64_t now_unix,
    int64_t max_clock_skew_seconds = kDefaultMaxClockSkewSeconds) noexcept {
    return not_before_unix <= (now_unix + max_clock_skew_seconds)
        && !is_expired(expires_at_unix + max_clock_skew_seconds, now_unix);
}

/// Tracks offset between local monotonic/wall clock and authoritative server_unix from /v2/challenges.
class ClockSync {
public:
    void observe_server_unix(int64_t server_unix, int64_t local_unix) noexcept {
        offset_seconds_ = server_unix - local_unix;
        synced_ = true;
    }

    [[nodiscard]] int64_t synced_unix(int64_t local_unix) const noexcept {
        return local_unix + offset_seconds_;
    }

    [[nodiscard]] int64_t offset_seconds() const noexcept { return offset_seconds_; }
    [[nodiscard]] bool is_synced() const noexcept { return synced_; }

    [[nodiscard]] static int64_t system_unix_now() noexcept {
        using namespace std::chrono;
        return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    }

private:
    int64_t offset_seconds_{0};
    bool synced_{false};
};

/// Unambiguous length-prefixed framing: "<utf8_byte_len>:<utf8_bytes>\n" per field.
[[nodiscard]] inline std::string canonical_encode(std::initializer_list<std::string_view> fields) {
    size_t reserve_bytes = 0;
    for (auto f : fields) reserve_bytes += f.size() + 12;

    std::string out;
    out.reserve(reserve_bytes);
    for (auto f : fields) {
        out.append(std::to_string(f.size()));
        out.push_back(':');
        out.append(f.data(), f.size());
        out.push_back('\n');
    }
    return out;
}

[[nodiscard]] inline std::string build_device_proof_message(
    std::string_view purpose,
    std::string_view tenant_slug_lower,
    std::string_view challenge_id,
    std::string_view nonce_b64u,
    std::string_view device_key_id,
    int64_t synced_timestamp_unix,
    std::string_view body_sha256_hex_lower) {
    const auto ts = std::to_string(synced_timestamp_unix);
    return canonical_encode({
        "qg-pop-v2",
        purpose,
        tenant_slug_lower,
        challenge_id,
        nonce_b64u,
        device_key_id,
        ts,
        body_sha256_hex_lower,
    });
}

[[nodiscard]] inline std::string normalize_license_key(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char ch : raw) {
        if (ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
        if (ch >= 'a' && ch <= 'z') ch = static_cast<unsigned char>(ch - ('a' - 'A'));
        out.push_back(static_cast<char>(ch));
    }
    return out;
}

} // namespace qiling_gate
