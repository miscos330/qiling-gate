#include "qiling_gate/protocol.hpp"
#include <cassert>
#include <iostream>

int main() {
    using namespace qiling_gate;

    // 1. Unified expiry boundary: expires_at <= now is expired
    assert(is_expired(1000, 1000));
    assert(is_expired(999, 1000));
    assert(!is_expired(1001, 1000));

    // 2. Clock offset eliminates local wall-clock drift failures (+120s fast client)
    ClockSync cs;
    cs.observe_server_unix(1700000000, 1700000120);
    assert(cs.offset_seconds() == -120);
    assert(cs.synced_unix(1700000125) == 1700000005);

    // 3. Length-prefixed canonical framing prevents delimiter/newline smuggling
    const auto a = canonical_encode({"foo\nbar", "baz"});
    const auto b = canonical_encode({"foo", "bar\nbaz"});
    assert(a != b);
    assert(a == "7:foo\nbar\n3:baz\n");

    // 4. License normalization
    assert(normalize_license_key(" qg-ab12-cd34 ") == "QGAB12CD34");

    // 5. Active window leeway covers -5s nbf skew
    assert(is_active_window(1002, 1600, 1000, 5));
    assert(!is_active_window(1010, 1600, 1000, 5));

    std::cout << "qiling_sdk_selftest: PASS\n";
    return 0;
}
