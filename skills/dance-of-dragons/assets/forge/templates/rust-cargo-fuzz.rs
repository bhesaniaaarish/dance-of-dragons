// cargo-fuzz harness for {{NAME}}.
//
// Setup:
//   cargo install cargo-fuzz
//   cargo +nightly fuzz init
//   cp this file into fuzz/fuzz_targets/{{NAME}}.rs
//   cargo +nightly fuzz run {{NAME}} -- -max_len=65536 -timeout=10
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Bounded, and cheap: both checks run before any parsing.
    if data.len() < 8 || data.len() > 1 << 20 {
        return;
    }
    // The result is discarded on purpose; crashes and panics are the signal.
    let _ = {{NAME}}::parse(data);
});
