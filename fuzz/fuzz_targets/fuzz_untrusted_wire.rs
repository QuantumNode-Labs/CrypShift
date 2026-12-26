//! @title CrypShift Untrusted Wire and Policy Parser libFuzzer Target
//! @author CrypShift Contributors
//! @notice Continuous crash-freedom fuzzing target exercising wire decoders, YAML/JSON policy parsers, and decapsulation paths.
//! @dev Invoked via `cargo +nightly fuzz run fuzz_untrusted_wire`.

#![no_main]

use crypshift_verify::fuzz_untrusted_wire_and_policy_inputs;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz_untrusted_wire_and_policy_inputs(data);
});
