//! @title CrypShift Enterprise Wire, PKI, KeySet, Stream, and Control-Plane libFuzzer Target
//! @author CrypShift Contributors
//! @notice Continuous crash-freedom fuzzing target exercising v2 keysets (`CSKS`/`CSSK`), `CSST` streams,
//!         ASN.1 DER X.509/PKCS#8/SPKI parsers, and authenticated `ControlPlaneServer` HTTP endpoints.
//! @dev Invoked via `cargo +nightly fuzz run fuzz_enterprise`.

#![no_main]

use crypshift_verify::fuzz_untrusted_enterprise_inputs;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz_untrusted_enterprise_inputs(data);
});

