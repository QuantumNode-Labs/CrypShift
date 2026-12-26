// CrypShift WebAssembly Zero-Downtime PQC Migration Example
// Build first: `wasm-pack build crates/crypshift-wasm --target web`
import init, { WasmKemKeySet, WasmPolicyEngine } from "../crates/crypshift-wasm/pkg/crypshift_wasm.js";

async function main() {
  await init();
  const engine = new WasmPolicyEngine();
  const keyset = new WasmKemKeySet();
  const kidL3 = keyset.generate_and_set_primary(engine);

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const aad = encoder.encode("browser-origin");

  const envL3 = engine.seal_envelope_with_keyset(
    keyset,
    aad,
    encoder.encode("WebAssembly Hybrid PQC"),
  );

  const rolloverYaml = `
version: "1.0"
policy_id: "wasm-rollover-l3-to-l5"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem768", "x25519-mlkem1024"]
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites: ["ed25519-mldsa65", "ed25519-mldsa87"]
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers: ["aes-256-gcm", "chacha20-poly1305"]
`;
  engine.reload_yaml(rolloverYaml);
  keyset.generate_and_set_primary(engine);

  const res = engine.re_seal_envelope(keyset, aad, envL3);
  keyset.revoke(kidL3);

  const plaintext = engine.open_envelope_with_keyset(keyset, aad, res.envelope);
  console.log("WASM PQC v2 Migration OK:", decoder.decode(plaintext));
}

main();
