import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { PolicyEngine, KemKeySet, SigningKeySet } = require("./index.cjs");

// 1. Default NIST Category 3 Hybrid engine + KemKeySet
const engine = new PolicyEngine();
assert.equal(engine.policyId, "default-hybrid-nist-l3");
assert.ok(["aws-lc-rs", "rustcrypto"].includes(engine.backendName));

const keyset = new KemKeySet();
const kidL3 = keyset.generateAndSetPrimary(engine);
assert.equal(kidL3.length, 16);
assert.equal(keyset.primaryKeyId, kidL3);
assert.equal(keyset.status(kidL3), "primary");

const aad = Buffer.from("tenant:node|row:99");
const plaintext = Buffer.from("post-quantum-nodejs-secret");
const envL3 = engine.sealEnvelopeWithKeyset(keyset, aad, plaintext);

const metaL3 = engine.inspectEnvelope(envL3);
assert.equal(metaL3.version, 2);
assert.equal(metaL3.kemSuite, "x25519-mlkem768");
assert.equal(metaL3.aeadSuite, "aes-256-gcm");
assert.equal(metaL3.keyId, kidL3);
assert.equal(engine.needsMigration(envL3, keyset), false);

// 2. Hot-reload policy to NIST L5 rollover and rotate primary key
const rolloverYaml = `
version: "1.0"
policy_id: "node-rollover-l3-to-l5"
minimum_nist_level: 3
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem768"
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa65"
    - "ed25519-mldsa87"
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers:
    - "aes-256-gcm"
    - "chacha20-poly1305"
`;
engine.reloadYaml(rolloverYaml);
const kidL5 = keyset.generateAndSetPrimary(engine);
assert.equal(keyset.status(kidL3), "decrypt_only");
assert.equal(keyset.status(kidL5), "primary");
assert.equal(engine.needsMigration(envL3, keyset), true);

// 3. Idempotent re-seal to L5 + revoke L3
const res1 = engine.reSealEnvelope(keyset, aad, envL3);
assert.equal(res1.migrated, true);
const res2 = engine.reSealEnvelope(keyset, aad, res1.envelope);
assert.equal(res2.migrated, false);

keyset.revoke(kidL3);
assert.equal(keyset.status(kidL3), "revoked");
assert.throws(() => engine.openEnvelopeWithKeyset(keyset, aad, envL3));

const recovered = engine.openEnvelopeWithKeyset(keyset, aad, res1.envelope);
assert.deepEqual(recovered, plaintext);

// 4. SigningKeySet + PublicTrustBundle verification and revocation
const sigKeys = new SigningKeySet();
const sigKid1 = sigKeys.generateAndSetPrimary(engine);
const sig1 = engine.signWithKeyset(sigKeys, Buffer.from("node-webhook"));
const bundleJson = sigKeys.exportPublicTrustBundleJson();
const verified = engine.verifyWithTrustBundle(bundleJson, Buffer.from("node-webhook"), sig1);
assert.equal(verified.suite, "ed25519-mldsa87");
assert.equal(verified.keyId, sigKid1);

const tokenClaims = Buffer.from(
  JSON.stringify({ sub: "svc:checkout", iss: "https://idp.example", aud: "orders-api", exp: 1900003600 }),
);
const pqcToken = engine.issueTokenWithKeyset(sigKeys, tokenClaims);
const verifiedTok = engine.verifyTokenWithTrustBundle(bundleJson, pqcToken, {
  nowUnix: 1900000000,
  expectedIssuer: "https://idp.example",
  expectedAudience: "orders-api",
});
assert.deepEqual(verifiedTok.payload, tokenClaims);
assert.equal(verifiedTok.suite, "ed25519-mldsa87");
assert.equal(verifiedTok.keyId, sigKid1);
assert.throws(() =>
  engine.verifyTokenWithTrustBundle(bundleJson, pqcToken, { nowUnix: 1900003601 }),
);
// Clock skew tolerance + strict IEEE-754 MAX_SAFE_INTEGER / integer boundary validation
const skewedTok = engine.verifyTokenWithTrustBundle(bundleJson, pqcToken, {
  nowUnix: 1900003604,
  expectedIssuer: "https://idp.example",
  expectedAudience: "orders-api",
  clockSkewSecs: 5,
});
assert.deepEqual(skewedTok.payload, tokenClaims);
assert.throws(() =>
  engine.verifyTokenWithTrustBundle(bundleJson, pqcToken, { nowUnix: 1900003605, clockSkewSecs: 5 }),
);
for (const badNum of [Number.NaN, Number.POSITIVE_INFINITY, -1, 1.5, Number.MAX_SAFE_INTEGER + 2]) {
  assert.throws(() =>
    engine.verifyTokenWithTrustBundle(bundleJson, pqcToken, { nowUnix: 1900000000, clockSkewSecs: badNum }),
  );
  assert.throws(() =>
    engine.verifyTokenWithTrustBundle(bundleJson, pqcToken, { nowUnix: badNum }),
  );
}

sigKeys.revoke(sigKid1);
const revokedBundleJson = sigKeys.exportPublicTrustBundleJson();
assert.throws(() =>
  engine.verifyWithTrustBundle(revokedBundleJson, Buffer.from("node-webhook"), sig1)
);
assert.throws(() =>
  engine.verifyTokenWithTrustBundle(revokedBundleJson, pqcToken, { nowUnix: 1900000000 }),
);

// 5. Encrypted CSKS / CSSK persistence + Legacy RSA-OAEP -> PQC v2 bridge
const kek = Buffer.alloc(32, 0x5a);
const sealedCsks = keyset.toSealedBytes(kek);
const restoredKs = KemKeySet.fromSealedBytes(sealedCsks, kek);
assert.equal(restoredKs.primaryKeyId, kidL5);
assert.deepEqual(engine.openEnvelopeWithKeyset(restoredKs, aad, res1.envelope), plaintext);

const rsaUnlockYaml = `
version: "1.0"
policy_id: "node-legacy-rsa-bridge"
minimum_nist_level: 5
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites: ["x25519-mlkem1024"]
  allow_legacy_rsa_oaep_unwrap: true
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites: ["ed25519-mldsa87"]
aead:
  active_cipher: "aes-256-gcm"
`;
engine.reloadYaml(rsaUnlockYaml);
const { publicKey: rsaPub, privateKey: rsaPriv } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
const rsaPkcs8Der = rsaPriv.export({ type: "pkcs8", format: "der" });
const legacyCt = crypto.publicEncrypt(
  { key: rsaPub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
  Buffer.from("legacy-rsa-db-secret"),
);
const migratedFromRsa = engine.reSealFromLegacyRsaOaep(
  "rsa-oaep-sha256",
  rsaPkcs8Der,
  legacyCt,
  restoredKs,
  aad,
);
assert.deepEqual(
  engine.openEnvelopeWithKeyset(restoredKs, aad, migratedFromRsa),
  Buffer.from("legacy-rsa-db-secret"),
);

// 7. Verify live telemetry metricsJson() and SignedPolicyBundle hot-reload + anti-rollback
const metrics = JSON.parse(engine.metricsJson());
assert.ok(metrics.total_ops > 0 && metrics.pqc_ops > 0);

const cpEngine = PolicyEngine.fromYaml(rolloverYaml);
const cpKeys = new SigningKeySet();
cpKeys.generateAndSetPrimary(cpEngine);
const cpTrustJson = cpKeys.exportPublicTrustBundleJson();
const signedBundle1 = cpEngine.signPolicyBundleJson(
  cpKeys,
  1,
  1900000000,
  1900003600,
  rolloverYaml,
);
const nodeFleet = PolicyEngine.fromYaml(rolloverYaml);
assert.equal(nodeFleet.reloadSignedBundle(signedBundle1, cpTrustJson, 1900000500), 1);
assert.throws(
  () => nodeFleet.reloadSignedBundle(signedBundle1, cpTrustJson, 1900000500),
  /anti-rollback/i,
);
assert.throws(
  () => PolicyEngine.fromYaml(rolloverYaml).reloadSignedBundle(signedBundle1, cpTrustJson, 1900003601),
  /expired/i,
);

console.log("PASS @crypshift/node zero-downtime KEM + Signature + CSKS + RSA-OAEP + SignedPolicyBundle test");

