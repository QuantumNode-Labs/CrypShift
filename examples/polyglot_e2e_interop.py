#!/usr/bin/env python3
"""
CrypShift 5-Language Polyglot End-to-End Wire Interoperability Suite
Author: CrypShift Contributors

Verifies bit-for-bit cross-language interoperability of CSKS, CSSK, CSST,
EnvelopeHeaderV2, SignatureHeaderV2, PublicTrustBundle, and CS-PQC+JWT across:
  Stage 1: Rust CLI (crypshift keyset init + seal CSST + detached sign)
  Stage 2: Python PyO3 (loads CLI CSKS/CSSK, seals v2 envelope, issues CS-PQC+JWT)
  Stage 3: Node.js napi-rs (loads CSKS, rotates L3->L5, re-seals Python envelope, verifies token)
  Stage 4: Go cgo (loads Node-rotated CSKS, decrypts migrated envelope, verifies Python token)
  Stage 5: C-ABI with ASan+UBSan (loads Node-rotated CSKS, decrypts envelope, verifies token)
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KEK_HEX = "42" * 32
KEK_BYTES = bytes.fromhex(KEK_HEX)
AAD = b"tenant:polyglot|row:9001"
PLAINTEXT = b"CrypShift-5-Language-Polyglot-Zero-Downtime-Payload-2026"
CLAIMS_JSON = json.dumps(
    {
        "sub": "svc:polyglot-relay",
        "iss": "https://idp.quantumnode.com.co",
        "aud": "core-gateway",
        "exp": 1950003600,
    },
    separators=(",", ":"),
).encode("utf-8")


def run_checked(cmd, *, cwd=None, env=None):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    res = subprocess.run(
        cmd,
        cwd=cwd or REPO_ROOT,
        env=merged_env,
        text=True,
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(map(str, cmd))}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> None:
    import crypshift

    tmp = Path(tempfile.mkdtemp(prefix="crypshift_polyglot_"))
    try:
        cli_bin = REPO_ROOT / "target" / "debug" / "crypshift"
        assert cli_bin.exists(), f"Missing CLI binary at {cli_bin}"

        csks_path = tmp / "shared.csks"
        cssk_path = tmp / "shared.cssk"
        rotated_csks_path = tmp / "rotated_by_node.csks"
        raw_file = tmp / "input.bin"
        csst_file = tmp / "backup.csst"
        restored_file = tmp / "restored.bin"
        sig_file = tmp / "input.sig"
        env_py_file = tmp / "env_from_python.bin"
        env_node_file = tmp / "env_migrated_by_node.bin"
        trust_file = tmp / "trust_bundle.json"
        token_file = tmp / "token_from_python.txt"

        raw_file.write_bytes(PLAINTEXT * 2048)  # ~114 KiB multi-chunk payload

        # ------------------------------------------------------------------
        # Stage 1: Rust CLI initializes CSKS/CSSK, stream-seals CSST & signs
        # ------------------------------------------------------------------
        cli_env = {"CRYPSHIFT_KEK_HEX": KEK_HEX}
        run_checked(
            [str(cli_bin), "keyset", "init", "--kind", "kem", "--out", str(csks_path)],
            env=cli_env,
        )
        run_checked(
            [str(cli_bin), "keyset", "init", "--kind", "sig", "--out", str(cssk_path)],
            env=cli_env,
        )
        run_checked(
            [
                str(cli_bin),
                "seal",
                "--keyset",
                str(csks_path),
                "--in",
                str(raw_file),
                "--out",
                str(csst_file),
                "--aad",
                "polyglot:csst",
            ],
            env=cli_env,
        )
        run_checked(
            [
                str(cli_bin),
                "sign",
                "--keyset",
                str(cssk_path),
                "--in",
                str(raw_file),
                "--out",
                str(sig_file),
            ],
            env=cli_env,
        )
        print("[Stage 1 - Rust CLI]      Initialized CSKS/CSSK, sealed CSST stream, signed v2 artifact.")

        # ------------------------------------------------------------------
        # Stage 2: Python loads CLI CSKS/CSSK, seals v2 envelope, issues JWT
        # ------------------------------------------------------------------
        py_engine = crypshift.PolicyEngine()
        py_kem_ks = crypshift.KemKeySet.load_sealed(str(csks_path), KEK_BYTES)
        py_sig_ks = crypshift.SigningKeySet.load_sealed(str(cssk_path), KEK_BYTES)

        trust_json = py_sig_ks.export_public_trust_bundle_json()
        trust_file.write_text(trust_json, encoding="utf-8")

        suite_cli, _ = py_engine.verify_with_trust_bundle(
            trust_json, raw_file.read_bytes(), sig_file.read_bytes()
        )
        assert suite_cli == "ed25519-mldsa65", f"Unexpected CLI sig suite: {suite_cli}"

        env_py = py_engine.seal_envelope_with_keyset(py_kem_ks, AAD, PLAINTEXT)
        env_py_file.write_bytes(env_py)

        tok_py = py_engine.issue_token_with_keyset(py_sig_ks, CLAIMS_JSON)
        token_file.write_text(tok_py, encoding="utf-8")
        print("[Stage 2 - Python PyO3]   Verified CLI signature, sealed L3 v2 envelope, issued CS-PQC+JWT.")

        # ------------------------------------------------------------------
        # Stage 3: Node.js loads CSKS, rotates L3->L5, re-seals Python env
        # ------------------------------------------------------------------
        node_script = tmp / "stage3_node.mjs"
        node_script.write_text(
            f"""
import assert from "node:assert/strict";
import fs from "node:fs";
import {{ createRequire }} from "node:module";

const require = createRequire({json.dumps(str(REPO_ROOT / "bindings" / "node" / "index.cjs"))});
const {{ PolicyEngine, KemKeySet }} = require({json.dumps(str(REPO_ROOT / "bindings" / "node" / "index.cjs"))});

const kek = Buffer.from({json.dumps(KEK_HEX)}, "hex");
const aad = Buffer.from({json.dumps(AAD.decode("utf-8"))});
const expectedPt = Buffer.from({json.dumps(PLAINTEXT.decode("utf-8"))});

const engine = new PolicyEngine();
const ks = KemKeySet.loadSealed({json.dumps(str(csks_path))}, kek);
const envFromPy = fs.readFileSync({json.dumps(str(env_py_file))});

// Decrypt Python's L3 envelope inside Node.js
assert.deepEqual(engine.openEnvelopeWithKeyset(ks, aad, envFromPy), expectedPt);

// Verify Python's CS-PQC+JWT inside Node.js
const trustJson = fs.readFileSync({json.dumps(str(trust_file))}, "utf8");
const tokFromPy = fs.readFileSync({json.dumps(str(token_file))}, "utf8");
const verTok = engine.verifyTokenWithTrustBundle(trustJson, tokFromPy, {{
  nowUnix: 1950000000,
  expectedIssuer: "https://idp.quantumnode.com.co",
  expectedAudience: "core-gateway",
}});
assert.equal(verTok.suite, "ed25519-mldsa65");

// Hot-reload to L3->L5 rollover, rotate primary key, re-seal Python envelope, and persist rotated CSKS
const rolloverJson = fs.readFileSync({json.dumps(str(REPO_ROOT / "policies" / "rollover-l3-to-l5.json"))}, "utf8");
const rolloverEng = PolicyEngine.fromJson(rolloverJson);
ks.generateAndSetPrimary(rolloverEng);
const {{ envelope: migratedEnv, migrated }} = rolloverEng.reSealEnvelope(ks, aad, envFromPy);
assert.equal(migrated, true);
assert.equal(rolloverEng.inspectEnvelope(migratedEnv).kemSuite, "x25519-mlkem1024");

fs.writeFileSync({json.dumps(str(env_node_file))}, migratedEnv);
ks.saveSealed({json.dumps(str(rotated_csks_path))}, kek);
""",
            encoding="utf-8",
        )
        node_bin = shutil.which("node") or "/home/agrawain/.local/bin/node"
        run_checked([node_bin, str(node_script)])
        print("[Stage 3 - Node.js napi]  Opened Python envelope, rotated CSKS L3->L5, re-sealed envelope.")

        # ------------------------------------------------------------------
        # Stage 4: Go cgo loads Node's rotated CSKS, opens migrated env & JWT
        # ------------------------------------------------------------------
        go_dir = tmp / "go_stage4"
        go_dir.mkdir()
        (go_dir / "main.go").write_text(
            f"""package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"

	crypshift "github.com/QuantumNode-Labs/CrypShift/bindings/go"
)

func main() {{
	rolloverBytes, err := os.ReadFile({json.dumps(str(REPO_ROOT / "policies" / "rollover-l3-to-l5.json"))})
	if err != nil {{
		panic(err)
	}}
	eng, err := crypshift.NewEngineFromJSON(string(rolloverBytes))
	if err != nil {{
		panic(err)
	}}
	defer eng.Close()

	kek, _ := hex.DecodeString({json.dumps(KEK_HEX)})
	csksBytes, err := os.ReadFile({json.dumps(str(rotated_csks_path))})
	if err != nil {{
		panic(err)
	}}
	ks, err := crypshift.KemKeySetFromSealedBytes(csksBytes, kek)
	if err != nil {{
		panic(err)
	}}
	defer ks.Close()

	envBytes, err := os.ReadFile({json.dumps(str(env_node_file))})
	if err != nil {{
		panic(err)
	}}
	pt, err := eng.OpenEnvelopeWithKeySet(ks, []byte({json.dumps(AAD.decode("utf-8"))}), envBytes)
	if err != nil {{
		panic(err)
	}}
	if !bytes.Equal(pt, []byte({json.dumps(PLAINTEXT.decode("utf-8"))})) {{
		panic("Go plaintext mismatch")
	}}

	tbBytes, _ := os.ReadFile({json.dumps(str(trust_file))})
	tokBytes, _ := os.ReadFile({json.dumps(str(token_file))})
	now := uint64(1950000000)
	claims, err := eng.VerifyTokenWithTrustBundle(string(tbBytes), string(tokBytes), &crypshift.TokenValidationOptions{{
		NowUnix:          &now,
		ExpectedIssuer:   "https://idp.quantumnode.com.co",
		ExpectedAudience: "core-gateway",
	}})
	if err != nil || !bytes.Equal(claims, []byte({json.dumps(CLAIMS_JSON.decode("utf-8"))})) {{
		panic(fmt.Sprintf("Go token verify failed: %v", err))
	}}
}}
""",
            encoding="utf-8",
        )
        (go_dir / "go.mod").write_text(
            f"""module polyglot_stage4

go 1.22

require github.com/QuantumNode-Labs/CrypShift/bindings/go v0.0.0

replace github.com/QuantumNode-Labs/CrypShift/bindings/go => {REPO_ROOT / "bindings" / "go"}
""",
            encoding="utf-8",
        )
        go_bin = shutil.which("go") or "/usr/local/go/bin/go"
        run_checked(
            [go_bin, "run", "."],
            cwd=go_dir,
            env={
                "LD_LIBRARY_PATH": str(REPO_ROOT / "target" / "debug"),
                "PATH": f"/usr/local/go/bin:{os.environ.get('PATH', '')}",
            },
        )
        print("[Stage 4 - Go cgo]        Loaded Node CSKS, decrypted migrated L5 envelope, verified Python JWT.")

        # ------------------------------------------------------------------
        # Stage 5: C-ABI (ASan + UBSan) opens Node envelope & verifies JWT,
        #          and Rust CLI decrypts original L3 CSST via rotated CSKS
        # ------------------------------------------------------------------
        c_src = tmp / "stage5.c"
        c_bin = tmp / "stage5_asan"
        c_src.write_text(
            f"""
#include "crypshift.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *read_all(const char *path, size_t *out_len) {{
    FILE *f = fopen(path, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    assert(sz >= 0);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)calloc((size_t)sz + 1, 1);
    assert(buf != NULL);
    if (sz > 0) {{
        assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
    }}
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}}

int main(void) {{
    size_t pol_len = 0, csks_len = 0, env_len = 0, tb_len = 0, tok_len = 0;
    uint8_t *pol = read_all({json.dumps(str(REPO_ROOT / "policies" / "rollover-l3-to-l5.json"))}, &pol_len);
    uint8_t *csks = read_all({json.dumps(str(rotated_csks_path))}, &csks_len);
    uint8_t *env_b = read_all({json.dumps(str(env_node_file))}, &env_len);
    uint8_t *tb = read_all({json.dumps(str(trust_file))}, &tb_len);
    uint8_t *tok = read_all({json.dumps(str(token_file))}, &tok_len);

    CrypShiftEngine *eng = NULL;
    assert(crypshift_engine_from_json((const char *)pol, &eng) == CRYPSHIFT_OK);

    uint8_t kek[32];
    memset(kek, 0x42, 32);
    CrypShiftKemKeySet *ks = NULL;
    assert(crypshift_kem_keyset_from_sealed_bytes(csks, csks_len, kek, 32, &ks) == CRYPSHIFT_OK);

    const char *aad = {json.dumps(AAD.decode("utf-8"))};
    const char *expected_pt = {json.dumps(PLAINTEXT.decode("utf-8"))};
    CrypShiftBuffer pt = {{0}};
    assert(crypshift_open_envelope_with_keyset(
        eng, ks, (const uint8_t *)aad, strlen(aad), env_b, env_len, &pt
    ) == CRYPSHIFT_OK);
    assert(pt.len == strlen(expected_pt) && memcmp(pt.ptr, expected_pt, pt.len) == 0);

    CrypShiftBuffer claims = {{0}};
    assert(crypshift_verify_token_with_trust_bundle(
        eng, (const char *)tb, (const char *)tok, 1, 1950000000ULL,
        "https://idp.quantumnode.com.co", "core-gateway", &claims
    ) == CRYPSHIFT_OK);

    crypshift_buffer_free_zeroize(&pt);
    crypshift_buffer_free_zeroize(&claims);
    crypshift_kem_keyset_free(ks);
    crypshift_engine_free(eng);
    free(pol); free(csks); free(env_b); free(tb); free(tok);
    return 0;
}}
""",
            encoding="utf-8",
        )
        run_checked(
            [
                "gcc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-I",
                str(REPO_ROOT / "crates" / "crypshift-ffi" / "include"),
                str(c_src),
                "-L",
                str(REPO_ROOT / "target" / "debug"),
                "-lcrypshift_ffi",
                f"-Wl,-rpath,{REPO_ROOT / 'target' / 'debug'}",
                "-o",
                str(c_bin),
            ]
        )
        run_checked([str(c_bin)])

        # Also verify Rust CLI opens Stage 1's L3 CSST stream using Node's rotated CSKS (DecryptOnly rollover!)
        run_checked(
            [
                str(cli_bin),
                "open",
                "--keyset",
                str(rotated_csks_path),
                "--in",
                str(csst_file),
                "--out",
                str(restored_file),
                "--aad",
                "polyglot:csst",
                "--policy",
                str(REPO_ROOT / "policies" / "rollover-l3-to-l5.json"),
            ],
            env=cli_env,
        )
        assert restored_file.read_bytes() == raw_file.read_bytes()
        print("[Stage 5 - C ASan + CLI]  Verified migrated envelope & JWT under ASan/UBSan + CSST rollover.")
        print("PASS 5-Language Polyglot Wire Interoperability Matrix (Rust CLI -> Python -> Node.js -> Go -> C)!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()

