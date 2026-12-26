"""End-to-end Live HTTP Microservice + SQLite Zero-Downtime PQC Migration Demo.

Demonstrates how a real backend service uses CrypShift to:
  1. Encrypt customer PII records in SQLite under NIST Category 3 Hybrid (X25519-MLKEM768 + AES-256-GCM)
  2. Expose live cryptographic posture & migration telemetry at GET /metrics
  3. Hot-reload to NIST Category 5 rollover (X25519-MLKEM1024 + ChaCha20-Poly1305) with zero downtime
  4. Migrate existing SQLite rows online via idempotent re_seal_envelope()
  5. Revoke the retired Category 3 key and enforce strict Category 5 compliance
"""

import json
import sqlite3
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

import crypshift

ROLLOVER_L3_TO_L5_YAML = """
version: "1.0"
policy_id: "rollover-l3-to-l5-live"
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
"""

STRICT_L5_YAML = """
version: "1.0"
policy_id: "strict-high-security-l5"
minimum_nist_level: 5
require_hybrid: true
kem:
  active_suite: "x25519-mlkem1024"
  allowed_decapsulation_suites:
    - "x25519-mlkem1024"
signature:
  active_suite: "ed25519-mldsa87"
  allowed_verification_suites:
    - "ed25519-mldsa87"
aead:
  active_cipher: "chacha20-poly1305"
  allowed_decryption_ciphers:
    - "chacha20-poly1305"
"""


class CustomerVaultService:
    """Thread-safe SQLite + CrypShift application state."""

    def __init__(self, db_path: Path) -> None:
        self.lock = threading.RLock()
        self.db_path = db_path
        self.engine = crypshift.PolicyEngine()
        self.keyset = crypshift.KemKeySet()
        self.initial_l3_kid = self.keyset.generate_and_set_primary(self.engine)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE customers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant TEXT NOT NULL,
                    pii_envelope BLOB NOT NULL
                )
                """
            )

    def create_customer(self, tenant: str, ssn_plaintext: str) -> Dict[str, Any]:
        with self.lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO customers (tenant, pii_envelope) VALUES (?, ?)",
                (tenant, b""),
            )
            row_id = int(cur.lastrowid)
            aad = f"tenant:{tenant}|customer:{row_id}".encode()
            envelope = self.engine.seal_envelope_with_keyset(
                self.keyset, aad, ssn_plaintext.encode()
            )
            conn.execute(
                "UPDATE customers SET pii_envelope = ? WHERE id = ?",
                (envelope, row_id),
            )
            meta = crypshift.PolicyEngine.inspect_envelope(envelope)
            return {
                "id": row_id,
                "kem_suite": meta.kem_suite,
                "aead_suite": meta.aead_suite,
                "key_id": meta.key_id,
            }

    def get_customer(self, row_id: int) -> Dict[str, Any]:
        with self.lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant, pii_envelope FROM customers WHERE id = ?", (row_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"customer {row_id} not found")
            tenant, envelope = row[0], bytes(row[1])
            aad = f"tenant:{tenant}|customer:{row_id}".encode()
            pt = self.engine.open_envelope_with_keyset(self.keyset, aad, envelope)
            meta = crypshift.PolicyEngine.inspect_envelope(envelope)
            return {
                "id": row_id,
                "tenant": tenant,
                "ssn": pt.decode(),
                "kem_suite": meta.kem_suite,
                "key_id": meta.key_id,
            }

    def db_posture(self) -> Dict[str, Any]:
        with self.lock, self._connect() as conn:
            rows = conn.execute("SELECT pii_envelope FROM customers").fetchall()
            by_suite: Dict[str, int] = {}
            pending = 0
            for (blob,) in rows:
                env = bytes(blob)
                meta = crypshift.PolicyEngine.inspect_envelope(env)
                by_suite[meta.kem_suite] = by_suite.get(meta.kem_suite, 0) + 1
                if self.engine.needs_migration(env, self.keyset):
                    pending += 1
            return {
                "policy_id": self.engine.policy_id,
                "primary_key_id": self.keyset.primary_key_id,
                "total_rows": len(rows),
                "rows_needing_migration": pending,
                "rows_by_kem_suite": by_suite,
                "runtime_telemetry": json.loads(self.engine.metrics_json()),
            }

    def hot_reload_and_rotate_to_l5(self) -> str:
        with self.lock:
            self.engine.reload_yaml(ROLLOVER_L3_TO_L5_YAML)
            return self.keyset.generate_and_set_primary(self.engine)

    def migrate_database_online(self) -> Dict[str, int]:
        migrated_count = 0
        skipped_count = 0
        with self.lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, tenant, pii_envelope FROM customers ORDER BY id"
            ).fetchall()
            for row_id, tenant, blob in rows:
                aad = f"tenant:{tenant}|customer:{row_id}".encode()
                new_env, did_migrate = self.engine.re_seal_envelope(
                    self.keyset, aad, bytes(blob)
                )
                if did_migrate:
                    conn.execute(
                        "UPDATE customers SET pii_envelope = ? WHERE id = ?",
                        (new_env, row_id),
                    )
                    migrated_count += 1
                else:
                    skipped_count += 1
        return {"migrated": migrated_count, "already_current": skipped_count}

    def finalize_strict_l5_and_revoke_l3(self) -> None:
        with self.lock:
            self.keyset.revoke(self.initial_l3_kid)
            self.engine.reload_yaml(STRICT_L5_YAML)


def build_handler(svc: CustomerVaultService) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return  # Keep demo output clean

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/metrics":
                self._send_json(200, svc.db_posture())
            elif self.path.startswith("/customers/"):
                cid = int(self.path.rsplit("/", 1)[1])
                self._send_json(200, svc.get_customer(cid))
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            if self.path == "/customers":
                res = svc.create_customer(body["tenant"], body["ssn"])
                self._send_json(201, res)
            elif self.path == "/admin/reload-l5":
                new_kid = svc.hot_reload_and_rotate_to_l5()
                self._send_json(200, {"new_primary_key_id": new_kid})
            elif self.path == "/admin/migrate-db":
                self._send_json(200, svc.migrate_database_online())
            elif self.path == "/admin/revoke-l3":
                svc.finalize_strict_l5_and_revoke_l3()
                self._send_json(200, {"revoked": svc.initial_l3_kid})
            else:
                self._send_json(404, {"error": "not found"})

    return Handler


def http_json(method: str, url: str, payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        svc = CustomerVaultService(Path(tmp) / "customers_pqc.sqlite3")
        server = ThreadingHTTPServer(("127.0.0.1", 0), build_handler(svc))
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            # Phase 1: Write 6 customer records under NIST Category 3 Hybrid.
            for i in range(1, 7):
                http_json("POST", f"{base}/customers", {"tenant": "acme", "ssn": f"999-00-000{i}"})
            m1 = http_json("GET", f"{base}/metrics")
            print(f"[Phase 1 - Initial L3] policy={m1['policy_id']} rows_by_suite={m1['rows_by_kem_suite']} pending={m1['rows_needing_migration']}")
            assert m1["rows_by_kem_suite"] == {"x25519-mlkem768": 6}
            assert m1["rows_needing_migration"] == 0

            # Phase 2: Hot-reload policy to L5 rollover + rotate primary key; verify L3 reads still succeed!
            rot = http_json("POST", f"{base}/admin/reload-l5")
            c1 = http_json("GET", f"{base}/customers/1")
            assert c1["ssn"] == "999-00-0001" and c1["kem_suite"] == "x25519-mlkem768"
            m2 = http_json("GET", f"{base}/metrics")
            print(f"[Phase 2 - Live Rollover] new_primary={rot['new_primary_key_id']} pending_migration={m2['rows_needing_migration']}/6 (zero-downtime read OK)")
            assert m2["rows_needing_migration"] == 6

            # Phase 3: Online batch migration of SQLite rows + idempotency check.
            mig1 = http_json("POST", f"{base}/admin/migrate-db")
            mig2 = http_json("POST", f"{base}/admin/migrate-db")
            print(f"[Phase 3 - Online DB Migration] pass1={mig1} pass2_idempotent={mig2}")
            assert mig1 == {"migrated": 6, "already_current": 0}
            assert mig2 == {"migrated": 0, "already_current": 6}

            # Phase 4: Revoke retired L3 key, enforce strict L5 floor, and verify all 6 SQLite rows open cleanly.
            http_json("POST", f"{base}/admin/revoke-l3")
            for i in range(1, 7):
                rec = http_json("GET", f"{base}/customers/{i}")
                assert rec["ssn"] == f"999-00-000{i}"
                assert rec["kem_suite"] == "x25519-mlkem1024"

            m4 = http_json("GET", f"{base}/metrics")
            print(f"[Phase 4 - Strict L5 & L3 Revoked] policy={m4['policy_id']} rows_by_suite={m4['rows_by_kem_suite']} telemetry={m4['runtime_telemetry']}")
            assert m4["rows_by_kem_suite"] == {"x25519-mlkem1024": 6}
            assert m4["rows_needing_migration"] == 0
            assert m4["runtime_telemetry"]["migrated_ops"] == 6
            assert m4["runtime_telemetry"]["pqc_readiness_percent"] == 100.0
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()

