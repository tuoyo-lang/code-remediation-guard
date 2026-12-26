"""Tamper-evident append-only SQLite audit log with keyed HMAC-SHA256 chaining."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from code_remediation_guard.contracts import AuditEventRecord
from code_remediation_guard.security import sanitize_payload

GENESIS_HASH = "0" * 64


class HashChainedAuditLogger:
    """Append-only SQLite audit log with DB-enforced immutability triggers and HMAC anchoring."""

    def __init__(self, db_path: str | Path, *, hmac_key: str | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        cleaned_key = hmac_key.strip() if hmac_key is not None else ""
        self._hmac_key_bytes: bytes | None = (
            cleaned_key.encode("utf-8") if cleaned_key else None
        )
        self._init_schema()

    @property
    def hmac_keyed(self) -> bool:
        """Return True when audit links are authenticated with keyed HMAC-SHA256."""
        return self._hmac_key_bytes is not None

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    run_id        TEXT NOT NULL,
                    tenant_id     TEXT NOT NULL,
                    actor_sub     TEXT NOT NULL,
                    event_type    TEXT NOT NULL,
                    payload_json  TEXT NOT NULL,
                    prev_hash     TEXT NOT NULL,
                    event_hash    TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS audit_log_no_update
                BEFORE UPDATE ON audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE forbidden');
                END;
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
                BEFORE DELETE ON audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE forbidden');
                END;
                """
            )

    def _compute_hash(
        self,
        *,
        prev_hash: str,
        timestamp_utc: str,
        run_id: str,
        tenant_id: str,
        actor_sub: str,
        event_type: str,
        payload_json: str,
    ) -> str:
        canonical = json.dumps(
            {
                "prev_hash": prev_hash,
                "timestamp_utc": timestamp_utc,
                "run_id": run_id,
                "tenant_id": tenant_id,
                "actor_sub": actor_sub,
                "event_type": event_type,
                "payload_json": payload_json,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        if self._hmac_key_bytes is not None:
            return hmac.new(self._hmac_key_bytes, canonical, hashlib.sha256).hexdigest()
        return hashlib.sha256(canonical).hexdigest()

    def append_event(
        self,
        *,
        run_id: str,
        tenant_id: str,
        actor_sub: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> AuditEventRecord:
        """Sanitize payload, chain onto latest hash inside BEGIN IMMEDIATE, and persist."""
        timestamp_utc = datetime.now(UTC).isoformat()
        safe_payload = sanitize_payload(payload)
        payload_json = json.dumps(
            safe_payload,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT event_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(row["event_hash"]) if row is not None else GENESIS_HASH

            event_hash = self._compute_hash(
                prev_hash=prev_hash,
                timestamp_utc=timestamp_utc,
                run_id=run_id,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type=event_type,
                payload_json=payload_json,
            )

            cursor = conn.execute(
                """
                INSERT INTO audit_log (
                    timestamp_utc, run_id, tenant_id, actor_sub,
                    event_type, payload_json, prev_hash, event_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp_utc,
                    run_id,
                    tenant_id,
                    actor_sub,
                    event_type,
                    payload_json,
                    prev_hash,
                    event_hash,
                ),
            )
            last_id = cursor.lastrowid
            if last_id is None:
                raise RuntimeError("SQLite INSERT into audit_log did not return a row id.")
            seq = int(last_id)

        return AuditEventRecord(
            seq=seq,
            timestamp_utc=timestamp_utc,
            run_id=run_id,
            tenant_id=tenant_id,
            actor_sub=actor_sub,
            event_type=event_type,
            payload_json=payload_json,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )

    def verify_chain(self) -> tuple[bool, str]:
        """Recompute every SHA-256/HMAC-SHA256 link from GENESIS_HASH."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        for idx, row in enumerate(rows, start=1):
            if int(row["seq"]) != idx:
                return (
                    False,
                    f"Sequence gap detected: expected seq={idx}, found {row['seq']}.",
                )
            if str(row["prev_hash"]) != expected_prev:
                return False, f"Broken hash chain link at seq={row['seq']}."
            recomputed = self._compute_hash(
                prev_hash=str(row["prev_hash"]),
                timestamp_utc=str(row["timestamp_utc"]),
                run_id=str(row["run_id"]),
                tenant_id=str(row["tenant_id"]),
                actor_sub=str(row["actor_sub"]),
                event_type=str(row["event_type"]),
                payload_json=str(row["payload_json"]),
            )
            if not hmac.compare_digest(recomputed, str(row["event_hash"])):
                return False, f"Digest mismatch (tampered row) at seq={row['seq']}."
            expected_prev = str(row["event_hash"])

        return True, f"Verified {len(rows)} audit events cleanly."

    def get_anchor(self) -> dict[str, Any]:
        """Return verifiable root anchor telemetry for /audit/anchor."""
        valid, detail = self.verify_chain()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT seq, event_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_log").fetchone()

        total_events = int(count_row["cnt"]) if count_row is not None else 0
        latest_seq = int(row["seq"]) if row is not None else 0
        root_hash = str(row["event_hash"]) if row is not None else GENESIS_HASH
        return {
            "chain_valid": valid,
            "total_events": total_events,
            "latest_seq": latest_seq,
            "root_hash": root_hash,
            "hmac_keyed": self.hmac_keyed,
            "detail": detail,
        }

    def list_events(
        self,
        *,
        tenant_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEventRecord]:
        """Return recent audit records optionally filtered by tenant_id."""
        with self._connect() as conn:
            if tenant_id is not None:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY seq DESC LIMIT ?",
                    (tenant_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()

        return [
            AuditEventRecord(
                seq=int(r["seq"]),
                timestamp_utc=str(r["timestamp_utc"]),
                run_id=str(r["run_id"]),
                tenant_id=str(r["tenant_id"]),
                actor_sub=str(r["actor_sub"]),
                event_type=str(r["event_type"]),
                payload_json=str(r["payload_json"]),
                prev_hash=str(r["prev_hash"]),
                event_hash=str(r["event_hash"]),
            )
            for r in rows
        ]
