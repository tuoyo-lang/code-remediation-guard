"""Atomic SQLite HITL checkpoint store and sandbox-verified code evaluation ledger."""

from __future__ import annotations

import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from code_remediation_guard.contracts import CodeEvaluationReport, HITLCheckpointRecord
from code_remediation_guard.security import redact_secrets_text


class CheckpointError(Exception):
    """Base error for HITL checkpoint lifecycle violations."""


class CheckpointNotFoundError(CheckpointError):
    """Raised when a checkpoint_id does not exist."""


class CheckpointTenantError(CheckpointError):
    """Raised on cross-tenant checkpoint access attempts."""


class CheckpointTamperError(CheckpointError):
    """Raised when execution arguments or tool name diverge from the locked checkpoint."""


class CheckpointReplayError(CheckpointError):
    """Raised when an already consumed, rejected, or expired checkpoint is replayed."""


class CheckpointSelfApprovalError(CheckpointError):
    """Raised when the original requester attempts to approve their own staged action."""


def _row_to_checkpoint(row: sqlite3.Row) -> HITLCheckpointRecord:
    return HITLCheckpointRecord(
        checkpoint_id=str(row["checkpoint_id"]),
        run_id=str(row["run_id"]),
        tenant_id=str(row["tenant_id"]),
        requester_sub=str(row["requester_sub"]),
        agent_id=str(row["agent_id"]),
        tool_name=str(row["tool_name"]),
        args_sha256=str(row["args_sha256"]),
        rationale=str(row["rationale"]),
        status=row["status"],
        created_at_utc=str(row["created_at_utc"]),
        expires_at_utc=str(row["expires_at_utc"]),
        reviewer_sub=str(row["reviewer_sub"]) if row["reviewer_sub"] is not None else None,
        review_note=str(row["review_note"]) if row["review_note"] is not None else None,
        resolved_at_utc=(
            str(row["resolved_at_utc"]) if row["resolved_at_utc"] is not None else None
        ),
    )


class HITLCheckpointStore:
    """Atomic BEGIN IMMEDIATE single-use HITL checkpoint manager with TTL expiry."""

    def __init__(self, db_path: str | Path, *, default_ttl_seconds: int = 3600) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.default_ttl_seconds = default_ttl_seconds
        self._init_schema()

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
                CREATE TABLE IF NOT EXISTS hitl_checkpoints (
                    checkpoint_id   TEXT PRIMARY KEY,
                    run_id          TEXT NOT NULL,
                    tenant_id       TEXT NOT NULL,
                    requester_sub   TEXT NOT NULL,
                    agent_id        TEXT NOT NULL,
                    tool_name       TEXT NOT NULL,
                    args_sha256     TEXT NOT NULL,
                    rationale       TEXT NOT NULL,
                    status          TEXT NOT NULL,
                    created_at_utc  TEXT NOT NULL,
                    expires_at_utc  TEXT NOT NULL,
                    reviewer_sub    TEXT,
                    review_note     TEXT,
                    resolved_at_utc TEXT
                )
                """
            )

    def create_checkpoint(
        self,
        *,
        run_id: str,
        tenant_id: str,
        requester_sub: str,
        agent_id: str,
        tool_name: str,
        args_sha256: str,
        rationale: str,
        ttl_seconds: int | None = None,
    ) -> HITLCheckpointRecord:
        """Stage a new pending argument-locked HITL checkpoint."""
        now = datetime.now(UTC)
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        expires_at = now + timedelta(seconds=ttl)
        checkpoint_id = f"chk_{secrets.token_hex(12)}"
        safe_rationale = redact_secrets_text(rationale)

        record = HITLCheckpointRecord(
            checkpoint_id=checkpoint_id,
            run_id=run_id,
            tenant_id=tenant_id,
            requester_sub=requester_sub,
            agent_id=agent_id,
            tool_name=tool_name,
            args_sha256=args_sha256,
            rationale=safe_rationale,
            status="pending",
            created_at_utc=now.isoformat(),
            expires_at_utc=expires_at.isoformat(),
        )

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO hitl_checkpoints (
                    checkpoint_id, run_id, tenant_id, requester_sub, agent_id,
                    tool_name, args_sha256, rationale, status, created_at_utc,
                    expires_at_utc, reviewer_sub, review_note, resolved_at_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
                """,
                (
                    record.checkpoint_id,
                    record.run_id,
                    record.tenant_id,
                    record.requester_sub,
                    record.agent_id,
                    record.tool_name,
                    record.args_sha256,
                    record.rationale,
                    record.status,
                    record.created_at_utc,
                    record.expires_at_utc,
                ),
            )
        return record

    def get_checkpoint(
        self,
        checkpoint_id: str,
        *,
        tenant_id: str,
    ) -> HITLCheckpointRecord:
        """Fetch a checkpoint enforcing strict tenant isolation."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?",
                (checkpoint_id,),
            ).fetchone()
        if row is None:
            raise CheckpointNotFoundError(f"Checkpoint '{checkpoint_id}' not found.")
        if str(row["tenant_id"]) != tenant_id:
            raise CheckpointTenantError(
                f"Cross-tenant access denied for checkpoint '{checkpoint_id}'."
            )
        return _row_to_checkpoint(row)

    def resolve_checkpoint(
        self,
        checkpoint_id: str,
        *,
        tenant_id: str,
        reviewer_sub: str,
        approve: bool,
        review_note: str = "",
        now_utc: datetime | None = None,
    ) -> HITLCheckpointRecord:
        """Atomically approve or reject a pending, unexpired checkpoint."""
        now = now_utc or datetime.now(UTC)
        safe_note = redact_secrets_text(review_note)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?",
                (checkpoint_id,),
            ).fetchone()
            if row is None:
                raise CheckpointNotFoundError(f"Checkpoint '{checkpoint_id}' not found.")
            if str(row["tenant_id"]) != tenant_id:
                raise CheckpointTenantError(
                    f"Cross-tenant resolution denied for checkpoint '{checkpoint_id}'."
                )
            if str(row["requester_sub"]) == reviewer_sub:
                raise CheckpointSelfApprovalError(
                    "Separation-of-duties violation: requester cannot resolve own checkpoint."
                )

            current_status = str(row["status"])
            if current_status != "pending":
                raise CheckpointReplayError(
                    f"Checkpoint '{checkpoint_id}' cannot be resolved (status='{current_status}')."
                )

            expires_at = datetime.fromisoformat(str(row["expires_at_utc"]))
            if now >= expires_at:
                conn.execute(
                    "UPDATE hitl_checkpoints SET status = 'expired' WHERE checkpoint_id = ?",
                    (checkpoint_id,),
                )
                raise CheckpointReplayError(f"Checkpoint '{checkpoint_id}' has expired.")

            new_status = "approved" if approve else "rejected"
            resolved_at = now.isoformat()
            conn.execute(
                """
                UPDATE hitl_checkpoints
                SET status = ?, reviewer_sub = ?, review_note = ?, resolved_at_utc = ?
                WHERE checkpoint_id = ? AND status = 'pending'
                """,
                (new_status, reviewer_sub, safe_note, resolved_at, checkpoint_id),
            )
            updated = conn.execute(
                "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?",
                (checkpoint_id,),
            ).fetchone()

        if updated is None:
            raise RuntimeError(f"Failed to reload checkpoint '{checkpoint_id}'.")
        return _row_to_checkpoint(updated)

    def consume_checkpoint(
        self,
        checkpoint_id: str,
        *,
        tenant_id: str,
        tool_name: str,
        args_sha256: str,
        now_utc: datetime | None = None,
    ) -> HITLCheckpointRecord:
        """Atomically consume an approved checkpoint once, verifying args_sha256 lock."""
        now = now_utc or datetime.now(UTC)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?",
                (checkpoint_id,),
            ).fetchone()
            if row is None:
                raise CheckpointNotFoundError(f"Checkpoint '{checkpoint_id}' not found.")
            if str(row["tenant_id"]) != tenant_id:
                raise CheckpointTenantError(
                    f"Cross-tenant execution denied for checkpoint '{checkpoint_id}'."
                )

            current_status = str(row["status"])
            if current_status != "approved":
                raise CheckpointReplayError(
                    f"Checkpoint '{checkpoint_id}' is not executable (status='{current_status}')."
                )

            expires_at = datetime.fromisoformat(str(row["expires_at_utc"]))
            if now >= expires_at:
                conn.execute(
                    "UPDATE hitl_checkpoints SET status = 'expired' WHERE checkpoint_id = ?",
                    (checkpoint_id,),
                )
                raise CheckpointReplayError(f"Checkpoint '{checkpoint_id}' has expired.")

            if str(row["tool_name"]) != tool_name or str(row["args_sha256"]) != args_sha256:
                raise CheckpointTamperError(
                    f"Argument or tool mismatch against locked checkpoint '{checkpoint_id}'."
                )

            cursor = conn.execute(
                """
                UPDATE hitl_checkpoints
                SET status = 'consumed'
                WHERE checkpoint_id = ? AND status = 'approved'
                """,
                (checkpoint_id,),
            )
            if cursor.rowcount != 1:
                raise CheckpointReplayError(
                    f"Checkpoint '{checkpoint_id}' was already consumed concurrently."
                )

            consumed = conn.execute(
                "SELECT * FROM hitl_checkpoints WHERE checkpoint_id = ?",
                (checkpoint_id,),
            ).fetchone()

        if consumed is None:
            raise RuntimeError(f"Failed to reload consumed checkpoint '{checkpoint_id}'.")
        return _row_to_checkpoint(consumed)


class EvaluationLedgerStore:
    """Trajectory verification store and tenant DevSecOps KPI ledger."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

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
                CREATE TABLE IF NOT EXISTS code_evaluations (
                    id                           INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id                       TEXT NOT NULL,
                    tenant_id                    TEXT NOT NULL,
                    repository                   TEXT NOT NULL,
                    commit_sha                   TEXT NOT NULL,
                    pr_number                    INTEGER,
                    canonical_request_hash       TEXT NOT NULL,
                    evaluation_sha256            TEXT NOT NULL,
                    patch_verification_sha256    TEXT,
                    sandbox_verified             INTEGER NOT NULL,
                    passed                       INTEGER NOT NULL,
                    recommended_action           TEXT NOT NULL,
                    findings_count               INTEGER NOT NULL,
                    critical_count               INTEGER NOT NULL,
                    secrets_masked               INTEGER NOT NULL,
                    estimated_risk_mitigated_usd TEXT NOT NULL,
                    timestamp_utc                TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_code_eval_tenant_run
                ON code_evaluations (tenant_id, run_id)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_code_eval_patch_sha
                ON code_evaluations (tenant_id, run_id, patch_verification_sha256)
                """
            )

    def record_evaluation_report(self, report: CodeEvaluationReport) -> None:
        """Persist a completed CodeEvaluationReport for trajectory checks and KPIs."""
        critical_count = sum(1 for f in report.findings if f.severity == "critical")
        sandbox_verified = (
            1
            if (
                report.sandbox_verification is not None
                and report.sandbox_verification.verified
                and report.sandbox_verification.zero_leaks_confirmed
            )
            else 0
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO code_evaluations (
                    run_id, tenant_id, repository, commit_sha, pr_number,
                    canonical_request_hash, evaluation_sha256,
                    patch_verification_sha256, sandbox_verified, passed,
                    recommended_action, findings_count, critical_count,
                    secrets_masked, estimated_risk_mitigated_usd, timestamp_utc
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.run_id,
                    report.tenant_id,
                    report.repository,
                    report.commit_sha,
                    report.pr_number,
                    report.canonical_request_hash,
                    report.evaluation_sha256,
                    report.patch_verification_sha256,
                    sandbox_verified,
                    1 if report.passed else 0,
                    report.recommended_action,
                    len(report.findings),
                    critical_count,
                    report.secrets_masked_before_egress,
                    str(report.estimated_risk_mitigated_usd),
                    report.timestamp_utc,
                ),
            )

    def get_verified_evaluation(
        self,
        *,
        tenant_id: str,
        run_id: str,
        evaluation_sha256: str,
    ) -> dict[str, Any] | None:
        """Fetch a recorded evaluation report for trajectory verification."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM code_evaluations
                WHERE tenant_id = ? AND run_id = ? AND evaluation_sha256 = ?
                ORDER BY id DESC LIMIT 1
                """,
                (tenant_id, run_id, evaluation_sha256),
            ).fetchone()
        if row is None:
            return None
        return {
            "run_id": str(row["run_id"]),
            "tenant_id": str(row["tenant_id"]),
            "repository": str(row["repository"]),
            "commit_sha": str(row["commit_sha"]),
            "evaluation_sha256": str(row["evaluation_sha256"]),
            "patch_verification_sha256": (
                str(row["patch_verification_sha256"])
                if row["patch_verification_sha256"] is not None
                else None
            ),
            "sandbox_verified": bool(row["sandbox_verified"]),
            "passed": bool(row["passed"]),
            "recommended_action": str(row["recommended_action"]),
        }

    def get_verified_patch(
        self,
        *,
        tenant_id: str,
        run_id: str,
        patch_verification_sha256: str,
    ) -> dict[str, Any] | None:
        """Verify that a sandbox-verified, zero-leak patch exists in the same run."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM code_evaluations
                WHERE tenant_id = ? AND run_id = ?
                  AND patch_verification_sha256 = ?
                  AND sandbox_verified = 1
                ORDER BY id DESC LIMIT 1
                """,
                (tenant_id, run_id, patch_verification_sha256),
            ).fetchone()
        if row is None:
            return None
        return {
            "run_id": str(row["run_id"]),
            "tenant_id": str(row["tenant_id"]),
            "repository": str(row["repository"]),
            "commit_sha": str(row["commit_sha"]),
            "patch_verification_sha256": str(row["patch_verification_sha256"]),
            "sandbox_verified": True,
            "recommended_action": str(row["recommended_action"]),
        }

    def get_tenant_metrics(self, tenant_id: str) -> dict[str, Any]:
        """Compute tenant-scoped DevSecOps risk-mitigation KPIs."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT passed, sandbox_verified, recommended_action,
                       findings_count, critical_count, secrets_masked,
                       estimated_risk_mitigated_usd
                FROM code_evaluations
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchall()

        total = len(rows)
        clean_passes = 0
        verified_remediations = 0
        blocked_or_quarantined = 0
        total_findings = 0
        total_critical = 0
        total_secrets_masked = 0
        total_risk_usd = Decimal("0.00")

        for row in rows:
            total_findings += int(row["findings_count"])
            total_critical += int(row["critical_count"])
            total_secrets_masked += int(row["secrets_masked"])
            total_risk_usd += Decimal(str(row["estimated_risk_mitigated_usd"]))
            if bool(row["passed"]):
                clean_passes += 1
            elif bool(row["sandbox_verified"]):
                verified_remediations += 1
            else:
                blocked_or_quarantined += 1

        clean_rate = round((clean_passes / total) * 100.0, 2) if total > 0 else 0.0
        return {
            "tenant_id": tenant_id,
            "total_evaluations": total,
            "clean_passes": clean_passes,
            "verified_remediations": verified_remediations,
            "blocked_or_quarantined": blocked_or_quarantined,
            "clean_pass_rate_pct": clean_rate,
            "total_findings_caught": total_findings,
            "critical_findings_caught": total_critical,
            "secrets_masked_before_egress": total_secrets_masked,
            "estimated_risk_mitigated_usd": f"{total_risk_usd:.2f}",
        }
