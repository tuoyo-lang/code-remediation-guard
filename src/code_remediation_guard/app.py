"""JWT-authenticated FastAPI Governance API for code-remediation-guard."""

from __future__ import annotations

import os
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import Field

from code_remediation_guard import API_VERSION
from code_remediation_guard.audit_logger import HashChainedAuditLogger
from code_remediation_guard.checkpoints import (
    CheckpointNotFoundError,
    CheckpointReplayError,
    CheckpointSelfApprovalError,
    CheckpointTamperError,
    CheckpointTenantError,
    EvaluationLedgerStore,
    HITLCheckpointStore,
)
from code_remediation_guard.contracts import (
    CallerClaims,
    CodeEvaluationRequest,
    CodeGuardConfig,
    StrictModel,
)
from code_remediation_guard.gatekeeper import (
    DryRunExecutionAdapter,
    ExecutionAdapter,
    GatekeeperDeniedError,
    MCPGatewayExecutionAdapter,
    ToolGatekeeper,
)
from code_remediation_guard.orchestrator import (
    CloudflareBYOKRemediationAdapter,
    CodeRemediationCoordinator,
)
from code_remediation_guard.sandbox_verifier import SandboxPatchVerifier
from code_remediation_guard.security import AuthenticationError, JWTAuthVerifier

_LOCAL_DEV_SIGNING_DEFAULT = "local-dev-codeguard-signing-material-32b!"


class PRRemediationActionRequest(StrictModel):
    """Payload for sandbox-verified GitHub PR remediation dispatch."""

    run_id: str = Field(min_length=3, max_length=64)
    repository: str = Field(min_length=3, max_length=128)
    commit_sha: str = Field(min_length=7, max_length=64)
    pr_number: int | None = Field(default=None, ge=1)
    patch_verification_sha256: str = Field(min_length=64, max_length=64)
    rationale: str = Field(min_length=3, max_length=512)
    checkpoint_id: str | None = Field(default=None, pattern=r"^chk_[a-f0-9]{24}$")


class CIBlockActionRequest(StrictModel):
    """Payload for staging or dispatching a blocking GitHub CI status check."""

    run_id: str = Field(min_length=3, max_length=64)
    repository: str = Field(min_length=3, max_length=128)
    commit_sha: str = Field(min_length=7, max_length=64)
    pr_number: int | None = Field(default=None, ge=1)
    evaluation_sha256: str = Field(min_length=64, max_length=64)
    rationale: str = Field(min_length=3, max_length=512)
    checkpoint_id: str | None = Field(default=None, pattern=r"^chk_[a-f0-9]{24}$")


class HITLResolutionRequest(StrictModel):
    """Approver payload for resolving a pending HITL checkpoint."""

    approve: bool
    review_note: str = Field(default="", max_length=512)


def _parse_bool_env(name: str, *, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_db_path(explicit_db_path: str | None) -> str:
    if explicit_db_path is not None and explicit_db_path.strip():
        return explicit_db_path.strip()
    env_path = os.getenv("CODEGUARD_DB_PATH", "").strip()
    return env_path if env_path else "data/code_remediation_guard.db"


def _resolve_signing_material(explicit_key: str | None) -> str:
    if explicit_key is not None and explicit_key.strip():
        return explicit_key.strip()
    env_key = os.getenv("CODEGUARD_JWT_SECRET", "").strip()
    return env_key if env_key else _LOCAL_DEV_SIGNING_DEFAULT


def _resolve_hmac_key(explicit_hmac_key: str | None) -> str | None:
    if explicit_hmac_key is not None:
        cleaned = explicit_hmac_key.strip()
        return cleaned if cleaned else None
    env_key = os.getenv("AUDIT_HMAC_KEY", "").strip()
    return env_key if env_key else None


def _resolve_adapter_name(
    explicit_name: Literal["dry_run_adapter", "mcp_gateway_adapter"] | None = None,
) -> Literal["dry_run_adapter", "mcp_gateway_adapter"]:
    if explicit_name is not None:
        return explicit_name
    raw = os.getenv("EXECUTION_ADAPTER", "dry_run_adapter").strip().lower()
    if raw == "mcp_gateway_adapter":
        return "mcp_gateway_adapter"
    return "dry_run_adapter"


def _require_claims(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
) -> CallerClaims:
    verifier = request.app.state.jwt_verifier
    if not isinstance(verifier, JWTAuthVerifier):
        raise HTTPException(status_code=500, detail="JWT verifier not initialized.")
    try:
        return verifier.verify_bearer_header(authorization)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


ClaimsDep = Annotated[CallerClaims, Depends(_require_claims)]


def create_app(
    *,
    db_path: str | None = None,
    jwt_secret: str | None = None,
    audit_hmac_key: str | None = None,
    config: CodeGuardConfig | None = None,
    execution_adapter: ExecutionAdapter | None = None,
    byok_adapter: CloudflareBYOKRemediationAdapter | None = None,
) -> FastAPI:
    """Construct the zero-trust code-remediation-guard FastAPI application."""
    resolved_db = _resolve_db_path(db_path)
    resolved_signing = _resolve_signing_material(jwt_secret)
    resolved_hmac = _resolve_hmac_key(audit_hmac_key)

    resolved_config = config or CodeGuardConfig(
        api_version=API_VERSION,
        dry_run_mode=_parse_bool_env("DRY_RUN_MODE", default=False),
        kill_switch_active=_parse_bool_env("KILL_SWITCH_ACTIVE", default=False),
        execution_adapter=_resolve_adapter_name(),
    )

    if execution_adapter is not None:
        adapter: ExecutionAdapter = execution_adapter
    elif resolved_config.execution_adapter == "mcp_gateway_adapter":
        gateway_url = os.getenv("MCP_GATEWAY_URL", "http://127.0.0.1:8001").strip()
        adapter = MCPGatewayExecutionAdapter(gateway_url=gateway_url)
    else:
        adapter = DryRunExecutionAdapter()

    audit_logger = HashChainedAuditLogger(resolved_db, hmac_key=resolved_hmac)
    checkpoint_store = HITLCheckpointStore(
        resolved_db,
        default_ttl_seconds=resolved_config.default_hitl_ttl_seconds,
    )
    ledger_store = EvaluationLedgerStore(resolved_db)
    sandbox_verifier = SandboxPatchVerifier(
        timeout_seconds=resolved_config.sandbox_timeout_seconds,
        max_memory_mb=resolved_config.sandbox_max_memory_mb,
    )
    coordinator = CodeRemediationCoordinator(
        audit_logger=audit_logger,
        ledger_store=ledger_store,
        sandbox_verifier=sandbox_verifier,
        byok_adapter=byok_adapter,
    )
    gatekeeper = ToolGatekeeper(
        config=resolved_config,
        audit_logger=audit_logger,
        checkpoint_store=checkpoint_store,
        ledger_store=ledger_store,
        execution_adapter=adapter,
    )
    jwt_verifier = JWTAuthVerifier(
        secret_key=resolved_signing,
        expected_audience=resolved_config.expected_audience,
    )

    app = FastAPI(
        title="code-remediation-guard Governance API",
        version=resolved_config.api_version,
    )
    app.state.config = resolved_config
    app.state.audit_logger = audit_logger
    app.state.checkpoint_store = checkpoint_store
    app.state.ledger_store = ledger_store
    app.state.coordinator = coordinator
    app.state.gatekeeper = gatekeeper
    app.state.jwt_verifier = jwt_verifier

    @app.get("/health")
    def get_health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "code-remediation-guard",
            "version": resolved_config.api_version,
            "dry_run_mode": resolved_config.dry_run_mode,
            "kill_switch_active": resolved_config.kill_switch_active,
            "execution_adapter": gatekeeper.adapter_name,
            "hmac_keyed_audit": audit_logger.hmac_keyed,
            "sandbox_isolated": True,
            "sandbox_network_disabled": True,
        }

    @app.get("/audit/anchor")
    def get_audit_anchor() -> dict[str, Any]:
        return audit_logger.get_anchor()

    @app.get("/metrics/summary")
    def get_metrics_summary(claims: ClaimsDep) -> dict[str, Any]:
        return ledger_store.get_tenant_metrics(claims.tenant_id)

    @app.post("/evaluate")
    def post_evaluate(
        body: CodeEvaluationRequest,
        claims: ClaimsDep,
    ) -> dict[str, Any]:
        try:
            gatekeeper.verify_tool_access(
                claims=claims,
                run_id=body.run_id,
                tool_name="evaluate_codebase",
                arguments={
                    "repository": body.repository,
                    "commit_sha": body.commit_sha,
                    "tenant_id": body.tenant_id,
                    "file_count": len(body.files),
                },
            )
        except GatekeeperDeniedError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        report, span = coordinator.evaluate(body, claims=claims)
        return {
            "report": report.model_dump(mode="json"),
            "telemetry_span": span.model_dump(mode="json", by_alias=True),
        }

    def _dispatch_destructive(
        *,
        tool_name: Literal["stage_github_pr_remediation", "stage_ci_check_block"],
        run_id: str,
        arguments: dict[str, Any],
        rationale: str,
        checkpoint_id: str | None,
        claims: CallerClaims,
    ) -> dict[str, Any]:
        try:
            return gatekeeper.handle_destructive_action(
                claims=claims,
                run_id=run_id,
                tool_name=tool_name,
                arguments=arguments,
                rationale=rationale,
                checkpoint_id=checkpoint_id,
            )
        except GatekeeperDeniedError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        except CheckpointNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (CheckpointTenantError, CheckpointTamperError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except CheckpointReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/actions/pr-remediation")
    def post_pr_remediation(
        body: PRRemediationActionRequest,
        claims: ClaimsDep,
    ) -> dict[str, Any]:
        arguments: dict[str, Any] = {
            "repository": body.repository,
            "commit_sha": body.commit_sha,
            "patch_verification_sha256": body.patch_verification_sha256,
        }
        if body.pr_number is not None:
            arguments["pr_number"] = body.pr_number
        return _dispatch_destructive(
            tool_name="stage_github_pr_remediation",
            run_id=body.run_id,
            arguments=arguments,
            rationale=body.rationale,
            checkpoint_id=body.checkpoint_id,
            claims=claims,
        )

    @app.post("/actions/ci-block")
    def post_ci_block(
        body: CIBlockActionRequest,
        claims: ClaimsDep,
    ) -> dict[str, Any]:
        arguments: dict[str, Any] = {
            "repository": body.repository,
            "commit_sha": body.commit_sha,
            "evaluation_sha256": body.evaluation_sha256,
        }
        if body.pr_number is not None:
            arguments["pr_number"] = body.pr_number
        return _dispatch_destructive(
            tool_name="stage_ci_check_block",
            run_id=body.run_id,
            arguments=arguments,
            rationale=body.rationale,
            checkpoint_id=body.checkpoint_id,
            claims=claims,
        )

    @app.post("/hitl/{checkpoint_id}/resolve")
    def post_hitl_resolve(
        checkpoint_id: str,
        body: HITLResolutionRequest,
        claims: ClaimsDep,
    ) -> dict[str, Any]:
        try:
            gatekeeper.verify_tool_access(
                claims=claims,
                run_id=f"hitl_{checkpoint_id}",
                tool_name="resolve_hitl_checkpoint",
                arguments={
                    "checkpoint_id": checkpoint_id,
                    "approve": body.approve,
                    "review_note": body.review_note,
                },
            )
            record = checkpoint_store.resolve_checkpoint(
                checkpoint_id,
                tenant_id=claims.tenant_id,
                reviewer_sub=claims.sub,
                approve=body.approve,
                review_note=body.review_note,
            )
        except GatekeeperDeniedError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        except CheckpointNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (CheckpointTenantError, CheckpointSelfApprovalError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except CheckpointReplayError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        audit_logger.append_event(
            run_id=record.run_id,
            tenant_id=claims.tenant_id,
            actor_sub=claims.sub,
            event_type="HITL_CHECKPOINT_RESOLVED",
            payload={
                "checkpoint_id": record.checkpoint_id,
                "status": record.status,
                "tool_name": record.tool_name,
            },
        )
        return record.model_dump(mode="json")

    return app
