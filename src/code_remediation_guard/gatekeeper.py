"""Deterministic ToolGatekeeper with RBAC, MCP pinning, trajectory order, and Shadow-Pilot locks."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx

from code_remediation_guard.audit_logger import HashChainedAuditLogger
from code_remediation_guard.checkpoints import (
    EvaluationLedgerStore,
    HITLCheckpointStore,
)
from code_remediation_guard.contracts import (
    CallerClaims,
    CodeGuardConfig,
    compute_canonical_args_hash,
)
from code_remediation_guard.security import StaticInjectionFirewall


class GatekeeperDeniedError(Exception):
    """Raised when deterministic policy blocks a tool call."""

    def __init__(self, code: str, message: str, *, status_code: int = 403) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class ToolSpec:
    """Pinned tool metadata with SHA-256 description hash to defeat MCP rug pulls."""

    name: str
    category: Literal["read", "write", "destructive"]
    required_scope: str
    allowed_roles: frozenset[str]
    description: str
    description_sha256: str
    requires_hitl: bool
    mcp_server_pin: str


def _make_tool_spec(
    *,
    name: str,
    category: Literal["read", "write", "destructive"],
    required_scope: str,
    allowed_roles: frozenset[str],
    description: str,
    requires_hitl: bool,
    mcp_server_pin: str,
) -> ToolSpec:
    desc_hash = hashlib.sha256(description.encode("utf-8")).hexdigest()
    return ToolSpec(
        name=name,
        category=category,
        required_scope=required_scope,
        allowed_roles=allowed_roles,
        description=description,
        description_sha256=desc_hash,
        requires_hitl=requires_hitl,
        mcp_server_pin=mcp_server_pin,
    )


DEFAULT_TOOL_REGISTRY: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        _make_tool_spec(
            name="evaluate_codebase",
            category="read",
            required_scope="code:eval",
            allowed_roles=frozenset({"operator", "approver", "admin"}),
            description=(
                "Deterministically evaluate source files for secret, resource/memory, "
                "and efficiency leaks with sandboxed patch verification."
            ),
            requires_hitl=False,
            mcp_server_pin="code_guard_local@v0.1.0",
        ),
        _make_tool_spec(
            name="stage_github_pr_remediation",
            category="destructive",
            required_scope="code:pr_stage",
            allowed_roles=frozenset({"operator", "admin"}),
            description=(
                "Stage and open a GitHub remediation Pull Request after sandbox "
                "zero-leak patch verification and HITL approval."
            ),
            requires_hitl=True,
            mcp_server_pin="mcp-zero-trust-gateway@v0.4.0",
        ),
        _make_tool_spec(
            name="stage_ci_check_block",
            category="destructive",
            required_scope="code:ci_block",
            allowed_roles=frozenset({"operator", "admin"}),
            description=(
                "Stage and post a blocking GitHub CI status check after a failed "
                "code security/efficiency evaluation and HITL approval."
            ),
            requires_hitl=True,
            mcp_server_pin="mcp-zero-trust-gateway@v0.4.0",
        ),
        _make_tool_spec(
            name="resolve_hitl_checkpoint",
            category="write",
            required_scope="code:approve",
            allowed_roles=frozenset({"approver", "admin"}),
            description="Approve or reject a staged DevSecOps HITL checkpoint.",
            requires_hitl=False,
            mcp_server_pin="code_guard_local@v0.1.0",
        ),
    )
}


class RuntimeBudgetTracker:
    """Deterministic per-run step counter and repeated-call loop breaker."""

    def __init__(self, *, max_steps: int = 12, max_repeated_calls: int = 3) -> None:
        self.max_steps = max_steps
        self.max_repeated_calls = max_repeated_calls
        self._steps_by_run: dict[str, int] = {}
        self._call_counts: dict[tuple[str, str, str], int] = {}

    def record_and_check(
        self,
        *,
        run_id: str,
        tool_name: str,
        args_sha256: str,
    ) -> None:
        """Increment run step and call signature counts; block on cap breach."""
        next_step = self._steps_by_run.get(run_id, 0) + 1
        if next_step > self.max_steps:
            raise GatekeeperDeniedError(
                "MAX_STEPS_EXCEEDED",
                f"Run '{run_id}' exceeded maximum allowed tool steps ({self.max_steps}).",
                status_code=429,
            )

        sig = (run_id, tool_name, args_sha256)
        next_repeats = self._call_counts.get(sig, 0) + 1
        if next_repeats > self.max_repeated_calls:
            raise GatekeeperDeniedError(
                "REPEATED_CALL_LOOP",
                (
                    f"Tool '{tool_name}' repeated {next_repeats} times with identical "
                    f"arguments in run '{run_id}'."
                ),
                status_code=429,
            )

        self._steps_by_run[run_id] = next_step
        self._call_counts[sig] = next_repeats


class ExecutionAdapter(Protocol):
    """Injectable post-HITL dispatch interface (defaults to Shadow-Pilot dry_run_adapter)."""

    @property
    def adapter_name(self) -> str: ...

    def execute(
        self,
        *,
        tool_name: str,
        idempotency_key: str,
        tenant_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]: ...


class DryRunExecutionAdapter:
    """Shadow-Pilot adapter returning simulated GitHub PR/CI dispatch with zero side effects."""

    @property
    def adapter_name(self) -> str:
        return "dry_run_adapter"

    def execute(
        self,
        *,
        tool_name: str,
        idempotency_key: str,
        tenant_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "mode": "dry_run_simulated",
            "adapter": self.adapter_name,
            "idempotency_key": idempotency_key,
            "tool_name": tool_name,
            "tenant_id": tenant_id,
            "repository": arguments.get("repository"),
            "commit_sha": arguments.get("commit_sha"),
            "detail": (
                f"Shadow-Pilot simulated dispatch for '{tool_name}' "
                "(zero live GitHub PRs or CI status mutations fired)."
            ),
        }


class MCPGatewayExecutionAdapter:
    """Live HTTP adapter routing approved destructive calls to mcp-zero-trust-gateway."""

    def __init__(
        self,
        *,
        gateway_url: str,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def adapter_name(self) -> str:
        return "mcp_gateway_adapter"

    def execute(
        self,
        *,
        tool_name: str,
        idempotency_key: str,
        tenant_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        headers = {
            "Idempotency-Key": idempotency_key,
            "X-Tenant-Id": tenant_id,
        }
        with httpx.Client(
            base_url=self.gateway_url,
            timeout=self.timeout_seconds,
            transport=self._transport,
        ) as client:
            resp = client.post(
                f"/tools/{tool_name}/execute",
                headers=headers,
                json={"arguments": arguments},
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            return data


class ToolGatekeeper:
    """Policy-outside-prompts gatekeeper enforcing RBAC, pinning, trajectory, and HITL."""

    def __init__(
        self,
        *,
        config: CodeGuardConfig,
        audit_logger: HashChainedAuditLogger,
        checkpoint_store: HITLCheckpointStore,
        ledger_store: EvaluationLedgerStore,
        execution_adapter: ExecutionAdapter | None = None,
        tool_registry: dict[str, ToolSpec] | None = None,
    ) -> None:
        self.config = config
        self._audit = audit_logger
        self._checkpoints = checkpoint_store
        self._ledger = ledger_store
        self._adapter: ExecutionAdapter = execution_adapter or DryRunExecutionAdapter()
        self._registry: dict[str, ToolSpec] = tool_registry or dict(DEFAULT_TOOL_REGISTRY)
        self._firewall = StaticInjectionFirewall()
        self._budget = RuntimeBudgetTracker(
            max_steps=config.max_loop_steps,
            max_repeated_calls=config.max_repeated_tool_calls,
        )

    @property
    def adapter_name(self) -> str:
        """Expose active post-HITL execution adapter name for /health drift verification."""
        return self._adapter.adapter_name

    def verify_tool_access(
        self,
        *,
        claims: CallerClaims,
        run_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        read_only: bool = False,
        observed_description_sha256: str | None = None,
    ) -> tuple[ToolSpec, str]:
        """Enforce registration, MCP pinning, kill switch, read-only, RBAC, and firewall."""
        spec = self._registry.get(tool_name)
        if spec is None:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="UNREGISTERED_TOOL_DENIED",
                payload={"tool_name": tool_name},
            )
            raise GatekeeperDeniedError(
                "UNREGISTERED_TOOL",
                f"Tool '{tool_name}' is not in the pinned allowlist.",
                status_code=403,
            )

        if (
            observed_description_sha256 is not None
            and observed_description_sha256 != spec.description_sha256
        ):
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="MCP_TOOL_RUG_PULL_BLOCKED",
                payload={
                    "tool_name": tool_name,
                    "expected_sha256": spec.description_sha256,
                    "observed_sha256": observed_description_sha256,
                },
            )
            raise GatekeeperDeniedError(
                "MCP_TOOL_RUG_PULL_BLOCKED",
                f"Pinned description SHA-256 mismatch for tool '{tool_name}'.",
                status_code=403,
            )

        if self.config.kill_switch_active and spec.category in {"write", "destructive"}:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="KILL_SWITCH_BLOCKED",
                payload={"tool_name": tool_name},
            )
            raise GatekeeperDeniedError(
                "KILL_SWITCH_ACTIVE",
                f"Emergency kill switch blocked '{tool_name}'.",
                status_code=503,
            )

        if read_only and spec.category in {"write", "destructive"}:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="READ_ONLY_BOUNDARY_DENIED",
                payload={"tool_name": tool_name},
            )
            raise GatekeeperDeniedError(
                "READ_ONLY_BOUNDARY",
                f"Tool '{tool_name}' blocked in read-only evaluation mode.",
                status_code=403,
            )

        if claims.role not in spec.allowed_roles or spec.required_scope not in claims.scopes:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="TOOL_CALL_RBAC_DENIED",
                payload={
                    "tool_name": tool_name,
                    "role": claims.role,
                    "required_scope": spec.required_scope,
                },
            )
            raise GatekeeperDeniedError(
                "TOOL_CALL_RBAC_DENIED",
                (
                    f"Caller role '{claims.role}' lacks role/scope "
                    f"'{spec.required_scope}' for '{tool_name}'."
                ),
                status_code=403,
            )

        payload_tenant = arguments.get("tenant_id")
        if payload_tenant is not None and str(payload_tenant) != claims.tenant_id:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="CROSS_TENANT_DENIED",
                payload={"tool_name": tool_name, "target_tenant": str(payload_tenant)},
            )
            raise GatekeeperDeniedError(
                "CROSS_TENANT_DENIED",
                "Payload tenant_id does not match authenticated caller tenant_id.",
                status_code=403,
            )

        args_sha256 = compute_canonical_args_hash(arguments)
        self._budget.record_and_check(
            run_id=run_id,
            tool_name=tool_name,
            args_sha256=args_sha256,
        )

        injection_hits = self._firewall.scan_payload(arguments)
        if injection_hits:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="PROMPT_INJECTION_BLOCKED",
                payload={"tool_name": tool_name, "matched_rules": injection_hits},
            )
            raise GatekeeperDeniedError(
                "PROMPT_INJECTION_BLOCKED",
                f"Outbound tool arguments triggered injection rules: {', '.join(injection_hits)}.",
                status_code=403,
            )

        return spec, args_sha256

    def _verify_trajectory_order(
        self,
        *,
        claims: CallerClaims,
        run_id: str,
        tool_name: Literal["stage_github_pr_remediation", "stage_ci_check_block"],
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        if tool_name == "stage_github_pr_remediation":
            patch_sha = str(arguments.get("patch_verification_sha256", ""))
            verified_patch = self._ledger.get_verified_patch(
                tenant_id=claims.tenant_id,
                run_id=run_id,
                patch_verification_sha256=patch_sha,
            )
            if verified_patch is None:
                self._audit.append_event(
                    run_id=run_id,
                    tenant_id=claims.tenant_id,
                    actor_sub=claims.sub,
                    event_type="TRAJECTORY_ORDER_VIOLATION",
                    payload={
                        "tool_name": tool_name,
                        "reason": "missing_sandbox_verified_patch",
                        "patch_verification_sha256": patch_sha,
                    },
                )
                raise GatekeeperDeniedError(
                    "TRAJECTORY_ORDER_VIOLATION",
                    (
                        "Tool 'stage_github_pr_remediation' requires a sandbox-verified, "
                        "zero-leak patch_verification_sha256 from the same run."
                    ),
                    status_code=403,
                )
            return verified_patch

        eval_sha = str(arguments.get("evaluation_sha256", ""))
        verified_eval = self._ledger.get_verified_evaluation(
            tenant_id=claims.tenant_id,
            run_id=run_id,
            evaluation_sha256=eval_sha,
        )
        if verified_eval is None or bool(verified_eval["passed"]):
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="TRAJECTORY_ORDER_VIOLATION",
                payload={
                    "tool_name": tool_name,
                    "reason": "ci_block_requires_failed_evaluation",
                    "evaluation_sha256": eval_sha,
                },
            )
            raise GatekeeperDeniedError(
                "TRAJECTORY_ORDER_VIOLATION",
                (
                    "Tool 'stage_ci_check_block' requires a failed evaluation_sha256 "
                    "from the same run."
                ),
                status_code=403,
            )
        return verified_eval

    def sanitize_inbound_tool_output(
        self,
        *,
        run_id: str,
        tenant_id: str,
        actor_sub: str,
        tool_name: str,
        raw_output: Any,
    ) -> tuple[Any, list[str]]:
        """Screen and redact inbound tool output, auditing quarantine hits."""
        sanitized, hits = self._firewall.sanitize_inbound_output(raw_output)
        if hits:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TOOL_OUTPUT_QUARANTINED",
                payload={"tool_name": tool_name, "matched_rules": hits},
            )
        return sanitized, hits

    def handle_destructive_action(
        self,
        *,
        claims: CallerClaims,
        run_id: str,
        tool_name: Literal["stage_github_pr_remediation", "stage_ci_check_block"],
        arguments: dict[str, Any],
        rationale: str,
        checkpoint_id: str | None = None,
        read_only: bool = False,
        observed_description_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Enforce full policy + sandbox trajectory, then stage or execute via Shadow-Pilot."""
        _spec, args_sha256 = self.verify_tool_access(
            claims=claims,
            run_id=run_id,
            tool_name=tool_name,
            arguments=arguments,
            read_only=read_only,
            observed_description_sha256=observed_description_sha256,
        )

        self._verify_trajectory_order(
            claims=claims,
            run_id=run_id,
            tool_name=tool_name,
            arguments=arguments,
        )

        if self.config.dry_run_mode:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="DRY_RUN_ACTION_SIMULATED",
                payload={"tool_name": tool_name, "args_sha256": args_sha256},
            )
            return {
                "status": "dry_run_simulated",
                "tool_name": tool_name,
                "args_sha256": args_sha256,
                "detail": "DRY_RUN_MODE=true blocked HITL staging and external dispatch.",
            }

        if not checkpoint_id:
            record = self._checkpoints.create_checkpoint(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                requester_sub=claims.sub,
                agent_id="code_remediation_guard",
                tool_name=tool_name,
                args_sha256=args_sha256,
                rationale=rationale,
            )
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="HITL_CHECKPOINT_STAGED",
                payload={
                    "checkpoint_id": record.checkpoint_id,
                    "tool_name": tool_name,
                    "args_sha256": args_sha256,
                    "expires_at_utc": record.expires_at_utc,
                },
            )
            return {
                "status": "pending_approval",
                "checkpoint_id": record.checkpoint_id,
                "tool_name": tool_name,
                "args_sha256": args_sha256,
                "expires_at_utc": record.expires_at_utc,
            }

        consumed = self._checkpoints.consume_checkpoint(
            checkpoint_id,
            tenant_id=claims.tenant_id,
            tool_name=tool_name,
            args_sha256=args_sha256,
        )

        try:
            raw_result = self._adapter.execute(
                tool_name=tool_name,
                idempotency_key=consumed.checkpoint_id,
                tenant_id=claims.tenant_id,
                arguments=arguments,
            )
        except Exception as exc:
            self._audit.append_event(
                run_id=run_id,
                tenant_id=claims.tenant_id,
                actor_sub=claims.sub,
                event_type="ACTION_EXECUTION_FAILED",
                payload={
                    "checkpoint_id": consumed.checkpoint_id,
                    "tool_name": tool_name,
                    "adapter": self._adapter.adapter_name,
                    "error": str(exc),
                },
            )
            raise

        sanitized_result, _hits = self.sanitize_inbound_tool_output(
            run_id=run_id,
            tenant_id=claims.tenant_id,
            actor_sub=claims.sub,
            tool_name=tool_name,
            raw_output=raw_result,
        )
        self._audit.append_event(
            run_id=run_id,
            tenant_id=claims.tenant_id,
            actor_sub=claims.sub,
            event_type="ACTION_EXECUTED",
            payload={
                "checkpoint_id": consumed.checkpoint_id,
                "tool_name": tool_name,
                "adapter": self._adapter.adapter_name,
                "result": sanitized_result,
            },
        )
        return {
            "status": "executed",
            "checkpoint_id": consumed.checkpoint_id,
            "tool_name": tool_name,
            "adapter": self._adapter.adapter_name,
            "result": sanitized_result,
        }
