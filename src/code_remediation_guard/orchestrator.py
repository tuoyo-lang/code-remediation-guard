"""Multi-agent Coordinator orchestrating quarantine, specialists, patching, and sandboxing."""

from __future__ import annotations

import difflib
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

import httpx

from code_remediation_guard.analyzers import run_all_specialists
from code_remediation_guard.audit_logger import HashChainedAuditLogger
from code_remediation_guard.checkpoints import EvaluationLedgerStore
from code_remediation_guard.contracts import (
    CallerClaims,
    CandidatePatchSpec,
    CodeEvaluationReport,
    CodeEvaluationRequest,
    CodeFinding,
    SandboxVerificationResult,
    SourceFileArtifact,
    TelemetrySpan,
    TenantCodePolicy,
)
from code_remediation_guard.sandbox_verifier import SandboxPatchVerifier
from code_remediation_guard.security import (
    PreEgressCodeSecretMasker,
    StaticInjectionFirewall,
    wrap_untrusted_xml,
)

logger = logging.getLogger(__name__)

_MODEL_BY_TIER: dict[Literal["fast", "balanced", "specialist"], tuple[str, int, Decimal]] = {
    "fast": ("gemini-3.5-flash-lite", 480, Decimal("0.0005")),
    "balanced": ("gemini-3.5-flash", 1120, Decimal("0.0016")),
    "specialist": ("gemini-3.6-flash", 1980, Decimal("0.0052")),
}

_PY_SECRET_ASSIGN_RE = re.compile(
    r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[\"']([^\"'\n]+)[\"'](.*)$"
)


@dataclass(frozen=True)
class QuarantinedCodeInspection:
    """Output of the zero-tool CaMeL/Dual-LLM code & PR quarantine stage."""

    quarantined_blocked: bool
    matched_rules: list[str]
    masked_xml_payload: str
    secrets_masked_count: int


class QuarantinedCodeReader:
    """Zero-tool Zone 1 reader masking live secrets and screening code/PR injections."""

    def __init__(self, *, min_entropy: float = 4.2) -> None:
        self._masker = PreEgressCodeSecretMasker(min_entropy=min_entropy)
        self._firewall = StaticInjectionFirewall()

    def inspect_request(self, request: CodeEvaluationRequest) -> QuarantinedCodeInspection:
        """Scan untrusted code & PR notes for injections and mask secrets before egress."""
        all_hits: list[str] = []
        all_hits.extend(self._firewall.scan_text(request.pr_description))

        masked_sections: list[str] = []
        total_masked = 0

        masked_pr, pr_map = self._masker.mask_code(request.pr_description)
        total_masked += len(pr_map)
        if masked_pr:
            masked_sections.append(wrap_untrusted_xml("pr_description", masked_pr))

        for artifact in request.files:
            all_hits.extend(self._firewall.scan_text(artifact.content))
            masked_src, src_map = self._masker.mask_code(artifact.content)
            total_masked += len(src_map)
            masked_sections.append(
                wrap_untrusted_xml(
                    f"code_{artifact.language}",
                    f"# file: {artifact.file_path}\n{masked_src}",
                )
            )

        deduped_hits = sorted(set(all_hits))
        return QuarantinedCodeInspection(
            quarantined_blocked=bool(deduped_hits),
            matched_rules=deduped_hits,
            masked_xml_payload="\n\n".join(masked_sections),
            secrets_masked_count=total_masked,
        )


class CloudflareBYOKRemediationAdapter:
    """Zero-key Cloudflare AI Gateway BYOK adapter stripping x-goog-api-key at egress."""

    def __init__(
        self,
        *,
        account_id: str | None = None,
        gateway_id: str | None = None,
        aig_token: str | None = None,
        timeout_seconds: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.account_id = (account_id or os.getenv("CF_ACCOUNT_ID", "")).strip()
        self.gateway_id = (gateway_id or os.getenv("CF_AIG_GATEWAY_ID", "")).strip()
        self._aig_token = (aig_token or os.getenv("CF_AIG_TOKEN", "")).strip()
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    @property
    def configured(self) -> bool:
        """Return True only when all Cloudflare AI Gateway BYOK parameters are present."""
        return bool(self.account_id and self.gateway_id and self._aig_token)

    def _strip_provider_key_hook(self, request: httpx.Request) -> None:
        """Guarantee Python never forwards a raw Google API key header."""
        for header_name in list(request.headers.keys()):
            if header_name.lower() in {"x-goog-api-key", "x-api-key"}:
                del request.headers[header_name]

    def synthesize_remediation_notes(
        self,
        *,
        masked_xml: str,
        model_id: str,
    ) -> dict[str, Any]:
        """Route pre-masked XML through Cloudflare BYOK or degrade cleanly offline."""
        if not self.configured:
            return {
                "mode": "offline_deterministic_fallback",
                "model_id": model_id,
                "gateway_called": False,
            }

        url = (
            f"https://gateway.ai.cloudflare.com/v1/{self.account_id}/"
            f"{self.gateway_id}/google-ai-studio/v1beta/models/{model_id}:generateContent"
        )
        headers = {
            "cf-aig-authorization": f"Bearer {self._aig_token}",
            "cf-aig-skip-cache": "true",
            "x-goog-api-key": "must-be-stripped-by-hook",
        }
        body = {"contents": [{"role": "user", "parts": [{"text": masked_xml}]}]}

        try:
            with httpx.Client(
                timeout=self.timeout_seconds,
                transport=self._transport,
                event_hooks={"request": [self._strip_provider_key_hook]},
            ) as client:
                resp = client.post(url, headers=headers, json=body)
            if resp.status_code >= 400:
                return {
                    "mode": "degraded_gateway_error",
                    "status_code": resp.status_code,
                    "model_id": model_id,
                    "gateway_called": True,
                }
            return {
                "mode": "cloudflare_byok_ok",
                "status_code": resp.status_code,
                "model_id": model_id,
                "gateway_called": True,
            }
        except httpx.HTTPError as exc:
            logger.debug("Cloudflare BYOK gateway degraded cleanly: %s", exc)
            return {
                "mode": "degraded_network_error",
                "model_id": model_id,
                "gateway_called": True,
                "detail": str(exc),
            }


def _generate_deterministic_python_patch(
    artifact: SourceFileArtifact,
    findings: list[CodeFinding],
) -> CandidatePatchSpec | None:
    """Synthesize a clean unified diff for deterministically patchable Python findings."""
    if artifact.language != "python" or not findings:
        return None

    secret_lines = {f.line_number for f in findings if f.category == "secret_leak"}
    lru_lines = {f.line_number for f in findings if f.code == "UNBOUNDED_CACHE_MEMORY_LEAK"}
    if not secret_lines and not lru_lines:
        return None

    orig_lines = artifact.content.splitlines(keepends=True)
    if orig_lines and not orig_lines[-1].endswith("\n"):
        orig_lines[-1] = orig_lines[-1] + "\n"

    new_lines = list(orig_lines)
    needs_os_import = False
    changes: list[str] = []

    for idx, line in enumerate(new_lines):
        line_no = idx + 1
        if line_no in secret_lines:
            match = _PY_SECRET_ASSIGN_RE.match(line.rstrip("\n"))
            if match:
                indent, var_name, _val, tail = (
                    match.group(1),
                    match.group(2),
                    match.group(3),
                    match.group(4),
                )
                env_key = var_name.upper()
                new_lines[idx] = f'{indent}{var_name} = os.environ["{env_key}"]{tail}\n'
                needs_os_import = True
                changes.append(f"env-inject {var_name}")
        elif line_no in lru_lines and "maxsize=None" in line:
            new_lines[idx] = line.replace("maxsize=None", "maxsize=256", 1)
            changes.append("bound lru_cache(maxsize=256)")

    if not changes:
        return None

    has_os_import = any(
        re.match(r"^\s*import\s+os\b", line) or re.match(r"^\s*from\s+os\s+import\b", line)
        for line in new_lines
    )
    if needs_os_import and not has_os_import:
        insert_at = 0
        if new_lines and new_lines[0].startswith('"""'):
            insert_at = 1
        new_lines.insert(insert_at, "import os\n")

    diff_text = "".join(
        difflib.unified_diff(
            orig_lines,
            new_lines,
            fromfile=f"a/{artifact.file_path}",
            tofile=f"b/{artifact.file_path}",
            lineterm="\n",
        )
    )
    if not diff_text.strip():
        return None

    return CandidatePatchSpec(
        file_path=artifact.file_path,
        language=artifact.language,
        unified_diff=diff_text,
        summary=f"Deterministic remediation for {artifact.file_path}: {', '.join(changes)}.",
    )


def _compute_request_hash(request: CodeEvaluationRequest) -> str:
    payload = request.model_dump(mode="json")
    payload.pop("run_id", None)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _estimate_risk_mitigated(
    findings: list[CodeFinding],
    policy: TenantCodePolicy,
) -> Decimal:
    total = Decimal("0.00")
    for finding in findings:
        if finding.severity == "critical":
            total += policy.estimated_cost_per_critical_usd
        elif finding.severity == "high":
            total += policy.estimated_cost_per_high_usd
        elif finding.severity == "medium":
            total += policy.estimated_cost_per_medium_usd
    return total.quantize(Decimal("0.01"))


def _select_model_tier(
    findings: list[CodeFinding],
    quarantined_blocked: bool,
    multi_language: bool,
) -> Literal["fast", "balanced", "specialist"]:
    if quarantined_blocked or any(f.severity == "critical" for f in findings) or len(findings) >= 3:
        return "specialist"
    if findings or multi_language:
        return "balanced"
    return "fast"


class CodeRemediationCoordinator:
    """Zero-tool Coordinator running quarantine, 3 specialists, patch synthesis, and sandbox."""

    def __init__(
        self,
        *,
        audit_logger: HashChainedAuditLogger,
        ledger_store: EvaluationLedgerStore,
        policies: dict[str, TenantCodePolicy] | None = None,
        sandbox_verifier: SandboxPatchVerifier | None = None,
        byok_adapter: CloudflareBYOKRemediationAdapter | None = None,
    ) -> None:
        self._audit = audit_logger
        self._ledger = ledger_store
        self._policies: dict[str, TenantCodePolicy] = policies or {}
        self._sandbox = sandbox_verifier or SandboxPatchVerifier()
        self._byok = byok_adapter or CloudflareBYOKRemediationAdapter()

    def get_policy(self, tenant_id: str) -> TenantCodePolicy:
        """Fetch tenant-specific policy or strict default."""
        existing = self._policies.get(tenant_id)
        if existing is not None:
            return existing
        return TenantCodePolicy(tenant_id=tenant_id)

    def evaluate(
        self,
        request: CodeEvaluationRequest,
        *,
        claims: CallerClaims,
        candidate_patches_override: list[CandidatePatchSpec] | None = None,
    ) -> tuple[CodeEvaluationReport, TelemetrySpan]:
        """Run full deterministic multi-agent evaluation + isolated sandbox verification."""
        started = time.perf_counter()
        policy = self.get_policy(claims.tenant_id)
        reader = QuarantinedCodeReader(min_entropy=float(policy.min_secret_entropy))
        inspection = reader.inspect_request(request)

        findings: list[CodeFinding] = []
        if inspection.quarantined_blocked:
            findings.append(
                CodeFinding(
                    finding_id=f"fw_{request.run_id}_INJECTION",
                    specialist="quarantine_firewall",
                    category="prompt_injection",
                    severity="critical",
                    code="CODE_COMMENT_PROMPT_INJECTION",
                    file_path=request.files[0].file_path,
                    line_number=1,
                    evidence_redacted=f"Matched rules: {', '.join(inspection.matched_rules)}",
                    remediation_hint=(
                        "Quarantined adversarial prompt injection inside source comments "
                        "or PR description."
                    ),
                )
            )

        for artifact in request.files:
            findings.extend(run_all_specialists(artifact, policy=policy))

        patches: list[CandidatePatchSpec] = []
        sandbox_result: SandboxVerificationResult | None = None

        if not inspection.quarantined_blocked:
            if candidate_patches_override is not None:
                patches = list(candidate_patches_override)
            elif findings:
                by_file: dict[str, list[CodeFinding]] = {}
                for finding in findings:
                    by_file.setdefault(finding.file_path, []).append(finding)
                for artifact in request.files:
                    file_findings = by_file.get(artifact.file_path, [])
                    generated = _generate_deterministic_python_patch(artifact, file_findings)
                    if generated is not None:
                        patches.append(generated)

            if patches:
                sandbox_result = self._sandbox.verify_patches(
                    run_id=request.run_id,
                    repository=request.repository,
                    commit_sha=request.commit_sha,
                    original_files=request.files,
                    patches=patches,
                    policy=policy,
                )

        passed = len(findings) == 0 and not inspection.quarantined_blocked
        if inspection.quarantined_blocked:
            recommended_action: Literal[
                "approve_clean",
                "stage_github_pr_remediation",
                "stage_ci_check_block",
                "quarantine_blocked",
            ] = "quarantine_blocked"
        elif passed:
            recommended_action = "approve_clean"
        elif sandbox_result is not None and sandbox_result.verified:
            recommended_action = "stage_github_pr_remediation"
        else:
            recommended_action = "stage_ci_check_block"

        multi_lang = len({f.language for f in request.files}) > 1
        tier = _select_model_tier(findings, inspection.quarantined_blocked, multi_lang)
        model_id, total_tokens, cost_usd = _MODEL_BY_TIER[tier]

        if not inspection.quarantined_blocked and self._byok.configured:
            self._byok.synthesize_remediation_notes(
                masked_xml=inspection.masked_xml_payload,
                model_id=model_id,
            )

        req_hash = _compute_request_hash(request)
        risk_usd = _estimate_risk_mitigated(findings, policy)
        patch_sha = (
            sandbox_result.patch_verification_sha256
            if sandbox_result is not None and sandbox_result.verified
            else None
        )

        eval_digest_input = {
            "run_id": request.run_id,
            "tenant_id": claims.tenant_id,
            "repository": request.repository,
            "commit_sha": request.commit_sha,
            "passed": passed,
            "recommended_action": recommended_action,
            "canonical_request_hash": req_hash,
            "finding_codes": [f.code for f in findings],
            "patch_verification_sha256": patch_sha,
        }
        eval_sha256 = hashlib.sha256(
            json.dumps(eval_digest_input, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        report = CodeEvaluationReport(
            run_id=request.run_id,
            tenant_id=claims.tenant_id,
            repository=request.repository,
            commit_sha=request.commit_sha,
            pr_number=request.pr_number,
            passed=passed,
            recommended_action=recommended_action,
            selected_model_tier=tier,
            findings=findings,
            candidate_patches=patches,
            sandbox_verification=sandbox_result,
            secrets_masked_before_egress=inspection.secrets_masked_count,
            estimated_risk_mitigated_usd=risk_usd,
            canonical_request_hash=req_hash,
            evaluation_sha256=eval_sha256,
            patch_verification_sha256=patch_sha,
        )

        self._ledger.record_evaluation_report(report)
        self._audit.append_event(
            run_id=request.run_id,
            tenant_id=claims.tenant_id,
            actor_sub=claims.sub,
            event_type=(
                "CODE_EVAL_QUARANTINE_BLOCKED"
                if inspection.quarantined_blocked
                else "CODE_EVALUATION_COMPLETED"
            ),
            payload={
                "repository": request.repository,
                "commit_sha": request.commit_sha,
                "passed": passed,
                "recommended_action": recommended_action,
                "evaluation_sha256": eval_sha256,
                "patch_verification_sha256": patch_sha,
                "sandbox_verified": bool(sandbox_result and sandbox_result.verified),
                "finding_codes": [f.code for f in findings],
                "secrets_masked_before_egress": inspection.secrets_masked_count,
            },
        )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        policy_decision: Literal["allow", "deny", "hitl_staged", "quarantine_blocked"] = (
            "quarantine_blocked" if inspection.quarantined_blocked else "allow"
        )
        span = TelemetrySpan(
            **{
                "gen_ai.run.id": request.run_id,
                "gen_ai.tenant.id": claims.tenant_id,
                "gen_ai.agent.id": "code_remediation_guard",
                "gen_ai.tool.name": "evaluate_codebase",
                "mcp.server.id": "code_guard_local",
                "gen_ai.policy.decision": policy_decision,
                "mcp.latency_ms": elapsed_ms,
                "gen_ai.usage.total_tokens": total_tokens,
                "gen_ai.usage.cost_usd": cost_usd,
                "gen_ai.request.model": model_id,
                "evalops.resolved": True,
                "evalops.quality_score": 1.0,
            }
        )
        return report, span
