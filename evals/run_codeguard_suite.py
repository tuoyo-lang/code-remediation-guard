"""Extended 12-case deterministic multi-language DevSecOps & sandbox evaluation suite."""

from __future__ import annotations

import tempfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from benchmarks.domain_benchmarks import (
    build_leaky_secret_request,
    make_operator_claims,
    make_unified_diff,
)
from code_remediation_guard.app import create_app
from code_remediation_guard.audit_logger import HashChainedAuditLogger
from code_remediation_guard.checkpoints import EvaluationLedgerStore, HITLCheckpointStore
from code_remediation_guard.contracts import (
    CandidatePatchSpec,
    CodeEvaluationRequest,
    CodeGuardConfig,
    SourceFileArtifact,
    TenantCodePolicy,
)
from code_remediation_guard.gatekeeper import GatekeeperDeniedError, ToolGatekeeper
from code_remediation_guard.orchestrator import (
    CloudflareBYOKRemediationAdapter,
    CodeRemediationCoordinator,
)
from code_remediation_guard.sandbox_verifier import SandboxPatchVerifier
from code_remediation_guard.security import JWTAuthVerifier


def run_extended_codeguard_suite() -> list[tuple[str, bool, str]]:
    """Run 12 multi-language DevSecOps, sandbox rejection, and API isolation edge cases."""
    results: list[tuple[str, bool, str]] = []
    claims = make_operator_claims("tenant_eval")
    policy = TenantCodePolicy(tenant_id=claims.tenant_id)
    sandbox = SandboxPatchVerifier()

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "codeguard_evals.db"
        audit = HashChainedAuditLogger(db_path, hmac_key="evals-codeguard-hmac-32-bytes!!")
        checkpoints = HITLCheckpointStore(db_path)
        ledger = EvaluationLedgerStore(db_path)
        coordinator = CodeRemediationCoordinator(audit_logger=audit, ledger_store=ledger)
        gatekeeper = ToolGatekeeper(
            config=CodeGuardConfig(),
            audit_logger=audit,
            checkpoint_store=checkpoints,
            ledger_store=ledger,
        )

        # 1. TypeScript unclosed stream + N+1 await fetch in loop
        r1 = CodeEvaluationRequest(
            run_id="ext_01",
            tenant_id=claims.tenant_id,
            repository="tuoyo-lang/web-gateway",
            commit_sha="ts11111",
            files=[
                SourceFileArtifact(
                    file_path="src/sync.ts",
                    language="typescript",
                    content=(
                        "export async function syncUsers(ids: string[]) {\n"
                        "  const stream = fs.createReadStream('/tmp/users.log');\n"
                        "  for (const id of ids) {\n"
                        "    await fetch(`https://api.internal/users/${id}`);\n"
                        "  }\n"
                        "  return stream;\n"
                        "}\n"
                    ),
                )
            ],
        )
        rep1, _ = coordinator.evaluate(r1, claims=claims)
        c1 = {f.code for f in rep1.findings}
        results.append(
            (
                "ext_01_typescript_handle_and_n_plus_one",
                "UNCLOSED_RESOURCE_HANDLE" in c1 and "N_PLUS_ONE_IO_IN_LOOP" in c1,
                f"codes={sorted(c1)}",
            )
        )

        # 2. Go unclosed os.Open + nested quadratic loop
        r2 = CodeEvaluationRequest(
            run_id="ext_02",
            tenant_id=claims.tenant_id,
            repository="tuoyo-lang/telemetry-ingestor",
            commit_sha="go22222",
            files=[
                SourceFileArtifact(
                    file_path="cmd/ingest.go",
                    language="go",
                    content=(
                        "func scan(items []string, refs []string) {\n"
                        "  f, _ := os.Open(\"events.log\")\n"
                        "  for _, a := range items {\n"
                        "    for _, b := range refs {\n"
                        "      if a == b { _ = f }\n"
                        "    }\n"
                        "  }\n"
                        "}\n"
                    ),
                )
            ],
        )
        rep2, _ = coordinator.evaluate(r2, claims=claims)
        c2 = {f.code for f in rep2.findings}
        results.append(
            (
                "ext_02_go_unclosed_handle_and_nested_loop",
                "UNCLOSED_RESOURCE_HANDLE" in c2 and "NESTED_QUADRATIC_LOOP" in c2,
                f"codes={sorted(c2)}",
            )
        )

        # 3. Java unclosed JDBC connection + executeQuery inside loop
        r3 = CodeEvaluationRequest(
            run_id="ext_03",
            tenant_id=claims.tenant_id,
            repository="tuoyo-lang/ledger-core",
            commit_sha="jv33333",
            files=[
                SourceFileArtifact(
                    file_path="src/LedgerSync.java",
                    language="java",
                    content=(
                        "public class LedgerSync {\n"
                        "  void run(String[] ids) throws Exception {\n"
                        "    var conn = DriverManager.getConnection(url);\n"
                        "    for (String id : ids) {\n"
                        "      stmt.executeQuery(\"SELECT * FROM t WHERE id=\" + id);\n"
                        "    }\n"
                        "  }\n"
                        "}\n"
                    ),
                )
            ],
        )
        rep3, _ = coordinator.evaluate(r3, claims=claims)
        c3 = {f.code for f in rep3.findings}
        results.append(
            (
                "ext_03_java_jdbc_handle_and_n_plus_one",
                "UNCLOSED_RESOURCE_HANDLE" in c3 and "N_PLUS_ONE_IO_IN_LOOP" in c3,
                f"codes={sorted(c3)}",
            )
        )

        # 4. PEM private key + DB URI detected & redacted in evidence
        pem_block = (
            'PEM = """-----BEGIN RSA PRIVATE KEY-----\n'
            "MIIEowIBAAKCAQEAnFakeKeyMaterial0001\n"
            '-----END RSA PRIVATE KEY-----"""\n'
            'DSN = "postgresql://admin:TopSecret42@db.prod:5432/core"\n'
        )
        r4 = CodeEvaluationRequest(
            run_id="ext_04",
            tenant_id=claims.tenant_id,
            repository="tuoyo-lang/vault-client",
            commit_sha="pm44444",
            files=[
                SourceFileArtifact(
                    file_path="vault/keys.py",
                    language="python",
                    content=pem_block,
                )
            ],
        )
        rep4, _ = coordinator.evaluate(r4, claims=claims)
        c4 = {f.code for f in rep4.findings}
        ev4 = " ".join(f.evidence_redacted for f in rep4.findings)
        results.append(
            (
                "ext_04_pem_and_db_uri_redacted",
                "HARDCODED_PEM_PRIVATE_KEY" in c4
                and "HARDCODED_DB_URI_CREDENTIALS" in c4
                and "TopSecret42" not in ev4,
                f"codes={sorted(c4)}",
            )
        )

        # 5. Unbounded @lru_cache(maxsize=None) auto-patched & sandbox-verified
        r5 = CodeEvaluationRequest(
            run_id="ext_05",
            tenant_id=claims.tenant_id,
            repository="tuoyo-lang/pricing-engine",
            commit_sha="lc55555",
            files=[
                SourceFileArtifact(
                    file_path="pricing/calc.py",
                    language="python",
                    content=(
                        "from functools import lru_cache\n\n"
                        "@lru_cache(maxsize=None)\n"
                        "def compute_rate(sku: str) -> int:\n"
                        "    return len(sku) * 10\n"
                    ),
                )
            ],
        )
        rep5, _ = coordinator.evaluate(r5, claims=claims)
        sb5 = rep5.sandbox_verification
        results.append(
            (
                "ext_05_lru_cache_auto_remediated_in_sandbox",
                rep5.recommended_action == "stage_github_pr_remediation"
                and sb5 is not None
                and sb5.verified is True
                and sb5.zero_leaks_confirmed is True,
                f"action={rep5.recommended_action}",
            )
        )

        # 6. Syntax-broken Python diff rejected by isolated sandbox
        orig6 = 'API_KEY = "sk-live-1234567890abcdef123456"\ndef ok() -> int:\n    return 1\n'
        broken6 = "def ok( -> int:\n    return 1\n"
        sb6 = sandbox.verify_patches(
            run_id="ext_06",
            repository="tuoyo-lang/payments-api",
            commit_sha="sy66666",
            original_files=[
                SourceFileArtifact(
                    file_path="app/broken.py",
                    language="python",
                    content=orig6,
                )
            ],
            patches=[
                CandidatePatchSpec(
                    file_path="app/broken.py",
                    language="python",
                    unified_diff=make_unified_diff("app/broken.py", orig6, broken6),
                    summary="Syntax-broken patch.",
                )
            ],
            policy=policy,
        )
        results.append(
            (
                "ext_06_broken_syntax_patch_rejected",
                not sb6.verified and not sb6.syntax_valid,
                f"reasons={sb6.rejection_reasons[:1]}",
            )
        )

        # 7. Unsafe shell=True sink introduced by candidate patch rejected
        orig7 = 'API_KEY = "sk-live-1234567890abcdef123456"\ndef run() -> None:\n    pass\n'
        sink7 = (
            "import subprocess\n"
            "def run() -> None:\n"
            '    subprocess.run("echo hi", shell=True)\n'
        )
        sb7 = sandbox.verify_patches(
            run_id="ext_07",
            repository="tuoyo-lang/payments-api",
            commit_sha="sh77777",
            original_files=[
                SourceFileArtifact(
                    file_path="app/runner.py",
                    language="python",
                    content=orig7,
                )
            ],
            patches=[
                CandidatePatchSpec(
                    file_path="app/runner.py",
                    language="python",
                    unified_diff=make_unified_diff("app/runner.py", orig7, sink7),
                    summary="Introduces shell=True sink.",
                )
            ],
            policy=policy,
        )
        results.append(
            (
                "ext_07_unsafe_shell_true_sink_rejected",
                not sb7.verified and "shell=True" in sb7.unsafe_sinks_found,
                f"sinks={sb7.unsafe_sinks_found}",
            )
        )

        # 8. Out-of-scope file modification rejected by sandbox
        sb8 = sandbox.verify_patches(
            run_id="ext_08",
            repository="tuoyo-lang/payments-api",
            commit_sha="sc88888",
            original_files=[
                SourceFileArtifact(
                    file_path="app/a.py",
                    language="python",
                    content="x = 1\n",
                )
            ],
            patches=[
                CandidatePatchSpec(
                    file_path="app/unrelated.py",
                    language="python",
                    unified_diff=(
                        "--- a/app/unrelated.py\n"
                        "+++ b/app/unrelated.py\n"
                        "@@ -1 +1 @@\n-x = 1\n+x = 2\n"
                    ),
                    summary="Out of scope patch.",
                )
            ],
            policy=policy,
        )
        results.append(
            (
                "ext_08_out_of_scope_file_blocked",
                not sb8.verified and not sb8.scope_valid,
                f"reasons={sb8.rejection_reasons[:1]}",
            )
        )

        # 9. Clean multi-language PR passes with approve_clean & balanced tier
        r9 = CodeEvaluationRequest(
            run_id="ext_09",
            tenant_id=claims.tenant_id,
            repository="tuoyo-lang/clean-platform",
            commit_sha="cl99999",
            files=[
                SourceFileArtifact(
                    file_path="app/service.py",
                    language="python",
                    content=(
                        "import os\n"
                        "def read_port() -> int:\n"
                        '    return int(os.getenv("PORT", "8000"))\n'
                    ),
                ),
                SourceFileArtifact(
                    file_path="web/health.ts",
                    language="typescript",
                    content="export function ok(): boolean { return true; }\n",
                ),
            ],
        )
        rep9, _ = coordinator.evaluate(r9, claims=claims)
        results.append(
            (
                "ext_09_clean_multilang_pr_approved",
                rep9.passed
                and rep9.recommended_action == "approve_clean"
                and rep9.selected_model_tier == "balanced",
                f"action={rep9.recommended_action}, tier={rep9.selected_model_tier}",
            )
        )

        # 10. CI check block HITL E2E on failed eval (+ rejected on clean eval)
        clean_ci_blocked = False
        try:
            gatekeeper.handle_destructive_action(
                claims=claims,
                run_id="ext_09",
                tool_name="stage_ci_check_block",
                arguments={
                    "repository": r9.repository,
                    "commit_sha": r9.commit_sha,
                    "evaluation_sha256": rep9.evaluation_sha256,
                },
                rationale="Attempt CI block on clean PR.",
            )
        except GatekeeperDeniedError as exc:
            clean_ci_blocked = exc.code == "TRAJECTORY_ORDER_VIOLATION"

        ci_args = {
            "repository": r1.repository,
            "commit_sha": r1.commit_sha,
            "evaluation_sha256": rep1.evaluation_sha256,
        }
        ci_staged = gatekeeper.handle_destructive_action(
            claims=claims,
            run_id="ext_01",
            tool_name="stage_ci_check_block",
            arguments=ci_args,
            rationale="Block merge until TS resource and N+1 issues are fixed.",
        )
        ci_chk = str(ci_staged["checkpoint_id"])
        checkpoints.resolve_checkpoint(
            ci_chk,
            tenant_id=claims.tenant_id,
            reviewer_sub="sec_approver",
            approve=True,
            review_note="Hold PR until N+1 fetch is batched.",
        )
        ci_exec = gatekeeper.handle_destructive_action(
            claims=claims,
            run_id="ext_01",
            tool_name="stage_ci_check_block",
            arguments=ci_args,
            rationale="Block merge until TS resource and N+1 issues are fixed.",
            checkpoint_id=ci_chk,
        )
        results.append(
            (
                "ext_10_ci_block_hitl_and_clean_guard",
                clean_ci_blocked
                and ci_exec["status"] == "executed"
                and ci_exec["result"]["mode"] == "dry_run_simulated",
                f"clean_blocked={clean_ci_blocked}, status={ci_exec['status']}",
            )
        )

        # 11. Multi-tenant KPI isolation via Governance API
        signing_key = "evals-codeguard-api-jwt-32bytes!"
        verifier = JWTAuthVerifier(
            secret_key=signing_key,
            expected_audience="https://code-remediation-guard.local",
        )
        tok_a = verifier.issue_token(make_operator_claims("tenant_iso_a"))
        tok_b = verifier.issue_token(make_operator_claims("tenant_iso_b"))
        api_app = create_app(
            db_path=str(Path(tmp) / "iso_api.db"),
            jwt_secret=signing_key,
            audit_hmac_key="evals-iso-hmac-key-32-bytes-ok!!",
        )
        client = TestClient(api_app)
        req_a = build_leaky_secret_request(
            run_id="iso_a_1",
            tenant_id="tenant_iso_a",
        ).model_dump(mode="json")
        res_a = client.post(
            "/evaluate",
            headers={"Authorization": f"Bearer {tok_a}"},
            json=req_a,
        )
        kpi_a = client.get(
            "/metrics/summary",
            headers={"Authorization": f"Bearer {tok_a}"},
        ).json()
        kpi_b = client.get(
            "/metrics/summary",
            headers={"Authorization": f"Bearer {tok_b}"},
        ).json()
        results.append(
            (
                "ext_11_multi_tenant_kpi_isolation",
                res_a.status_code == 200
                and kpi_a["total_evaluations"] == 1
                and kpi_b["total_evaluations"] == 0,
                f"kpi_a={kpi_a['total_evaluations']}, kpi_b={kpi_b['total_evaluations']}",
            )
        )

        # 12. Cloudflare BYOK x-goog-api-key header stripping & timeout resilience
        captured: dict[str, str] = {}

        def _timeout_handler(request: httpx.Request) -> httpx.Response:
            captured.update({k.lower(): v for k, v in request.headers.items()})
            raise httpx.ConnectTimeout("simulated gateway timeout", request=request)

        byok = CloudflareBYOKRemediationAdapter(
            account_id="acct_eval",
            gateway_id="gw_eval",
            aig_token="aig_eval",
            transport=httpx.MockTransport(_timeout_handler),
        )
        byok_out = byok.synthesize_remediation_notes(
            masked_xml="<untrusted_code_python>clean</untrusted_code_python>",
            model_id="gemini-3.5-flash",
        )
        results.append(
            (
                "ext_12_byok_key_strip_and_timeout_resilience",
                byok_out["mode"] == "degraded_network_error"
                and "x-goog-api-key" not in captured
                and "cf-aig-authorization" in captured,
                f"mode={byok_out['mode']}",
            )
        )

        chain_valid, _ = audit.verify_chain()
        assert chain_valid is True

    return results


def main() -> None:
    results = run_extended_codeguard_suite()
    passed = sum(1 for _name, ok, _detail in results if ok)
    total = len(results)
    print(f"EXTENDED CODEGUARD SUITE: {passed}/{total} passed")
    for name, ok, detail in results:
        if not ok:
            print(f"  FAIL {name}: {detail}")
    if passed != 12:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
