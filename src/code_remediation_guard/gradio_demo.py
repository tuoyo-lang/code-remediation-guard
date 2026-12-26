"""Thin, import-safe Gradio Blocks client portal for code-remediation-guard.

Talks exclusively to the Bearer-authenticated FastAPI Governance API with zero
gatekeeper bypasses. Supports server-side sandbox JWT env fallbacks
(SANDBOX_OPERATOR_JWT / SANDBOX_APPROVER_JWT) so public Render demos stay
one-click without exposing raw tokens in browser HTML.
"""

from __future__ import annotations

import importlib
import json
import logging
import os
import secrets
from typing import Any

from code_remediation_guard import API_VERSION
from code_remediation_guard.portal_presets import PortalAPIClient, build_demo_presets

logger = logging.getLogger(__name__)
UI_VERSION = API_VERSION


def _resolve_bearer_token(explicit_token: str, fallback_env: str) -> str:
    """Prefer caller-supplied JWT; fall back to server-side sandbox env var only."""
    cleaned = explicit_token.strip()
    if cleaned:
        return cleaned
    return os.getenv(fallback_env, "").strip()


def _resolve_timeout_seconds() -> float:
    raw = os.getenv("PORTAL_API_TIMEOUT_SECONDS", "15.0").strip()
    try:
        parsed = float(raw)
        return parsed if parsed > 0 else 15.0
    except ValueError:
        return 15.0


def _sandbox_tokens_configured() -> bool:
    return bool(
        os.getenv("SANDBOX_OPERATOR_JWT", "").strip()
        and os.getenv("SANDBOX_APPROVER_JWT", "").strip()
    )


def _resolve_server_binding() -> tuple[str, int]:
    host = os.getenv("GRADIO_SERVER_NAME", "127.0.0.1").strip() or "127.0.0.1"
    raw_port = (os.getenv("PORT") or os.getenv("GRADIO_SERVER_PORT") or "7860").strip()
    return host, int(raw_port)


def _load_preset_json(preset_name: str) -> str:
    presets = build_demo_presets()
    payload = presets.get(preset_name, next(iter(presets.values())))
    return json.dumps(payload, indent=2)


def _randomize_evaluation_ids(payload_json: str) -> str:
    """Assign fresh run_id and commit_sha values for repeatable public sandbox runs."""
    try:
        payload = json.loads(payload_json)
        if not isinstance(payload, dict):
            return payload_json
    except ValueError:
        return payload_json

    suffix = secrets.token_hex(4)
    base_run = str(payload.get("run_id", "demo_eval")).split("_s")[0]
    payload["run_id"] = f"{base_run}_s{suffix[:6]}"
    payload["commit_sha"] = suffix
    return json.dumps(payload, indent=2)


def _format_response(status_code: int, payload: dict[str, Any]) -> str:
    return json.dumps({"http_status": status_code, "response": payload}, indent=2)


def _run_evaluate(
    api_base_url: str,
    operator_token: str,
    payload_json: str,
) -> tuple[str, str, str, str, str, str, str, str, str]:
    try:
        payload = json.loads(payload_json)
        if not isinstance(payload, dict):
            raise ValueError("Evaluation payload JSON must be an object.")
    except Exception as exc:
        err = json.dumps({"error": f"Invalid JSON payload: {exc}"}, indent=2)
        return ("INVALID_JSON", "", "", "", "", "", "", err, "{}")

    token = _resolve_bearer_token(operator_token, "SANDBOX_OPERATOR_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.evaluate(bearer_token=token, payload=payload)
    if code != 200 or "report" not in data:
        return (
            f"HTTP_{code}",
            "",
            "",
            "",
            "",
            "",
            "",
            _format_response(code, data),
            "{}",
        )

    report: dict[str, Any] = data["report"]
    span: dict[str, Any] = data.get("telemetry_span", {})
    action = str(report.get("recommended_action", ""))
    verdict = (
        f"CLEAN PASS ({action})"
        if report.get("passed")
        else f"FINDINGS DETECTED ({action})"
    )
    pr_val = report.get("pr_number")
    pr_str = str(pr_val) if pr_val is not None else ""
    patch_sha = str(report.get("patch_verification_sha256") or "")
    eval_sha = str(report.get("evaluation_sha256") or "")

    return (
        verdict,
        str(report.get("run_id", "")),
        str(report.get("repository", "")),
        str(report.get("commit_sha", "")),
        pr_str,
        patch_sha,
        eval_sha,
        json.dumps(report, indent=2),
        json.dumps(span, indent=2),
    )


def _run_action(
    api_base_url: str,
    operator_token: str,
    action_type: str,
    run_id: str,
    repository: str,
    commit_sha: str,
    pr_number: str,
    patch_verification_sha256: str,
    evaluation_sha256: str,
    rationale: str,
    checkpoint_id: str,
) -> tuple[str, str]:
    payload: dict[str, Any] = {
        "run_id": run_id.strip(),
        "repository": repository.strip(),
        "commit_sha": commit_sha.strip(),
        "rationale": rationale.strip(),
    }
    if pr_number.strip().isdigit() and int(pr_number.strip()) >= 1:
        payload["pr_number"] = int(pr_number.strip())
    if action_type == "pr-remediation":
        payload["patch_verification_sha256"] = patch_verification_sha256.strip()
    else:
        payload["evaluation_sha256"] = evaluation_sha256.strip()
    if checkpoint_id.strip():
        payload["checkpoint_id"] = checkpoint_id.strip()

    token = _resolve_bearer_token(operator_token, "SANDBOX_OPERATOR_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.submit_action(
        bearer_token=token,
        action_type=action_type,
        payload=payload,
    )
    staged_chk = str(data.get("checkpoint_id", checkpoint_id.strip()))
    return staged_chk, _format_response(code, data)


def _run_hitl_resolve(
    api_base_url: str,
    approver_token: str,
    checkpoint_id: str,
    decision: str,
    review_note: str,
) -> str:
    if not checkpoint_id.strip():
        return json.dumps({"error": "checkpoint_id is required."}, indent=2)
    token = _resolve_bearer_token(approver_token, "SANDBOX_APPROVER_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.resolve_hitl(
        bearer_token=token,
        checkpoint_id=checkpoint_id.strip(),
        approve=(decision == "Approve"),
        review_note=review_note.strip(),
    )
    return _format_response(code, data)


def _run_kpis(api_base_url: str, operator_token: str) -> str:
    token = _resolve_bearer_token(operator_token, "SANDBOX_OPERATOR_JWT")
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.get_metrics_summary(bearer_token=token)
    return _format_response(code, data)


def _run_anchor(api_base_url: str) -> str:
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.get_audit_anchor()
    return _format_response(code, data)


def _run_health(api_base_url: str) -> str:
    client = PortalAPIClient(
        base_url=api_base_url,
        timeout_seconds=_resolve_timeout_seconds(),
    )
    code, data = client.get_health()
    return _format_response(code, data)


def build_gradio_app(default_api_url: str | None = None) -> Any:
    """Lazily construct the stateless Gradio Blocks UI without side effects."""
    try:
        gr: Any = importlib.import_module("gradio")
    except ModuleNotFoundError as exc:
        logger.debug("Optional dependency gradio is not installed: %s", exc)
        raise RuntimeError(
            "Gradio is not installed. Run `uv sync --extra ui` to launch the UI portal."
        ) from exc

    api_url = default_api_url or os.getenv("CODEGUARD_API_URL", "http://127.0.0.1:8000")
    presets = build_demo_presets()
    preset_names = list(presets.keys())
    initial_payload = json.dumps(presets[preset_names[0]], indent=2)
    sandbox_banner = (
        "**Sandbox Auth Mode:** Active (leave JWT boxes blank to use server-side "
        "sandbox roles, or paste a custom JWT to test RBAC overrides)."
        if _sandbox_tokens_configured()
        else "**Auth Mode:** Manual JWT (paste scoped Operator & Approver JWTs below)."
    )

    with gr.Blocks(title=f"code-remediation-guard v{UI_VERSION}") as demo:
        gr.Markdown(
            f"# code-remediation-guard v{UI_VERSION} — Zero-Trust Multi-Agent Code Remediation\n"
            "Stateless client portal talking strictly to the JWT-authenticated Governance API "
            "(Secret / Resource-Memory / Efficiency Specialists + Network-Disabled Sandbox — "
            "Shadow-Pilot `dry_run_adapter` safe).\n\n"
            f"{sandbox_banner}"
        )
        with gr.Row():
            api_base_input = gr.Textbox(label="Governance API Base URL", value=api_url)
            operator_jwt = gr.Textbox(
                label="Operator Bearer JWT (optional in Sandbox Mode)",
                type="password",
                placeholder="Leave blank for server-side sandbox operator, or paste custom JWT",
            )
            approver_jwt = gr.Textbox(
                label="Approver Bearer JWT (optional in Sandbox Mode)",
                type="password",
                placeholder="Leave blank for server-side sandbox approver, or paste custom JWT",
            )

        with gr.Tabs():
            with gr.Tab("1. Multi-Agent Code Evaluation & Sandbox"):
                with gr.Row():
                    preset_dropdown = gr.Dropdown(
                        choices=preset_names,
                        value=preset_names[0],
                        label="Demo Repository Scenario",
                    )
                    randomize_btn = gr.Button("Randomize Demo IDs")
                    eval_btn = gr.Button("Run Code Evaluation + Sandbox", variant="primary")
                payload_editor = gr.Code(
                    value=initial_payload,
                    language="json",
                    label="CodeEvaluationRequest JSON",
                )
                status_box = gr.Textbox(label="Evaluation & Sandbox Verdict", interactive=False)
                with gr.Row():
                    report_output = gr.Code(language="json", label="CodeEvaluationReport")
                    span_output = gr.Code(
                        language="json",
                        label="OpenTelemetry GenAI TelemetrySpan",
                    )

            with gr.Tab("2. Stage & Execute GitHub PR / CI Block"):
                action_type = gr.Radio(
                    choices=["pr-remediation", "ci-block"],
                    value="pr-remediation",
                    label="Destructive DevSecOps Action Target",
                )
                with gr.Row():
                    act_run_id = gr.Textbox(label="run_id", value="demo_secret_001")
                    act_repo = gr.Textbox(label="repository", value="tuoyo-lang/payments-api")
                    act_sha = gr.Textbox(label="commit_sha", value="a1b2c3d")
                    act_pr = gr.Textbox(label="pr_number", value="42")
                with gr.Row():
                    act_patch_sha = gr.Textbox(
                        label="Sandbox-Verified patch_verification_sha256 (for pr-remediation)"
                    )
                    act_eval_sha = gr.Textbox(
                        label="Failed evaluation_sha256 (for ci-block)"
                    )
                act_rationale = gr.Textbox(
                    label="Action Rationale",
                    value="Verified zero-leak patch in network-disabled sandbox; stage PR.",
                )
                act_chk_id = gr.Textbox(
                    label=(
                        "checkpoint_id (leave blank to stage; "
                        "fill after HITL approval to execute)"
                    )
                )
                action_btn = gr.Button("Submit Trajectory-Verified Action", variant="primary")
                action_output = gr.Code(language="json", label="Gatekeeper / Dispatch Response")

            with gr.Tab("3. HITL Approval Gate"):
                with gr.Row():
                    hitl_chk_id = gr.Textbox(label="Pending checkpoint_id (chk_...)")
                    hitl_decision = gr.Radio(
                        choices=["Approve", "Reject"],
                        value="Approve",
                        label="Security Engineering Approver Decision",
                    )
                hitl_note = gr.Textbox(
                    label="Review Note",
                    value="Reviewed unified diff, sandbox zero-leak confirmation, and scope.",
                )
                hitl_btn = gr.Button("Resolve HITL Checkpoint", variant="primary")
                hitl_output = gr.Code(language="json", label="HITL Resolution Record")

            with gr.Tab("4. Executive KPIs & Audit Anchor"):
                with gr.Row():
                    kpi_btn = gr.Button("Refresh Tenant KPIs (/metrics/summary)")
                    anchor_btn = gr.Button("Verify HMAC Audit Anchor (/audit/anchor)")
                    health_btn = gr.Button("Check Live /health Flags")
                ops_output = gr.Code(language="json", label="Governance Telemetry Output")

        preset_dropdown.change(
            fn=_load_preset_json,
            inputs=[preset_dropdown],
            outputs=[payload_editor],
        )
        randomize_btn.click(
            fn=_randomize_evaluation_ids,
            inputs=[payload_editor],
            outputs=[payload_editor],
        )
        eval_btn.click(
            fn=_run_evaluate,
            inputs=[api_base_input, operator_jwt, payload_editor],
            outputs=[
                status_box,
                act_run_id,
                act_repo,
                act_sha,
                act_pr,
                act_patch_sha,
                act_eval_sha,
                report_output,
                span_output,
            ],
        )
        action_btn.click(
            fn=_run_action,
            inputs=[
                api_base_input,
                operator_jwt,
                action_type,
                act_run_id,
                act_repo,
                act_sha,
                act_pr,
                act_patch_sha,
                act_eval_sha,
                act_rationale,
                act_chk_id,
            ],
            outputs=[hitl_chk_id, action_output],
        )
        hitl_btn.click(
            fn=_run_hitl_resolve,
            inputs=[
                api_base_input,
                approver_jwt,
                hitl_chk_id,
                hitl_decision,
                hitl_note,
            ],
            outputs=[hitl_output],
        )
        kpi_btn.click(
            fn=_run_kpis,
            inputs=[api_base_input, operator_jwt],
            outputs=[ops_output],
        )
        anchor_btn.click(
            fn=_run_anchor,
            inputs=[api_base_input],
            outputs=[ops_output],
        )
        health_btn.click(
            fn=_run_health,
            inputs=[api_base_input],
            outputs=[ops_output],
        )

    return demo


def main() -> None:
    app = build_gradio_app()
    host, port = _resolve_server_binding()
    app.launch(server_name=host, server_port=port)


if __name__ == "__main__":
    main()
