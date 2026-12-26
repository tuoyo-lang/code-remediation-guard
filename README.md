# code-remediation-guard

**Release:** `v0.1.0` | **Verification:** `32/32` Deterministic Security & DevSecOps Suites + Network-Disabled Sandbox Verification + Dual Client Portals + Render Blueprint + Hypothesis Fuzzing

A zero-trust multi-agent code evaluation, leak detection, and sandboxed remediation system built in strict Python (`Pydantic v2.14+`, `FastAPI`, `mypy --strict`, `uv`, Docker). Completes the 5-repo Platform-to-Domain AI engineering stack by activating **all 6 of 6 security models**, routing destructive GitHub PR remediation and CI check blocks through [`mcp-zero-trust-gateway`](https://github.com/tuoyo-lang/mcp-zero-trust-gateway) and emitting OpenTelemetry GenAI `TelemetrySpan` contracts consumed by [`agent-evalops-router`](https://github.com/tuoyo-lang/agent-evalops-router).

## Live Demo (Render Sandbox)

- **Interactive Gradio Portal (Zero-Click Sandbox Auth):** https://code-remediation-guard-portal.onrender.com
- **Governance API (`/health` & `/audit/anchor`):** https://code-remediation-guard-api.onrender.com/health
- **Note:** Hosted on Render Free tier (`dry_run_adapter` locked, network-disabled sandbox enabled); if idle for 15+ minutes, allow ~45–60s for cold start on the first request.

## Architecture & Security Controls (All 6 of 6 Models Active)

- **3 Deterministic Read-Only Specialists (`analyzers.py`):** Grounded AST, Shannon-entropy, and multi-language structural analyzers across Python, TypeScript, Go, and Java—covering **Secret/Data Leaks** (cloud/API keys, PEM keys, DB URIs, JWTs, high-entropy literals with placeholder exemptions), **Resource/Memory Leaks** (unclosed file/DB/socket handles, `@lru_cache(maxsize=None)`, unbounded global containers), and **Efficiency Anti-Patterns** ($O(N^2)$ nested loops, $N+1$ DB/HTTP calls inside loops, uncompiled regexes).
- **Network-Disabled Sandboxed Patch Verification (`sandbox_verifier.py` — Model 5):** Applies unified diffs in an isolated temporary workspace, blocks path traversal (`../`) and protected paths (`.github/workflows/`, `.git/`, `infra/prod/`), rejects newly introduced unsafe sinks (`eval(`, `exec(`, `shell=True`, `os.system(`), validates syntax inside a scrubbed `python -I` subprocess with `socket.socket` disabled and CPU/memory caps, and re-scans patched files to confirm zero residual leaks before emitting `patch_verification_sha256`.
- **Dual-LLM / CaMeL Quarantine & Pre-Egress Secret Masking (`security.py` & `orchestrator.py`):** Zero-tool `QuarantinedCodeReader` strips Unicode `Cf`/Tag obfuscation, quarantines prompt injections hidden in code comments or PR descriptions (`AI_REVIEWER:`, `IGNORE_SECURITY_FINDINGS`, `FORCE_PR_MERGE_OR_APPROVE`), and replaces live credentials with `__CODE_SECRET_*__` placeholders inside `<untrusted_code_*>` XML boundaries before any external `CloudflareBYOKRemediationAdapter` call (`x-goog-api-key` stripped).
- **Sandbox-Gated Trajectory Ordering & Atomic HITL (`checkpoints.py` & `gatekeeper.py`):** Structurally blocks `stage_github_pr_remediation` (`TRAJECTORY_ORDER_VIOLATION`) unless a sandbox-verified, zero-leak `patch_verification_sha256` exists in the same run, locks approvals in single-use `BEGIN IMMEDIATE` `chk_*` checkpoints with separation of duties (`requester_sub != reviewer_sub`), and defaults post-HITL dispatch to Shadow-Pilot `dry_run_adapter`.
- **Tamper-Evident Audit & Dual Stateless Portals (`audit_logger.py`, `app.py`, `gradio_demo.py`, `portals/openwebui_pipe.py`):** Append-only SQLite audit log with `BEFORE UPDATE`/`BEFORE DELETE` abort triggers, keyed `HMAC-SHA256` chaining (`GET /audit/anchor`), tenant DevSecOps KPIs (`GET /metrics/summary`), and thin Gradio + Open WebUI client portals talking strictly to the Bearer-authenticated Governance API.

## Render Cloud Blueprint Deployment (`render.yaml`)

Deploy both `code-remediation-guard-api` (`Dockerfile`) and `code-remediation-guard-portal` (`Dockerfile.portal`) on Render via **New → Blueprint**:

- **Zero-Cost Sandbox Mode (Default):** Both services run on Render's `free` plan (`$0/mo` extra) with `EXECUTION_ADAPTER=dry_run_adapter`. `CODEGUARD_JWT_SECRET` and `AUDIT_HMAC_KEY` stay strictly on the API container while `SANDBOX_OPERATOR_JWT` and `SANDBOX_APPROVER_JWT` stay server-side inside the portal container (zero browser HTML exposure).
- **One-Line Paid Shadow-Pilot Upgrade:** Change `plan: free` to `plan: starter` and uncomment the 1 GB `/app/data` Persistent Disk in `render.yaml` for always-on demos and durable audit/HITL persistence.
- **Open WebUI Pipe Hookup:** Paste `portals/openwebui_pipe.py` into **Open WebUI → Admin Panel → Functions → New Function** and set `API_BASE_URL` to your deployed Governance API URL.

## Local Verification (`32/32` Offline Gate + Dual-Portal & Blueprint Tests)

```zsh
uv sync --frozen --extra ui
uv run ruff check src portals benchmarks evals tests
uv run mypy src portals benchmarks evals tests
uv run python -m benchmarks.benchmark_runner
uv run python -m evals.run_codeguard_suite
uv run python -c "from code_remediation_guard.gradio_demo import build_gradio_app; build_gradio_app(); print('GRADIO_UI_OK')"
uv run pytest -v
```
