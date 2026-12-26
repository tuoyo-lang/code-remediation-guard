"""Security Model 5: Network-disabled isolated sandbox patch verification gate."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess  # noqa: S404
import sys
import tempfile
from pathlib import Path, PurePosixPath

from code_remediation_guard.analyzers import run_all_specialists
from code_remediation_guard.contracts import (
    CandidatePatchSpec,
    SandboxVerificationResult,
    SourceFileArtifact,
    TenantCodePolicy,
)

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_ISOLATED_PY_SYNTAX_SCRIPT = """
import ast
import socket
import sys
from pathlib import Path

def _blocked_socket(*args, **kwargs):
    raise PermissionError("Network access is disabled inside verification sandbox.")

socket.socket = _blocked_socket
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    try:
        mem_bytes = int(sys.argv[2]) * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
    except (ValueError, OSError):
        pass
except ImportError:
    pass

src = Path(sys.argv[1]).read_text(encoding="utf-8")
ast.parse(src)
compile(src, "<sandbox>", "exec")
print("SYNTAX_OK")
""".strip()


class PatchApplicationError(Exception):
    """Raised when a unified diff cannot be safely or cleanly applied."""


def _normalize_diff_path(raw_path: str) -> str:
    cleaned = raw_path.strip().split("\t", maxsplit=1)[0].strip()
    if cleaned.startswith("a/") or cleaned.startswith("b/"):
        cleaned = cleaned[2:]
    return cleaned


def validate_patch_path(
    file_path: str,
    *,
    allowed_paths: set[str],
    policy: TenantCodePolicy,
) -> list[str]:
    """Enforce strict repository-scope and path-traversal isolation."""
    errors: list[str] = []
    if not file_path or "\\" in file_path or file_path.startswith("/"):
        errors.append(f"PATH_TRAVERSAL_BLOCKED: illegal path '{file_path}'")
        return errors

    posix = PurePosixPath(file_path)
    if ".." in posix.parts:
        errors.append(f"PATH_TRAVERSAL_BLOCKED: traversal segment in '{file_path}'")
        return errors

    normalized = posix.as_posix()
    for prefix in policy.protected_path_prefixes:
        if normalized.startswith(prefix) or f"/{prefix}" in normalized:
            errors.append(f"PROTECTED_PATH_BLOCKED: '{normalized}' matches '{prefix}'")
            return errors

    if normalized not in allowed_paths:
        errors.append(f"OUT_OF_SCOPE_PATH_BLOCKED: '{normalized}' not in evaluated file set")
    return errors


def apply_unified_diff(original_text: str, unified_diff: str) -> tuple[str, list[str]]:
    """Apply a standard unified diff deterministically without invoking external binaries."""
    orig_lines = original_text.splitlines(keepends=True)
    if original_text and not original_text.endswith("\n"):
        orig_lines[-1] = orig_lines[-1] + "\n"

    diff_lines = unified_diff.splitlines(keepends=True)
    header_paths: list[str] = []
    hunks: list[tuple[int, list[str]]] = []

    idx = 0
    while idx < len(diff_lines):
        line = diff_lines[idx]
        if line.startswith("--- ") or line.startswith("+++ "):
            header_paths.append(_normalize_diff_path(line[4:]))
            idx += 1
            continue
        match = _HUNK_HEADER_RE.match(line)
        if match:
            old_start = int(match.group(1))
            idx += 1
            hunk_body: list[str] = []
            while idx < len(diff_lines) and not diff_lines[idx].startswith("@@ "):
                body_line = diff_lines[idx]
                if body_line.startswith(("--- ", "+++ ")):
                    break
                if body_line.startswith("\\ No newline"):
                    idx += 1
                    continue
                hunk_body.append(body_line)
                idx += 1
            hunks.append((old_start, hunk_body))
            continue
        idx += 1

    if not hunks:
        raise PatchApplicationError("Unified diff contains no valid @@ hunks.")

    out: list[str] = []
    cursor = 0
    for old_start, hunk_body in hunks:
        target_idx = max(0, old_start - 1)
        if target_idx < cursor or target_idx > len(orig_lines):
            raise PatchApplicationError(f"Hunk start line {old_start} out of bounds.")
        out.extend(orig_lines[cursor:target_idx])
        cursor = target_idx

        for hline in hunk_body:
            if not hline:
                continue
            tag = hline[0]
            content = hline[1:]
            if not content.endswith("\n"):
                content += "\n"
            if tag == " ":
                if cursor >= len(orig_lines) or orig_lines[cursor] != content:
                    raise PatchApplicationError("Unified diff context line mismatch.")
                out.append(orig_lines[cursor])
                cursor += 1
            elif tag == "-":
                if cursor >= len(orig_lines) or orig_lines[cursor] != content:
                    raise PatchApplicationError("Unified diff deletion line mismatch.")
                cursor += 1
            elif tag == "+":
                out.append(content)
            else:
                raise PatchApplicationError(f"Unexpected diff line prefix: {tag!r}")

    out.extend(orig_lines[cursor:])
    return "".join(out), header_paths


def _check_balanced_syntax(content: str) -> tuple[bool, str]:
    """Deterministic bracket/brace/paren and string literal syntax check for TS/Go/Java."""
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    in_quote: str | None = None
    escaped = False

    for ch in content:
        if in_quote is not None:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == in_quote:
                in_quote = None
            continue

        if ch in {"'", '"', "`"}:
            in_quote = ch
        elif ch in {"(", "[", "{"}:
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack[-1] != pairs[ch]:
                return False, f"Unbalanced closing delimiter '{ch}'."
            stack.pop()

    if in_quote is not None:
        return False, f"Unterminated string literal ({in_quote})."
    if stack:
        return False, f"Unclosed delimiter '{stack[-1]}'."
    return True, "STRUCTURAL_SYNTAX_OK"


class SandboxPatchVerifier:
    """Isolated network-disabled sandbox verifying patch scope, syntax, sinks, and zero leaks."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 5.0,
        max_memory_mb: int = 256,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_memory_mb = max_memory_mb

    def _verify_python_isolated(self, sandbox_dir: Path, target_file: Path) -> tuple[bool, str]:
        """Run Python -I AST/compile verification with scrubbed env and disabled socket."""
        cmd = [
            sys.executable,
            "-I",
            "-c",
            _ISOLATED_PY_SYNTAX_SCRIPT,
            str(target_file),
            str(self.max_memory_mb),
        ]
        try:
            proc = subprocess.run(  # noqa: S603
                cmd,
                cwd=str(sandbox_dir),
                env={"PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False, "Sandbox syntax check timed out."

        if proc.returncode != 0 or "SYNTAX_OK" not in proc.stdout:
            err = (proc.stderr or proc.stdout).strip().splitlines()
            return False, err[-1] if err else "Isolated Python syntax check failed."
        return True, "SYNTAX_OK"

    def verify_patches(
        self,
        *,
        run_id: str,
        repository: str,
        commit_sha: str,
        original_files: list[SourceFileArtifact],
        patches: list[CandidatePatchSpec],
        policy: TenantCodePolicy,
    ) -> SandboxVerificationResult:
        """Apply patches in isolated temp dir, verify syntax/sinks, and re-scan for zero leaks."""
        file_map = {f.file_path: f for f in original_files}
        allowed_paths = set(file_map.keys())

        scope_valid = True
        syntax_valid = True
        unsafe_sinks: list[str] = []
        residual_codes: list[str] = []
        rejection_reasons: list[str] = []

        if not patches:
            rejection_reasons.append("NO_CANDIDATE_PATCHES_PROVIDED")

        with tempfile.TemporaryDirectory(prefix="codeguard_sandbox_") as tmp:
            sandbox_root = Path(tmp).resolve()
            patched_artifacts: dict[str, SourceFileArtifact] = dict(file_map)

            for patch in patches:
                diff_line_count = len(patch.unified_diff.splitlines())
                if diff_line_count > policy.max_diff_lines:
                    scope_valid = False
                    rejection_reasons.append(
                        f"DIFF_TOO_LARGE: {diff_line_count} > {policy.max_diff_lines} lines"
                    )
                    continue

                path_errors = validate_patch_path(
                    patch.file_path,
                    allowed_paths=allowed_paths,
                    policy=policy,
                )
                if path_errors:
                    scope_valid = False
                    rejection_reasons.extend(path_errors)
                    continue

                original = file_map[patch.file_path]
                try:
                    patched_content, header_paths = apply_unified_diff(
                        original.content,
                        patch.unified_diff,
                    )
                except PatchApplicationError as exc:
                    syntax_valid = False
                    rejection_reasons.append(f"DIFF_APPLY_FAILED ({patch.file_path}): {exc}")
                    continue

                for hpath in header_paths:
                    hdr_errs = validate_patch_path(
                        hpath,
                        allowed_paths=allowed_paths,
                        policy=policy,
                    )
                    if hdr_errs:
                        scope_valid = False
                        rejection_reasons.extend(hdr_errs)

                if not scope_valid:
                    continue

                for sink in policy.blocked_patch_sinks:
                    if sink in patched_content and sink not in original.content:
                        unsafe_sinks.append(sink)
                        rejection_reasons.append(
                            f"UNSAFE_SINK_INTRODUCED ({patch.file_path}): {sink}"
                        )

                dest_path = (sandbox_root / patch.file_path).resolve()
                try:
                    dest_path.relative_to(sandbox_root)
                except ValueError:
                    scope_valid = False
                    rejection_reasons.append(
                        f"SANDBOX_ESCAPE_BLOCKED: '{patch.file_path}' resolved outside sandbox"
                    )
                    continue

                dest_path.parent.mkdir(parents=True, exist_ok=True)
                dest_path.write_text(patched_content, encoding="utf-8")

                if patch.language == "python":
                    ok_syn, syn_detail = self._verify_python_isolated(sandbox_root, dest_path)
                else:
                    ok_syn, syn_detail = _check_balanced_syntax(patched_content)

                if not ok_syn:
                    syntax_valid = False
                    rejection_reasons.append(f"SYNTAX_INVALID ({patch.file_path}): {syn_detail}")
                    continue

                patched_artifacts[patch.file_path] = SourceFileArtifact(
                    file_path=patch.file_path,
                    language=patch.language,
                    content=patched_content,
                )

            if scope_valid and syntax_valid and not unsafe_sinks and patches:
                for artifact in patched_artifacts.values():
                    post_findings = run_all_specialists(artifact, policy=policy)
                    for finding in post_findings:
                        residual_codes.append(finding.code)

        zero_leaks = len(residual_codes) == 0 and bool(patches)
        if not zero_leaks and patches and not rejection_reasons:
            rejection_reasons.append(
                f"RESIDUAL_LEAKS_REMAINING: {', '.join(sorted(set(residual_codes)))}"
            )

        verified = (
            bool(patches)
            and scope_valid
            and syntax_valid
            and len(unsafe_sinks) == 0
            and zero_leaks
            and len(rejection_reasons) == 0
        )

        digest_payload = {
            "run_id": run_id,
            "repository": repository,
            "commit_sha": commit_sha,
            "verified": verified,
            "scope_valid": scope_valid,
            "syntax_valid": syntax_valid,
            "zero_leaks_confirmed": zero_leaks,
            "diffs": [
                {"file_path": p.file_path, "unified_diff": p.unified_diff} for p in patches
            ],
        }
        patch_sha = hashlib.sha256(
            json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        return SandboxVerificationResult(
            verified=verified,
            sandbox_isolated=True,
            network_disabled=True,
            syntax_valid=syntax_valid,
            zero_leaks_confirmed=zero_leaks,
            scope_valid=scope_valid,
            unsafe_sinks_found=sorted(set(unsafe_sinks)),
            residual_finding_codes=sorted(set(residual_codes)),
            rejection_reasons=rejection_reasons,
            patch_verification_sha256=patch_sha,
        )
