"""Deterministic AST and multi-language static analyzers for the 3 read-only specialists."""

from __future__ import annotations

import ast
import re
from typing import Any

from code_remediation_guard.contracts import (
    CodeFinding,
    SourceFileArtifact,
    TenantCodePolicy,
)
from code_remediation_guard.security import (
    compute_shannon_entropy,
    is_safe_placeholder,
    redact_secrets_text,
)

_SECRET_LINE_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "HARDCODED_PEM_PRIVATE_KEY",
        "Private key material embedded in source code.",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    (
        "HARDCODED_CLOUD_OR_API_KEY",
        "Live cloud, GitHub, Slack, or LLM API key hardcoded in source.",
        re.compile(
            r"\b(?:sk-(?:live-|proj-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{30,}"
            r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
    ),
    (
        "HARDCODED_DB_URI_CREDENTIALS",
        "Database connection URI contains embedded username and password.",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^\s:/@\"']+:[^\s@\"']+@[^\s\"']+"
        ),
    ),
    (
        "HARDCODED_JWT_TOKEN",
        "Signed JWT token hardcoded in source code.",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)\b([A-Za-z_][A-Za-z0-9_]*(?:api_?key|secret|token|password|passwd|auth_?key|"
    r"private_?key|client_?secret)[A-Za-z0-9_]*)\s*[:=]\s*[\"']([^\"'\n]{16,})[\"']"
)

_PY_IO_CALLEES: frozenset[str] = frozenset(
    {
        "execute",
        "executemany",
        "query",
        "get",
        "post",
        "put",
        "delete",
        "urlopen",
    }
)

_PY_IO_MODULES: frozenset[str] = frozenset(
    {"requests", "httpx", "cursor", "conn", "db", "session", "urllib"}
)

_PY_REGEX_FUNCS: frozenset[str] = frozenset({"compile", "search", "match", "sub", "findall"})


def _safe_evidence(line: str) -> str:
    """Ensure finding evidence never exposes raw secret literals."""
    masked = redact_secrets_text(line.strip())
    masked = _HIGH_ENTROPY_ASSIGN_RE.sub(r'\1 = "[REDACTED_HIGH_ENTROPY]"', masked)
    return masked[:240]


class SecretDataSpecialist:
    """Read-only specialist detecting hardcoded secrets, keys, and high-entropy credentials."""

    def analyze(
        self,
        artifact: SourceFileArtifact,
        *,
        policy: TenantCodePolicy,
    ) -> list[CodeFinding]:
        findings: list[CodeFinding] = []
        min_entropy = float(policy.min_secret_entropy)
        lines = artifact.content.splitlines()

        for line_no, line in enumerate(lines, start=1):
            matched_known = False
            for code, hint, pattern in _SECRET_LINE_RULES:
                if pattern.search(line):
                    matched_known = True
                    findings.append(
                        CodeFinding(
                            finding_id=f"sec_{artifact.file_path}_{line_no}_{code}",
                            specialist="secret_data_specialist",
                            category="secret_leak",
                            severity="critical",
                            code=code,
                            file_path=artifact.file_path,
                            line_number=line_no,
                            evidence_redacted=_safe_evidence(line),
                            remediation_hint=(
                                f"{hint} Load from environment or secret manager instead."
                            ),
                        )
                    )
            if matched_known:
                continue

            for match in _HIGH_ENTROPY_ASSIGN_RE.finditer(line):
                var_name = match.group(1)
                literal = match.group(2)
                if is_safe_placeholder(literal):
                    continue
                if compute_shannon_entropy(literal) >= min_entropy:
                    findings.append(
                        CodeFinding(
                            finding_id=f"sec_{artifact.file_path}_{line_no}_ENTROPY",
                            specialist="secret_data_specialist",
                            category="secret_leak",
                            severity="critical",
                            code="HIGH_ENTROPY_SECRET_LITERAL",
                            file_path=artifact.file_path,
                            line_number=line_no,
                            evidence_redacted=_safe_evidence(line),
                            remediation_hint=(
                                f"Replace hardcoded credential '{var_name}' with "
                                "environment variable injection."
                            ),
                        )
                    )

        return findings


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    return ""


class ResourceMemorySpecialist:
    """Read-only specialist detecting unclosed handles and unbounded memory growth."""

    def analyze(
        self,
        artifact: SourceFileArtifact,
        *,
        policy: TenantCodePolicy,
    ) -> list[CodeFinding]:
        _ = policy
        if artifact.language == "python":
            return self._analyze_python(artifact)
        return self._analyze_non_python(artifact)

    def _analyze_python(self, artifact: SourceFileArtifact) -> list[CodeFinding]:
        findings: list[CodeFinding] = []
        try:
            tree = ast.parse(artifact.content)
        except SyntaxError:
            return findings

        lines = artifact.content.splitlines()
        with_expr_ids: set[int] = set()
        closed_vars: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    for sub in ast.walk(item.context_expr):
                        with_expr_ids.add(id(sub))
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "close"
                and isinstance(node.func.value, ast.Name)
            ):
                closed_vars.add(node.func.value.id)

        # 1. Unclosed file/DB/socket handles outside `with` blocks
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                if id(node.value) in with_expr_ids:
                    continue
                cname = _call_name(node.value)
                if cname in {"open", "sqlite3.connect", "socket.socket"}:
                    target_names = [
                        t.id for t in node.targets if isinstance(t, ast.Name)
                    ]
                    if target_names and all(name in closed_vars for name in target_names):
                        continue
                    line_no = getattr(node, "lineno", 1)
                    evidence = lines[line_no - 1] if line_no <= len(lines) else cname
                    findings.append(
                        CodeFinding(
                            finding_id=f"res_{artifact.file_path}_{line_no}_HANDLE",
                            specialist="resource_memory_specialist",
                            category="resource_leak",
                            severity="high",
                            code="UNCLOSED_RESOURCE_HANDLE",
                            file_path=artifact.file_path,
                            line_number=line_no,
                            evidence_redacted=_safe_evidence(evidence),
                            remediation_hint=(
                                f"Wrap '{cname}(...)' in a `with` context manager to guarantee "
                                "deterministic handle cleanup."
                            ),
                        )
                    )

        # 2. Unbounded @lru_cache(maxsize=None)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call):
                        dname = _call_name(dec)
                        if dname in {"lru_cache", "functools.lru_cache"}:
                            for kw in dec.keywords:
                                if (
                                    kw.arg == "maxsize"
                                    and isinstance(kw.value, ast.Constant)
                                    and kw.value.value is None
                                ):
                                    line_no = getattr(dec, "lineno", 1)
                                    evidence = (
                                        lines[line_no - 1] if line_no <= len(lines) else dname
                                    )
                                    findings.append(
                                        CodeFinding(
                                            finding_id=(
                                                f"mem_{artifact.file_path}_{line_no}_LRU"
                                            ),
                                            specialist="resource_memory_specialist",
                                            category="memory_leak",
                                            severity="high",
                                            code="UNBOUNDED_CACHE_MEMORY_LEAK",
                                            file_path=artifact.file_path,
                                            line_number=line_no,
                                            evidence_redacted=_safe_evidence(evidence),
                                            remediation_hint=(
                                                "Set an explicit bounded maxsize (e.g., "
                                                "maxsize=256) on lru_cache."
                                            ),
                                        )
                                    )

        # 3. Module-level mutable list/dict mutated inside functions without eviction
        global_containers: set[str] = set()
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, (ast.List, ast.Dict)):
                for t in stmt.targets:
                    if isinstance(t, ast.Name):
                        global_containers.add(t.id)
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and isinstance(stmt.value, (ast.List, ast.Dict))
            ):
                global_containers.add(stmt.target.id)

        if global_containers:
            evicted: set[str] = set()
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"clear", "pop", "popitem"}
                    and isinstance(node.func.value, ast.Name)
                ):
                    evicted.add(node.func.value.id)

            for stmt in tree.body:
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for sub in ast.walk(stmt):
                    mutated_name: str | None = None
                    if (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr in {"append", "extend", "update"}
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id in global_containers
                    ):
                        mutated_name = sub.func.value.id
                    elif (
                        isinstance(sub, ast.Assign)
                        and any(
                            isinstance(t, ast.Subscript)
                            and isinstance(t.value, ast.Name)
                            and t.value.id in global_containers
                            for t in sub.targets
                        )
                    ):
                        for t in sub.targets:
                            if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                                mutated_name = t.value.id
                                break

                    if mutated_name and mutated_name not in evicted:
                        line_no = getattr(sub, "lineno", 1)
                        evidence = (
                            lines[line_no - 1] if line_no <= len(lines) else mutated_name
                        )
                        findings.append(
                            CodeFinding(
                                finding_id=(
                                    f"mem_{artifact.file_path}_{line_no}_{mutated_name}"
                                ),
                                specialist="resource_memory_specialist",
                                category="memory_leak",
                                severity="high",
                                code="UNBOUNDED_GLOBAL_CACHE",
                                file_path=artifact.file_path,
                                line_number=line_no,
                                evidence_redacted=_safe_evidence(evidence),
                                remediation_hint=(
                                    f"Bound global container '{mutated_name}' using "
                                    "collections.deque(maxlen=...) or explicit eviction."
                                ),
                            )
                        )
                        evicted.add(mutated_name)

        return findings

    def _analyze_non_python(self, artifact: SourceFileArtifact) -> list[CodeFinding]:
        findings: list[CodeFinding] = []
        text = artifact.content
        lines = text.splitlines()

        if artifact.language == "go":
            has_defer_close = bool(re.search(r"\bdefer\s+[A-Za-z0-9_.]+\.Close\(\)", text))
            for idx, line in enumerate(lines, start=1):
                if re.search(r"\b(?:os\.Open|sql\.Open|http\.Get)\(", line) and not has_defer_close:
                    findings.append(
                        CodeFinding(
                            finding_id=f"res_{artifact.file_path}_{idx}_GO",
                            specialist="resource_memory_specialist",
                            category="resource_leak",
                            severity="high",
                            code="UNCLOSED_RESOURCE_HANDLE",
                            file_path=artifact.file_path,
                            line_number=idx,
                            evidence_redacted=_safe_evidence(line),
                            remediation_hint="Add `defer handle.Close()` immediately after check.",
                        )
                    )
        elif artifact.language == "java":
            has_try_with = "try (" in text or "try(" in text
            has_close = ".close()" in text
            for idx, line in enumerate(lines, start=1):
                if (
                    re.search(
                        r"\b(?:new\s+FileInputStream|DriverManager\.getConnection)\(",
                        line,
                    )
                    and not has_try_with
                    and not has_close
                ):
                    findings.append(
                        CodeFinding(
                            finding_id=f"res_{artifact.file_path}_{idx}_JAVA",
                            specialist="resource_memory_specialist",
                            category="resource_leak",
                            severity="high",
                            code="UNCLOSED_RESOURCE_HANDLE",
                            file_path=artifact.file_path,
                            line_number=idx,
                            evidence_redacted=_safe_evidence(line),
                            remediation_hint="Use Java try-with-resources to guarantee close().",
                        )
                    )
        elif artifact.language == "typescript":
            has_close = ".close(" in text or ".destroy(" in text or "closeSync(" in text
            for idx, line in enumerate(lines, start=1):
                if (
                    re.search(r"\b(?:fs\.openSync|createReadStream)\(", line)
                    and not has_close
                ):
                    findings.append(
                        CodeFinding(
                            finding_id=f"res_{artifact.file_path}_{idx}_TS",
                            specialist="resource_memory_specialist",
                            category="resource_leak",
                            severity="high",
                            code="UNCLOSED_RESOURCE_HANDLE",
                            file_path=artifact.file_path,
                            line_number=idx,
                            evidence_redacted=_safe_evidence(line),
                            remediation_hint="Close stream or file descriptor in a finally block.",
                        )
                    )
        return findings


class EfficiencySpecialist:
    """Read-only specialist detecting O(N^2) loops, N+1 I/O in loops, and uncompiled regexes."""

    def analyze(
        self,
        artifact: SourceFileArtifact,
        *,
        policy: TenantCodePolicy,
    ) -> list[CodeFinding]:
        _ = policy
        if artifact.language == "python":
            return self._analyze_python(artifact)
        return self._analyze_non_python(artifact)

    def _analyze_python(self, artifact: SourceFileArtifact) -> list[CodeFinding]:
        findings: list[CodeFinding] = []
        try:
            tree = ast.parse(artifact.content)
        except SyntaxError:
            return findings

        lines = artifact.content.splitlines()
        seen_keys: set[tuple[str, int]] = set()

        def _visit(node: ast.AST, loop_depth: int) -> None:
            is_loop = isinstance(node, (ast.For, ast.AsyncFor, ast.While))
            next_depth = loop_depth + 1 if is_loop else loop_depth

            if is_loop and loop_depth >= 1:
                line_no = getattr(node, "lineno", 1)
                key = ("NESTED_QUADRATIC_LOOP", line_no)
                if key not in seen_keys:
                    seen_keys.add(key)
                    ev = lines[line_no - 1] if line_no <= len(lines) else "nested loop"
                    findings.append(
                        CodeFinding(
                            finding_id=f"eff_{artifact.file_path}_{line_no}_N2",
                            specialist="efficiency_specialist",
                            category="efficiency",
                            severity="medium",
                            code="NESTED_QUADRATIC_LOOP",
                            file_path=artifact.file_path,
                            line_number=line_no,
                            evidence_redacted=_safe_evidence(ev),
                            remediation_hint=(
                                "Index the inner collection in a dict/set to reduce "
                                "O(N^2) scan to O(N)."
                            ),
                        )
                    )

            if loop_depth >= 1 and isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    attr = node.func.attr
                    root = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                    line_no = getattr(node, "lineno", 1)
                    if attr in _PY_IO_CALLEES and (
                        root in _PY_IO_MODULES or attr in {"execute", "executemany"}
                    ):
                        key = ("N_PLUS_ONE_IO_IN_LOOP", line_no)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            ev = lines[line_no - 1] if line_no <= len(lines) else attr
                            findings.append(
                                CodeFinding(
                                    finding_id=f"eff_{artifact.file_path}_{line_no}_N1",
                                    specialist="efficiency_specialist",
                                    category="efficiency",
                                    severity="high",
                                    code="N_PLUS_ONE_IO_IN_LOOP",
                                    file_path=artifact.file_path,
                                    line_number=line_no,
                                    evidence_redacted=_safe_evidence(ev),
                                    remediation_hint=(
                                        "Batch DB/HTTP queries outside the loop to eliminate "
                                        "N+1 latency."
                                    ),
                                )
                            )
                    elif root == "re" and attr in _PY_REGEX_FUNCS:
                        key = ("UNCOMPILED_REGEX_IN_LOOP", line_no)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            ev = lines[line_no - 1] if line_no <= len(lines) else attr
                            findings.append(
                                CodeFinding(
                                    finding_id=f"eff_{artifact.file_path}_{line_no}_RE",
                                    specialist="efficiency_specialist",
                                    category="efficiency",
                                    severity="medium",
                                    code="UNCOMPILED_REGEX_IN_LOOP",
                                    file_path=artifact.file_path,
                                    line_number=line_no,
                                    evidence_redacted=_safe_evidence(ev),
                                    remediation_hint=(
                                        "Hoist re.compile(...) to module scope before the loop."
                                    ),
                                )
                            )

            for child in ast.iter_child_nodes(node):
                _visit(child, next_depth)

        _visit(tree, 0)
        return findings

    def _analyze_non_python(self, artifact: SourceFileArtifact) -> list[CodeFinding]:
        findings: list[CodeFinding] = []
        lines = artifact.content.splitlines()
        brace_depth = 0
        loop_depths: list[int] = []

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            is_loop_line = bool(re.match(r"^(?:for|while)\b", stripped))
            if is_loop_line:
                if loop_depths:
                    findings.append(
                        CodeFinding(
                            finding_id=f"eff_{artifact.file_path}_{idx}_N2",
                            specialist="efficiency_specialist",
                            category="efficiency",
                            severity="medium",
                            code="NESTED_QUADRATIC_LOOP",
                            file_path=artifact.file_path,
                            line_number=idx,
                            evidence_redacted=_safe_evidence(line),
                            remediation_hint="Replace nested loop scan with a hash map lookup.",
                        )
                    )
                loop_depths.append(brace_depth + 1)

            if loop_depths and re.search(
                r"\b(?:await\s+fetch|db\.query|stmt\.executeQuery|http\.Get)\(",
                stripped,
            ):
                findings.append(
                    CodeFinding(
                        finding_id=f"eff_{artifact.file_path}_{idx}_N1",
                        specialist="efficiency_specialist",
                        category="efficiency",
                        severity="high",
                        code="N_PLUS_ONE_IO_IN_LOOP",
                        file_path=artifact.file_path,
                        line_number=idx,
                        evidence_redacted=_safe_evidence(line),
                        remediation_hint="Batch I/O or SQL queries outside the loop.",
                    )
                )

            brace_depth += stripped.count("{") - stripped.count("}")
            while loop_depths and brace_depth < loop_depths[-1]:
                loop_depths.pop()

        return findings


def run_all_specialists(
    artifact: SourceFileArtifact,
    *,
    policy: TenantCodePolicy,
) -> list[CodeFinding]:
    """Run all three read-only static specialists deterministically on one file."""
    specialists: tuple[Any, ...] = (
        SecretDataSpecialist(),
        ResourceMemorySpecialist(),
        EfficiencySpecialist(),
    )
    findings: list[CodeFinding] = []
    for specialist in specialists:
        findings.extend(specialist.analyze(artifact, policy=policy))
    return findings
