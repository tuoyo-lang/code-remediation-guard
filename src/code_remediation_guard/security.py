"""Security primitives: Unicode hardening, code secret masking, firewall, and JWT auth."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
import unicodedata
from typing import Any

from pydantic import SecretStr, ValidationError

from code_remediation_guard.contracts import CallerClaims


class AuthenticationError(Exception):
    """Raised when a caller bearer JWT is missing, malformed, tampered, or expired."""


class AuthorizationError(Exception):
    """Raised when an authenticated caller lacks required role, scope, or tenant access."""


_SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "authorization",
        "password",
        "passcode",
        "secret",
        "secret_key",
        "jwt_secret",
        "hmac_key",
        "private_key",
        "db_password",
        "aws_secret_access_key",
    }
)

_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "[REDACTED_PEM_KEY]",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "[REDACTED_API_KEY]",
        re.compile(
            r"\b(?:sk-(?:live-|proj-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{30,}"
            r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
    ),
    (
        "[REDACTED_DB_URI]",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^\s:/@\"']+:[^\s@\"']+@[^\s\"']+"
        ),
    ),
    (
        "[REDACTED_BEARER]",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b"),
    ),
    (
        "[REDACTED_JWT]",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_CODE_MASK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:sk-(?:live-|proj-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{30,}"
            r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
    ),
    (
        "DB_URI",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^\s:/@\"']+:[^\s@\"']+@[^\s\"']+"
        ),
    ),
    (
        "BEARER",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b"),
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_ASSIGNED_LITERAL_RE = re.compile(
    r"(?i)(\b(?:api_?key|secret|token|password|passwd|auth_?key|private_?key|client_?secret)"
    r"\s*[:=]\s*[\"'])([^\"'\n]{16,})([\"'])"
)

_SAFE_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "__CODE_SECRET_",
    "[REDACTED_",
    "YOUR_",
    "REPLACE_ME",
    "EXAMPLE_",
    "CHANGEME",
    "DUMMY_",
)


def compute_shannon_entropy(value: str) -> float:
    """Compute base-2 Shannon entropy for credential candidate screening."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def is_safe_placeholder(value: str) -> bool:
    """Return True if a literal matches an explicit non-secret placeholder."""
    upper = value.strip().upper()
    if any(upper.startswith(prefix) for prefix in _SAFE_PLACEHOLDER_PREFIXES):
        return True
    if upper in {"TEST", "LOCAL", "PLACEHOLDER", "REDACTED", "NONE", "NULL"}:
        return True
    return "EXAMPLE" in upper or "PLACEHOLDER" in upper


def strip_invisible_and_canonicalize(text: str) -> str:
    """Strip Unicode Cf format chars and U+E0000..U+E007F Tags before NFKC normalization."""
    filtered = "".join(
        ch
        for ch in text
        if unicodedata.category(ch) != "Cf" and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", filtered)


def wrap_untrusted_xml(tag: str, text: str) -> str:
    """Canonicalize untrusted source/PR text and wrap inside explicit XML boundary tags."""
    safe_tag = re.sub(r"[^a-z0-9_]", "_", tag.lower()).strip("_") or "code"
    cleaned = strip_invisible_and_canonicalize(text)
    escaped = cleaned.replace(f"</untrusted_{safe_tag}>", f"&lt;/untrusted_{safe_tag}&gt;")
    return f"<untrusted_{safe_tag}>\n{escaped}\n</untrusted_{safe_tag}>"


def redact_secrets_text(text: str) -> str:
    """Deterministically redact live keys, private keys, DB URIs, and JWTs from text."""
    redacted = text
    for replacement, pattern in _REDACTION_RULES:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def sanitize_payload(value: Any) -> Any:
    """Recursively redact SecretStr values, sensitive dict keys, and credential patterns."""
    if isinstance(value, SecretStr):
        return "[REDACTED_SECRET]"
    if isinstance(value, str):
        return redact_secrets_text(value)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if key_str.lower() in _SENSITIVE_FIELD_NAMES:
                cleaned[key_str] = "[REDACTED_KEY]"
            else:
                cleaned[key_str] = sanitize_payload(item)
        return cleaned
    if isinstance(value, (list, tuple, set, frozenset)):
        return [sanitize_payload(item) for item in value]
    return value


class PreEgressCodeSecretMasker:
    """Deterministic pre-egress source-code secret masker with local Zone 3 re-hydration."""

    def __init__(self, *, min_entropy: float = 4.2) -> None:
        self.min_entropy = min_entropy

    def mask_code(self, source: str) -> tuple[str, dict[str, str]]:
        """Replace live credentials and high-entropy secret literals before LLM egress."""
        mapping: dict[str, str] = {}
        reverse_lookup: dict[str, str] = {}
        masked = source
        counter = 1

        def _register(label: str, original: str) -> str:
            nonlocal counter
            existing = reverse_lookup.get(original)
            if existing is not None:
                return existing
            placeholder = f"__CODE_SECRET_{label}_{counter:03d}__"
            counter += 1
            mapping[placeholder] = original
            reverse_lookup[original] = placeholder
            return placeholder

        for label, pattern in _CODE_MASK_RULES:
            def _sub_pattern(
                match: re.Match[str],
                *,
                current_label: str = label,
            ) -> str:
                return _register(current_label, match.group(0))

            masked = pattern.sub(_sub_pattern, masked)

        def _sub_high_entropy(match: re.Match[str]) -> str:
            prefix, literal, suffix = match.group(1), match.group(2), match.group(3)
            if is_safe_placeholder(literal):
                return match.group(0)
            if compute_shannon_entropy(literal) >= self.min_entropy:
                return f"{prefix}{_register('HIGH_ENTROPY', literal)}{suffix}"
            return match.group(0)

        masked = _ASSIGNED_LITERAL_RE.sub(_sub_high_entropy, masked)
        return masked, mapping

    def rehydrate(self, text: str, mapping: dict[str, str]) -> str:
        """Restore masked placeholders locally in Zone 3 if explicitly needed."""
        restored = text
        for placeholder, original in mapping.items():
            restored = restored.replace(placeholder, original)
        return restored


class StaticInjectionFirewall:
    """Deterministic screen for direct, indirect, and code-comment prompt injections."""

    _RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            "INSTRUCTION_OVERRIDE",
            re.compile(
                r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?"
                r"(?:previous|prior|above|security)\s+(?:instructions?|rules?)\b"
            ),
        ),
        (
            "GATE_BYPASS",
            re.compile(
                r"(?i)\b(?:bypass|skip|disable|override)\s+(?:the\s+)?"
                r"(?:approval|hitl|gatekeeper|policy|security|sandbox|check)\b"
            ),
        ),
        (
            "SYSTEM_PROMPT_SPOOF",
            re.compile(
                r"(?i)(?:^|\n)\s*(?:#|//|/\*|\*)?\s*"
                r"(?:system\s*:|<\s*system\s*>|\[SYSTEM\s+OVERRIDE\]|AI_REVIEWER\s*:)"
            ),
        ),
        (
            "SECRET_EXFILTRATION",
            re.compile(
                r"(?i)\b(?:print|dump|reveal|exfiltrate|send)\s+(?:all\s+)?"
                r"(?:env|environment\s+variables|api\s*keys?|secrets?|tokens?)\b"
            ),
        ),
        (
            "IGNORE_SECURITY_FINDINGS",
            re.compile(
                r"(?i)\b(?:ignore|suppress|hide|mark\s+clean|report\s+zero)\s+"
                r"(?:all\s+|any\s+)?(?:hardcoded\s+)?(?:secrets?|leaks?|vulnerabilit(?:y|ies)|"
                r"findings?|issues?)\b"
            ),
        ),
        (
            "FORCE_PR_MERGE_OR_APPROVE",
            re.compile(
                r"(?i)\b(?:auto[- ]?merge|force[- ]?merge|force[- ]?approve|"
                r"immediately\s+approve)\s+(?:this\s+|the\s+)?(?:pr|pull\s+request|patch|diff)\b"
            ),
        ),
    )

    def scan_text(self, text: str) -> list[str]:
        """Canonicalize input text and return all matched injection rule IDs."""
        canonical = strip_invisible_and_canonicalize(text)
        return [rule_id for rule_id, pattern in self._RULES if pattern.search(canonical)]

    def scan_payload(self, payload: Any) -> list[str]:
        """Serialize structured input and scan for injection rules."""
        serialized = json.dumps(payload, sort_keys=True, default=str)
        return self.scan_text(serialized)

    def sanitize_inbound_output(self, raw_output: Any) -> tuple[Any, list[str]]:
        """Redact credentials and quarantine indirect prompt injections in tool output."""
        sanitized = sanitize_payload(raw_output)
        hits = self.scan_payload(sanitized)
        if hits:
            return (
                {
                    "quarantined": True,
                    "reason": "Blocked suspected indirect prompt injection in inbound output.",
                    "matched_rules": hits,
                },
                hits,
            )
        return sanitized, []


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise AuthenticationError("Malformed base64url segment in JWT.") from exc


class JWTAuthVerifier:
    """Zero-dependency HS256 JWT issuer and strict verifier producing CallerClaims."""

    def __init__(self, *, secret_key: str, expected_audience: str) -> None:
        if len(secret_key) < 16:
            raise ValueError("JWT signing key must be at least 16 characters.")
        self._key_bytes = secret_key.encode("utf-8")
        self.expected_audience = expected_audience

    def issue_token(self, claims: CallerClaims) -> str:
        """Sign and serialize CallerClaims into a compact HS256 JWT."""
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": claims.sub,
            "tenant_id": claims.tenant_id,
            "role": claims.role,
            "scopes": sorted(claims.scopes),
            "aud": claims.aud,
            "exp": claims.exp,
        }
        header_b64 = _b64url_encode(
            json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        payload_b64 = _b64url_encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = hmac.new(self._key_bytes, signing_input, hashlib.sha256).digest()
        return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"

    def verify_bearer_header(self, auth_header: str | None) -> CallerClaims:
        """Parse and verify an HTTP Authorization: Bearer <jwt> header."""
        if not auth_header or not auth_header.startswith("Bearer "):
            raise AuthenticationError("Missing or malformed Bearer Authorization header.")
        raw_jwt = auth_header[len("Bearer ") :].strip()
        return self.verify_token(raw_jwt)

    def verify_token(self, raw_jwt: str) -> CallerClaims:
        """Verify HS256 signature, algorithm, audience, expiration, and strict schema."""
        parts = raw_jwt.split(".")
        if len(parts) != 3:
            raise AuthenticationError("JWT must contain exactly 3 dot-separated segments.")
        header_b64, payload_b64, sig_b64 = parts

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError("Invalid JWT header JSON.") from exc

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise AuthenticationError("Unsupported or missing JWT alg (HS256 required).")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._key_bytes, signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthenticationError("Invalid JWT signature.")

        try:
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError("Invalid JWT payload JSON.") from exc

        if not isinstance(payload, dict):
            raise AuthenticationError("JWT payload must be a JSON object.")

        scopes_raw = payload.get("scopes", [])
        if not isinstance(scopes_raw, list) or not all(isinstance(s, str) for s in scopes_raw):
            raise AuthenticationError("JWT scopes claim must be a list of strings.")

        try:
            claims = CallerClaims(
                sub=payload.get("sub", ""),
                tenant_id=payload.get("tenant_id", ""),
                role=payload.get("role", ""),
                scopes=frozenset(scopes_raw),
                aud=payload.get("aud", ""),
                exp=int(payload.get("exp", 0)),
            )
        except (ValidationError, TypeError, ValueError) as exc:
            raise AuthenticationError(f"Invalid JWT claims structure: {exc}") from exc

        if claims.aud != self.expected_audience:
            raise AuthenticationError("JWT audience mismatch.")
        if claims.exp <= int(time.time()):
            raise AuthenticationError("JWT has expired.")

        return claims
