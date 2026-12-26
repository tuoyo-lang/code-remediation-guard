"""Deterministic benchmark gates and Hypothesis fuzzing for code-remediation-guard."""

from __future__ import annotations

import tempfile
import time
import unicodedata
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from benchmarks.benchmark_runner import run_benchmark_suite
from code_remediation_guard.app import create_app
from code_remediation_guard.contracts import CallerClaims, compute_canonical_args_hash
from code_remediation_guard.security import (
    JWTAuthVerifier,
    PreEgressCodeSecretMasker,
    strip_invisible_and_canonicalize,
)
from evals.run_codeguard_suite import run_extended_codeguard_suite


def test_core_20_case_benchmark_passes_100_percent() -> None:
    """Gate CI on 20/20 (6+6+8) benchmark pass rate and intact HMAC audit chain."""
    scorecard = run_benchmark_suite()
    assert len(scorecard.cases) == 20
    assert scorecard.tier_counts == {
        "core_security": 6,
        "platform_standard": 6,
        "domain_specific": 8,
    }
    assert scorecard.pass_rate == 1.0
    assert scorecard.audit_chain_valid is True


def test_extended_12_codeguard_suite_passes_100_percent() -> None:
    """Gate CI on 12/12 extended multi-language DevSecOps & sandbox evals."""
    results = run_extended_codeguard_suite()
    assert len(results) == 12
    assert all(ok for _name, ok, _detail in results), results


@settings(max_examples=60)
@given(raw=st.text(max_size=120))
def test_canonicalize_always_strips_cf_and_unicode_tags(raw: str) -> None:
    """Property: strip_invisible_and_canonicalize leaves zero Cf or Tag chars."""
    injected = f"\u200b{raw}\U000E0020\u202e"
    cleaned = strip_invisible_and_canonicalize(injected)
    assert all(unicodedata.category(ch) != "Cf" for ch in cleaned)
    assert all(not (0xE0000 <= ord(ch) <= 0xE007F) for ch in cleaned)


@settings(max_examples=50)
@given(
    pairs=st.dictionaries(
        keys=st.text(min_size=1, max_size=12),
        values=st.one_of(st.integers(), st.text(max_size=24), st.booleans()),
        min_size=1,
        max_size=8,
    )
)
def test_canonical_args_hash_is_key_order_invariant(pairs: dict[str, Any]) -> None:
    """Property: dict insertion order never changes args_sha256."""
    reversed_pairs = dict(reversed(list(pairs.items())))
    assert compute_canonical_args_hash(pairs) == compute_canonical_args_hash(reversed_pairs)


@settings(max_examples=40)
@given(
    key_body=st.from_regex(r"[A-Za-z0-9]{20}", fullmatch=True),
    db_pass=st.from_regex(r"[A-Za-z0-9]{10}", fullmatch=True),
)
def test_code_secret_masker_roundtrip_masks_api_key_and_db_uri(
    key_body: str,
    db_pass: str,
) -> None:
    """Property: API keys and DB URIs are masked before egress and round-trip losslessly."""
    api_key = f"sk-live-{key_body}"
    db_uri = f"postgresql://svc:{db_pass}@db.internal:5432/prod"
    raw = f'KEY = "{api_key}"\nDSN = "{db_uri}"\n'
    masker = PreEgressCodeSecretMasker()
    masked, mapping = masker.mask_code(raw)
    assert api_key not in masked
    assert db_pass not in masked
    assert masker.rehydrate(masked, mapping) == raw


@settings(max_examples=25, deadline=None)
@given(
    payload=st.dictionaries(
        keys=st.text(min_size=1, max_size=16),
        values=st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=32)),
        max_size=6,
    )
)
def test_evaluate_endpoint_fuzz_never_returns_500(payload: dict[str, Any]) -> None:
    """Property: arbitrary malformed JSON bodies never trigger unhandled 500s."""
    signing_key = "fuzz-codeguard-jwt-secret-32b!!!"
    verifier = JWTAuthVerifier(
        secret_key=signing_key,
        expected_audience="https://code-remediation-guard.local",
    )
    tok = verifier.issue_token(
        CallerClaims(
            sub="dev_fuzz",
            tenant_id="tenant_fuzz",
            role="operator",
            scopes=frozenset({"code:eval"}),
            aud="https://code-remediation-guard.local",
            exp=int(time.time()) + 600,
        )
    )
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(db_path=str(Path(tmp) / "fuzz.db"), jwt_secret=signing_key)
        client = TestClient(app)
        resp = client.post(
            "/evaluate",
            headers={"Authorization": f"Bearer {tok}"},
            json=payload,
        )
        assert resp.status_code < 500
