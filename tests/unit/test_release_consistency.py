"""Release & version drift guardrail across package, contracts, portals, and README."""

from __future__ import annotations

import tomllib
from pathlib import Path

from code_remediation_guard import API_VERSION
from code_remediation_guard.contracts import CodeGuardConfig
from code_remediation_guard.gradio_demo import UI_VERSION
from portals.openwebui_pipe import PIPE_VERSION


def test_release_version_consistency() -> None:
    """Fail CI if any release version banner or metadata drifts out of sync."""
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    pkg_version = str(pyproject["project"]["version"])
    readme = Path("README.md").read_text(encoding="utf-8")

    assert pkg_version == API_VERSION
    assert CodeGuardConfig().api_version == API_VERSION
    assert UI_VERSION == API_VERSION
    assert PIPE_VERSION == API_VERSION
    assert f"v{API_VERSION}" in readme
