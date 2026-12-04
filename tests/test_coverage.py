from io import StringIO
from pathlib import Path

import pytest

from yaysafe.cli import _enforce_policy
from yaysafe.config import Config
from yaysafe.models import LLMResult, Risk
from yaysafe.scanner import scan_repository
from yaysafe.ui import UI
from yaysafe.verdict import combine_results


def test_scans_literal_local_sources_and_hooks_with_custom_extensions(tmp_path: Path) -> None:
    (tmp_path / "PKGBUILD").write_text(
        "pkgname=demo\ninstall=hook.custom\n"
        "source_x86_64=('helper.custom' 'archive::https://example.invalid/archive')\n"
    )
    (tmp_path / "hook.custom").write_text("post_install() { echo hello; }\n")
    (tmp_path / "helper.custom").write_text("#!/bin/sh\necho hello\n")
    result = scan_repository(tmp_path, "demo", Config().scanner)
    assert {file.relative_path for file in result.files} >= {"helper.custom", "hook.custom"}
    assert not any(finding.rule_id == "analysis-coverage" for finding in result.findings)


@pytest.mark.parametrize("fail_closed", [False, True])
def test_missing_hook_requires_review_even_with_low_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_closed: bool
) -> None:
    (tmp_path / "PKGBUILD").write_text("pkgname=demo\ninstall=missing.custom\n")
    config = Config()
    config.policy.fail_closed = fail_closed
    result = scan_repository(tmp_path, "demo", config.scanner)
    verdict = combine_results(
        "demo", result, LLMResult(Risk.LOW, True, 0.9, "Looks normal"), llm_requested=True
    )
    assert verdict.risk == Risk.LOW
    assert verdict.to_dict()["coverage_incomplete"] is True
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or "")
    output = StringIO()
    assert _enforce_policy(UI(config.ui, out=output), [(verdict, result)], config) == 2
    assert bool(prompts) is not fail_closed
    assert "Coverage incomplete" in output.getvalue()
    assert "missing.custom" in output.getvalue()
