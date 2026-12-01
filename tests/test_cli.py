"""Unit tests for the ShieldForge CLI runner."""

import json
import pytest
from shieldforge.cli import main


def test_cli_default_human_report(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["fixtures/vulnerable_support_agent"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "SHIELDFORGE MULTI-AGENT AI SECURITY REPORT" in captured.out
    assert "5/100  --->  100/100" in captured.out
    assert "SF-001" in captured.out


def test_cli_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["fixtures/vulnerable_support_agent", "--json"])
    assert exit_code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["security_score_before"] == 5
    assert payload["security_score_after"] == 100
    assert len(payload["findings"]) == 4


def test_cli_missing_target_returns_error(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["non_existent_folder_12345"])
    assert exit_code == 1
    captured = capsys.readouterr()
    assert "does not exist" in captured.err
