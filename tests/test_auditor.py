"""Unit tests for the Security Auditor Agent."""

from shieldforge.agents.auditor import audit_attack_surface, auditor_node
from shieldforge.agents.mapper import map_target_directory
from shieldforge.state import ShieldForgeState


def test_auditor_detects_all_four_vulnerability_categories() -> None:
    surface = map_target_directory("fixtures/vulnerable_support_agent")
    findings, score_before = audit_attack_surface(surface)

    assert len(findings) == 4
    categories = {f.category for f in findings}
    assert categories == {
        "PROMPT_INJECTION",
        "EXCESSIVE_AGENCY",
        "TOOL_MISUSE",
        "DATA_EXFILTRATION",
    }
    # 3 CRITICAL (3 * 25 = 75) + 1 HIGH (20) = 95 penalty -> score_before = 5
    assert score_before == 5


def test_auditor_langgraph_node_updates_state() -> None:
    surface = map_target_directory("fixtures/vulnerable_support_agent")
    state: ShieldForgeState = {
        "target_path": "fixtures/vulnerable_support_agent",
        "attack_surface": surface,
        "findings": [],
        "patches": [],
        "verifications": [],
        "combined_patch": "",
        "llm_attempts": 0,
        "explanations": [],
        "security_score_before": 100,
        "security_score_after": 100,
        "agent_logs": [],
    }
    update = auditor_node(state)
    assert len(update["findings"]) == 4
    assert update["security_score_before"] == 5
    assert "Initial Security Posture Score: 5/100" in update["agent_logs"][0]
