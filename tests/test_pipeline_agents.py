"""Unit tests for the Patcher, Verifier, and Explainer agents."""

from shieldforge.agents.auditor import auditor_node
from shieldforge.agents.explainer import explainer_node
from shieldforge.agents.mapper import mapper_node
from shieldforge.agents.patcher import patcher_node
from shieldforge.agents.verifier import verifier_node
from shieldforge.state import ShieldForgeState


def test_patcher_verifier_and_explainer_end_to_end() -> None:
    state: ShieldForgeState = {
        "target_path": "fixtures/vulnerable_support_agent",
        "attack_surface": None,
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

    # 1. Mapper
    state.update(mapper_node(state))
    # 2. Auditor
    state.update(auditor_node(state))
    assert state["security_score_before"] == 5

    # 3. Patcher
    state.update(patcher_node(state))
    assert len(state["patches"]) == 4
    assert all("--- a/" in p.unified_diff for p in state["patches"])

    # 4. Verifier
    state.update(verifier_node(state))
    assert len(state["verifications"]) == 4
    assert all(v.blocked for v in state["verifications"])
    assert state["security_score_after"] == 100

    # 5. Explainer
    state.update(explainer_node(state))
    assert len(state["explanations"]) == 4
    owasp_tags = {e.owasp_llm_mapping for e in state["explanations"]}
    assert "LLM01:2025 Prompt Injection" in owasp_tags
    assert "LLM06:2025 Excessive Agency" in owasp_tags
