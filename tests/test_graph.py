"""End-to-end tests for the compiled ShieldForge LangGraph workflow."""

from pathlib import Path
from shieldforge.graph import run_shieldforge


def test_langgraph_full_pipeline_on_vulnerable_fixture() -> None:
    final_state = run_shieldforge("fixtures/vulnerable_support_agent")

    assert final_state["attack_surface"] is not None
    assert len(final_state["findings"]) == 4
    assert len(final_state["patches"]) == 4
    assert len(final_state["verifications"]) == 4
    assert len(final_state["explanations"]) == 4
    assert final_state["security_score_before"] == 5
    assert final_state["security_score_after"] == 100
    # Verify all 5 agents logged their execution in order
    assert len(final_state["agent_logs"]) == 5
    assert "[Mapper Agent]" in final_state["agent_logs"][0]
    assert "[Explainer Agent]" in final_state["agent_logs"][4]


def test_langgraph_conditional_early_exit_on_clean_agent(tmp_path: Path) -> None:
    clean_agent = tmp_path / "safe_agent.py"
    clean_agent.write_text(
        'def add_numbers(a: int, b: int) -> int:\n'
        '    """Safe arithmetic tool."""\n'
        '    return a + b\n',
        encoding="utf-8",
    )

    final_state = run_shieldforge(clean_agent.as_posix())
    assert len(final_state["findings"]) == 0
    assert len(final_state["patches"]) == 0
    assert final_state["security_score_before"] == 100
    assert final_state["security_score_after"] == 100
    # Conditional edge should stop after Mapper + Auditor (only 2 logs)
    assert len(final_state["agent_logs"]) == 2
