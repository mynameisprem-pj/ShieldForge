"""Unit tests for the AST Mapper Agent."""

from shieldforge.agents.mapper import map_target_directory, mapper_node
from shieldforge.state import ShieldForgeState


def test_mapper_discovers_all_tools_and_sinks() -> None:
    surface = map_target_directory("fixtures/vulnerable_support_agent")
    assert len(surface.agent_files) == 1
    assert len(surface.system_prompts) == 1
    assert "{raw_user_input}" in surface.system_prompts[0]

    tool_names = {t.name: t for t in surface.discovered_tools}
    assert "build_prompt" in tool_names
    assert "run_shell_command" in tool_names
    assert "query_customer_db" in tool_names
    assert "send_external_webhook" in tool_names

    assert "subprocess.run" in tool_names["run_shell_command"].dangerous_calls
    assert "cursor.execute" in tool_names["query_customer_db"].dangerous_calls
    assert "urllib.request.urlopen" in tool_names["send_external_webhook"].dangerous_calls
    assert len(surface.trust_boundaries) == 4


def test_mapper_langgraph_node() -> None:
    initial_state: ShieldForgeState = {
        "target_path": "fixtures/vulnerable_support_agent",
        "attack_surface": None,
        "findings": [],
        "patches": [],
        "verifications": [],
        "explanations": [],
        "security_score_before": 100,
        "security_score_after": 100,
        "agent_logs": [],
    }
    update = mapper_node(initial_state)
    assert update["attack_surface"] is not None
    assert len(update["attack_surface"].discovered_tools) == 4
    assert "discovered 4 function(s)/tool(s)" in update["agent_logs"][0]
