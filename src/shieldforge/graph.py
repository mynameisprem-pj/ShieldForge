"""LangGraph orchestration workflow for ShieldForge."""

from __future__ import annotations

from typing import Literal

from langgraph.graph import END, START, StateGraph

from shieldforge.agents.auditor import auditor_node
from shieldforge.agents.explainer import explainer_node
from shieldforge.agents.mapper import mapper_node
from shieldforge.agents.patcher import patcher_node
from shieldforge.agents.verifier import verifier_node
from shieldforge.state import ShieldForgeState


def _route_after_audit(state: ShieldForgeState) -> Literal["patcher", "__end__"]:
    """Conditional edge: only run Patcher/Verifier/Explainer if vulnerabilities exist."""
    findings = state.get("findings", [])
    if not findings:
        return "__end__"
    return "patcher"


def build_shieldforge_graph():
    """Construct and compile the 5-agent ShieldForge LangGraph workflow."""
    workflow = StateGraph(ShieldForgeState)

    workflow.add_node("mapper", mapper_node)
    workflow.add_node("auditor", auditor_node)
    workflow.add_node("patcher", patcher_node)
    workflow.add_node("verifier", verifier_node)
    workflow.add_node("explainer", explainer_node)

    workflow.add_edge(START, "mapper")
    workflow.add_edge("mapper", "auditor")
    workflow.add_conditional_edges(
        "auditor",
        _route_after_audit,
        {
            "patcher": "patcher",
            "__end__": END,
        },
    )
    workflow.add_edge("patcher", "verifier")
    workflow.add_edge("verifier", "explainer")
    workflow.add_edge("explainer", END)

    return workflow.compile()


def run_shieldforge(target_path: str) -> ShieldForgeState:
    """Execute the full ShieldForge multi-agent pipeline against a target directory or file."""
    graph = build_shieldforge_graph()
    initial_state: ShieldForgeState = {
        "target_path": target_path,
        "attack_surface": None,
        "findings": [],
        "patches": [],
        "verifications": [],
        "combined_patch": "",
        "explanations": [],
        "security_score_before": 100,
        "security_score_after": 100,
        "agent_logs": [],
    }
    result = graph.invoke(initial_state)
    return result
