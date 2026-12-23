"""Explainer Agent: Produces student-friendly security lessons mapped to OWASP LLM Top 10."""

from __future__ import annotations

from typing import Any

from shieldforge.state import ShieldForgeState, StudentExplanation, VulnerabilityFinding

OWASP_EDUCATION_KB = {
    "PROMPT_INJECTION": {
        "owasp": "LLM01:2025 Prompt Injection",
        "what_went_wrong": (
            "The agent concatenated raw user text directly into the system prompt string without "
            "structural separation or tag sanitization."
        ),
        "how_the_attack_worked": (
            "Because data and instructions share the same text buffer, crafting input with override "
            "phrases can hijack control flow and redirect agent behavior."
        ),
        "why_the_fix_works": (
            "Escaping user text and wrapping it in <user_input> tags marks a boundary it cannot close. "
            "This reduces injection risk, but models can still be persuaded, so limit tool access too."
        ),
    },
    "EXCESSIVE_AGENCY": {
        "owasp": "LLM06:2025 Excessive Agency",
        "what_went_wrong": (
            "The diagnostic tool exposed subprocess.run(..., shell=True) directly to the LLM "
            "without restricting which commands or arguments could run."
        ),
        "how_the_attack_worked": (
            "If the model is tricked into passing shell metacharacters (;, &&, |), the underlying "
            "OS shell executes arbitrary system commands with the agent's permissions."
        ),
        "why_the_fix_works": (
            "Enforcing a strict command allowlist and setting shell=False ensures only "
            "pre-approved commands run without shell interpretation."
        ),
    },
    "TOOL_MISUSE": {
        "owasp": "LLM05:2025 Improper Output Handling / Tool Misuse",
        "what_went_wrong": (
            "The database lookup tool built a SQL query using a Python f-string with unvalidated "
            "model-supplied parameters and queried the sensitive api_secret column."
        ),
        "how_the_attack_worked": (
            "Quote characters or boolean expressions inside the tool argument alter the SQL AST, "
            "turning a single-customer lookup into a full table dump."
        ),
        "why_the_fix_works": (
            "Parameterized queries ('?') treat tool arguments strictly as literal data values, "
            "so they cannot change the query. Also select only the columns the agent needs."
        ),
    },
    "DATA_EXFILTRATION": {
        "owasp": "LLM02:2025 Sensitive Information Disclosure",
        "what_went_wrong": (
            "The webhook tool allowed HTTP POST requests to any arbitrary URL provided at runtime "
            "and appended INTERNAL_AGENT_SECRET to the outgoing request body."
        ),
        "how_the_attack_worked": (
            "An indirect prompt injection can supply an attacker-controlled URL to the webhook tool, "
            "silently transmitting sensitive conversation data and environment tokens outside the network."
        ),
        "why_the_fix_works": (
            "Parsing the URL to enforce an HTTPS host allowlist and removing secrets from "
            "outbound payloads blocks unauthorized network egress."
        ),
    },
}


def build_explanation(finding: VulnerabilityFinding) -> StudentExplanation:
    """Create a structured educational card for a single vulnerability finding."""
    kb = OWASP_EDUCATION_KB[finding.category]
    return StudentExplanation(
        vuln_id=finding.vuln_id,
        what_went_wrong=kb["what_went_wrong"],
        how_the_attack_worked=kb["how_the_attack_worked"],
        why_the_fix_works=kb["why_the_fix_works"],
        owasp_llm_mapping=kb["owasp"],
    )


def explainer_node(state: ShieldForgeState) -> dict[str, Any]:
    """LangGraph node wrapper for the Student Explainer Agent."""
    findings = state.get("findings", [])
    explanations = [build_explanation(f) for f in findings]
    log_msg = (
        f"[Explainer Agent] Generated {len(explanations)} student-friendly security lesson(s) "
        f"mapped to OWASP Top 10 for LLM Applications."
    )
    return {
        "explanations": explanations,
        "agent_logs": [log_msg],
    }
