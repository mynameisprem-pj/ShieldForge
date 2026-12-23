"""Command-line interface for running the ShieldForge multi-agent security pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from shieldforge.agents.llm_patcher import LLMUnavailable, claude_proposer
from shieldforge.graph import run_shieldforge


def format_cli_report(state: dict) -> str:
    """Format a human-readable terminal report from the final ShieldForge state."""
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append("🛡️  SHIELDFORGE MULTI-AGENT AI SECURITY REPORT")
    lines.append("=" * 72)
    lines.append(f"Target Path           : {state['target_path']}")
    lines.append(
        f"Security Posture Score: {state['security_score_before']}/100  --->  "
        f"{state['security_score_after']}/100 (after proven patches)"
    )
    lines.append("-" * 72)
    lines.append("LangGraph Agent Execution Trace:")
    for log in state.get("agent_logs", []):
        lines.append(f"  • {log}")

    findings = state.get("findings", [])
    patches = {p.vuln_id: p for p in state.get("patches", [])}
    verifications = {v.vuln_id: v for v in state.get("verifications", [])}
    explanations = {e.vuln_id: e for e in state.get("explanations", [])}

    if not findings:
        lines.append("-" * 72)
        lines.append("✅ No known issues found by the current checks.")
        lines.append("=" * 72)
        return "\n".join(lines)

    for finding in findings:
        lines.append("-" * 72)
        lines.append(
            f"[{finding.vuln_id}] [{finding.severity}] {finding.category}: {finding.title}"
        )
        lines.append(f"Location : {finding.file_path}:{finding.line_number}")
        lines.append(f"Impact   : {finding.simulated_impact}")

        patch = patches.get(finding.vuln_id)
        if patch and patch.unified_diff:
            lines.append(f"\nFix ({patch.origin}): {patch.explanation}")
            lines.append("\nUnified Remediation Diff:")
            lines.append(patch.unified_diff)

        verification = verifications.get(finding.vuln_id)
        if verification:
            status = "PASSED (Attack Blocked)" if verification.blocked else "NOT FIXED"
            lines.append(f"\nVerifier : {status} — {verification.verification_note}")

        explanation = explanations.get(finding.vuln_id)
        if explanation:
            lines.append(f"OWASP Ref: {explanation.owasp_llm_mapping}")
            lines.append(f"Lesson   : {explanation.why_the_fix_works}")

    lines.append("=" * 72)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for `shieldforge`."""
    parser = argparse.ArgumentParser(
        prog="shieldforge",
        description="Discover, red-team, patch, and verify AI agent projects.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="fixtures/vulnerable_support_agent",
        help="Path to the target AI agent directory or Python file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--llm",
        action="store_true",
        help="Let Claude propose fixes for unresolved findings. Sends those functions to the Claude API.",
    )
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"Error: Target path '{args.target}' does not exist.", file=sys.stderr)
        return 1

    propose = None
    if args.llm:
        try:
            propose = claude_proposer()
        except LLMUnavailable as exc:
            print(f"Error: LLM patching is unavailable: {exc}", file=sys.stderr)
            return 1
    final_state = run_shieldforge(target_path.as_posix(), propose)

    if args.json:
        serializable = {
            "target_path": final_state["target_path"],
            "security_score_before": final_state["security_score_before"],
            "security_score_after": final_state["security_score_after"],
            "findings": [f.model_dump() for f in final_state["findings"]],
            "patches": [p.model_dump() for p in final_state["patches"]],
            "verifications": [v.model_dump() for v in final_state["verifications"]],
            "combined_patch": final_state["combined_patch"],
            "explanations": [e.model_dump() for e in final_state["explanations"]],
            "agent_logs": final_state["agent_logs"],
        }
        print(json.dumps(serializable, indent=2))
    else:
        print(format_cli_report(final_state))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
