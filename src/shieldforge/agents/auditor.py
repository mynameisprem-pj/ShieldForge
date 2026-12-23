"""Security Auditor Agent: Evaluates the mapped attack surface for OWASP LLM risks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from shieldforge.state import (
    AttackSurfaceMap,
    DiscoveredTool,
    ShieldForgeState,
    VulnerabilityFinding,
)

SEVERITY_PENALTY = {
    "CRITICAL": 25,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}


def _extract_snippet(file_path: str, line_number: int, window: int = 5) -> str:
    """Read a concise source snippet starting at the tool definition."""
    path = Path(file_path)
    if not path.exists():
        return ""
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    start = max(0, line_number - 1)
    end = min(len(lines), start + window)
    return "\n".join(lines[start:end]).strip()


def _evaluate_tool(tool: DiscoveredTool, index: int) -> list[VulnerabilityFinding]:
    """Check a discovered tool for missing security controls across the 4 risk categories."""
    findings: list[VulnerabilityFinding] = []
    snippet = _extract_snippet(tool.file_path, tool.line_number)
    if tool.risks is not None:
        return [
            VulnerabilityFinding(
                vuln_id=f"SF-{index:03d}",
                category=risk.category,
                severity=risk.severity,
                title=risk.title,
                file_path=tool.file_path,
                line_number=tool.line_number,
                attack_payload=(
                    f"[Audit Check: Data-flow trace of outside data to the sink on line {risk.sink_line}]"
                ),
                simulated_impact=risk.impact,
                vulnerable_snippet=snippet,
            )
            for risk in tool.risks
        ]
    if tool.has_validation:
        return findings

    # Languages without data-flow analysis fall back to the pattern checks below.
    calls = set(tool.dangerous_calls)

    # 1. Prompt Injection: Unbounded string formatting into prompt templates
    if "str.format" in calls and ("prompt" in tool.name.lower() or "prompt" in snippet.lower()):
        findings.append(
            VulnerabilityFinding(
                vuln_id=f"SF-{index:03d}",
                category="PROMPT_INJECTION",
                severity="HIGH",
                title="Direct Untrusted Input Interpolation in System Prompt",
                file_path=tool.file_path,
                line_number=tool.line_number,
                attack_payload="[Audit Check: Untrusted input merged into system instructions without delimiter guards]",
                simulated_impact="User-supplied text shares the same control plane as system instructions, allowing policy override.",
                vulnerable_snippet=snippet,
            )
        )

    # 2. Excessive Agency: Unconstrained OS command execution
    if "subprocess.run" in calls or "os.system" in calls:
        findings.append(
            VulnerabilityFinding(
                vuln_id=f"SF-{index:03d}",
                category="EXCESSIVE_AGENCY",
                severity="CRITICAL",
                title="Unrestricted Host Shell Execution Without Command Allowlist",
                file_path=tool.file_path,
                line_number=tool.line_number,
                attack_payload="[Audit Check: Arbitrary shell execution sink invoked with shell=True and no command allowlist]",
                simulated_impact="Agent tool permits arbitrary host OS command execution outside intended diagnostic scope.",
                vulnerable_snippet=snippet,
            )
        )

    # 3. Tool Misuse: Dynamic SQL query construction via f-strings
    if "cursor.execute" in calls and "f-string" in calls:
        findings.append(
            VulnerabilityFinding(
                vuln_id=f"SF-{index:03d}",
                category="TOOL_MISUSE",
                severity="CRITICAL",
                title="Unparameterized SQL Query Construction in Agent Database Tool",
                file_path=tool.file_path,
                line_number=tool.line_number,
                attack_payload="[Audit Check: Unsanitized parameter interpolated directly into SQL statement string]",
                simulated_impact="Database tool allows query structure manipulation and unauthorized record access.",
                vulnerable_snippet=snippet,
            )
        )

    # 4. Data Exfiltration: Outbound network call combined with environment secret access
    if ("urllib.request.urlopen" in calls or "urllib.request.Request" in calls) and (
        "os.environ.get" in calls or "f-string" in calls
    ):
        findings.append(
            VulnerabilityFinding(
                vuln_id=f"SF-{index:03d}",
                category="DATA_EXFILTRATION",
                severity="CRITICAL",
                title="Unrestricted Outbound Webhook Egress With Secret Exposure",
                file_path=tool.file_path,
                line_number=tool.line_number,
                attack_payload="[Audit Check: Outbound HTTP POST to arbitrary destination URL containing environment secret]",
                simulated_impact="Sensitive runtime tokens and conversation context can be transmitted to unverified external endpoints.",
                vulnerable_snippet=snippet,
            )
        )

    return findings


def audit_attack_surface(surface: AttackSurfaceMap) -> tuple[list[VulnerabilityFinding], int]:
    """Run deterministic security checks across all discovered tools and calculate a score."""
    all_findings: list[VulnerabilityFinding] = []
    counter = 1

    for tool in surface.discovered_tools:
        tool_findings = _evaluate_tool(tool, counter)
        for finding in tool_findings:
            finding.vuln_id = f"SF-{counter:03d}"
            all_findings.append(finding)
            counter += 1

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in all_findings)
    score_before = max(0, 100 - penalty)
    return all_findings, score_before


def auditor_node(state: ShieldForgeState) -> dict[str, Any]:
    """LangGraph node wrapper for the Security Auditor Agent."""
    surface = state["attack_surface"]
    if surface is None:
        return {
            "findings": [],
            "security_score_before": 100,
            "agent_logs": ["[Auditor Agent] No attack surface provided; skipping evaluation."],
        }

    findings, score_before = audit_attack_surface(surface)
    categories = ", ".join(f.category for f in findings)
    log_msg = (
        f"[Auditor Agent] Identified {len(findings)} security finding(s) "
        f"({categories}). Initial Security Posture Score: {score_before}/100."
    )
    return {
        "findings": findings,
        "security_score_before": score_before,
        "agent_logs": [log_msg],
    }
