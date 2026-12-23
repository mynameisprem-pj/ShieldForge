"""Patcher Agent: Hardens the user's own function in place and emits an applicable diff."""

from __future__ import annotations

from typing import Any

from shieldforge.rewriter import (
    ManualReview,
    function_source,
    harden,
    key_at_line,
    make_diff,
    project_relative_path,
    read_source,
)
from shieldforge.state import RemediationPatch, ShieldForgeState, VulnerabilityFinding

EXPLANATIONS = {
    "PROMPT_INJECTION": (
        "Escape untrusted input and wrap it in <user_input> tags it cannot close. This separates data "
        "from instructions but does not make a model immune to injection."
    ),
    "EXCESSIVE_AGENCY": (
        "Run only commands on a deny-by-default allowlist, without a shell. "
        "Add the commands your agent needs to SHIELDFORGE_ALLOWED_COMMANDS."
    ),
    "TOOL_MISUSE": "Bind interpolated values as query parameters so they can never change the SQL.",
    "DATA_EXFILTRATION": (
        "Allow only HTTPS requests to a deny-by-default host allowlist and keep secrets out of the body. "
        "Add the hosts your agent needs to SHIELDFORGE_ALLOWED_DOMAINS."
    ),
}


def generate_patch_for_finding(finding: VulnerabilityFinding) -> RemediationPatch:
    """Rewrite the vulnerable function, or mark the finding for manual review with the reason."""
    try:
        if not finding.file_path.endswith(".py"):
            raise ManualReview("automatic patching supports Python only")
        source = read_source(finding.file_path)
        key = key_at_line(source, finding.line_number)
        patched = harden(source, key, finding.category)
        return RemediationPatch(
            vuln_id=finding.vuln_id,
            file_path=finding.file_path,
            status="PATCHED",
            explanation=EXPLANATIONS[finding.category],
            original_code=function_source(source, key),
            patched_code=function_source(patched, key),
            unified_diff=make_diff(project_relative_path(finding.file_path), source, patched),
        )
    except (ManualReview, SyntaxError) as exc:
        return RemediationPatch(
            vuln_id=finding.vuln_id,
            file_path=finding.file_path,
            status="MANUAL_REVIEW",
            explanation=f"Manual review needed: {exc}.",
            original_code=finding.vulnerable_snippet,
            patched_code="",
            unified_diff="",
        )


def patcher_node(state: ShieldForgeState) -> dict[str, Any]:
    """LangGraph node wrapper for the Patcher Agent."""
    patches = [generate_patch_for_finding(f) for f in state.get("findings", [])]
    patched = sum(p.status == "PATCHED" for p in patches)
    log_msg = (
        f"[Patcher Agent] Generated {patched} remediation patch(es); "
        f"{len(patches) - patched} finding(s) need manual review."
    )
    return {"patches": patches, "agent_logs": [log_msg]}
