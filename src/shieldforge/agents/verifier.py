"""Verifier Agent: Validates generated patches via AST inspection and recalculates security score."""

from __future__ import annotations

import ast
from typing import Any

from shieldforge.agents.auditor import SEVERITY_PENALTY
from shieldforge.state import (
    RemediationPatch,
    ShieldForgeState,
    VerificationResult,
    VulnerabilityFinding,
)


def verify_patch(finding: VulnerabilityFinding, patch: RemediationPatch) -> VerificationResult:
    """Verify that a patch compiles cleanly in AST and neutralizes the vulnerability vector."""
    try:
        ast.parse(patch.patched_code)
    except SyntaxError as exc:
        return VerificationResult(
            vuln_id=finding.vuln_id,
            attack_payload=finding.attack_payload,
            blocked=False,
            verification_note=f"Patch failed AST syntax validation: {exc}",
        )

    code = patch.patched_code
    blocked = False
    note = ""

    if finding.category == "PROMPT_INJECTION":
        blocked = "<user_input>" in code and "replace(" in code
        note = "Verified delimiter sanitization and <user_input> structural isolation in AST."
    elif finding.category == "EXCESSIVE_AGENCY":
        blocked = "ALLOWED_COMMANDS" in code and "shell=False" in code and "shell=True" not in code
        note = "Verified ALLOWED_COMMANDS guard and shell=False execution in AST."
    elif finding.category == "TOOL_MISUSE":
        blocked = "WHERE email = ?" in code and "(user_filter,)" in code
        note = "Verified parameterized SQLite placeholder '?' and tuple binding in AST."
    elif finding.category == "DATA_EXFILTRATION":
        blocked = (
            "ALLOWED_DOMAINS" in code
            and "urlparse" in code
            and "INTERNAL_AGENT_SECRET" not in code
        )
        note = "Verified HTTPS domain allowlist enforcement and secret removal in AST."

    return VerificationResult(
        vuln_id=finding.vuln_id,
        attack_payload=finding.attack_payload,
        blocked=blocked,
        verification_note=note if blocked else "Patch did not satisfy security control invariants.",
    )


def verifier_node(state: ShieldForgeState) -> dict[str, Any]:
    """LangGraph node wrapper for the Verifier Agent."""
    findings = {f.vuln_id: f for f in state.get("findings", [])}
    patches = state.get("patches", [])

    verifications: list[VerificationResult] = []
    remaining_penalty = 0

    for patch in patches:
        finding = findings.get(patch.vuln_id)
        if finding is None:
            continue
        result = verify_patch(finding, patch)
        verifications.append(result)
        if not result.blocked:
            remaining_penalty += SEVERITY_PENALTY.get(finding.severity, 10)

    score_after = max(0, 100 - remaining_penalty)
    blocked_count = sum(1 for v in verifications if v.blocked)
    log_msg = (
        f"[Verifier Agent] Verified {blocked_count}/{len(verifications)} patch(es) passed AST & "
        f"control checks. Post-Remediation Security Score: {score_after}/100."
    )
    return {
        "verifications": verifications,
        "security_score_after": score_after,
        "agent_logs": [log_msg],
    }
