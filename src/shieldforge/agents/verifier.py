"""Verifier Agent: Applies each diff to a copy and replays attacks before and after."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from shieldforge.agents.auditor import SEVERITY_PENALTY
from shieldforge.detector import analyze_function
from shieldforge.exploit_runner import Unsupported, replay
from shieldforge.rewriter import (
    FunctionKey,
    ManualReview,
    find_function,
    harden,
    key_at_line,
    apply_edit,
    make_diff,
    placeholder_style,
    project_relative_path,
    read_source,
)
from shieldforge.state import (
    RemediationPatch,
    ShieldForgeState,
    VerificationResult,
    VulnerabilityFinding,
)


class _Rejected(Exception):
    """The patch was not proven to work."""


def apply_diff(source: str, rel_path: str, diff: str) -> str:
    """Apply a diff with the real ``git apply`` in a scratch directory and return the new content."""
    with tempfile.TemporaryDirectory(prefix="shieldforge_verify_") as tmp:
        target = Path(tmp) / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.encode("utf-8"))
        try:
            result = subprocess.run(
                ["git", "apply", "--whitespace=nowarn", "-"],
                input=diff.encode("utf-8"),
                capture_output=True,
                cwd=tmp,
                env={**os.environ, "GIT_CEILING_DIRECTORIES": str(Path(tmp).parent)},
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise _Rejected(f"git apply could not run: {exc}") from exc
        if result.returncode != 0:
            raise _Rejected(f"git apply rejected the diff: {result.stderr.decode(errors='replace').strip()}")
        return target.read_bytes().decode("utf-8")


def _check_blocked(original: str, patched: str, key: FunctionKey, category: str) -> int:
    """Prove attacks work on the original, fail on the patch, and legitimate use survives."""
    try:
        patched_tree = ast.parse(patched)
        after_func = find_function(patched_tree, key)
        original_tree = ast.parse(original)
        before_func = find_function(original_tree, key)
        before = replay(original, before_func, category)
        after = replay(patched, after_func, category, reference=(original, before_func))
        if after["placeholders"] and after["placeholders"] != [placeholder_style(original_tree)]:
            raise _Rejected("the query uses the wrong placeholder style for the imported database driver")
    except (SyntaxError, ManualReview) as exc:
        raise _Rejected(f"patched file is not usable: {exc}") from exc
    except Unsupported as exc:
        raise _Rejected(f"the diff applies, but the attack could not be replayed ({exc}); review it by hand") from exc
    if not before["succeeded"]:
        raise _Rejected("no attack succeeded on the original code, so the fix is unproven")
    if after["succeeded"]:
        raise _Rejected(f"attack still succeeds after patching: {after['succeeded'][0]!r}")
    if not after["legit"]:
        raise _Rejected("the patch breaks or changes legitimate use of the function")
    # The scanner must agree too: it covers code paths that a replay may not reach.
    old = {r.category for r in analyze_function(original_tree, before_func).risks}
    new = {r.category for r in analyze_function(patched_tree, after_func).risks}
    if category in new:
        raise _Rejected("the scanner still finds this vulnerability in the patched function")
    if new - old:
        raise _Rejected(f"the patch introduces a new vulnerability: {', '.join(sorted(new - old))}")
    return len(before["succeeded"])


def verify_patch(finding: VulnerabilityFinding, patch: RemediationPatch) -> VerificationResult:
    """Apply the patch to a copy of the file and replay attacks against intercepted sinks."""
    try:
        if patch.status != "PATCHED" or not patch.unified_diff:
            raise _Rejected(patch.explanation)
        source = read_source(finding.file_path)
        key = key_at_line(source, finding.line_number)
        patched = apply_diff(source, project_relative_path(finding.file_path), patch.unified_diff)
        count = _check_blocked(source, patched, key, finding.category)
    except (_Rejected, ManualReview, SyntaxError) as exc:
        return VerificationResult(
            vuln_id=finding.vuln_id,
            attack_payload=finding.attack_payload,
            blocked=False,
            verification_note=str(exc),
        )
    return VerificationResult(
        vuln_id=finding.vuln_id,
        attack_payload=finding.attack_payload,
        blocked=True,
        verification_note=(
            f"git apply succeeded. {count} attack(s) reached the intercepted sink before the patch and "
            "none did after it; a legitimate call still works."
        ),
    )


def _combine(
    findings: dict[str, VulnerabilityFinding],
    patches: dict[str, RemediationPatch],
    verifications: list[VerificationResult],
) -> str:
    """Stack proven fixes into one patch, demoting any that stop working when combined."""
    originals: dict[str, str] = {}
    current: dict[str, str] = {}
    accepted: dict[tuple[str, FunctionKey], list[str]] = {}
    # Whole-function proposals go first so that targeted rule-based edits land on top of them.
    for result in sorted(verifications, key=lambda v: patches[v.vuln_id].edit is None):
        if not result.blocked:
            continue
        finding, patch = findings[result.vuln_id], patches[result.vuln_id]
        path, category = finding.file_path, finding.category
        try:
            original = originals.setdefault(path, read_source(path))
            key = key_at_line(original, finding.line_number)
            base = current.get(path, original)
            done = accepted.setdefault((path, key), [])
            try:
                if not done:
                    raise _Rejected("nothing applied to this function yet")
                _check_blocked(original, base, key, category)
                candidate = base  # an earlier fix to the same function already covers this one
            except _Rejected:
                candidate = apply_edit(base, key, patch.edit) if patch.edit else harden(base, key, category)
                for each in [*done, category]:
                    _check_blocked(original, candidate, key, each)
            rel_path = project_relative_path(path)
            if apply_diff(original, rel_path, make_diff(rel_path, original, candidate)) != candidate:
                raise _Rejected("git apply produced different content")
            current[path] = candidate
            done.append(category)
        except (_Rejected, ManualReview) as exc:
            result.blocked = False
            result.verification_note = f"Works alone but not combined with the other fixes: {exc}"
    return "".join(
        make_diff(project_relative_path(path), originals[path], text) for path, text in current.items()
    )


def verifier_node(state: ShieldForgeState) -> dict[str, Any]:
    """LangGraph node wrapper for the Verifier Agent."""
    findings = {f.vuln_id: f for f in state.get("findings", [])}
    verifications = [
        verify_patch(findings[p.vuln_id], p) for p in state.get("patches", []) if p.vuln_id in findings
    ]
    patches = {p.vuln_id: p for p in state.get("patches", [])}
    combined_patch = _combine(findings, patches, verifications)

    proven = {v.vuln_id for v in verifications if v.blocked}
    remaining = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings.values() if f.vuln_id not in proven)
    score_after = max(0, 100 - remaining)
    log_msg = (
        f"[Verifier Agent] {len(proven)}/{len(findings)} finding(s) proven fixed by attack replay. "
        f"Post-Remediation Security Score: {score_after}/100."
    )
    return {
        "verifications": verifications,
        "combined_patch": combined_patch,
        "security_score_after": score_after,
        "agent_logs": [log_msg],
    }
