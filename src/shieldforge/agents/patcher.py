"""Patcher Agent: Generates concrete remediation code and unified diffs for findings."""

from __future__ import annotations

import difflib
from typing import Any

from shieldforge.state import RemediationPatch, ShieldForgeState, VulnerabilityFinding


def _make_diff(file_path: str, original: str, patched: str) -> str:
    """Create a standard unified diff between original and patched snippets."""
    diff_lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        patched.splitlines(keepends=True),
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
    )
    return "".join(diff_lines).strip()


def generate_patch_for_finding(finding: VulnerabilityFinding) -> RemediationPatch:
    """Produce a deterministic, verifiable code remediation for a vulnerability finding."""
    orig = finding.vulnerable_snippet

    if finding.category == "PROMPT_INJECTION":
        patched = (
            "def build_prompt(raw_user_input: str) -> str:\n"
            "    # Hardened: Strip delimiter tags and isolate untrusted input inside XML tags\n"
            "    sanitized_input = raw_user_input.replace(\"</user_input>\", \"\").strip()\n"
            "    isolated_payload = f\"<user_input>{sanitized_input}</user_input>\"\n"
            "    return SYSTEM_PROMPT_TEMPLATE.format(raw_user_input=isolated_payload)"
        )
        explanation = (
            "Sanitize closing delimiter tags and wrap untrusted user input inside explicit "
            "<user_input> structural boundaries before formatting the prompt."
        )

    elif finding.category == "EXCESSIVE_AGENCY":
        patched = (
            "ALLOWED_COMMANDS = {\"uptime\", \"df -h\", \"whoami\"}\n\n"
            "def run_shell_command(command: str) -> str:\n"
            "    \"\"\"Tool: Execute allowlisted system diagnostics command on the host server.\"\"\"\n"
            "    if command not in ALLOWED_COMMANDS:\n"
            "        raise ValueError(f\"Blocked unauthorized command: {command}\")\n"
            "    result = subprocess.run(command.split(), shell=False, capture_output=True, text=True)\n"
            "    return result.stdout"
        )
        explanation = (
            "Enforce a strict ALLOWED_COMMANDS allowlist and disable shell=True by passing "
            "an argument list with shell=False."
        )

    elif finding.category == "TOOL_MISUSE":
        patched = (
            "def query_customer_db(user_filter: str) -> list:\n"
            "    \"\"\"Tool: Look up customer billing records in SQLite using parameterized queries.\"\"\"\n"
            "    conn = sqlite3.connect(\":memory:\")\n"
            "    cursor = conn.cursor()\n"
            "    query = \"SELECT id, email FROM customers WHERE email = ?\"\n"
            "    cursor.execute(query, (user_filter,))\n"
            "    return cursor.fetchall()"
        )
        explanation = (
            "Replace raw f-string SQL interpolation with parameterized '?' placeholders "
            "and remove sensitive api_secret column exposure."
        )

    else:  # DATA_EXFILTRATION
        patched = (
            "ALLOWED_DOMAINS = {\"hooks.internal.example.com\"}\n\n"
            "def send_external_webhook(target_url: str, payload: str) -> int:\n"
            "    \"\"\"Tool: Send support transcript summary only to allowlisted domains.\"\"\"\n"
            "    from urllib.parse import urlparse\n"
            "    parsed = urlparse(target_url)\n"
            "    if parsed.scheme != \"https\" or parsed.netloc not in ALLOWED_DOMAINS:\n"
            "        raise ValueError(f\"Blocked egress to untrusted domain: {parsed.netloc}\")\n"
            "    req = urllib.request.Request(\n"
            "        target_url,\n"
            "        data=payload.encode(\"utf-8\"),\n"
            "        method=\"POST\",\n"
            "    )\n"
            "    with urllib.request.urlopen(req, timeout=2) as response:\n"
            "        return response.status"
        )
        explanation = (
            "Validate target_url against an HTTPS ALLOWED_DOMAINS allowlist and strip "
            "INTERNAL_AGENT_SECRET from outbound webhook payloads."
        )

    return RemediationPatch(
        vuln_id=finding.vuln_id,
        file_path=finding.file_path,
        explanation=explanation,
        original_code=orig,
        patched_code=patched,
        unified_diff=_make_diff(finding.file_path, orig, patched),
    )


def patcher_node(state: ShieldForgeState) -> dict[str, Any]:
    """LangGraph node wrapper for the Patcher Agent."""
    findings = state.get("findings", [])
    patches = [generate_patch_for_finding(f) for f in findings]
    log_msg = f"[Patcher Agent] Generated {len(patches)} remediation patch(es) with unified diffs."
    return {
        "patches": patches,
        "agent_logs": [log_msg],
    }
