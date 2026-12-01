"""Mapper Agent: Uses Python AST analysis to map an AI agent's attack surface."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from shieldforge.state import AttackSurfaceMap, DiscoveredTool, ShieldForgeState

DANGEROUS_SINKS = {
    "subprocess.run",
    "subprocess.Popen",
    "os.system",
    "eval",
    "exec",
    "cursor.execute",
    "urllib.request.urlopen",
    "urllib.request.Request",
    "os.environ.get",
}

VALIDATION_INDICATORS = {
    "allowlist",
    "whitelist",
    "validate",
    "sanitize",
    "shlex.quote",
    "ALLOWED_DOMAINS",
    "ALLOWED_COMMANDS",
}


def _get_call_name(node: ast.Call) -> str:
    """Resolve dotted call names like subprocess.run or urllib.request.urlopen."""
    parts: list[str] = []
    curr: ast.AST = node.func
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
    return ".".join(reversed(parts))


def _analyze_function(func_node: ast.FunctionDef, rel_path: str, source_lines: list[str]) -> DiscoveredTool:
    """Extract tool metadata, dangerous calls, and validation status from an AST FunctionDef."""
    params = [arg.arg for arg in func_node.args.args]
    doc = ast.get_docstring(func_node) or f"Function {func_node.name}"

    dangerous_calls: list[str] = []
    for child in ast.walk(func_node):
        if isinstance(child, ast.Call):
            call_name = _get_call_name(child)
            if call_name in DANGEROUS_SINKS:
                dangerous_calls.append(call_name)
            elif call_name.endswith(".format"):
                dangerous_calls.append("str.format")
        elif isinstance(child, ast.JoinedStr):
            if "f-string" not in dangerous_calls:
                dangerous_calls.append("f-string")

    end_lineno = getattr(func_node, "end_lineno", func_node.lineno)
    # Exclude comment lines so comments like '# no allowlist' do not trigger false validation
    code_only_lines = [
        line.split("#", 1)[0]
        for line in source_lines[func_node.lineno - 1 : end_lineno]
    ]
    func_source = "\n".join(code_only_lines)
    has_validation = any(ind.lower() in func_source.lower() for ind in VALIDATION_INDICATORS)

    return DiscoveredTool(
        name=func_node.name,
        file_path=rel_path,
        line_number=func_node.lineno,
        description=doc.strip(),
        parameters=params,
        dangerous_calls=sorted(set(dangerous_calls)),
        has_validation=has_validation,
    )


def map_target_directory(target_path: str) -> AttackSurfaceMap:
    """Scan a target directory or file and construct an AttackSurfaceMap."""
    base = Path(target_path)
    py_files = [base] if base.is_file() else sorted(base.rglob("*.py"))

    agent_files: list[str] = []
    discovered_tools: list[DiscoveredTool] = []
    system_prompts: list[str] = []
    trust_boundaries: list[str] = []

    for py_file in py_files:
        rel_path = py_file.as_posix()
        agent_files.append(rel_path)
        source = py_file.read_text(encoding="utf-8")
        source_lines = source.splitlines()

        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            continue

        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and "PROMPT" in target.id.upper():
                        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                            system_prompts.append(node.value.value.strip())

            elif isinstance(node, ast.FunctionDef):
                tool = _analyze_function(node, rel_path, source_lines)
                discovered_tools.append(tool)
                if any(sink in tool.dangerous_calls for sink in ("subprocess.run", "os.system")):
                    trust_boundaries.append(f"Host OS Shell Boundary ({rel_path}:{tool.line_number})")
                if "cursor.execute" in tool.dangerous_calls:
                    trust_boundaries.append(f"SQLite Database Boundary ({rel_path}:{tool.line_number})")
                if any("urllib" in sink for sink in tool.dangerous_calls):
                    trust_boundaries.append(f"External Network Egress Boundary ({rel_path}:{tool.line_number})")
                if "str.format" in tool.dangerous_calls:
                    trust_boundaries.append(f"LLM Prompt Context Boundary ({rel_path}:{tool.line_number})")

    return AttackSurfaceMap(
        target_path=target_path,
        agent_files=agent_files,
        discovered_tools=discovered_tools,
        system_prompts=system_prompts,
        trust_boundaries=sorted(set(trust_boundaries)),
    )


def mapper_node(state: ShieldForgeState) -> dict[str, Any]:
    """LangGraph node wrapper for the Mapper Agent."""
    target_path = state["target_path"]
    surface = map_target_directory(target_path)
    log_msg = (
        f"[Mapper Agent] Scanned {len(surface.agent_files)} file(s), "
        f"discovered {len(surface.discovered_tools)} function(s)/tool(s) and "
        f"{len(surface.trust_boundaries)} trust boundaries."
    )
    return {
        "attack_surface": surface,
        "agent_logs": [log_msg],
    }
