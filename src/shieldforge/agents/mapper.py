"""Mapper Agent: Deep Python AST + Universal Polyglot Scanner for any programming language repo."""

from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Any

from shieldforge.state import AttackSurfaceMap, DiscoveredTool, ShieldForgeState

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "target",
    "out",
    ".next",
    "__pycache__",
    ".pytest_cache",
}

POLYGLOT_EXTENSIONS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".rs",
    ".go",
    ".c",
    ".cpp",
    ".cc",
    ".h",
    ".hpp",
    ".java",
    ".cs",
    ".rb",
    ".php",
    ".sh",
}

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

# Universal function signature patterns across TS/JS (including arrow functions), Rust, Go, C/C++, Java, Ruby, PHP
POLYGLOT_FUNC_PATTERNS = [
    # JS/TS standard function: [export] [async] function name(params)
    re.compile(r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"),
    # JS/TS arrow function: [export] const/let name = [async] (params) =>
    re.compile(r"(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::[^=]+)?=>"),
    # Rust: [pub] [async] fn name(params)
    re.compile(r"(?:pub(?:\([^)]+\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]+>)?\s*\(([^)]*)\)"),
    # Go: func [(receiver)] name(params)
    re.compile(r"func\s+(?:\([^)]+\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"),
    # Ruby / Python-like: def name(params)
    re.compile(r"def\s+([A-Za-z_][A-Za-z0-9_?!]*)\s*(?:\(([^)]*)\))?"),
    # C / C++ / Java / C#: [modifiers] ReturnType name(params) {
    re.compile(
        r"(?:(?:public|private|protected|static|async|virtual|inline|extern)\s+)*"
        r"[A-Za-z_][A-Za-z0-9_<>:*&\s]{1,32}\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}()]*)\)\s*\{"
    ),
]

CONTROL_KEYWORDS = {"if", "for", "while", "switch", "catch", "match", "return", "sizeof"}


def _is_ignored(path: Path) -> bool:
    return any(part in IGNORED_DIRS for part in path.parts)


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


def _analyze_function(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_path: str,
    source_lines: list[str],
) -> DiscoveredTool:
    """Extract tool metadata, dangerous calls, and validation status from a Python function."""
    params = [arg.arg for arg in func_node.args.args if arg.arg != "self"]
    doc = ast.get_docstring(func_node) or f"Python Function {func_node.name}"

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


def _detect_polyglot_sinks(window: str, rel_path: str, line_no: int, trust_boundaries: list[str]) -> list[str]:
    """Detect shell, database, network egress, and prompt sinks across any language and normalize names."""
    sinks: list[str] = []
    # Strip single-line comments (// and #) so comments don't trigger false positives
    clean_lines = [
        re.sub(r"(//|#).*$", "", ln)
        for ln in window.splitlines()
    ]
    code_window = "\n".join(clean_lines)

    # 1. Host OS Shell Execution across TS/JS, Rust, Go, C/C++, Java, PHP
    if any(
        token in code_window
        for token in (
            "child_process",
            "exec(",
            "execSync(",
            "spawn(",
            "Command::new",
            "exec.Command",
            "os/exec",
            "system(",
            "popen(",
            "Runtime.getRuntime().exec",
            "ProcessBuilder",
            "shell_exec(",
        )
    ):
        sinks.append("subprocess.run")
        trust_boundaries.append(f"Host OS Shell Boundary ({rel_path}:{line_no})")

    # 2. SQL / Database execution across TS/JS, Rust, Go, Java, C#
    if any(
        token in code_window
        for token in (
            "SELECT ",
            "INSERT INTO ",
            "DELETE FROM ",
            "UPDATE ",
            "db.query(",
            "pool.query(",
            "prisma.$queryRawUnsafe",
            "sqlx::query",
            "db.Exec(",
            "db.Query(",
            "executeQuery(",
        )
    ):
        sinks.append("cursor.execute")
        trust_boundaries.append(f"Database Query Boundary ({rel_path}:{line_no})")

    # 3. External Network Egress across TS/JS, Rust, Go, C/C++, Java
    if any(
        token in code_window
        for token in (
            "fetch(",
            "axios.",
            "http.request",
            "https.request",
            "reqwest::",
            "http.Post",
            "http.Get",
            " http.NewRequest",
            "curl_easy_perform",
            "HttpClient",
        )
    ):
        sinks.append("urllib.request.urlopen")
        trust_boundaries.append(f"External Network Egress Boundary ({rel_path}:{line_no})")

    # 4. Environment Secret Access across languages
    if any(
        token in code_window
        for token in (
            "process.env",
            "import.meta.env",
            "std::env::var",
            "env::var(",
            "os.Getenv(",
            "getenv(",
            "System.getenv",
        )
    ):
        sinks.append("os.environ.get")

    # 5. Unescaped String Interpolation / Formatting
    if any(
        token in code_window
        for token in (
            "${",
            "format!(",
            "fmt.Sprintf(",
            "sprintf(",
            "String.format(",
        )
    ):
        sinks.append("f-string")
        if "prompt" in code_window.lower() or "system" in code_window.lower():
            sinks.append("str.format")
            trust_boundaries.append(f"LLM Prompt Context Boundary ({rel_path}:{line_no})")

    return sorted(set(sinks))


def _scan_polyglot_file(
    src_file: Path,
    discovered_tools: list[DiscoveredTool],
    system_prompts: list[str],
    trust_boundaries: list[str],
) -> None:
    """Universal scanner for TS/JS, Rust, Go, C/C++, Java, C#, Ruby, PHP, and Shell files."""
    rel_path = src_file.as_posix()
    try:
        source = src_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return

    lines = source.splitlines()
    seen_funcs: set[tuple[str, int]] = set()

    # Extract prompt constants if present
    for line in lines:
        if "PROMPT" in line.upper() and ("=" in line or ":" in line):
            system_prompts.append(line.strip()[:200])

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue

        for pattern in POLYGLOT_FUNC_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            func_name = match.group(1).strip()
            if func_name in CONTROL_KEYWORDS or len(func_name) < 2:
                continue
            if (func_name, idx) in seen_funcs:
                continue
            seen_funcs.add((func_name, idx))

            raw_params_str = match.group(2) or ""
            raw_params = [
                p.strip().split(":")[0].split("=")[0].split()[-1].strip()
                for p in raw_params_str.split(",")
                if p.strip()
            ]

            window = "\n".join(lines[idx - 1 : min(len(lines), idx + 25)])
            sinks = _detect_polyglot_sinks(window, rel_path, idx, trust_boundaries)
            clean_window = "\n".join(re.sub(r"(//|#).*$", "", ln) for ln in window.splitlines())
            has_val = any(ind.lower() in clean_window.lower() for ind in VALIDATION_INDICATORS)

            discovered_tools.append(
                DiscoveredTool(
                    name=func_name,
                    file_path=rel_path,
                    line_number=idx,
                    description=f"[{src_file.suffix.lstrip('.').upper()}] Function {func_name}",
                    parameters=raw_params,
                    dangerous_calls=sinks,
                    has_validation=has_val,
                )
            )
            break

    # Fallback: if a script/module has top-level executable code with no named function wrapper,
    # register the module entry point so no repository ever scans as 0 tools when code exists.
    if not seen_funcs and lines:
        full_text = "\n".join(lines[:120])
        sinks = _detect_polyglot_sinks(full_text, rel_path, 1, trust_boundaries)
        if sinks or len(lines) > 5:
            discovered_tools.append(
                DiscoveredTool(
                    name=f"{src_file.stem}_module",
                    file_path=rel_path,
                    line_number=1,
                    description=f"[{src_file.suffix.lstrip('.').upper()}] Top-level module entry point",
                    parameters=[],
                    dangerous_calls=sinks,
                    has_validation=False,
                )
            )


def map_target_directory(target_path: str) -> AttackSurfaceMap:
    """Scan a target directory or file in any programming language and build an AttackSurfaceMap."""
    base = Path(target_path)
    if base.is_file():
        py_files = [base] if base.suffix == ".py" else []
        poly_files = [base] if base.suffix.lower() in POLYGLOT_EXTENSIONS else []
    else:
        py_files = [p for p in sorted(base.rglob("*.py")) if not _is_ignored(p)]
        poly_files = [
            p
            for p in sorted(base.rglob("*"))
            if p.is_file() and p.suffix.lower() in POLYGLOT_EXTENSIONS and not _is_ignored(p)
        ]

    agent_files: list[str] = []
    discovered_tools: list[DiscoveredTool] = []
    system_prompts: list[str] = []
    trust_boundaries: list[str] = []

    for py_file in py_files:
        rel_path = py_file.as_posix()
        agent_files.append(rel_path)
        source = py_file.read_text(encoding="utf-8", errors="ignore")
        source_lines = source.splitlines()

        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and "PROMPT" in target.id.upper():
                        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                            system_prompts.append(node.value.value.strip())

            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test_") or (node.name.startswith("_") and node.name != "__call__"):
                    continue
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

    for poly_file in poly_files:
        agent_files.append(poly_file.as_posix())
        _scan_polyglot_file(poly_file, discovered_tools, system_prompts, trust_boundaries)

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
