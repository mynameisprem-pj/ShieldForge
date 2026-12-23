"""AST-guided source rewrites that harden one existing function at a time.

Every rewrite edits the user's own function in place. When a fix cannot be derived safely from the
code, ``ManualReview`` is raised instead of guessing.
"""

from __future__ import annotations

import ast
import difflib
from pathlib import Path
import re
import string

from shieldforge.detector import HTTP_VERBS, dotted_name
from shieldforge.state import FunctionEdit

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
FunctionKey = tuple[str, int]
Edit = tuple[int, int, str]

COMMANDS_NAME = "SHIELDFORGE_ALLOWED_COMMANDS"
DOMAINS_NAME = "SHIELDFORGE_ALLOWED_DOMAINS"
SECRET_NAME = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL", re.IGNORECASE)
QMARK_DRIVERS = {"sqlite3"}
FORMAT_DRIVERS = {"psycopg", "psycopg2", "pymysql", "MySQLdb", "mysql"}


class ManualReview(Exception):
    """The function cannot be fixed automatically without guessing."""


def iter_functions(tree: ast.Module) -> list[tuple[FunctionKey, FunctionNode]]:
    """List functions with a key that stays stable when lines are inserted elsewhere."""
    found: list[tuple[FunctionKey, FunctionNode]] = []
    counts: dict[str, int] = {}

    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{child.name}"
                if not isinstance(child, ast.ClassDef):
                    index = counts.get(name, 0)
                    counts[name] = index + 1
                    found.append(((name, index), child))
                visit(child, f"{name}.")
            else:
                visit(child, prefix)

    visit(tree, "")
    return found


def key_at_line(source: str, line_number: int) -> FunctionKey:
    for key, node in iter_functions(ast.parse(source)):
        if node.lineno == line_number:
            return key
    raise ManualReview(f"no function definition found at line {line_number}")


def find_function(tree: ast.Module, key: FunctionKey) -> FunctionNode:
    for candidate, node in iter_functions(tree):
        if candidate == key:
            return node
    raise ManualReview(f"function {key[0]} not found")


def function_source(source: str, key: FunctionKey) -> str:
    node = find_function(ast.parse(source), key)
    return "\n".join(source.split("\n")[node.lineno - 1 : node.end_lineno])


def read_source(path: str | Path) -> str:
    """Read without newline translation so diffs match the file byte for byte."""
    try:
        return Path(path).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ManualReview(f"file could not be read as UTF-8: {exc}") from exc


def project_relative_path(file_path: str) -> str:
    """Path relative to the enclosing Git root, falling back to the bare file name."""
    path = Path(file_path).resolve()
    for parent in path.parents:
        if (parent / ".git").exists():
            return path.relative_to(parent).as_posix()
    return path.name


def make_diff(rel_path: str, original: str, patched: str) -> str:
    """Create a unified diff that ``git apply`` accepts, including files with no final newline."""

    def split(text: str) -> list[str]:
        lines = text.split("\n")
        return [line + "\n" for line in lines[:-1]] + ([lines[-1]] if lines[-1] else [])

    output: list[str] = []
    for line in difflib.unified_diff(
        split(original), split(patched), fromfile=f"a/{rel_path}", tofile=f"b/{rel_path}"
    ):
        output.append(line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n")
    return "".join(output)


def placeholder_style(tree: ast.Module) -> str:
    """Bound-parameter style of the imported database driver."""
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    qmark, fmt = bool(roots & QMARK_DRIVERS), bool(roots & FORMAT_DRIVERS)
    if qmark == fmt:
        raise ManualReview("database driver is unknown, so its placeholder style cannot be determined")
    return "?" if qmark else "%s"


def _shift_indent(code: str, columns: int) -> str:
    """Indent (or dedent, when negative) code without touching the inside of multi-line strings."""
    wrapped = code if columns >= 0 else f"if 1:\n{code}"
    offset = 0 if columns >= 0 else 1
    inside: set[int] = set()
    for node in ast.walk(ast.parse(wrapped)):
        if isinstance(node, (ast.Constant, ast.JoinedStr)) and node.end_lineno > node.lineno:
            if isinstance(node, ast.JoinedStr) or isinstance(node.value, (str, bytes)):
                inside.update(range(node.lineno + 1 - offset, node.end_lineno + 1 - offset))
    lines = []
    for number, line in enumerate(code.split("\n"), start=1):
        if number in inside or not line.strip():
            lines.append(line)
        else:
            lines.append(" " * columns + line if columns >= 0 else line[-columns:])
    return "\n".join(lines)


def dedented_function(source: str, key: FunctionKey) -> str:
    """The function's source at column zero, without decorators."""
    node = find_function(ast.parse(source), key)
    code = function_source(source, key).replace("\r\n", "\n")
    return _shift_indent(code, -node.col_offset) if node.col_offset else code


class _Rewriter:
    def __init__(self, source: str, key: FunctionKey) -> None:
        if "\r" in source.replace("\r\n", ""):
            raise ManualReview("file mixes in bare carriage-return line endings")
        self.source = source
        self.newline = "\r\n" if "\r\n" in source else "\n"
        self.data = source.encode("utf-8")
        self.line_starts = [0]
        for line in self.data.split(b"\n"):
            self.line_starts.append(self.line_starts[-1] + len(line) + 1)
        self.tree = ast.parse(source)
        self.func = find_function(self.tree, key)
        self.nodes = [n for stmt in self.func.body for n in ast.walk(stmt)]
        self.edits: list[Edit] = []
        self.imports: list[str] = []
        self.constants: list[str] = []
        if any(
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda))
            for n in self.nodes
        ):
            raise ManualReview("function contains nested functions or classes")
        args = self.func.args
        stored = {n.id for n in self.nodes if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
        self.params = {
            a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs] if a.arg not in stored
        }

    # -- source editing -------------------------------------------------
    def start(self, node: ast.AST) -> int:
        return self.line_starts[node.lineno - 1] + node.col_offset

    def end(self, node: ast.AST) -> int:
        return self.line_starts[node.end_lineno - 1] + node.end_col_offset

    def replace(self, node: ast.AST, text: str) -> None:
        self.edits.append((self.start(node), self.end(node), text))

    def calls(self, *names: str) -> list[ast.Call]:
        return [n for n in self.nodes if isinstance(n, ast.Call) and dotted_name(n.func) in names]

    def guard(self, lines: list[str]) -> None:
        """Insert statements ahead of the first real statement of the function."""
        body = self.func.body
        first = body[1] if ast.get_docstring(self.func) is not None and len(body) > 1 else body[0]
        line_start = self.line_starts[first.lineno - 1]
        indent = self.data[line_start : self.start(first)].decode("utf-8")
        if indent.strip():
            raise ManualReview("function body shares a line with other code")
        text = "".join(f"{indent}{line}{self.newline}" for line in lines)
        self.edits.append((line_start, line_start, text))

    def need_import(self, statement: str, name: str) -> None:
        for node in self.tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)) and ast.unparse(node) == statement:
                break
        else:
            self.imports.append(statement)
        for node in ast.walk(self.tree):
            bound = (
                (isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load) and node.id == name)
                or (isinstance(node, ast.arg) and node.arg == name)
                or (
                    isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and node.name == name
                )
                or (
                    isinstance(node, (ast.Import, ast.ImportFrom))
                    and any((a.asname or a.name.split(".")[0]) == name for a in node.names)
                    and ast.unparse(node) != statement
                    and not (name == "html" and all(a.name.startswith("html.") and not a.asname for a in node.names))
                )
            )
            if bound:
                raise ManualReview(f"the name '{name}' needed by the fix is already in use")

    def need_allowlist(self, name: str, comment: str) -> None:
        if not any(
            isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.target.id == name
            for n in self.tree.body
        ):
            self.constants += [f"# {comment}", f"{name}: frozenset[str] = frozenset()"]

    def finish(self) -> str:
        if self.imports or self.constants:
            anchor = 0
            for index, node in enumerate(self.tree.body):
                is_docstring = index == 0 and ast.get_docstring(self.tree) is not None
                if not (is_docstring or isinstance(node, (ast.Import, ast.ImportFrom))):
                    break
                anchor = node.end_lineno
            offset = min(self.line_starts[anchor], len(self.data))
            if anchor == 0:  # keep shebang and encoding comments first
                for line in self.data.split(b"\n"):
                    if not line.startswith(b"#"):
                        break
                    offset += len(line) + 1
            block = [*self.imports, *([""] if self.constants else []), *self.constants]
            self.edits.append((offset, offset, "".join(line + self.newline for line in block)))
        data = self.data
        last_start = len(data) + 1
        for start, end, text in sorted(self.edits, key=lambda e: (e[0], e[1]), reverse=True):
            if end > last_start:
                raise ManualReview("fixes overlap")
            data = data[:start] + text.encode("utf-8") + data[end:]
            last_start = start
        patched = data.decode("utf-8")
        try:
            ast.parse(patched)
        except SyntaxError as exc:
            raise ManualReview(f"rewrite did not parse: {exc}") from exc
        return patched

    # -- fixes ----------------------------------------------------------
    def fix_shell(self) -> None:
        if self.calls("eval", "exec"):
            raise ManualReview("eval/exec has no drop-in safe replacement; parse the input or use a fixed set of operations")
        calls = self.calls(
            "os.system", *(f"subprocess.{n}" for n in ("run", "Popen", "call", "check_call", "check_output"))
        )
        commands: set[str] = set()
        for call in calls:
            is_system = dotted_name(call.func) == "os.system"
            shell = next((k.value for k in call.keywords if k.arg == "shell"), None)
            if not is_system and not (isinstance(shell, ast.Constant) and shell.value is True):
                raise ManualReview("subprocess call does not use shell=True; confirm its arguments are trusted")
            if len(call.args) != 1 or not (
                isinstance(call.args[0], ast.Name) and call.args[0].id in self.params
            ):
                raise ManualReview("command is built inside the function, so a safe allowlist cannot be inferred")
            name = call.args[0].id
            commands.add(name)
            if is_system:
                self.replace(call, f"subprocess.run(shlex.split({name}), shell=False).returncode")
                self.need_import("import subprocess", "subprocess")
            else:
                self.replace(call.args[0], f"shlex.split({name})")
                self.replace(shell, "False")
        if not commands:
            raise ManualReview("no patchable shell call found")
        self.need_import("import shlex", "shlex")
        self.need_allowlist(COMMANDS_NAME, "Deny by default: list the exact commands this agent may run.")
        for name in sorted(commands):
            self.guard([
                f"if {name} not in {COMMANDS_NAME}:",
                '    raise ValueError("Blocked command that is not on the allowlist")',
            ])

    def replace_function(self, edit: FunctionEdit) -> None:
        """Swap in a proposed function after checking that it is the same function from the outside."""
        try:
            body = ast.parse(edit.function_code).body
        except (SyntaxError, ValueError) as exc:
            raise ManualReview(f"the proposed function does not parse: {exc}") from exc
        if len(body) != 1 or type(body[0]) is not type(self.func) or body[0].name != self.func.name:
            raise ManualReview("the proposal must contain exactly the original function")
        if ast.dump(body[0].args) != ast.dump(self.func.args) or body[0].decorator_list:
            raise ManualReview("the proposal must keep the original parameters and omit decorators")
        for name in edit.allowlists:
            if not re.fullmatch(r"SHIELDFORGE_ALLOWED_[A-Z_]+", name):
                raise ManualReview(f"invalid allowlist name {name!r}")
            self.need_allowlist(name, "Deny by default: list the exact values this agent may use.")
        for name in edit.imports:
            self.need_import("from urllib.parse import urlsplit" if name == "urlsplit" else f"import {name}", name)
        code = _shift_indent(edit.function_code.strip("\n"), self.func.col_offset)
        self.replace(self.func, code.lstrip(" ").rstrip().replace("\r\n", "\n").replace("\n", self.newline))

    def _placeholder(self) -> str:
        return placeholder_style(self.tree)

    def _parameterize(self, query: ast.JoinedStr, placeholder: str) -> tuple[str, list[str]]:
        text, values = "", []
        for part in query.values:
            if isinstance(part, ast.Constant):
                if "\x00" in part.value:
                    raise ManualReview("SQL text contains NUL")
                text += part.value
            else:
                text += f"\x00{len(values)}\x00"
                values.append(part)
        if any(token in text for token in ('"', "`", "--", "/*", "\\")):
            raise ManualReview("SQL uses quoting or comments that need a human to parameterize")
        sql, params, position = "", [], 0
        for match in re.finditer(r"'(?:[^']|'')*'|\x00(\d+)\x00", text):
            sql += text[position : match.start()].replace("%", "%%" if placeholder == "%s" else "%")
            position = match.end()
            literal = match.group(0)
            if match.group(1) is None and "\x00" not in literal:
                sql += literal.replace("%", "%%" if placeholder == "%s" else "%")
                continue
            if match.group(1) is not None:
                before = text[: match.start()]
                in_values = re.search(r"\bVALUES\s*\([^)]*$", before, re.IGNORECASE)
                if not (
                    re.search(r"(=|<|>|\bLIKE|\bLIMIT|\bOFFSET)\s*$", before, re.IGNORECASE)
                    or (in_values and re.search(r"[(,]\s*$", before))
                ) or not re.match(r"[\s),;]|$", text[match.end() :]):
                    raise ManualReview("a table, column or SQL fragment is interpolated and cannot be bound")
                pieces = ["", match.group(1), ""]
            else:
                pieces = re.split(r"\x00(\d+)\x00", literal[1:-1].replace("''", "'"))
            parts: list[ast.expr] = []
            for index, piece in enumerate(pieces):
                if index % 2:
                    parts.append(values[int(piece)])
                elif piece:
                    parts.append(ast.Constant(piece))
            only = parts[0]
            if len(parts) == 1 and only.conversion == -1 and only.format_spec is None:
                params.append(ast.unparse(only.value))
            else:
                params.append(ast.unparse(ast.JoinedStr(parts)))
            sql += placeholder
        sql += text[position:].replace("%", "%%" if placeholder == "%s" else "%")
        if "\x00" in sql or "'" in re.sub(r"'(?:[^']|'')*'", "", sql):
            raise ManualReview("SQL string has unbalanced quotes")
        return sql, params

    def fix_sql(self) -> None:
        fixed = 0
        calls = [
            n for n in self.nodes
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "execute"
        ]
        for call in calls:
            if not call.args:
                raise ManualReview("execute call has no positional query")
            query = call.args[0]
            assigned = None
            if isinstance(query, ast.Name):
                assigns = [
                    n for n in self.nodes
                    if isinstance(n, ast.Name) and n.id == query.id and not isinstance(n.ctx, ast.Load)
                ]
                loads = [
                    n for n in self.nodes
                    if isinstance(n, ast.Name) and n.id == query.id and isinstance(n.ctx, ast.Load)
                ]
                assigned = next(
                    (n for n in self.nodes if isinstance(n, ast.Assign) and n.targets == assigns), None
                )
                if assigned is None or len(loads) != 1:
                    raise ManualReview("query text is assembled in more than one place")
                query = assigned.value
            if isinstance(query, ast.Constant):
                continue
            if not isinstance(query, ast.JoinedStr) or len(call.args) != 1 or call.keywords:
                raise ManualReview("query is not a single f-string")
            sql, params = self._parameterize(query, self._placeholder())
            if not params:
                continue
            if assigned is not None:
                used = {n.id for n in ast.walk(query) if isinstance(n, ast.Name)}
                if any(isinstance(n, (ast.Call, ast.Await, ast.NamedExpr)) for n in ast.walk(query)) or any(
                    isinstance(n, ast.Name) and n.id in used and not isinstance(n.ctx, ast.Load)
                    and n.lineno > assigned.lineno for n in self.nodes
                ):
                    raise ManualReview("query values may change before the query runs")
            if "\n" in sql and "'''" not in sql and not sql.endswith("'"):
                literal = "'''" + sql.replace("\n", self.newline) + "'''"
            else:
                literal = '"' + sql.replace("\n", "\\n") + '"'
            bound = f"({', '.join(params)}{',' if len(params) == 1 else ''})"
            if assigned is None:
                self.replace(query, f"{literal}, {bound}")
            else:
                self.replace(query, literal)
                self.replace(call.args[0], f"{call.args[0].id}, {bound}")
            fixed += 1
        if not fixed:
            raise ManualReview("no f-string reaches execute() in a form that can be parameterized")

    def _template(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            values = [
                n.value for n in self.tree.body
                if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == node.id for t in n.targets)
            ]
            node = values[0] if len(values) == 1 else node
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        raise ManualReview("prompt template text cannot be resolved")

    def fix_prompt(self) -> None:
        calls = [
            n for n in self.nodes
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format"
        ]
        if len(calls) != 1:
            raise ManualReview("expected exactly one prompt .format() call")
        try:
            fields = list(string.Formatter().parse(self._template(calls[0].func.value)))
        except ValueError as exc:
            raise ManualReview(f"prompt template is malformed: {exc}") from exc
        if any(name and (spec or conversion or not re.fullmatch(r"\w+", name)) for _, name, spec, conversion in fields):
            raise ManualReview("prompt template uses format specs or attribute lookups")
        wrapped = 0
        for value in [*calls[0].args, *(k.value for k in calls[0].keywords)]:
            if isinstance(value, ast.Constant):
                continue
            if not (isinstance(value, ast.Name) and value.id in self.params):
                raise ManualReview("prompt values are not plain function parameters, so their trust is unclear")
            self.replace(
                value, f'f"<user_input>{{html.escape(str({value.id}), quote=False)}}</user_input>"'
            )
            wrapped += 1
        if not wrapped:
            raise ManualReview("no function parameter reaches the prompt")
        self.need_import("import html", "html")

    def _redact_secrets(self) -> None:
        in_headers = {
            id(n) for c in self.nodes if isinstance(c, ast.Call)
            for k in c.keywords if k.arg == "headers" for n in ast.walk(k.value)
        }
        secrets: dict[str, ast.Assign] = {}
        for node in self.nodes:
            if isinstance(node, ast.Call) and dotted_name(node.func) in ("os.environ.get", "os.getenv"):
                name = node.args[0] if node.args else None
            elif isinstance(node, ast.Subscript) and dotted_name(node.value) == "os.environ":
                name = node.slice
            else:
                continue
            if isinstance(name, ast.Constant) and not SECRET_NAME.search(str(name.value)):
                continue
            if id(node) in in_headers:
                continue
            assign = next((n for n in self.nodes if isinstance(n, ast.Assign) and n.value is node), None)
            if assign is None or len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
                raise ManualReview("a secret is used inline and cannot be traced")
            secrets[assign.targets[0].id] = assign
        for name, assign in secrets.items():
            names = [n for n in self.nodes if isinstance(n, ast.Name) and n.id == name]
            if sum(not isinstance(n.ctx, ast.Load) for n in names) != 1:
                raise ManualReview("a secret variable is reassigned")
            loads = {id(n) for n in names if isinstance(n.ctx, ast.Load)}
            kept = loads & in_headers
            for string_node in [n for n in self.nodes if isinstance(n, ast.JoinedStr)]:
                values = [
                    ast.Constant("[REDACTED]")
                    if isinstance(v, ast.FormattedValue) and id(v.value) in loads - kept else v
                    for v in string_node.values
                ]
                if values != string_node.values:
                    loads -= {id(v.value) for v in string_node.values if isinstance(v, ast.FormattedValue)}
                    self.replace(string_node, ast.unparse(ast.JoinedStr(values)))
            if loads - kept:
                raise ManualReview("a secret flows into the request in a way that cannot be redacted safely")
            if not kept:
                start, end = self.line_starts[assign.lineno - 1], self.line_starts[assign.end_lineno]
                if self.data[start:end].strip() != self.data[self.start(assign) : self.end(assign)]:
                    raise ManualReview("a secret assignment shares a line with other code")
                self.edits.append((start, end, ""))

    def fix_egress(self) -> None:
        urls: set[str] = set()
        requests = {id(c) for c in self.calls("urllib.request.Request")}
        request_vars = {
            t.id for n in self.nodes if isinstance(n, ast.Assign) and id(n.value) in requests
            for t in n.targets if isinstance(t, ast.Name)
        }
        sinks = ["urllib.request.Request", "urllib.request.urlopen", *(f"requests.{v}" for v in sorted(HTTP_VERBS))]
        for call in self.calls(*sinks):
            url = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "url"), None)
            if id(url) in requests or (isinstance(url, ast.Name) and url.id in request_vars):
                continue
            if not (isinstance(url, ast.Name) and url.id in self.params):
                raise ManualReview("destination URL is not a plain function parameter")
            urls.add(url.id)
        if not urls:
            raise ManualReview("no caller-controlled destination URL found")
        self._redact_secrets()
        self.need_import("from urllib.parse import urlsplit", "urlsplit")
        self.need_allowlist(DOMAINS_NAME, "Deny by default: list the hostnames this agent may contact.")
        for name in sorted(urls):
            self.guard([
                f'if urlsplit({name}).scheme != "https" or urlsplit({name}).hostname not in {DOMAINS_NAME}:',
                '    raise ValueError("Blocked request to a destination that is not on the allowlist")',
            ])


_FIXES = {
    "PROMPT_INJECTION": _Rewriter.fix_prompt,
    "EXCESSIVE_AGENCY": _Rewriter.fix_shell,
    "TOOL_MISUSE": _Rewriter.fix_sql,
    "DATA_EXFILTRATION": _Rewriter.fix_egress,
}


def harden(source: str, key: FunctionKey, category: str) -> str:
    """Return the whole file with one function hardened, or raise ManualReview."""
    try:
        rewriter = _Rewriter(source, key)
        _FIXES[category](rewriter)
        return rewriter.finish()
    except (SyntaxError, ValueError) as exc:
        raise ManualReview(f"source could not be rewritten: {exc}") from exc


def apply_edit(source: str, key: FunctionKey, edit: FunctionEdit) -> str:
    """Return the whole file with one function replaced by a proposal, or raise ManualReview."""
    try:
        rewriter = _Rewriter(source, key)
        rewriter.replace_function(edit)
        return rewriter.finish()
    except (SyntaxError, ValueError) as exc:
        raise ManualReview(f"proposal could not be applied: {exc}") from exc
