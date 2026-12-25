"""Data-flow detection of dangerous sinks inside one Python function.

A sink is reported only when a value the function does not control reaches it. Comments, names and
docstrings never count as protection: a guard must be an allowlist check that runs before the sink.
"""

from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass, field
from functools import lru_cache
import re

from shieldforge.state import Risk

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
SECRET_NAME = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL", re.IGNORECASE)
SQL_TEXT = re.compile(
    r"\b(SELECT\b.*\bFROM|INSERT\s+INTO|UPDATE\b.*\bSET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|PRAGMA)\b",
    re.IGNORECASE | re.DOTALL,
)
FIXED_HOST = re.compile(r"https?://[^/{}\s]+/", re.IGNORECASE)

ARGV_SINKS = {f"subprocess.{n}" for n in ("run", "Popen", "call", "check_call", "check_output")} | {
    "asyncio.create_subprocess_exec"
}
SHELL_SINKS = {
    "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell",
}
CODE_SINKS = {"eval", "exec"}
SQL_METHODS = {"execute", "executemany", "executescript"}
DB_RECEIVERS = {"cursor", "cur", "conn", "connection", "db", "database", "engine", "session"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
HTTP_CLIENTS = {
    "requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession",
}
INTERPRETERS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh", "python", "python3", "node"}
# Shells that join every argument after the flag into one script; others run only the next argument.
JOINING_SHELLS = {"cmd", "cmd.exe", "powershell", "pwsh"}
# Libraries whose query objects bind or quote values, and the calls that put raw SQL text into them.
QUERY_LIBRARIES = ("sqlalchemy.", "psycopg.sql.", "psycopg2.sql.")
TABLE_QUERIES = {"select", "insert", "update", "delete"}
RAW_SQL_CALLS = {
    "text", "literal_column", "TextClause", "SQL", "from_statement", "prefix_with", "suffix_with", "with_hint",
    "with_statement_hint", "op",
}
# Results of these calls cannot carry an injection, whatever goes in.
NEUTRAL_CALLS = {"int", "float", "len", "bool", "id", "hash", "round", "abs"}
NEUTRAL_MODULES = {"time", "datetime", "uuid", "sys"}
SANITIZERS = {"EXCESSIVE_AGENCY": {"shlex.quote"}, "PROMPT_INJECTION": {"html.escape"}}
# Methods that return some form of their receiver or arguments rather than new, unknown data.
VALUE_METHODS = set(
    "strip lstrip rstrip lower upper title replace split rsplit splitlines join format encode decode "
    "get items keys values copy geturl".split()
)
VALUE_CALLS = {
    "str", "repr", "list", "tuple", "set", "sorted", "dict", "bytes", "shlex.split", "shlex.join", "text",
    "sqlalchemy.text", "json.dumps", "urllib.parse.urlparse", "urllib.parse.urlsplit", "shutil.which",
    "textwrap.dedent", "os.path.join", "compile",
}


def dotted_name(node: ast.AST) -> str:
    """Resolve ``a.b.c`` expressions; returns '' for anything else."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join(reversed([*parts, node.id]))


def _walk_scope(root: ast.AST):
    """Walk a function without entering nested functions or classes, which are analyzed separately."""
    stack = list(reversed(root.body))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(node))))


@dataclass
class Analysis:
    risks: list[Risk] = field(default_factory=list)
    sinks: list[tuple[str, str]] = field(default_factory=list)  # (category, resolved call name)
    guarded: bool = False


class _ModuleFacts:
    """Imports and top-level names, shared by every function in a file."""

    def __init__(self, tree: ast.Module) -> None:
        self.aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        self.module_values: dict[str, ast.expr | None] = dict.fromkeys(dir(builtins))
        self.module_defs: set[str] = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.module_defs.add(node.name)
                self.module_values[node.name] = None
            for child in ast.walk(node) if not isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else ():
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                    self.module_values[child.id] = getattr(node, "value", None)
        self.module_values.update({name: None for name in self.aliases})


@lru_cache(maxsize=4)
def _module_facts(tree: ast.Module) -> _ModuleFacts:
    return _ModuleFacts(tree)


class _FunctionAnalyzer:
    def __init__(self, tree: ast.Module, func: FunctionNode) -> None:
        self.func = func
        self.nodes = list(_walk_scope(func))
        self.result = Analysis()
        args = func.args
        self.params = {
            a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg] if a
        }
        module = _module_facts(tree)
        self.aliases, self.module_values, self.module_defs = module.aliases, module.module_values, module.module_defs
        self.bindings: dict[str, list[ast.expr | None]] = {}
        self.parents: dict[int, ast.AST] = {}
        for node in [func, *self.nodes]:
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
            self._bind(node)

    def _bind(self, node: ast.AST) -> None:
        pairs: list[tuple[ast.AST | None, ast.expr | None]] = []
        if isinstance(node, ast.Assign):
            pairs = [(t, node.value) for t in node.targets]
        elif isinstance(node, (ast.AugAssign, ast.NamedExpr)) or (isinstance(node, ast.AnnAssign) and node.value):
            pairs = [(node.target, node.value)]
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            pairs = self._loop_pairs(node.target, node.iter)
        elif isinstance(node, ast.withitem):
            pairs = [(node.optional_vars, node.context_expr)]
        for target, value in pairs:
            for name in ast.walk(target) if target else ():
                if isinstance(name, ast.Name) and isinstance(name.ctx, ast.Store):
                    self.bindings.setdefault(name.id, []).append(value)
        # list.append / extend also put data into a local
        if (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("append", "extend", "insert") and isinstance(node.func.value, ast.Name)
            and node.func.value.id not in self.aliases  # sqlalchemy.insert(table) is not a list method
        ):
            self.bindings.setdefault(node.func.value.id, []).extend(node.args)

    @staticmethod
    def _loop_pairs(target: ast.expr, items: ast.expr) -> list[tuple[ast.expr, ast.expr]]:
        """Loop bindings; counters from range() and enumerate() are plain integers."""
        counter = ast.copy_location(ast.Constant(0), items)
        name = dotted_name(items.func) if isinstance(items, ast.Call) else ""
        if name == "range":
            return [(target, counter)]
        if name == "enumerate" and items.args and isinstance(target, ast.Tuple) and len(target.elts) == 2:
            return [(target.elts[0], counter), (target.elts[1], items.args[0])]
        return [(target, items)]

    def call_name(self, node: ast.AST) -> str:
        """Dotted call name with import aliases resolved."""
        name = dotted_name(node)
        root, _, rest = name.partition(".")
        if not name or root in self.params or root in self.bindings:
            return name
        if root in self.module_defs:
            return f"<local>.{name}"
        root = self.aliases.get(root, root)
        return f"{root}.{rest}" if rest else root

    # -- where does a value come from? ------------------------------------
    def origins(
        self, node: ast.AST | None, clean: frozenset[str] = frozenset(), category: str = "",
        seen: frozenset[str] = frozenset(),
    ) -> set[str]:
        """Kinds of outside data in an expression; an empty set means the code fully controls it."""
        if node is None:
            return {"call"}
        if ast.unparse(node) in clean:
            return set()

        def many(items) -> set[str]:
            return set().union(*(self.origins(i, clean, category, seen) for i in items if i is not None), set())

        if isinstance(node, (ast.Constant, ast.Compare, ast.Lambda)):
            return set()
        if isinstance(node, ast.Name):
            name = node.id
            if name in seen:
                return set()
            found: set[str] = set()
            if name in self.params:
                found.add("self" if name in ("self", "cls") else "param")
            if name in self.bindings:
                for value in self.bindings[name]:
                    found |= self.origins(value, clean, category, seen | {name})
            elif name not in self.params:
                if name not in self.module_values:
                    # closure variable or exception; a nested function's ``self`` is the enclosing method's
                    found.add("self" if name in ("self", "cls") else "param")
                elif SECRET_NAME.search(name) and self.module_values[name] is not None:
                    found.add("secret")
            return found
        if isinstance(node, ast.Attribute):
            if self.call_name(node) == "os.environ":
                return {"env"}
            return many([node.value])
        if isinstance(node, ast.Subscript):
            if self.call_name(node.value) == "os.environ":
                return self._env(node.slice)
            base = many([node.value])
            return base  # looking something up in a fixed table is safe
        if isinstance(node, ast.IfExp):
            return many([node.body, node.orelse])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            return many([node.left, node.right])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return many([node.elt])
        if isinstance(node, ast.FormattedValue):
            return many([node.value])
        if isinstance(node, ast.Call):
            name = self.call_name(node.func)
            arguments = [*node.args, *(k.value for k in node.keywords)]
            if name in ("os.getenv", "os.environ.get"):
                return self._env(node.args[0] if node.args else None)
            if name in NEUTRAL_CALLS or name.split(".")[0] in NEUTRAL_MODULES or name in SANITIZERS.get(category, ()):
                return set()
            if name in VALUE_CALLS:
                return many(arguments)
            if isinstance(node.func, ast.Attribute) and node.func.attr in VALUE_METHODS:
                receiver = many([node.func.value])
                if node.func.attr in ("get", "items", "keys", "values"):
                    return receiver | many(arguments[1:])
                return receiver | many(arguments)
            return {"call"} | many(arguments)
        return many(c for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr))

    @staticmethod
    def _env(name: ast.AST | None) -> set[str]:
        if isinstance(name, ast.Constant) and not SECRET_NAME.search(str(name.value)):
            return {"env"}
        return {"env", "secret"}

    # -- guards -------------------------------------------------------------
    def _is_allowlist(self, node: ast.expr) -> bool:
        """A fixed collection; ``x in "some string"`` is a substring test, not an allowlist."""
        value = node
        if isinstance(node, ast.Name) and node.id not in self.params:
            values = self.bindings.get(node.id) or [self.module_values.get(node.id)]
            value = values[0] if len(values) == 1 else node
        if isinstance(value, (ast.Constant, ast.JoinedStr)):
            return False
        return self.origins(node) <= {"self", "env"}

    def _allowed_by(self, test: ast.expr, negated: bool) -> set[str]:
        """Expressions proven allowlisted when ``test`` is true (or false, when negated)."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._allowed_by(test.operand, not negated)
        if isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.Or if negated else ast.And):
                return set().union(*(self._allowed_by(v, negated) for v in test.values))
            return set()
        wanted = ast.NotIn if negated else ast.In
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            left, right = test.left, test.comparators[0]
            if isinstance(test.ops[0], wanted) and self._is_allowlist(right):
                return {ast.unparse(left)} | self._url_of(left)
            if isinstance(test.ops[0], ast.NotEq if negated else ast.Eq) and isinstance(right, ast.Constant):
                return {ast.unparse(left)} | self._url_of(left)
        if (
            not negated and isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute)
            and test.func.attr == "startswith" and len(test.args) == 1
            and isinstance(test.args[0], ast.Constant) and FIXED_HOST.match(str(test.args[0].value))
        ):
            return {ast.unparse(test.func.value)}
        return set()

    def _url_of(self, node: ast.expr) -> set[str]:
        """Map a checked ``urlsplit(url).hostname`` back to ``url``."""
        if not (isinstance(node, ast.Attribute) and node.attr in ("hostname", "netloc")):
            return set()
        parsed: ast.expr | None = node.value
        if isinstance(parsed, ast.Name) and len(self.bindings.get(parsed.id, [])) == 1:
            parsed = self.bindings[parsed.id][0]
        if (
            isinstance(parsed, ast.Call) and parsed.args
            and self.call_name(parsed.func) in ("urllib.parse.urlparse", "urllib.parse.urlsplit")
        ):
            return {f"url:{ast.unparse(parsed.args[0])}"}
        return set()

    def clean_at(self, sink: ast.AST) -> frozenset[str]:
        """Expressions that an allowlist check has already vetted when ``sink`` runs."""
        clean: dict[str, int] = {}
        child: ast.AST = sink
        while child is not self.func:
            parent = self.parents[id(child)]
            if isinstance(parent, (ast.If, ast.IfExp)):
                body = parent.body if isinstance(parent.body, list) else [parent.body]
                other = parent.orelse if isinstance(parent.orelse, list) else [parent.orelse]
                if any(child is s for s in body):
                    clean.update(dict.fromkeys(self._allowed_by(parent.test, False), parent.lineno))
                elif any(child is s for s in other):
                    clean.update(dict.fromkeys(self._allowed_by(parent.test, True), parent.lineno))
            for name in ("body", "orelse", "finalbody"):
                block = getattr(parent, name, None)
                if not isinstance(block, list) or not any(child is s for s in block):
                    continue
                for statement in block:
                    if statement is child:
                        break
                    if isinstance(statement, ast.If) and isinstance(
                        statement.body[-1], (ast.Raise, ast.Return, ast.Continue, ast.Break)
                    ):
                        clean.update(dict.fromkeys(self._allowed_by(statement.test, True), statement.lineno))
            child = parent
        return frozenset(
            expression for expression, line in clean.items()
            if not any(
                isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.lineno > line
                and re.search(rf"\b{re.escape(n.id)}\b", expression)
                for n in self.nodes
            )
        )

    # -- sinks ---------------------------------------------------------------
    def _single(self, node: ast.expr | None) -> ast.expr | None:
        """Follow a local that is assigned exactly once."""
        if isinstance(node, ast.Name) and node.id not in self.params and len(self.bindings.get(node.id, [])) == 1:
            return self.bindings[node.id][0]
        return node

    def _report(self, category: str, severity: str, title: str, impact: str, node: ast.AST) -> None:
        self.result.risks.append(
            Risk(category=category, severity=severity, title=title, impact=impact, sink_line=node.lineno)
        )

    def _check(self, category: str, name: str, node: ast.AST, risky) -> bool:
        """Record a sink; ``risky`` is evaluated with and without guards to learn if one is present."""
        self.result.sinks.append((category, name))
        clean = self.clean_at(node)
        if risky(clean):
            return True
        if clean and risky(frozenset()):
            self.result.guarded = True
        return False

    def _argv_risky(self, node: ast.expr, clean: frozenset[str]) -> bool:
        if f"{ast.unparse(node)}[0]" in clean:
            return False
        node_values = [node]
        if isinstance(node, ast.Name) and node.id not in self.params and node.id in self.bindings:
            node_values = [v for v in self.bindings[node.id] if v is not None][:1] or [node]
        value = node_values[0]
        while isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
            value = value.left
        if not isinstance(value, (ast.List, ast.Tuple)) or not value.elts:
            return bool(self.origins(node, clean, "EXCESSIVE_AGENCY") - {"env"})
        program, rest = value.elts[0], value.elts[1:]
        if self.origins(program, clean) - {"env"}:
            return True
        interpreter = str(program.value).split("/")[-1].lower() if isinstance(program, ast.Constant) else ""
        runs_code = interpreter in INTERPRETERS or self.call_name(program) == "sys.executable"
        for index, part in enumerate(rest):
            if runs_code and isinstance(part, ast.Constant) and str(part.value).lower() in ("-c", "/c", "-e", "-command"):
                code = rest[index + 1 :] if interpreter in JOINING_SHELLS else rest[index + 1 : index + 2]
                return any(self.origins(p, clean, "EXCESSIVE_AGENCY") - {"env"} for p in code)
        return False

    def _process(self, call: ast.Call, name: str) -> None:
        command = call.args[0] if call.args else next(
            (k.value for k in call.keywords if k.arg in ("args", "cmd", "command")), None
        )
        if command is None:
            return
        if name in CODE_SINKS:
            if self._check("EXCESSIVE_AGENCY", name, call, lambda c: self.origins(command, c) - {"env"}):
                self._report(
                    "EXCESSIVE_AGENCY", "CRITICAL", f"Dynamic Code Execution via {name}()",
                    "Whoever controls this value can run any Python code with the agent's permissions.", call)
            return
        shell = next((k.value for k in call.keywords if k.arg == "shell"), None)
        uses_shell = name in SHELL_SINKS or (
            shell is not None and not (isinstance(shell, ast.Constant) and not shell.value)
        )
        if uses_shell:
            def risky(clean: frozenset[str]) -> bool:
                return bool(self.origins(command, clean, "EXCESSIVE_AGENCY") - {"env"})
        elif name == "asyncio.create_subprocess_exec":
            def risky(clean: frozenset[str]) -> bool:
                return self._argv_risky(ast.copy_location(ast.List(list(call.args), ast.Load()), call), clean)
        else:
            def risky(clean: frozenset[str]) -> bool:
                return self._argv_risky(command, clean)
        if self._check("EXCESSIVE_AGENCY", name, call, risky):
            self._report(
                "EXCESSIVE_AGENCY", "CRITICAL",
                "Unrestricted Host Shell Execution Without Command Allowlist" if uses_shell
                else "Caller Chooses Which Program the Agent Runs",
                "Agent tool permits arbitrary host OS command execution outside its intended scope.", call)

    def _static_text(self, node: ast.expr | None, depth: int = 0) -> str:
        if node is None or depth > 4:
            return ""
        if isinstance(node, ast.Name):
            values = self.bindings.get(node.id) or [self.module_values.get(node.id)]
            return " ".join(self._static_text(v, depth + 1) for v in values)
        return " ".join(
            n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)
        )

    def _query_object(self, node: ast.expr | None, seen: frozenset[str] = frozenset()) -> bool:
        """True when a value is always a query object from a known library, never a plain string."""
        if isinstance(node, ast.Name):
            if node.id in seen:
                return True  # stmt = stmt.where(...); the first assignment decides
            values = self.bindings.get(node.id, [])
            return node.id not in self.params and bool(values) and all(
                self._query_object(v, seen | {node.id}) for v in values)
        if isinstance(node, ast.IfExp):
            return self._query_object(node.body, seen) and self._query_object(node.orelse, seen)
        if not isinstance(node, ast.Call):
            return False
        if self.call_name(node.func).startswith(QUERY_LIBRARIES):
            return True
        if not isinstance(node.func, ast.Attribute):
            return False
        table_query = node.func.attr in TABLE_QUERIES and not node.args and not node.keywords
        return table_query or self._query_object(node.func.value, seen)

    def _raw_sql(self, node: ast.expr | None, clean: frozenset[str], seen: frozenset[str] = frozenset()) -> bool:
        """True when outside data enters a query object as SQL text instead of as a bound value."""
        for part in ast.walk(node) if node is not None else ():
            if isinstance(part, ast.Name) and part.id not in seen and part.id not in self.params:
                if any(self._raw_sql(v, clean, seen | {part.id}) for v in self.bindings.get(part.id, [])):
                    return True
            elif isinstance(part, ast.Call):
                name = part.func.attr if isinstance(part.func, ast.Attribute) else (
                    self.call_name(part.func).split(".")[-1])
                if name in RAW_SQL_CALLS and any(
                    self.origins(a, clean) & {"param", "call"} for a in [*part.args, *(k.value for k in part.keywords)]
                ):
                    return True
        return False

    def _sql(self, call: ast.Call) -> None:
        if not call.args:
            return
        query = call.args[0]
        receiver = dotted_name(call.func.value).split(".")[-1].lower().lstrip("_")
        if receiver not in DB_RECEIVERS and not SQL_TEXT.search(self._static_text(query)):
            return
        name = f"{dotted_name(call.func.value) or 'connection'}.{call.func.attr}"

        def risky(clean: frozenset[str]) -> bool:
            if self._query_object(query):
                return self._raw_sql(query, clean)
            value = self._single(query)
            if isinstance(value, ast.Call):  # query builders such as select(...) bind values themselves
                known = self.call_name(value.func) in VALUE_CALLS or (
                    isinstance(value.func, ast.Attribute) and value.func.attr in VALUE_METHODS)
                if not known:
                    return False
            return bool(self.origins(query, clean) & {"param", "call"})

        if self._check("TOOL_MISUSE", name, call, risky):
            self._report(
                "TOOL_MISUSE", "CRITICAL", "Unparameterized SQL Query Construction in Agent Database Tool",
                "Database tool allows query structure manipulation and unauthorized record access.", call)

    def _fixed_host(self, node: ast.expr | None, clean: frozenset[str]) -> bool:
        """True when the start of the URL pins the destination host."""
        node = self._single(node)
        while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            node = self._single(node.left)
        if isinstance(node, ast.JoinedStr) and node.values:
            first = node.values[0]
            if isinstance(first, ast.FormattedValue):
                return not self.origins(first.value, clean) & {"param", "call"}
            node = first
        if isinstance(node, ast.Constant):
            return bool(FIXED_HOST.match(str(node.value)))
        return node is not None and not self.origins(node, clean) & {"param", "call"}

    def _egress(self, call: ast.Call, name: str) -> None:
        index = 1 if name in ("requests.request", "httpx.request", "httpx.stream") else 0
        url = call.args[index] if len(call.args) > index else next(
            (k.value for k in call.keywords if k.arg == "url"), None)
        if url is None:
            return
        target = self._single(url)
        if isinstance(target, ast.Call) and self.call_name(target.func) == "urllib.request.Request":
            self.result.sinks.append(("DATA_EXFILTRATION", name))
            return  # reported where the request is built

        def risky(clean: frozenset[str]) -> bool:
            clean = clean | {c[4:] for c in clean if c.startswith("url:")}
            return bool(self.origins(url, clean) & {"param", "call"}) and not self._fixed_host(url, clean)

        if not self._check("DATA_EXFILTRATION", name, call, risky):
            return
        sent = [*call.args[index + 1 :], *(k.value for k in call.keywords if k.arg not in ("url", "timeout"))]
        kinds = set().union(*(self.origins(v) for v in sent), set())
        if "secret" in kinds:
            title, severity = "Unrestricted Outbound Webhook Egress With Secret Exposure", "CRITICAL"
            impact = "Secrets and conversation context can be sent to a destination the caller chooses."
        elif kinds:
            title, severity = "Agent Data Sent to a Caller-Controlled Destination", "CRITICAL"
            impact = "Conversation or tool data can be sent to a destination the caller chooses."
        else:
            title, severity = "Agent Fetches Any Caller-Supplied URL", "MEDIUM"
            impact = "The agent can be steered to internal services or leak data inside a URL."
        self._report("DATA_EXFILTRATION", severity, title, impact, call)

    def _prompt(self, value: ast.expr, node: ast.AST) -> None:
        def risky(clean: frozenset[str]) -> bool:
            return "param" in self.origins(value, clean, "PROMPT_INJECTION")

        if self._check("PROMPT_INJECTION", "system prompt", node, risky):
            self._report(
                "PROMPT_INJECTION", "HIGH", "Direct Untrusted Input Interpolation in System Prompt",
                "User-supplied text shares the same control plane as system instructions, allowing policy override.",
                node)

    @staticmethod
    def _composed(node: ast.AST | None) -> bool:
        return isinstance(node, (ast.JoinedStr, ast.BinOp)) or (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
        )

    def analyze(self) -> Analysis:
        prompt_function = "prompt" in self.func.name.lower()
        for node in self.nodes:
            if isinstance(node, ast.Assign) and self._composed(node.value):
                if any(re.search(r"system", dotted_name(t), re.IGNORECASE) and not re.search(
                        r"system\.", dotted_name(t)) for t in node.targets):
                    self._prompt(node.value, node)
            elif isinstance(node, ast.Return) and self._composed(node.value) and prompt_function:
                if not self._is_format(node.value):
                    self._prompt(node.value, node)
            elif isinstance(node, ast.Dict):
                items = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
                role = items.get("role")
                if isinstance(role, ast.Constant) and role.value in ("system", "developer"):
                    content = items.get("content")
                    if content is not None and (self._composed(content) or self._composed(self._single(content))):
                        self._prompt(content, node)
            if not isinstance(node, ast.Call):
                continue
            name = self.call_name(node.func)
            for keyword in node.keywords:
                if keyword.arg in ("system", "system_prompt", "system_instruction") and self._composed(
                    self._single(keyword.value)
                ):
                    self._prompt(keyword.value, node)
            if name in ARGV_SINKS | SHELL_SINKS | CODE_SINKS:
                self._process(node, name)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in SQL_METHODS:
                self._sql(node)
            elif self._is_format(node):
                template = dotted_name(node.func.value)
                if prompt_function or "prompt" in template.lower():
                    self._prompt(node, node)
            elif name in ("urllib.request.urlopen", "urllib.request.Request", "requests.request", "httpx.request",
                          "httpx.stream"):
                self._egress(node, name)
            elif isinstance(node.func, ast.Attribute) and node.func.attr in HTTP_VERBS:
                client = self._single(node.func.value)
                if name.split(".")[0] in ("requests", "httpx") and name.count(".") == 1:
                    self._egress(node, name)
                elif isinstance(client, ast.Call) and self.call_name(client.func) in HTTP_CLIENTS:
                    self._egress(node, name)
        # One finding per category keeps one patch per root cause.
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        best: dict[str, Risk] = {}
        for risk in sorted(self.result.risks, key=lambda r: (order[r.severity], r.sink_line)):
            best.setdefault(risk.category, risk)
        self.result.risks = list(best.values())
        return self.result

    @staticmethod
    def _is_format(node: ast.AST | None) -> bool:
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


def analyze_function(tree: ast.Module, func: FunctionNode) -> Analysis:
    """Find dangerous sinks in one function that receive data it does not control."""
    return _FunctionAnalyzer(tree, func).analyze()
