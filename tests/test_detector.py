"""Detection must follow data flow, not words."""

import ast

import pytest

from shieldforge.agents.auditor import audit_attack_surface
from shieldforge.agents.mapper import map_target_directory
from shieldforge.detector import analyze_function
from shieldforge.graph import run_shieldforge

IMPORTS = """import os, sqlite3, shlex, html, sys, httpx, requests, subprocess, urllib.request
import subprocess as sp
import sqlalchemy as sa
from sqlalchemy import select, text, literal_column
from psycopg.sql import SQL as Sql, Identifier
from subprocess import check_output as co
from urllib.parse import urlparse
ALLOWED = {"uptime"}
TEXT = "uptime df"
BASE = "https://api.example.com"
API_KEY = os.environ["API_KEY"]
COMMANDS = {"a": "uptime"}
TABLE = "orders"
"""


def detect(code: str) -> set[str]:
    tree = ast.parse(IMPORTS + code)
    func = next(n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
    return {r.category for r in analyze_function(tree, func).risks}


SHELL, SQL, EGRESS, PROMPT = "EXCESSIVE_AGENCY", "TOOL_MISUSE", "DATA_EXFILTRATION", "PROMPT_INJECTION"


@pytest.mark.parametrize(
    ("category", "code"),
    [
        (SHELL, "def f(x):\n    return eval(x)"),
        (SHELL, "def f(x):\n    exec(compile(x, 'a', 'exec'))"),
        (SHELL, "def f(x):\n    return subprocess.check_output(x, shell=True)"),
        (SHELL, "def f(x):\n    return sp.run(x, shell=True)"),
        (SHELL, "def f(x):\n    return co(f'ls {x}', shell=True)"),
        (SHELL, "def f(x):\n    return os.popen('ls ' + x).read()"),
        (SHELL, "def f(x):\n    return subprocess.run(x.split())"),
        (SHELL, "def f(x):\n    return subprocess.run(['bash', '-c', x])"),
        (SHELL, "def f(llm):\n    cmd = llm.invoke('next command?')\n    subprocess.run(cmd, shell=True)"),
        (SHELL, "def _run(self, cmd):\n    os.system(cmd)"),
        # words and weak checks are not guards
        (SHELL, "def f(x):\n    validate = None  # allowlist\n    subprocess.run(x, shell=True)"),
        (SHELL, "def f(x):\n    '''ALLOWED_COMMANDS sanitize'''\n    subprocess.run(x, shell=True)"),
        (SHELL, "def f(x):\n    if ';' in x:\n        raise ValueError\n    os.system(x)"),
        (SHELL, "def f(x):\n    if x not in TEXT:\n        raise ValueError\n    os.system(x)"),
        (SHELL, "def f(x):\n    if x not in ALLOWED:\n        print('bad')\n    os.system(x)"),
        (SHELL, "def f(x, y):\n    if x not in ALLOWED and y:\n        raise ValueError\n    os.system(x)"),
        (SHELL, "def f(x, y):\n    if x not in ALLOWED:\n        raise ValueError\n    x = y\n    os.system(x)"),
        (SHELL, "def f(x):\n    os.system(x)\n    if x not in ALLOWED:\n        raise ValueError"),
        (SHELL, "def f(x, ok):\n    if x not in ok:\n        raise ValueError\n    os.system(x)"),
        (SHELL, "def f(x):\n    if shlex.split(x)[0] not in ALLOWED:\n        raise ValueError\n    os.system(x)"),
        (SQL, "def f(cur, x):\n    cur.execute('SELECT * FROM t WHERE a=' + x)"),
        (SQL, "def f(conn, x):\n    conn.execute('SELECT * FROM t WHERE a=%s' % x)"),
        (SQL, "def f(cursor, x):\n    cursor.execute('SELECT * FROM {}'.format(x))"),
        (SQL, "def f(cursor, x):\n    q = 'SELECT * FROM t'\n    q += f' WHERE a={x}'\n    cursor.execute(q)"),
        (SQL, "def f(cursor, query):\n    return cursor.execute(query)"),
        # raw text inside a query object is still raw
        (SQL, "def f(session, x):\n    session.execute(text(f'SELECT * FROM t WHERE a={x}'))"),
        (SQL, "def f(session, t, x):\n    session.execute(select(t).where(text(f'a={x}')))"),
        (SQL, "def f(session, t, x):\n    q = select(t)\n    q = q.where(text('a=' + x))\n    session.execute(q)"),
        (SQL, "def f(session, t, x):\n    c = literal_column(x)\n    q = select(t).where(c == 1)\n    session.execute(q)"),
        (SQL, "def f(session, t, x):\n    q = select(t)\n    if x:\n        q = x\n    session.execute(q)"),
        (SQL, "def f(session, t, x):\n    session.execute(t.select().prefix_with(x))"),
        (SQL, "def f(cur, x):\n    cur.execute(Sql(x).format(Identifier('t')))"),
        (SQL, "def f(cur, x):\n    cur.execute(Sql('SELECT {}').format(Sql(x)))"),
        (SQL, "def f(conn, xs):\n    for i, x in enumerate(xs):\n        conn.execute(f'SELECT * FROM t WHERE a={x}')"),
        (SHELL, "def f(x):\n    subprocess.run([sys.executable, '-c', x, 'a'])"),
        (SHELL, "def f(x):\n    subprocess.run(['powershell', '-Command', 'echo', x])"),
        (EGRESS, "def f(url):\n    requests.post(url, data=os.environ['SECRET'])"),
        (EGRESS, "def f(url, body):\n    httpx.post(url, json=body)"),
        (EGRESS, "def f(host, body):\n    requests.post(f'https://{host}/x', json=body)"),
        (EGRESS, "def f(url):\n    with requests.Session() as s:\n        return s.get(url)"),
        (EGRESS, "def f(url):\n    if 'example.com' not in url:\n        raise ValueError\n    requests.get(url)"),
        (PROMPT, "def f(x):\n    system_prompt = f'You are a bot. {x}'\n    return system_prompt"),
        (PROMPT, "def f(x):\n    return [{'role': 'system', 'content': f'Help {x}'}]"),
        (PROMPT, "def f(client, x):\n    return client.create(system='Help ' + x)"),
    ],
)
def test_vulnerable_code_is_reported(category: str, code: str) -> None:
    assert detect(code) == {category}


@pytest.mark.parametrize(
    "code",
    [
        "def f():\n    subprocess.run(['git', '--version'])",
        "def f(url):\n    subprocess.run(['git', 'clone', url])",
        "def f(x):\n    cmd = ['git', 'log']\n    if x:\n        cmd.append(x)\n    subprocess.run(cmd)",
        "def f(p):\n    subprocess.run([sys.executable, '-I', p])",
        "def f():\n    subprocess.run('ls | wc -l', shell=True)",
        "def f(x):\n    subprocess.run(f'ls {shlex.quote(x)}', shell=True)",
        "def f(x):\n    subprocess.run(COMMANDS[x], shell=True)",
        "def f(x):\n    if x not in ALLOWED:\n        raise ValueError\n    os.system(x)",
        "def f(x):\n    if x in ALLOWED:\n        os.system(x)",
        "def f(x):\n    a = shlex.split(x)\n    if a[0] not in ALLOWED:\n        return ''\n    subprocess.run(a)",
        "def f(model):\n    model.eval()",
        "def f(cursor, x):\n    cursor.execute('SELECT * FROM t WHERE a=?', (x,))",
        "def f(cursor, x):\n    cursor.execute(f'SELECT * FROM {TABLE} WHERE a=?', (x,))",
        "def f(cursor, x):\n    cursor.execute(f'SELECT * FROM t LIMIT {int(x)}')",
        "def f(cur, ids):\n    m = ','.join('?' for _ in ids)\n    cur.execute(f'SELECT * FROM t WHERE i IN ({m})', ids)",
        "def f(session, t, x):\n    q = select(t)\n    if x:\n        q = q.where(t.c.a == x)\n    session.execute(q)",
        "def f(session, t, x):\n    q = sa.insert(t).values(a=x)\n    session.execute(q)",
        "def f(session, t, x):\n    session.execute(t.update().where(t.c.a == x).values(b=x))",
        "def f(session, x):\n    session.execute(text('SELECT * FROM t WHERE a=:a').bindparams(a=x))",
        "def f(cur, t, x):\n    q = Sql('SELECT * FROM {} WHERE a=%s').format(Identifier(t))\n    cur.execute(q, (x,))",
        "def f(conn, n):\n    for i in range(n):\n        conn.execute(f'SELECT * FROM t{i}')",
        "def f(conn, k):\n    conn.execute(f'DELETE FROM {self.table} WHERE k=?', (k,))",
        "def f(x):\n    subprocess.run([sys.executable, '-c', 'import sys', x])",
        "def f(executor, task):\n    return executor.execute(task)",
        "def f(x):\n    requests.post('https://api.example.com/x', json=x, headers={'A': API_KEY})",
        "def f(x):\n    return requests.get(f'{BASE}/users/{x}')",
        "def f(x):\n    return requests.get(f'https://api.example.com/users/{x}')",
        "def f(url):\n    p = urlparse(url)\n    if p.hostname not in ALLOWED:\n        raise ValueError\n    requests.get(url)",
        "def f(cache, k):\n    return cache.get(k)",
        "def f(x):\n    return [{'role': 'system', 'content': 'Help'}, {'role': 'user', 'content': f'Q: {x}'}]",
        "def f(x):\n    system_prompt = f'Data: <d>{html.escape(x)}</d>'\n    return system_prompt",
    ],
)
def test_safe_code_is_not_reported(code: str) -> None:
    assert detect(code) == set()


def test_private_tool_methods_are_scanned(tmp_path) -> None:
    (tmp_path / "t.py").write_text("import os\nclass Shell:\n    def _run(self, cmd):\n        os.system(cmd)\n")
    findings, _ = audit_attack_surface(map_target_directory(str(tmp_path)))
    assert [f.category for f in findings] == [SHELL]


def test_word_does_not_hide_vulnerability_in_other_languages(tmp_path) -> None:
    body = "function run(c) {\n  %s\n  child_process.exec(c);\n}\n"
    (tmp_path / "a.js").write_text(body % "const validate = 1;")
    (tmp_path / "b.js").write_text(body % "if (!ALLOWED.includes(c)) throw new Error();")
    findings, _ = audit_attack_surface(map_target_directory(str(tmp_path)))
    assert [f.file_path.split("/")[-1] for f in findings] == ["a.js"]


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess\ndef f(cmd):\n    return subprocess.check_output(cmd, shell=True)\n",
        "import requests\ndef f(url, body):\n    return requests.post(url, json=body).json()\n",
        "import sqlite3\ndef f(conn, who):\n    return conn.execute(f\"SELECT * FROM t WHERE a='{who}'\").fetchall()\n",
    ],
)
def test_newly_detected_sinks_are_patched_and_rescan_clean(tmp_path, source: str) -> None:
    target = tmp_path / "agent.py"
    target.write_text(source)
    state = run_shieldforge(str(target))
    assert state["verifications"][0].blocked, state["verifications"][0].verification_note
    import subprocess

    subprocess.run(["git", "apply", "-"], input=state["combined_patch"], text=True, cwd=tmp_path, check=True)
    assert run_shieldforge(str(target))["findings"] == []
