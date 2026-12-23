"""Patches must apply, edit the user's own code, and be proven by attack replay."""

import ast
from pathlib import Path
import subprocess

import pytest

from shieldforge.agents.verifier import verify_patch
from shieldforge.exploit_runner import Unsupported, prepare, replay
from shieldforge.graph import run_shieldforge


def scan(tmp_path: Path, source: str, name: str = "agent.py") -> dict:
    target = tmp_path / name
    target.write_bytes(source.encode())
    return run_shieldforge(target.as_posix())


def test_fixture_patches_apply_alone_and_combined(tmp_path: Path) -> None:
    source = Path("fixtures/vulnerable_support_agent/agent.py").read_text()
    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    state = scan(tmp_path, source)
    diffs = [p.unified_diff for p in state["patches"]]
    assert len(diffs) == 4
    for diff in [*diffs, state["combined_patch"]]:
        subprocess.run(["git", "apply", "--check", "-"], input=diff, text=True, cwd=tmp_path, check=True)
    subprocess.run(["git", "apply", "-"], input=state["combined_patch"], text=True, cwd=tmp_path, check=True)
    patched = (tmp_path / "agent.py").read_text()
    ast.parse(patched)
    assert "shell=True," not in patched and "INTERNAL_AGENT_SECRET" not in patched


SQL = "import sqlite3\ndef delete_order(cursor, order_id, note):\n    cursor.execute({query})\n    return note\n"


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ('f"DELETE FROM orders WHERE id={order_id}"', '"DELETE FROM orders WHERE id=?", (order_id,)'),
        (
            "f\"UPDATE orders SET note='{note}' WHERE id = {order_id}\"",
            '"UPDATE orders SET note=? WHERE id = ?", (note, order_id)',
        ),
        ("f\"SELECT * FROM orders WHERE note LIKE '%{note}%'\"", "(f'%{note}%',)"),
        ('f"INSERT INTO orders VALUES ({order_id}, \'{note}\')"', "VALUES (?, ?)"),
    ],
)
def test_sql_fix_keeps_the_users_query(tmp_path: Path, query: str, expected: str) -> None:
    state = scan(tmp_path, SQL.replace("{query}", query))
    assert expected in state["patches"][0].patched_code
    assert "def delete_order(cursor, order_id, note)" in state["patches"][0].patched_code
    assert state["verifications"][0].blocked, state["verifications"][0].verification_note


def test_percent_placeholder_driver(tmp_path: Path) -> None:
    source = SQL.replace("sqlite3", "psycopg2").replace(
        "{query}", "f\"SELECT * FROM t WHERE a LIKE 'x%' AND id = {order_id}\""
    )
    state = scan(tmp_path, source)
    assert "LIKE 'x%%' AND id = %s" in state["patches"][0].patched_code
    assert state["verifications"][0].blocked, state["verifications"][0].verification_note


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("table.py", SQL.replace("{query}", 'f"SELECT * FROM {note}"')),
        ("driver.py", SQL.replace("sqlite3", "json").replace("{query}", 'f"SELECT 1 WHERE 1={note}"')),
        ("built.py", 'import subprocess\ndef push(b):\n    subprocess.run(f"git push {b}", shell=True)\n'),
        ("eval.py", "def calc(x):\n    return eval(x)\n"),
        ("deploy.js", 'function deploy(b) {\n  child_process.exec("git push " + b);\n}\n'),
    ],
)
def test_unfixable_code_is_flagged_and_not_scored_as_fixed(tmp_path: Path, name: str, source: str) -> None:
    state = scan(tmp_path, source, name)
    assert state["patches"][0].status == "MANUAL_REVIEW"
    assert state["patches"][0].unified_diff == state["combined_patch"] == ""
    assert not state["verifications"][0].blocked
    assert state["security_score_after"] == state["security_score_before"] == 75


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_shell_fix_preserves_newlines_and_missing_final_newline(tmp_path: Path, newline: str) -> None:
    source = newline.join([
        '"""Doc é."""', "from __future__ import annotations", "import os", "",
        "def go(cmd):", '    """é"""', "    return os.system(cmd)",
    ])
    state = scan(tmp_path, source)
    assert state["verifications"][0].blocked, state["verifications"][0].verification_note
    assert state["security_score_after"] == 100


def test_two_findings_in_one_function_combine(tmp_path: Path) -> None:
    source = (
        "import sqlite3\nimport subprocess\n\n"
        "def both(cursor, cmd, who):\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    cursor.execute(f\"SELECT * FROM t WHERE a='{who}'\")\n"
    )
    state = scan(tmp_path, source)
    assert len(state["findings"]) == 2
    assert all(v.blocked for v in state["verifications"]), state["verifications"]
    assert "shell=False" in state["combined_patch"] and "a=?" in state["combined_patch"]


def test_verifier_rejects_plausible_but_wrong_patches(tmp_path: Path) -> None:
    source = "import subprocess\n\ndef go(cmd):\n    return subprocess.run(cmd, shell=True)\n"
    state = scan(tmp_path, source)
    finding, good = state["findings"][0], state["patches"][0]
    assert verify_patch(finding, good).blocked
    body = "    return subprocess.run(cmd, shell=True)"
    header = "--- a/agent.py\n+++ b/agent.py\n@@ -3,2 +3,{count} @@\n def go(cmd):\n-" + body + "\n+"
    for replacement, reason in [
        (body + "  # ALLOWED_COMMANDS shell=False", "still succeeds"),
        (
            "    if cmd == 'uptime':\n+        return subprocess.run(['uptime'], shell=False)\n"
            "+    if len(cmd) == 999:\n+        subprocess.run(cmd, shell=True)",
            "scanner still finds",
        ),
        ("    return subprocess.run(['sh', '-c', cmd], shell=False)", "still succeeds"),
        ("    raise ValueError('no')", "changes legitimate use"),
    ]:
        bad = good.model_copy(update={"unified_diff": f"{header.format(count=2 + replacement.count(chr(10)))}{replacement}\n"})
        result = verify_patch(finding, bad)
        assert not result.blocked and reason in result.verification_note
    broken = good.model_copy(update={"unified_diff": "--- a/agent.py\n+++ b/agent.py\n@@ junk"})
    assert "git apply rejected" in verify_patch(finding, broken).verification_note


@pytest.mark.parametrize(
    "body",
    [
        "().__class__.__base__.__subclasses__()",
        "open('/etc/passwd')",
        "__import__('os')",
        "compile(x, x, x)",
        "os.remove(x)",
        "shlex.os.system(x)",
    ],
)
def test_replay_refuses_code_outside_the_allowlist(body: str) -> None:
    source = f"import os\nimport shlex\ndef f(x):\n    return {body}\n"
    with pytest.raises(Unsupported):
        prepare(source, ast.parse(source).body[-1])


def test_scanning_never_executes_target_code(tmp_path: Path) -> None:
    proof = tmp_path / "executed"
    source = (
        f"import subprocess\nopen({str(proof)!r}, 'w')\n"
        f"def go(cmd, x=open({str(proof)!r}, 'w')):\n    subprocess.run(cmd, shell=True)\n"
    )
    state = scan(tmp_path, source)
    assert not proof.exists()
    assert not state["verifications"][0].blocked


def test_replayed_eval_is_a_recorder(tmp_path: Path) -> None:
    proof = tmp_path / "executed"
    source = f"def f(x):\n    return eval(\"open({str(proof)!r}, 'w')\" + x)\n"
    assert replay(source, ast.parse(source).body[0], "EXCESSIVE_AGENCY")["succeeded"]
    assert not proof.exists()
