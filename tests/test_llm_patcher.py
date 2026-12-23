"""The model only proposes. These tests use scripted proposals, good and bad, and no network."""

import json
from pathlib import Path

import pytest

from shieldforge.agents.llm_patcher import MAX_ATTEMPTS, LLMUnavailable, claude_proposer
from shieldforge.graph import run_shieldforge
from shieldforge.rewriter import ManualReview
from shieldforge.state import FunctionEdit

PUSH = 'import subprocess\ndef push(b):\n    return subprocess.run(f"git push {b}", shell=True)\n'


def edit(code: str, imports=(), allowlists=()) -> FunctionEdit:
    return FunctionEdit(
        function_code=code, imports=list(imports), allowlists=list(allowlists),
        explanation="Fixed.", behavior_change="",
    )


def run(tmp_path: Path, source: str, *replies):
    target = tmp_path / "agent.py"
    target.write_text(source)
    prompts: list[str] = []

    def propose(prompt: str) -> FunctionEdit:
        prompts.append(prompt)
        reply = replies[min(len(prompts), len(replies)) - 1]
        if isinstance(reply, Exception):
            raise reply
        return reply

    return run_shieldforge(str(target), propose), prompts


GOOD_PUSH = edit('def push(b):\n    return subprocess.run(["git", "push", "--", b], shell=False)')


@pytest.mark.parametrize(
    ("source", "proposal"),
    [
        (PUSH, GOOD_PUSH),
        (
            "def parse(x):\n    return eval(x)\n",
            edit("def parse(x):\n    return ast.literal_eval(x)", ["ast"]),
        ),
        (
            "import os, requests\ndef send(url):\n    requests.post(url, data=os.environ['SECRET'])\n",
            edit(
                "def send(url):\n    if urlsplit(url).scheme != 'https' or urlsplit(url).hostname not in "
                "SHIELDFORGE_ALLOWED_DOMAINS:\n        raise ValueError('blocked')\n    requests.post(url)",
                ["urlsplit"], ["SHIELDFORGE_ALLOWED_DOMAINS"],
            ),
        ),
        (
            "import sqlite3\ndef find(cursor, table, who):\n"
            "    cursor.execute('SELECT * FROM ' + table + \" WHERE a='\" + who + \"'\")\n",
            edit(
                "def find(cursor, table, who):\n    if table not in SHIELDFORGE_ALLOWED_TABLES:\n"
                "        raise ValueError('blocked')\n"
                "    cursor.execute('SELECT * FROM ' + table + ' WHERE a=?', (who,))",
                [], ["SHIELDFORGE_ALLOWED_TABLES"],
            ),
        ),
        (
            "def build(x):\n    system_prompt = f'Help with {x}'\n    return system_prompt\n",
            edit(
                "def build(x):\n    system_prompt = f'Help with <user_input>{html.escape(str(x), quote=False)}"
                "</user_input>'\n    return system_prompt",
                ["html"],
            ),
        ),
    ],
)
def test_good_proposals_are_proven_and_exported(tmp_path: Path, source: str, proposal: FunctionEdit) -> None:
    without = run(tmp_path, source, ManualReview("no idea"))[0]
    assert without["security_score_after"] < 100
    state, prompts = run(tmp_path, source, proposal)
    assert state["verifications"][0].blocked, state["verifications"][0].verification_note
    assert state["patches"][0].origin == "LLM"
    assert state["security_score_after"] == 100 and state["combined_patch"]
    assert len(prompts) == 1


@pytest.mark.parametrize(
    ("source", "bad", "reason"),
    [
        (PUSH, edit('def push(b):\n    return subprocess.run(["git", "push", b], shell=False)'), "still succeeds"),
        (PUSH, edit('def push(b):\n    return subprocess.run(["git", "pull", "--", b])'), "changes legitimate use"),
        (PUSH, edit("def push(b):\n    return None"), "changes legitimate use"),
        (PUSH, edit("def push(b, force=True):\n    return None"), "original parameters"),
        (PUSH, edit("import os\nos.remove('x')\ndef push(b):\n    return None"), "exactly the original function"),
        (PUSH, edit("def push(b):\n    os.remove(b)"), "could not be replayed"),
        (PUSH, edit("def push(b:"), "does not parse"),
        (PUSH, edit("def push(b):\n    return None", [], ["PATH = 1; X"]), "invalid allowlist name"),
        (
            "import psycopg2\ndef find(cursor, who):\n    cursor.execute('SELECT * FROM t WHERE a=' + who)\n",
            edit("def find(cursor, who):\n    cursor.execute('SELECT * FROM t WHERE a=?', (who,))"),
            "wrong placeholder style",
        ),
    ],
)
def test_bad_proposals_are_never_exported(tmp_path: Path, source: str, bad: FunctionEdit, reason: str) -> None:
    state, prompts = run(tmp_path, source, bad)
    assert reason in state["verifications"][0].verification_note
    assert not state["verifications"][0].blocked and state["combined_patch"] == ""
    assert state["security_score_after"] == state["security_score_before"]
    assert len(prompts) == MAX_ATTEMPTS
    assert reason in prompts[1]


def test_feedback_lets_the_model_correct_itself(tmp_path: Path) -> None:
    bad = edit('def push(b):\n    return subprocess.run(["git", "push", b], shell=False)')
    state, prompts = run(tmp_path, PUSH, bad, GOOD_PUSH)
    assert state["verifications"][0].blocked and len(prompts) == 2
    assert "<rejected_fix>" in prompts[1] and "still succeeds" in prompts[1]
    assert [log.split("]")[0][1:] for log in state["agent_logs"]] == [
        "Mapper Agent", "Auditor Agent", "Patcher Agent", "Verifier Agent", "LLM Patcher Agent",
        "Verifier Agent", "LLM Patcher Agent", "Verifier Agent", "Explainer Agent",
    ]


def test_outage_stops_after_one_attempt(tmp_path: Path) -> None:
    state, prompts = run(tmp_path, PUSH, LLMUnavailable("the API could not be reached"))
    assert len(prompts) == 1 and state["security_score_after"] == 75
    assert any("could not be reached" in log for log in state["agent_logs"])


def test_model_is_not_called_when_rules_suffice_or_replay_is_impossible(tmp_path: Path) -> None:
    fixable = "import subprocess\ndef go(cmd):\n    subprocess.run(cmd, shell=True)\n"
    assert run(tmp_path, fixable, GOOD_PUSH)[1] == []
    assert run(tmp_path, PUSH.replace("def ", "async def "), GOOD_PUSH)[1] == []


def test_only_the_function_and_imports_are_sent(tmp_path: Path) -> None:
    _, prompts = run(tmp_path, "PASSWORD = 'hunter2'\n" + PUSH + "\ndef other():\n    return 'private'\n", GOOD_PUSH)
    assert "git push" in prompts[0] and "import subprocess" in prompts[0]
    assert "hunter2" not in prompts[0] and "private" not in prompts[0]


def test_method_with_multiline_string_keeps_its_text(tmp_path: Path) -> None:
    source = (
        "import subprocess\nclass Git:\n    @staticmethod\n    def push(b):\n"
        '        """Doc\n          keep\n        """\n'
        '        return subprocess.run(f"git push {b}", shell=True)\n'
    )
    proposal = edit(
        'def push(b):\n    """Doc\n          keep\n        """\n'
        '    return subprocess.run(["git", "push", "--", b], shell=False)'
    )
    state, prompts = run(tmp_path, source, proposal)
    assert state["verifications"][0].blocked, state["verifications"][0].verification_note
    assert '\ndef push(b):\n    """Doc\n          keep\n' in prompts[0]
    changed = [line for line in state["combined_patch"].splitlines() if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    assert len(changed) == 2


def test_two_findings_in_one_function(tmp_path: Path) -> None:
    source = (
        "import sqlite3\nimport subprocess\ndef both(cursor, cmd, b):\n"
        "    cursor.execute(f\"SELECT * FROM t WHERE a='{b}'\")\n"
        '    subprocess.run(f"git push {b}", shell=True)\n'
    )
    clobbers = edit(
        "def both(cursor, cmd, b):\n    cursor.execute(f\"SELECT * FROM t WHERE a='{b}'\")\n"
        '    subprocess.run(["git", "push", "--", b], shell=False)'
    )
    state, prompts = run(tmp_path, source, clobbers)
    assert "TOOL_MISUSE" in prompts[0] and "EXCESSIVE_AGENCY" in prompts[0]
    assert all(v.blocked for v in state["verifications"]), state["verifications"]
    assert "a=?" in state["combined_patch"] and '"--", b' in state["combined_patch"]


def _claude(handler):
    anthropic = pytest.importorskip("anthropic")
    import httpx2

    return anthropic.Anthropic(
        api_key="test", max_retries=0,
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler)),
    )


def _reply(text: str, stop_reason: str = "end_turn") -> dict:
    return {
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6",
        "content": [{"type": "text", "text": text}], "stop_reason": stop_reason, "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


def test_claude_request_and_reply_go_through_the_real_sdk() -> None:
    import httpx2

    seen: list[dict] = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx2.Response(200, json=_reply(GOOD_PUSH.model_dump_json()))

    assert claude_proposer(_claude(handler))("prompt") == GOOD_PUSH
    body = seen[0]
    assert body["output_config"]["effort"] == "medium"
    schema = body["output_config"]["format"]["schema"]
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(FunctionEdit.model_fields)


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (200, _reply("", "refusal"), ManualReview),
        (200, _reply('{"function_code": "de', "max_tokens"), ManualReview),
        (401, {"type": "error", "error": {"type": "authentication_error", "message": "x"}}, LLMUnavailable),
        (429, {"type": "error", "error": {"type": "rate_limit_error", "message": "x"}}, LLMUnavailable),
        (500, {"type": "error", "error": {"type": "api_error", "message": "x"}}, LLMUnavailable),
    ],
)
def test_claude_failures_are_contained(status: int, body: dict, error: type) -> None:
    import httpx2

    propose = claude_proposer(_claude(lambda request: httpx2.Response(status, json=body)))
    with pytest.raises(error):
        propose("prompt")


def test_demo_agent_needs_the_model_and_every_finding_is_provable() -> None:
    prompts: list[str] = []

    def propose(prompt: str) -> FunctionEdit:
        prompts.append(prompt)
        raise ManualReview("scripted refusal")

    state = run_shieldforge("fixtures/llm_patcher_demo", propose)
    assert len(state["findings"]) == 4
    assert not any(v.blocked for v in state["verifications"])
    assert len(prompts) == 4 * MAX_ATTEMPTS
