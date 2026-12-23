# 🛡️ ShieldForge

> **Multi-agent system that discovers, attacks, and hardens other AI agents.**  
> Built with **Python 3.11+**, **LangGraph**, **Pydantic v2**, **Python AST**, and **Streamlit** for **GenHacks 2026**.

---

## 🚨 The Problem

Developers and students are shipping autonomous AI agents at record speed—giving LLMs access to shell commands, SQL databases, and external webhooks. However, traditional static analyzers miss AI-specific flaws like **Prompt Injection**, **Excessive Agency**, and **Indirect Data Exfiltration**, while cloud-only security scanners require sending proprietary code and API keys to third parties.

## 💡 The Solution: ShieldForge

**ShieldForge** is a local-first, 5-agent security pipeline orchestrated via **LangGraph** that:
1. **Maps** any AI agent project (local folder, live snippet, or GitHub repository) using Python AST analysis.
2. **Audits & Red-Teams** the discovered attack surface across 4 critical OWASP LLM risk vectors.
3. **Patches** your own Python functions in place with unified Git diffs, or flags the finding for manual review when a safe fix cannot be derived.
4. **Verifies** each patch by running `git apply` on a copy, then replaying attacks before and after against intercepted sinks. Only proven fixes raise the score (**5/100 to 100/100** on the bundled demo agent).
5. **Asks Claude** (optional) for fixes the rules cannot derive. The verifier judges each proposal, and its rejection reason goes back to the model for up to three attempts.
6. **Explains** every finding clearly for student builders with **OWASP Top 10 for LLM Applications (2025)** lessons.

---

## 🏗️ LangGraph Multi-Agent Architecture

```text
[Target AI Agent Repo (Local / GitHub / Live Code)]
                       │
                       ▼
         ┌───────────────────────────┐
         │      1. Mapper Agent      │
         │ Python AST Sink Discovery │
         └─────────────┬─────────────┘
                       │
                       ▼
         ┌───────────────────────────┐
         │     2. Auditor Agent      │
         │ Evaluates OWASP Vectors   │
         └─────────────┬─────────────┘
                       │
          ┌────────────┴────────────┐
    0 Findings                 >=1 Findings
          │                         │
          ▼                         ▼
   ┌─────────────┐    ┌───────────────────────────┐
   │ END (100%)  │    │      3. Patcher Agent     │
   └─────────────┘    │ Unified Git Diff Hardener │
                      └─────────────┬─────────────┘
                                    │
                                    ▼
                      ┌───────────────────────────┐
                      │     4. Verifier Agent     │
                      │ git apply + Attack Replay │
                      └─────────────┬─────────────┘
                                    │
                                    ▼
                      ┌───────────────────────────┐
                      │     5. Explainer Agent    │
                      │ Student OWASP Lesson Card │
                      └─────────────┬─────────────┘
                                    │
                                    ▼
                             ┌─────────────┐
                             │     END     │
                             └─────────────┘
```

---

## 🛡️ Threat Coverage (OWASP LLM Top 10 — 2025)

| ID | Category | OWASP Mapping | What ShieldForge Detects | Automated Remediation & Verification |
| :--- | :--- | :--- | :--- | :--- |
| **SF-001** | `PROMPT_INJECTION` | **LLM01:2025** Prompt Injection | Raw untrusted input interpolated directly into system prompt templates | Escapes input and wraps it in `<user_input>` tags (reduces, does not eliminate, injection risk) |
| **SF-002** | `EXCESSIVE_AGENCY` | **LLM06:2025** Excessive Agency | Outside data reaching a shell, `eval`/`exec`, or the choice of program to run | Deny-by-default `SHIELDFORGE_ALLOWED_COMMANDS` + `shell=False` |
| **SF-003** | `TOOL_MISUSE` | **LLM05:2025** Improper Output Handling | Outside data placed in SQL text by f-string, concatenation, `%`, `.format`, or a raw query argument | Binds f-string values as `?` / `%s` query parameters |
| **SF-004** | `DATA_EXFILTRATION` | **LLM02:2025** Sensitive Info Disclosure | `urllib`, `requests` or `httpx` calls whose destination the caller chooses; worse when data or secrets are sent | Deny-by-default HTTPS `SHIELDFORGE_ALLOWED_DOMAINS` + redacts secrets from the body |

For Python, detection follows values from function parameters and unknown calls to dangerous sinks, one function at a time. Only an allowlist check that runs before the sink counts as a guard; words such as `validate` do not. Other languages use simpler pattern matching. A clean scan means no known issue was found, not that the code is safe.

Allowlists start empty, so add the commands and hosts your agent needs after applying a patch. Run `git apply` from the repository root. Other languages are scanned but not patched.

Scanned code is never imported. Attack replay accepts only functions made of allowlisted operations and replaces the shell, database, network and environment with recorders; anything else is reported as unproven.

---

## ⚡ Quickstart (Run in 30 Seconds)

### 1. Install in Virtual Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Run the Interactive Web Dashboard
```bash
streamlit run app.py
```

### 3. Run the Terminal CLI (Human Report or CI/CD JSON)
```bash
shieldforge fixtures/vulnerable_support_agent
shieldforge fixtures/vulnerable_support_agent --json
```

### Optional: LLM Patcher
```bash
pip install -e ".[llm]"
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
shieldforge fixtures/llm_patcher_demo --llm   # four flaws the rules cannot fix
```
Off by default. When on, the affected functions and their file's import lines are sent to the Claude API, so do not use it on code you may not share. A model's fix is exported only if it passes the same attack replay as every other patch and a legitimate call still has the same effect. Each scan covers at most 10 findings.

### 4. Run the Automated Test Suite
```bash
pytest -v
```

---

## 📂 Repository Structure

```text
ShieldForge/
├── app.py                                    # Interactive Streamlit Security Command Center
├── pyproject.toml                            # Package configuration & CLI entrypoint
├── fixtures/
│   └── vulnerable_support_agent/
│       └── agent.py                          # Intentionally vulnerable target agent fixture
├── src/
│   └── shieldforge/
│       ├── __init__.py
│       ├── state.py                          # Pydantic v2 models & LangGraph TypedDict state
│       ├── graph.py                          # Compiled 5-node LangGraph StateGraph
│       ├── detector.py                       # Data-flow detection of dangerous sinks
│       ├── rewriter.py                       # AST-guided in-place source rewrites
│       ├── exploit_runner.py                 # Attack replay against intercepted sinks
│       ├── cli.py                            # Terminal CLI runner & JSON exporter
│       └── agents/
│           ├── mapper.py                     # Agent 1: AST attack surface & trust boundary mapper
│           ├── auditor.py                    # Agent 2: Security auditor & posture scorer
│           ├── patcher.py                    # Agent 3: Patch generation or manual-review decision
│           ├── llm_patcher.py                # Optional: Claude proposals with verifier feedback
│           ├── verifier.py                   # Agent 4: git apply + attack replay verification
│           └── explainer.py                  # Agent 5: Student OWASP Top 10 educator
└── tests/                                    # Unit & end-to-end LangGraph tests
```
