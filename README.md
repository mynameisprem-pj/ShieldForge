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
3. **Patches** vulnerabilities automatically with standard unified Git diffs (`git apply` ready).
4. **Verifies** every generated patch by re-parsing the AST and validating security control invariants—driving posture from **5/100 to 100/100**.
5. **Explains** every finding clearly for student builders with **OWASP Top 10 for LLM Applications (2025)** lessons.

---

## 🏗️ LangGraph Multi-Agent Architecture

```text
                       ┌─────────────────────────┐
                       │   Target AI Agent Repo  │
                       │ (Local / GitHub / Code) │
                       └────────────┬────────────┘
                                    │
                                    ▼
                    ┌───────────────────────────────┐
                    │       1. Mapper Agent         │
                    │  Python AST Sink & Boundary   │
                    │  Discovery (Ignore Comments)  │
                    └───────────────┬───────────────┘
                                    │
                                    ▼
                    ┌───────────────────────────────┐
                    │       2. Auditor Agent        │
                    │  Evaluates Prompt, Shell, DB, │
                    │  & Network Egress Vectors     │
                    └───────────────┬───────────────┘
                                    │
                       ┌────────────┴────────────┐
         0 Findings    │                         │ >=1 Findings
       ┌───────────────┘                         └───────────────┐
       ▼                                                         ▼
┌──────────────┐                                 ┌───────────────────────────────┐
│     END      │                                 │       3. Patcher Agent        │
│ (Score: 100) │                                 │  Synthesizes Hardened Code &  │
└──────────────┘                                 │  Standard Unified Git Diffs   │
                                                 └───────────────┬───────────────┘
                                                                 │
                                                                 ▼
                                                 ┌───────────────────────────────┐
                                                 │       4. Verifier Agent       │
                                                 │  Re-Parses AST & Confirms     │
                                                 │  Controls Block Attack Vector │
                                                 └───────────────┬───────────────┘
                                                                 │
                                                                 ▼
                                                 ┌───────────────────────────────┐
                                                 │      5. Explainer Agent       │
                                                 │  Generates Student Academy    │
                                                 │  Cards (OWASP LLM Top 10)     │
                                                 └───────────────┬───────────────┘
                                                                 │
                                                                 ▼
                                                          ┌──────────────┐
                                                          │     END      │
                                                          └──────────────┘
🛡️ Threat Coverage (OWASP LLM Top 10 — 2025)IDCategoryOWASP MappingWhat ShieldForge DetectsAutomated Remediation & VerificationSF-001PROMPT_INJECTIONLLM01:2025 Prompt InjectionRaw untrusted input interpolated directly into system prompt templatesTag sanitization + <user_input> structural XML sandboxingSF-002EXCESSIVE_AGENCYLLM06:2025 Excessive AgencyUnrestricted subprocess.run(..., shell=True) or os.system in agent toolsEnforces strict ALLOWED_COMMANDS set + shell=False argument arraySF-003TOOL_MISUSELLM05:2025 Improper Output HandlingDynamic f-string SQL query construction in agent database toolsReplaces f-strings with parameterized ? tuple bindings + least-privilege columnsSF-004DATA_EXFILTRATIONLLM02:2025 Sensitive Info DisclosureUnbounded outbound webhook requests leaking runtime environment secretsEnforces HTTPS ALLOWED_DOMAINS via urlparse + strips secret tokens⚡ Quickstart (Run in 30 Seconds)1. Install in Virtual EnvironmentBashpython3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
2. Run the Interactive Web DashboardBashstreamlit run app.py
3. Run the Terminal CLI (Human Report or CI/CD JSON)Bash# Rich terminal report
shieldforge fixtures/vulnerable_support_agent

# Machine-readable JSON for CI pipelines
shieldforge fixtures/vulnerable_support_agent --json
4. Run the Automated Test SuiteBashpytest -v
📂 Repository StructurePlaintextShieldForge/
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
│       ├── cli.py                            # Terminal CLI runner & JSON exporter
│       └── agents/
│           ├── mapper.py                     # Agent 1: AST attack surface & trust boundary mapper
│           ├── auditor.py                    # Agent 2: Security auditor & posture scorer
│           ├── patcher.py                    # Agent 3: Remediation code & unified diff generator
│           ├── verifier.py                   # Agent 4: AST syntax & control invariant verifier
│           └── explainer.py                  # Agent 5: Student OWASP Top 10 educator
└── tests/                                    # 12 unit & end-to-end LangGraph tests
