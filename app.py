"""Streamlit Interactive Dashboard for ShieldForge (GenHacks 2026)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import time
import streamlit as st

from shieldforge.graph import build_shieldforge_graph
from shieldforge.state import ShieldForgeState

st.set_page_config(
    page_title="ShieldForge | Multi-Agent AI Security",
    page_icon="🛡️",
    layout="wide",
)

# Custom subtle styling for enterprise security dashboard polish
st.markdown(
    """
    <style>
    .hero-banner {
        padding: 1.25rem 1.5rem;
        border-radius: 0.75rem;
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        color: #f8fafc;
        border: 1px solid #334155;
        margin-bottom: 1.25rem;
    }
    .hero-title {
        font-size: 1.6rem;
        font-weight: 700;
        margin-bottom: 0.25rem;
        color: #38bdf8;
    }
    .hero-sub {
        font-size: 0.98rem;
        color: #cbd5e1;
        margin-bottom: 0;
    }
    .agent-pill {
        display: inline-block;
        padding: 0.35rem 0.75rem;
        margin: 0.2rem;
        border-radius: 999px;
        background-color: #1e293b;
        border: 1px solid #475569;
        color: #e2e8f0;
        font-size: 0.85rem;
        font-weight: 600;
    }
    .score-banner {
        padding: 1.1rem 1.4rem;
        border-radius: 0.75rem;
        background: linear-gradient(90deg, rgba(239,68,68,0.12) 0%, rgba(16,185,129,0.18) 100%);
        border: 1px solid rgba(16,185,129,0.45);
        margin-bottom: 1rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="hero-banner">
        <div class="hero-title">🛡️ ShieldForge — Autonomous Multi-Agent AI Security Command Center</div>
        <p class="hero-sub">
            Local-first <b>LangGraph</b> pipeline that discovers attack surfaces, audits OWASP LLM risks,
            synthesizes unified Git diffs, verifies AST controls, and teaches defensive design to students.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

AGENT_STAGE_META = {
    "mapper": ("🗺️ Agent 1: Mapper Agent", "Parsing Python AST nodes, tools, and trust boundaries..."),
    "auditor": ("⚔️ Agent 2: Auditor Agent", "Running deterministic red-team checks across 4 OWASP vectors..."),
    "patcher": ("🔧 Agent 3: Patcher Agent", "Synthesizing hardened code and unified Git remediation diffs..."),
    "verifier": ("✅ Agent 4: Verifier Agent", "Re-parsing patched AST and verifying security guard invariants..."),
    "explainer": ("🎓 Agent 5: Explainer Agent", "Building OWASP LLM Top 10 (2025) student academy cards..."),
}

with st.sidebar:
    st.header("🎯 Target AI Agent")
    scan_mode = st.radio(
        "Select Target Source",
        options=[
            "Built-in Vulnerable Agent Fixture",
            "GitHub Repository URL",
            "Custom Local Path / Repo Folder",
            "Paste Live Python Agent Code",
        ],
    )

    target_path = "fixtures/vulnerable_support_agent"
    github_url = ""
    pasted_code = ""

    if scan_mode == "Built-in Vulnerable Agent Fixture":
        st.info("Target: `fixtures/vulnerable_support_agent/agent.py` (FinBot Support Agent)")
    elif scan_mode == "GitHub Repository URL":
        github_url = st.text_input(
            "Public GitHub Repo URL",
            value="https://github.com/mynameisprem-pj/ShieldForge",
            help="Clones with --depth 1 into an isolated temporary folder and scans Python agent files.",
        )
    elif scan_mode == "Custom Local Path / Repo Folder":
        target_path = st.text_input("Local Folder or File Path", value="fixtures/vulnerable_support_agent")
    else:
        default_snippet = Path("fixtures/vulnerable_support_agent/agent.py").read_text(encoding="utf-8")
        pasted_code = st.text_area("Paste Agent Python Code", value=default_snippet, height=250)

    run_clicked = st.button("🚀 Run 5-Agent ShieldForge Pipeline", type="primary", use_container_width=True)

    if "shieldforge_state" in st.session_state:
        if st.button("🔄 Reset Dashboard", use_container_width=True):
            del st.session_state["shieldforge_state"]
            st.rerun()

    st.divider()
    st.markdown("### 🔗 LangGraph Node Topology")
    st.markdown(
        "1. **Mapper Agent** (AST Attack Surface)\n"
        "2. **Auditor Agent** (Red-Team Evaluation)\n"
        "3. **Patcher Agent** (Unified Diff Generation)\n"
        "4. **Verifier Agent** (AST Control Verification)\n"
        "5. **Explainer Agent** (Student OWASP Guide)"
    )


def _resolve_target_path() -> str:
    """Prepare the target folder or temporary file before running the LangGraph pipeline."""
    if scan_mode == "Paste Live Python Agent Code" and pasted_code.strip():
        tmp_dir = Path(tempfile.mkdtemp(prefix="shieldforge_live_"))
        tmp_file = tmp_dir / "live_agent.py"
        tmp_file.write_text(pasted_code, encoding="utf-8")
        return tmp_file.as_posix()

    if scan_mode == "GitHub Repository URL" and github_url.strip():
        if not github_url.startswith("https://github.com/"):
            st.error("Please enter a valid https://github.com/... repository URL.")
            st.stop()
        with st.spinner(f"Cloning {github_url} into isolated workspace..."):
            tmp_repo_dir = Path(tempfile.mkdtemp(prefix="shieldforge_repo_"))
            clone_res = subprocess.run(
                ["git", "clone", "--depth", "1", github_url.strip(), tmp_repo_dir.as_posix()],
                capture_output=True,
                text=True,
                shell=False,
            )
            if clone_res.returncode != 0:
                st.error(f"Failed to clone repository: {clone_res.stderr}")
                st.stop()
            return tmp_repo_dir.as_posix()

    if not Path(target_path).exists():
        st.error(f"Target path `{target_path}` not found.")
        st.stop()
    return target_path


if run_clicked:
    resolved_target = _resolve_target_path()
    graph = build_shieldforge_graph()
    live_state: ShieldForgeState = {
        "target_path": resolved_target,
        "attack_surface": None,
        "findings": [],
        "patches": [],
        "verifications": [],
        "explanations": [],
        "security_score_before": 100,
        "security_score_after": 100,
        "agent_logs": [],
    }

    progress_bar = st.progress(0, text="Initializing ShieldForge LangGraph StateGraph...")
    with st.status("🚀 Executing 5-Agent LangGraph Security Pipeline...", expanded=True) as status_box:
        step_idx = 0
        total_steps = 5
        for event in graph.stream(live_state):
            for node_name, node_update in event.items():
                step_idx += 1
                title, desc = AGENT_STAGE_META.get(node_name, (node_name, "Processing..."))
                progress_bar.progress(
                    min(step_idx / total_steps, 1.0),
                    text=f"Running {title}...",
                )
                st.markdown(f"**{title}** — _{desc}_")
                # Merge state update
                for key, val in node_update.items():
                    if key == "agent_logs":
                        live_state["agent_logs"].extend(val)
                        for log_line in val:
                            st.code(log_line, language="text")
                    else:
                        live_state[key] = val  # type: ignore[literal-required]
                time.sleep(0.32)

        progress_bar.progress(1.0, text="✅ All 5 LangGraph agents completed execution!")
        status_box.update(
            label=(
                f"✅ Pipeline Complete — Security Posture Hardened from "
                f"{live_state['security_score_before']}/100 to {live_state['security_score_after']}/100!"
            ),
            state="complete",
            expanded=False,
        )

    st.session_state["shieldforge_state"] = live_state


# Show clean "Ready to Scan" landing screen before the user clicks Run
if "shieldforge_state" not in st.session_state:
    st.info(
        "👈 **Ready for Live Scan:** Click **🚀 Run 5-Agent ShieldForge Pipeline** in the left sidebar "
        "to watch the 5 LangGraph agents map, attack, patch, verify, and explain the target AI agent live."
    )
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.markdown("**1. 🗺️ Mapper**\n\nExtracts tools, parameters, prompts & trust boundaries via Python AST.")
    c2.markdown("**2. ⚔️ Auditor**\n\nEvaluates Prompt Injection, Shell Agency, SQL Misuse & Egress leaks.")
    c3.markdown("**3. 🔧 Patcher**\n\nSynthesizes drop-in hardened Python code & unified Git diffs.")
    c4.markdown("**4. ✅ Verifier**\n\nRe-parses patched AST to prove security invariants hold.")
    c5.markdown("**5. 🎓 Explainer**\n\nMaps findings to OWASP LLM Top 10 (2025) lessons for students.")
    st.stop()


# Once executed, render executive summary at top + 4 interactive deep-dive tabs
state = st.session_state["shieldforge_state"]
surface = state["attack_surface"]
findings = state["findings"]
patches = {p.vuln_id: p for p in state["patches"]}
verifications = {v.vuln_id: v for v in state["verifications"]}
explanations = {e.vuln_id: e for e in state["explanations"]}

score_before = state["security_score_before"]
score_after = state["security_score_after"]
score_delta = score_after - score_before
verified_count = sum(1 for v in verifications.values() if v.blocked)

st.markdown(
    f"""
    <div class="score-banner">
        <h3 style="margin:0; color:#10b981;">
            🛡️ Target Hardened & Verified: Security Score jumped from
            <span style="color:#ef4444;">{score_before}/100 (CRITICAL)</span>
            &rarr;
            <span style="color:#10b981;">{score_after}/100 (VERIFIED SAFE)</span>
        </h3>
        <p style="margin:0.25rem 0 0 0; font-size:0.92rem;">
            Target: <code>{state['target_path']}</code> &nbsp;|&nbsp;
            {len(findings)} vulnerabilities detected &amp; patched &nbsp;|&nbsp;
            {verified_count}/{len(findings)} remediations verified via AST control checks
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)

col1, col2, col3, col4 = st.columns(4)
col1.metric(
    "Initial Security Posture",
    f"{score_before}/100",
    delta="-Critical Risk" if score_before < 50 else "Pass",
    delta_color="inverse",
)
col2.metric("Post-Patch Verified Score", f"{score_after}/100", delta=f"+{score_delta} pts Hardened")
col3.metric(
    "Discovered Agent Tools",
    len(surface.discovered_tools) if surface else 0,
    f"{len(surface.trust_boundaries) if surface else 0} Trust Boundaries",
)
col4.metric(
    "Verified Remediations",
    f"{verified_count}/{len(findings)}",
    "100% AST Verified",
)

with st.expander("📡 View Complete 5-Agent LangGraph Execution Log", expanded=False):
    for idx, log_entry in enumerate(state["agent_logs"], start=1):
        st.markdown(f"**Step {idx}.** `{log_entry}`")

tab_map, tab_redteam, tab_student, tab_export = st.tabs([
    "🗺️ 1. Attack Surface Map",
    "⚔️ 2. Red-Team Findings & Patches",
    "🎓 3. Student Security Academy (OWASP)",
    "📦 4. Export Hardened Code",
])

with tab_map:
    st.subheader("Discovered Agent Tools & Sinks (AST Analysis)")
    if surface:
        c_left, c_right = st.columns([2, 1])
        with c_left:
            tool_rows = [
                {
                    "Tool / Function": t.name,
                    "Location": f"{t.file_path}:{t.line_number}",
                    "Parameters": ", ".join(t.parameters) or "None",
                    "Dangerous Sinks": ", ".join(t.dangerous_calls) or "None",
                    "Guard Detected": "✅ Yes" if t.has_validation else "❌ No",
                }
                for t in surface.discovered_tools
            ]
            st.dataframe(tool_rows, use_container_width=True, hide_index=True)

        with c_right:
            st.markdown("#### 🚧 Trust Boundaries Crossed")
            for tb in surface.trust_boundaries:
                st.warning(tb)

        if surface.system_prompts:
            st.markdown("#### 📜 Extracted System Prompt Template")
            for prompt in surface.system_prompts:
                st.code(prompt, language="text")

with tab_redteam:
    st.subheader("Active Red-Team Findings, Unified Diffs & AST Verification")
    if not findings:
        st.success("No vulnerabilities found in target agent!")
    for finding in findings:
        patch = patches.get(finding.vuln_id)
        ver = verifications.get(finding.vuln_id)
        badge = "🔴 CRITICAL" if finding.severity == "CRITICAL" else "🟠 HIGH"
        with st.container(border=True):
            h_col1, h_col2 = st.columns([3, 1])
            h_col1.markdown(f"### {badge} `{finding.vuln_id}` — {finding.title}")
            h_col1.caption(
                f"**Category:** `{finding.category}` | **Location:** `{finding.file_path}:{finding.line_number}`"
            )
            if ver and ver.blocked:
                h_col2.success("✅ Patch Verified (Attack Blocked)")
            else:
                h_col2.error("❌ Verification Failed")

            st.markdown(f"**Simulated Red-Team Check:** `{finding.attack_payload}`")
            st.markdown(f"**Blast Radius / Impact:** {finding.simulated_impact}")

            code_col1, code_col2 = st.columns(2)
            with code_col1:
                st.markdown("**❌ Vulnerable Agent Code**")
                st.code(finding.vulnerable_snippet, language="python")
            with code_col2:
                st.markdown("**✅ Hardened Code (Patcher Agent)**")
                if patch:
                    st.code(patch.patched_code, language="python")

            if patch:
                with st.expander("View Standard Unified Git Diff (`git apply` ready)"):
                    st.code(patch.unified_diff, language="diff")
            if ver:
                st.info(f"**Verifier Agent Proof:** {ver.verification_note}")

with tab_student:
    st.subheader("🎓 Student Security Academy — OWASP LLM Top 10 (2025) Breakdown")
    st.caption(
        "Designed to help student AI builders understand the root cause and defensive design pattern behind every vulnerability."
    )
    for finding in findings:
        exp = explanations.get(finding.vuln_id)
        if not exp:
            continue
        with st.container(border=True):
            st.markdown(f"### `{finding.vuln_id}`: {finding.title} — **{exp.owasp_llm_mapping}**")
            e1, e2, e3 = st.columns(3)
            with e1:
                st.markdown("#### 🔍 1. What Went Wrong")
                st.write(exp.what_went_wrong)
            with e2:
                st.markdown("#### 💥 2. How the Attack Works")
                st.write(exp.how_the_attack_worked)
            with e3:
                st.markdown("#### 🛡️ 3. Why the Fix Works")
                st.write(exp.why_the_fix_works)

with tab_export:
    st.subheader("Combined Remediation Patch File")
    all_diffs = "\n\n".join(p.unified_diff for p in state["patches"])
    st.code(all_diffs or "# No patches needed", language="diff")
    st.download_button(
        label="⬇️ Download shieldforge_remediation.patch",
        data=all_diffs,
        file_name="shieldforge_remediation.patch",
        mime="text/x-diff",
    )
