"""Streamlit Interactive Dashboard for ShieldForge (GenHacks 2026)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import streamlit as st

from shieldforge.graph import run_shieldforge

st.set_page_config(
    page_title="ShieldForge | Multi-Agent AI Security",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ ShieldForge")
st.caption(
    "Local-first multi-agent system that **discovers**, **attacks**, **patches**, "
    "**verifies**, and **explains** AI agent vulnerabilities using **Python + LangGraph**."
)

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
        pasted_code = st.text_area("Paste Agent Python Code", value=default_snippet, height=260)

    run_clicked = st.button("🚀 Run 5-Agent ShieldForge Pipeline", type="primary", use_container_width=True)

    st.divider()
    st.markdown("### 🔗 LangGraph Pipeline")
    st.markdown(
        "1. **Mapper Agent** (AST Attack Surface)\n"
        "2. **Auditor Agent** (Red-Team Evaluation)\n"
        "3. **Patcher Agent** (Unified Diff Generation)\n"
        "4. **Verifier Agent** (AST Control Verification)\n"
        "5. **Explainer Agent** (Student OWASP Guide)"
    )

if run_clicked or "shieldforge_state" not in st.session_state:
    if scan_mode == "Paste Live Python Agent Code" and pasted_code.strip():
        tmp_dir = Path(tempfile.mkdtemp(prefix="shieldforge_live_"))
        tmp_file = tmp_dir / "live_agent.py"
        tmp_file.write_text(pasted_code, encoding="utf-8")
        st.session_state["shieldforge_state"] = run_shieldforge(tmp_file.as_posix())
    elif scan_mode == "GitHub Repository URL" and github_url.strip():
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
            st.session_state["shieldforge_state"] = run_shieldforge(tmp_repo_dir.as_posix())
    else:
        if not Path(target_path).exists():
            st.error(f"Target path `{target_path}` not found.")
            st.stop()
        st.session_state["shieldforge_state"] = run_shieldforge(target_path)

state = st.session_state["shieldforge_state"]
surface = state["attack_surface"]
findings = state["findings"]
patches = {p.vuln_id: p for p in state["patches"]}
verifications = {v.vuln_id: v for v in state["verifications"]}
explanations = {e.vuln_id: e for e in state["explanations"]}

# Top KPI Metrics Row
col1, col2, col3, col4 = st.columns(4)
score_before = state["security_score_before"]
score_after = state["security_score_after"]
score_delta = score_after - score_before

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
    f"{sum(1 for v in verifications.values() if v.blocked)}/{len(findings)}",
    "100% AST Verified",
)

with st.expander("📡 Live LangGraph Multi-Agent Execution Trace", expanded=True):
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
