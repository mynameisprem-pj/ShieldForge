# ShieldForge

Local-first multi-agent system that discovers, attacks, and hardens other AI agents.

## Planned Pipeline
1. **Mapper Agent:** Discovers tools, prompts, and trust boundaries in a target agent repo or folder.
2. **Red-Team Agent:** Tests resilience against prompt injection, tool misuse, excessive agency, and data exfiltration.
3. **Patcher Agent:** Proposes concrete code/config hardening changes.
4. **Verifier Agent:** Re-runs checks to confirm fixes hold.
5. **Explainer Agent:** Produces clear security explanations tailored for students.
