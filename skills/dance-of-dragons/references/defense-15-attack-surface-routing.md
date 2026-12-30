# 15 — Attack-surface, weakness and toolchain routing

Use this as a defensive routing index, not an attack playbook. Expand scope only from written authorization. Link the class to evidence, not to an assumed tool result.

## Coverage lenses

Inventory code, configuration and supplied artifacts across identity/authentication/authorization; memory and type safety; parsers, serialization and protocol state; input validation and output encoding; crypto/key management; filesystems and path/permission semantics; kernel/driver/IPC/sandbox; services and policy; network and application interfaces; cloud/container/CI; dependencies, models, prompts and build provenance; logging/privacy/recovery; AI agents and MCP; functional correctness, compatibility, availability and races. Keep known-exploited behavior references (ATT&CK) separate from weakness types (CWE), vendor advisories (CVE) and configuration controls.

## Route existing toolchain

- **Source and language findings:** Part 3 `dance-of-dragons-part-3`, including static rules, code review, local fixes, regression tests and owned-code fuzzing.
- **Assessment scope/evidence/lab:** Part 1 `defense-00` through `defense-14`; this skill's scope gate and rollback proof remain mandatory.
- **Third-party scanners and toolchain:** Part 2 `dance-of-dragons-part-2/references/tool-inventory.md` and `os-ai-toolchain.md`; only registered, pinned or explicitly waived tools, through existing gates.
- **Kali, Metasploit, ARTEX and fuzzers:** Use only under existing authorization, lab, snapshot, telemetry, time/resource limits and tool-specific gates. Class presence does not authorize execution. Do not use exploitation, payload, post-exploitation, persistence, evasion, denial-of-service or exfiltration workflows.

## Autonomous limits

Autonomous work may inventory, rank, run offline/static analysis and deterministic harnesses against owned code, compare versions, deduplicate and build a report. It must record planned methods and tool versions first, enforce scope, keep network disabled by default, preserve evidence, honor bounded resources and stop on any requirement for live access, credentials, state change, wider scope or unclear ownership. Human approval is required for high-impact actions. Unknown or inaccessible areas stay unassessed. A broad matrix and many scanners are not proof of complete detection.
