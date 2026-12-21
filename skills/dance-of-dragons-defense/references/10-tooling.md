# 10 — Tooling

Purpose: one table of what the scripts expect, how it is pinned, and how it is installed.

## 1. Required

| Tool | Version | Used by | Notes |
|---|---|---|---|
| bash | 4.0+ | all scripts | macOS ships 3.2; `brew install bash` |
| python3 | 3.9+ | scope, dedupe, score, report, triage | standard library only |
| coreutils | any | hashing, dates | `sha256sum` or `shasum` |

## 2. Optional, detected at runtime

| Tool | Used by | Behaviour when absent |
|---|---|---|
| `docker` | `lab.sh` | container mode unavailable, says so |
| `nmap` | `inventory.sh ports` | falls back to `ss`/`netstat` for local only |
| `jq` | scripts that pretty-print | falls back to `python3 -m json.tool` |
| `tcpdump` | `telemetry.sh` | capture skipped with a warning |
| `journalctl` | `telemetry.sh` | journal slice skipped |
| `git` | provenance recording | commit recorded as `unknown` |
| PyYAML | `scope.py` | built-in parser used instead |

## 3. Install groups

`scripts/install.sh --profile <group>` installs a group. Groups are additive and idempotent.

| Group | Contents |
|---|---|
| `base` | python3, jq, curl, git, openssl, coreutils |
| `network` | nmap, tcpdump, dnsutils, whois, netcat |
| `http` | httpie, mitmproxy (for recording), ffuf |
| `cloud` | awscli, azure-cli, gcloud |
| `container` | docker cli, trivy, syft, grype, cosign |
| `docs` | pandoc, graphviz |

Defensive assessment groups (catalogued in `references/13-defensive-tooling.md`):

| Group | Contents | Serves |
|---|---|---|
| `posture` | checkdmarc, dnstwist, zlint, Zonemaster | external email/DNS/cert surface |
| `detection` | Suricata, YARA, yarGen, Loki, Elastic detection-rules, LOLDrivers, GuardDuty Tester | detection validation |
| `cloud-posture` | ScubaGoggles, Maester | cloud and SaaS config baselines |
| `vuln` | Vuls | host vulnerability detection |
| `hardening` | ansible-hardening | remediation under change control |
| `privacy` | Presidio | PII detection in evidence |

Each tool is read-only assessment, detection content, or remediation applied under change
control. None exploits, delivers a payload, steals or cracks a credential.

Pinned versions live in the group files under `scripts/install/groups/`. A floating version is
a reproducibility bug: the engagement must be repeatable in six months.

## 4. Version recording

```bash
scripts/evidence.sh record tools "$(python3 -c 'import platform;print(platform.python_version())')"
```

`doctor.sh --record` writes the full tool matrix into `inventory/tools.json`. The report's
appendix cites it, so a reader knows exactly what produced the evidence.

## 5. Rules

1. **No tool without a purpose.** If a reference does not use it, it is not in a group.
2. **No unpinned clone.** Every `git clone` records the commit; every `pip install` pins a
   version; every binary download carries a checksum.
3. **No tool run as a human identity.** Cloud CLIs run under the engagement role.
4. **Licence check.** Commercial tools need a licence record before use. The table in
   `scripts/install/groups/` marks licence class per tool.
5. **No auto-update during an engagement.** Version drift mid-engagement invalidates
   reproducibility. Update between engagements, then re-run `selftest.sh`.
6. **The denylist is enforced.** `assets/tool-denylist.txt` names the tool classes this
   harness refuses: exploitation frameworks, command-and-control, credential theft and
   password cracking. `selftest.sh` fails if any of them appears in an install group, so an
   offensive tool cannot be shipped by editing a group file alone. Where the scope guard
   decides *which targets*, the denylist decides *which tools*.

## 6. Anti-patterns

- Installing from `master` because the release is stale. Pin the commit instead.
- Adding a tool to a group without adding it to this table. `tests/structure.py` checks the
  two agree.
- Running the installer with `sudo` for a whole group when one package needed it.
- Letting the installer touch the system Python. Use a venv or `pipx`.
