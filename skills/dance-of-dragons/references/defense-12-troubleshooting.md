# 12 — Troubleshooting

Purpose: the failures you will actually hit, and the fix for each. Every entry names the
script, the symptom, and the cause.

## Scope

| Symptom | Cause | Fix |
|---|---|---|
| `scope.py` exits 11, "cannot parse" | tabs in the YAML, or a `#` inside a quoted value | use spaces; quote the value; run `validate` for the line |
| Every target denied | `allow` entries are CIDRs but you are passing hostnames | resolve first, or add the host entries |
| Wildcard does not match the apex | `*.acme.test` matches subdomains only, by design | add `acme.test` explicitly if intended |
| Guard allows a private IP unexpectedly | `internal: true` in the scope file | remove it, or list the ranges you mean |
| `filter` outputs nothing | targets piped with Windows line endings | `tr -d '\r'` before piping |
| `exec` refuses to run | `SCOPE_TARGETS` unset | set it, or use `check` mode explicitly |

## Lab

| Symptom | Cause | Fix |
|---|---|---|
| `restore` says digest unchanged | the image was mutated and re-committed | `snapshot` again after any intended image change |
| `restore` fails, container name in use | a stale container from a crashed run | `lab.sh drop <name>` then restore |
| `snapshot` records no digest | image was built locally and never pulled | `docker inspect --format '{{.Id}}'` is used as fallback; check `lab/state` |
| Container starts but ports differ | recorded port bindings not reapplied | restore reads `lab/state/<name>.json`; verify the file |

## Telemetry

| Symptom | Cause | Fix |
|---|---|---|
| No pcap | no `CAP_NET_RAW` or no permission | run with the capability, or accept the warning |
| Journal slice empty | `journalctl` restricted to `systemd-journal` group | add the operator to the group |
| `stop` hangs | tcpdump did not receive SIGTERM | `telemetry.sh stop --force` |
| Timestamps disagree | local time used somewhere | everything is UTC; check `TZ` is not forced in the shell |

## Findings and reporting

| Symptom | Cause | Fix |
|---|---|---|
| `finding.sh new` fails schema | missing `evidence` entry | add a file under `repro/` first |
| `report.sh build` skips a finding | status is `duplicate` or `false-positive` | intended; `--all` renders everything |
| Numbers in the report disagree | built before the last `dedupe --apply` | rebuild after dedupe, always |
| `evidence.sh verify` fails | a file changed after hashing | find the drift, record the reason, re-hash |
| Report has no executive summary | template not found | `report.sh` looks in `assets/`; check the skill was copied whole |

## Environment

| Symptom | Cause | Fix |
|---|---|---|
| `declare: -A: invalid option` | bash 3.2 on macOS | `brew install bash`, then use `/usr/local/bin/bash` |
| `sha256sum: command not found` | macOS | `shasum -a 256` is used automatically |
| Scripts not executable | copied without mode bits | `chmod +x scripts/*.sh` |
| `python3: command not found` | minimal container | install `python3`; `doctor.sh` names what is missing |
| PyYAML import error | not installed | not fatal; the built-in parser is used |
| Guard log not written | `EVIDENCE_DIR` not writable | `mkdir -p` it or set `EVIDENCE_DIR` |

## When a script fails mid-engagement

1. `scripts/defense/evidence.sh record script.fail script=<name> code=<n>` — record before fixing.
2. Read the last JSONL line in `actions.log`; it carries the arguments.
3. `scripts/defense/doctor.sh` — most failures are a missing optional tool.
4. `scripts/defense/selftest.sh` — proves whether the skill itself is intact or the environment is not.
5. If the failure could have touched a target, note it in `checkpoint.json` and tell the
   client contact before continuing.

## Reporting a bug in the skill

Include: script, `version:` from `SKILL.md`, the exact command, the last `actions.log` line,
and the output of `doctor.sh`. Open a private advisory, not a public issue (`SECURITY.md`).
