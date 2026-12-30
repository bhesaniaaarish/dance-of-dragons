# 01 — Foundation

Purpose: the four things that make everything after this repeatable — scope file, guard,
lab, telemetry — plus the checkpoint that records them.

## 1. The scope file

`assets/defense/scope.yaml.example` is the schema. Minimum viable:

```yaml
engagement: acme-2026-q1
client: Acme Pvt Ltd
authorised_by: "name, role, date"
allow:
  - host: api.acme.test
    ports: [443]
  - cidr: 10.20.0.0/24
    ports: [22, 443, 8000-8100]
  - host: "*.staging.acme.test"
deny:
  - cidr: 10.20.0.0/28        # shared database subnet
  - host: payments.acme.test
windows:
  - days: [mon, tue, wed, thu, fri]
    hours: "09:00-19:00"
    tz: Asia/Kolkata
limits:
  max_rps: 5
  max_concurrency: 4
data:
  retention_days: 30
  personal_data: false
contacts:
  primary: "soc@acme.test"
  emergency: "+91-..."
```

Rules the validator enforces:

- `allow` must be non-empty; an empty allow list means nothing is in scope.
- a bare `*` or `0.0.0.0/0` is rejected; `*.example.com` is accepted but warns.
- every entry must carry at least one of `host`, `cidr`, `url`.
- `deny` entries are matched first and win.
- private ranges in `allow` warn unless the engagement declares `internal: true`.
- `windows` and `limits` are advisory to the guard, enforced by the operator's discipline and
  by `scope-guard.sh` rate notes; they are read by `inventory.sh` for scheduling.

## 2. The guard

Three modes:

```bash
scripts/defense/scope-guard.sh check api.acme.test 10.20.0.5:443 https://api.acme.test/v1
scripts/defense/scope-guard.sh filter < hosts.txt > in-scope.txt
SCOPE_TARGETS="api.acme.test" scripts/defense/scope-guard.sh exec -- nmap -p443 api.acme.test
```

Properties that matter:

- **Deny by default.** No match means exit 10.
- **Input shapes.** host, host:port, `[v6]:port`, URL with scheme/userinfo/query, CIDR.
  Normalisation strips scheme, userinfo, trailing dot, default port, and lowercases the host.
- **Deny first.** A deny CIDR beats an allow host inside it.
- **Every decision logged.** One JSONL line per target in `$EVIDENCE_DIR/scope.log`, with
  the matching rule and the reason.
- **Fail closed.** Unparseable scope file, missing file, or unreadable log directory all exit
  non-zero and refuse to run the wrapped command.

## 3. The lab

`lab.sh` manages one container per asset, labelled `dod.engagement` and `dod.asset`.

```bash
scripts/defense/lab.sh snapshot web     # records image digest + config into lab/state/web.json
scripts/defense/lab.sh restore  web     # removes the container, recreates it from the recorded
                                # image, asserts new container id, prints the digest
scripts/defense/lab.sh list
scripts/defense/lab.sh drop web
```

Why recreate instead of restart: a container that was mutated in place keeps its mutations in
the writable layer. `restore` removes the container and starts a fresh one from the recorded
image digest, then verifies:

1. the new container id differs from the old one;
2. the image digest equals the recorded digest;
3. the recorded environment, ports and mounts are reapplied.

VM mode (`lab.conf` with `driver: libvirt`) is deliberately a documented stub: this skill does
not ship hypervisor automation, and pretending it works is worse than saying so. For VMs, take
the snapshot with your platform tooling and record its identifier with
`scripts/defense/evidence.sh record lab.snapshot vm=<name> id=<snapshot-id>`.

## 4. Telemetry

```bash
scripts/defense/telemetry.sh start     # pcap (if permitted), journal slice, action log tail
scripts/defense/telemetry.sh status
scripts/defense/telemetry.sh stop      # closes files, prints paths and sizes
```

What is captured:

| Source | Path | Notes |
|---|---|---|
| Packet capture | `telemetry/<ts>.pcap` | needs `CAP_NET_RAW`; skipped with a warning otherwise |
| Journal slice | `telemetry/<ts>.journal` | `journalctl -o short-iso --since <start>` on stop |
| Action log | `actions.log` | every script invocation, JSONL |
| HTTP flows | `telemetry/http/<ts>.jsonl` | when `evidence.sh record http.*` is used by a proxy |

Timestamps are UTC ISO 8601 everywhere. The pcap is the highest-class data you will hold —
see `defense-00-doctrine.md` §6.

## 5. Checkpoints and burn-down

```bash
scripts/defense/checkpoint.sh init --window 5d
scripts/defense/checkpoint.sh phase baseline
scripts/defense/checkpoint.sh require baseline   # exit 1 unless the phase is recorded
scripts/defense/checkpoint.sh status             # elapsed, remaining, phases, gates
```

`checkpoint.json` is the engagement's clock and audit trail:

```json
{
  "engagement": "acme-2026-q1",
  "started": "2026-12-20T06:00:00Z",
  "window_hours": 120,
  "gates": {"G1_scope_valid": true, "G2_rollback_proven": false},
  "phases": [{"name": "baseline", "at": "2026-12-20T06:12:00Z"}]
}
```

`status` exits 1 when the window is exhausted, so a wrapper script can stop the run rather
than letting a phase overrun silently.

## 6. Order of operations

1. `doctor.sh` — know what you have.
2. `scope-init.sh` then edit, then `scope.py validate` (G1).
3. `lab.sh snapshot` + `lab.sh restore` once (G2).
4. `checkpoint.sh init` with the window, then `telemetry.sh start`.
5. Work the phases; `checkpoint.sh phase` at each boundary.
6. `evidence.sh hash` at the end of every phase, not just at the end.
