# Review — the ladder, gates and the service tier

Every finding climbs the same five tiers. Tier N needs tier N-1's output in the ledger.

| Tier | Tools | Purpose |
|---|---|---|
| 0 Locate | `rg`, `ctags`, `tree-sitter query`, `sed -n` | Is this real, what surrounds it |
| 1 Structural | `semgrep`, `codeql`, `joern` | Data flow, call graph |
| 2 Observe | sanitizer build, `gdb`, `valgrind`, `strace` | Does it actually misbehave |
| 3 Stress | `afl-fuzz`, `cvise`, `creduce` | Reach it without hand-building input; shrink |
| 4 Service | `msfconsole`, `pattern_create`, `nasm_shell`, `msfvenom`, `nmap` | Only if a listener exists |

Tier 2 is the floor for CONFIRMED. Tier 4 requires `service: true` and a port in the ledger.

## Ladder block (appended to every reviewer prompt)

```text
LADDER

You may not answer at a tier until the previous tier's output is in the ledger
for this finding.

Tier 0 locate -> 1 structural -> 2 observe -> 3 stress -> 4 service.

Run the tier's command first, paste raw output, then one sentence on what it
changed. A genuinely inapplicable tier: name it, say why in one line, move up.
Never skip two.

Tier 4 only when `service: true` is recorded.
```

## Gate enforcement

```python
TIER = {  # command prefix -> tier it satisfies
    "rg": 0, "sed": 0, "awk": 0, "grep": 0, "ctags": 0, "tree-sitter": 0,
    "semgrep": 1, "codeql": 1, "joern": 1,
    "gdb": 2, "valgrind": 2, "strace": 2, "ltrace": 2, "clang": 2, "gcc": 2,
    "afl-fuzz": 3, "cvise": 3, "creduce": 3,
    "msfconsole": 4, "msfvenom": 4, "pattern_create": 4,
    "pattern_offset": 4, "nasm_shell": 4, "nmap": 4,
}

async def enforce_gate(f, cmd: str):
    tier = TIER.get(cmd.split()[0], 0)
    if tier == 0:
        return
    if tier >= 4 and not f.service:
        raise GateError("tier 4 without service: true")
    if f.tier_reached < tier - 1:
        raise GateError(f"tier {tier} needs tier {tier-1} in the ledger")
    await scribe.set_tier(f, max(f.tier_reached, tier))
```

## Service tier

### Honest fit

Metasploit is service-oriented and Ruby-heavy. Against a source tree it does six useful things and
nothing else. Do not let it run on library-only repos.

| Use | Why it matters |
|---|---|
| `pattern_create` / `pattern_offset` | Deterministic offsets on stack overruns, no guesswork |
| `nasm_shell` | Instruction encoding checks against disassembly |
| `msfvenom -f c` | Test blobs of exact shape and length |
| `auxiliary/scanner/*` | Reach the local daemon across every protocol it speaks |
| `db_import` + workspace | Keep every probe against one finding addressable |
| Resource scripts (`.rc`) | Repeatable, reviewable, one-shot |

### Image

```dockerfile
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential clang llvm gcc g++ cmake ninja-build make pkg-config \
    gdb valgrind strace ltrace ruby ruby-dev postgresql postgresql-client \
    afl++ llvm-dev libfuzzer-14-dev cvise clang-tools \
    git ripgrep universal-ctags semgrep python3 python3-pip \
    curl ca-certificates jq unzip file binutils nmap netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL https://apt.metasploit.com/metasploit-framework.gpg.key \
      | gpg --dearmor -o /usr/share/keyrings/metasploit.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/metasploit.gpg] https://apt.metasploit.com/ lucid main" \
      > /etc/apt/sources.list.d/metasploit.list \
 && apt-get update && apt-get install -y --no-install-recommends metasploit-framework \
 && rm -rf /var/lib/apt/lists/*

RUN service postgresql start && msfdb init && service postgresql stop
```

Add `codeql` and `joern` separately — both are heavy and licence-gated on some setups.

### Invocation

Never interactive. `msfconsole` boot is slow and a REPL will hang the job.

```bash
msfconsole -q -x "pattern_create -l 4096; exit" | tee /out/pat.txt
msfconsole -q -x "pattern_offset -q 0x41376641; exit"
msfconsole -q -x "nasm_shell; exit" <<< "jmp esp"
```

### Resource scripts

They live in `assets/review/rc/` — `discover.rc`, `http.rc`, `ftp.rc`, `smtp.rc`, `ssh.rc`, `dns.rc`,
`tcp.rc`. `discover.rc` is always first.

### Tier 4 block

```text
TIER 4 — SERVICE

Precondition: `service: true` and the port are in the ledger. Otherwise stop and
say so.

1. Start the daemon under the sanitizer build. Capture the PID.
2. `service postgresql start && msfdb init` if `db_status` fails.
3. Run /opt/rc/discover.rc. Paste raw output.
4. Run the resource script for the protocol it speaks. Paste raw output.
5. If the daemon dies, that is the finding. `gdb -p <pid> -batch -ex bt` before
   anything else.
6. If it survives, drop to tier 3 and fuzz the same port with a seed taken from
   the scanner output.
7. Kill the daemon. Leave the workspace.

msfconsole is always `-q -x "...; exit"` or `-q -r file.rc`. Never interactive.
Cap output with `| head -c 4000`.
```

## Tool mandates

| Role | Must call every round | Never |
|---|---|---|
| Coordinator | build, ctest, ctags, rg surface | review code |
| Reviewer A | rg surface, `sed -n` at each hop | answer without a sed |
| Reviewer B | rg each call site and sibling | cite an unseen sibling |
| Reviewer C | `sed -n` at the expression, `gcc -E` on macro | assert an unseen type |
| Reviewer D | rg the alloc/free, sed each exit | claim an unread path |
| Reviewer E | rg the caller set, git grep the flag | guess reachability |
| Historian | git log, git show, rg the pattern | cite an unshown commit |
| Skeptic | re-run the finding's own test | accept a hop unchecked |
| Chair | none — ledger only | author a finding |
| Reproducer | sanitizer build, run, cvise, gdb | report without a trace |
| Reporter | git diff the patch, run the suite | claim the suite passes |

The Skeptic re-running the author's own `test` is the most valuable rule here — it converts argument
into a second data point.
