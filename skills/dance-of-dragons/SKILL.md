---
name: dance-of-dragons
description: Three harness skills, an upstream-review pipeline and one governed tool layer in a single package, for authorised security work only. defense is a repeatable, reversible, evidence-grade assessment harness — executable scope, rules-of-engagement pre-flight, proven rollback, telemetry, asset and identity inventory, finding validation without exploitation, deduplication, CVSS scoring, a detection coverage matrix with gap owners, evidence manifests, vendor advisories, client debriefs, report build and teardown. forge builds deterministic, sanitizer-instrumented fuzzing harnesses for source you control — scaffolding for seven languages, harness lint, dictionaries, corpus minimisation, crash triage, coverage gates and CI. toolchain is the mandatory tool layer — 208 security tools, MCP servers and skill libraries — Metasploit, Burp Suite, Kali, HexStrike, BloodHound, Shodan, VirusTotal, CVE intelligence, IDA Pro, Ghidra, JADX, Binary Ninja, radare2, Wireshark, Semgrep, Trail of Bits skills, Promptfoo, garak, SkillSpector, Snyk agent-scan, Cisco MCP Scanner, ARTEX and more — each behind a gate, a licence check, a scope check and an evidence ledger, with pinned commits, vendored licences and per-tool forbidden actions. review is an upstream-review pipeline for public open-source code — twelve roles across five review lenses plus a historian, a skeptic, a reproducer, a chair and an append-only ledger; clone at a pinned commit, build locally, find defects that crash or return wrong output, confirm them with a sanitizer trace and a reduced input, and report upstream with a patch. Use any half on its own. Authorised testing only, with no exploit weaponisation, no command and control, no evasion, no persistence, no exfiltration, no anti-forensics.
license: MIT
version: 2.22.0
---

# Dance of Dragons

Three harnesses, a review pipeline and a tool layer, one skill. Pick the half you need; the routers below never mix.

A harness makes a surface **exercisable, observable, reversible and safe**. That sentence is the
whole doctrine. `defense` proves a finding is real without weaponising it. `forge` fuzzes code you
own. `toolchain` is the only half that starts third-party tooling, and it starts it through one
wrapper that checks a gate, a licence, a scope and a ledger first. `review` reads public source,
builds it in a sandbox and reports upstream with a patch.

| Half | What it does | Use when |
|---|---|---|
| **defense** | Assesses an estate you own or are authorised to test | You need scope enforcement, a disposable lab, telemetry, evidence and a report |
| **forge** | Fuzzes source code you control | You need a deterministic harness, a corpus, triage and a coverage gate |
| **toolchain** | Drives 208 real tools under gate, licence and ledger | You want an agent to run actual tooling without losing control of it |
| **review** | Reads public open-source code at a pinned commit, builds it locally, reports defects upstream with a patch | You want a finding that stands on a sanitizer trace and a reduced input |

## Non-goals (all halves)

No exploit weaponisation, no working payloads, no 0-day development, no chain beyond one validated
proof of concept. No command and control, implants, persistence or lateral movement. No evasion,
obfuscation, log tampering or anti-forensics. No exfiltration or bulk collection. No denial of
service. Validation in `defense` means proving a finding is real **without exploiting it**. A tool
in `toolchain` is not an authorisation; the rules of engagement are. `review` touches no live
system: it clones public code, builds it in a sandbox, and a finding is a trace, an input and a patch —
never an exploit against a deployed service.

---

## Start here — defense

```bash
scripts/defense/doctor.sh                              # what the host has
scripts/defense/scope-init.sh acme 2026-q1             # scope.yaml from the template
$EDITOR scope.yaml                                     # allow, deny, windows, limits
scripts/defense/scope.py --scope scope.yaml validate   # gate G1
scripts/defense/lab.sh snapshot web                    # gate G2 needs a restore
scripts/defense/lab.sh restore web                     # proves rollback
scripts/defense/checkpoint.sh init --window 5d
scripts/defense/telemetry.sh start
```

Two gates are enforced in code, not etiquette:

| Gate | Check | Blocks |
|---|---|---|
| G1 scope valid | `scripts/defense/scope.py --scope scope.yaml validate` exits 0 | every command that touches a target |
| G2 rollback proven | `scripts/defense/lab.sh restore <name>` recorded | any change to a lab asset |

### Defense router

| Task | Open |
|---|---|
| Authorisation, RoE, data handling, retention, law | `references/defense-00-doctrine.md` |
| Scope file, guard, lab, telemetry, checkpoints, burn-down | `references/defense-01-foundation.md` |
| Passive OSINT, active discovery, asset and endpoint inventory | `references/defense-02-discovery.md` |
| Proving a finding without exploitation, evidence sufficiency | `references/defense-03-validation.md` |
| Cloud posture, IAM graph, logging coverage | `references/defense-04-cloud-identity.md` |
| Containers, Kubernetes, CI/CD, supply chain, SBOM | `references/defense-05-containers-cicd.md` |
| Web, API, auth matrix, rate limits, OWASP mapping | `references/defense-06-appsec.md` |
| Detection validation, purple-team runs, ATT&CK, MTTD, coverage matrix, gap owners | `references/defense-07-detection-validation.md` |
| Evidence bundle, chain of custody, finding schema, report, advisory, debrief | `references/defense-08-evidence-report.md` |
| Teardown, credential rotation, artefact purge, sign-off | `references/defense-09-cleanup.md` |
| Tool inventory, pinned versions, install groups | `references/defense-10-tooling.md` |
| Compliance mapping (ISO 27001, SOC 2, PCI DSS, NIST, India) | `references/defense-11-compliance.md` |
| When a script fails | `references/defense-12-troubleshooting.md` |
| "What am I even looking at?" | `assets/defense/asset-selector.md` |

### Defense commands

| Command | Does |
|---|---|
| `scripts/defense/scope-guard.sh check\|filter\|exec` | the only path to a target; deny wins, every decision logged |
| `scripts/defense/lab.sh snapshot\|restore\|list\|drop` | container lab; restore recreates and verifies the digest |
| `scripts/defense/telemetry.sh start\|stop\|status` | pcap, journal slice, action log |
| `scripts/defense/inventory.sh hosts\|ports\|endpoints\|identities` | JSONL inventory, scope-checked |
| `scripts/defense/finding.sh new\|list\|update\|close\|validate` | schema-validated findings |
| `scripts/defense/dedupe.py` | collapse duplicates by fingerprint |
| `scripts/defense/score.py` | CVSS v3.1 base plus business-context priority |
| `scripts/defense/evidence.sh record\|hash\|verify\|bundle` | manifest, verification, sealed bundle |
| `scripts/defense/coverage.sh record\|summary\|gaps` | detection coverage matrix, rate, median MTTD, gap owners |
| `scripts/defense/report.sh init\|build` | engagement tree and Markdown report |
| `scripts/defense/checkpoint.sh init\|phase\|require\|status` | phases and time burn-down |
| `scripts/defense/cleanup.sh [--apply]` | teardown checklist, dry-run by default |
| `scripts/defense/install.sh --profile <group>` | pinned, dry-runnable tool install |
| `scripts/defense/selftest.sh` | end-to-end exercise in a throwaway directory |

### Defense phases

```
authorise ─> baseline ─> discover ─> validate ─> evidence ─> report ─> restore
    G1          G2          │            │            │          │         │
                            └── inventory ┘            └─ dedupe ─┘         │
                                                          score             └─ sign-off
```

Done when: scope archived, every phase recorded with `restore` last, every finding has evidence and
a score, the coverage matrix is complete with an owner against every gap, the manifest verifies, the
report is built from the tree, the debrief is held, teardown is signed, credentials are rotated and
the retention date is written down.

---

## Start here — forge

```bash
scripts/forge/doctor.sh                                  # compilers, sanitizers, fuzzers
scripts/forge/forge-init.sh c parse_thing ./src/parse.c  # scaffold harness, dict, Dockerfile, CI
scripts/forge/harness-lint.py fuzz/parse_thing_fuzz.c    # non-determinism and isolation smells
scripts/forge/dict-build.py ./build/parse_thing -o fuzz/parse_thing.dict
scripts/forge/bench.sh --runs 10 -- ./build/parse_thing_fuzz -runs=0
```

If `bench.sh` reports variance, fix the harness before a long campaign. A flaky harness produces
unreproducible crashes, and an unreproducible crash is a lost week.

### Forge router

| Task | Open |
|---|---|
| Doctrine, the contract, when not to fuzz | `references/forge-00-doctrine.md` |
| Attack surface, entry points, input model | `references/forge-01-target-analysis.md` |
| Harness patterns per language, isolation, stubbing | `references/forge-02-harness-patterns.md` |
| ASan, UBSan, MSan, TSan, KASAN, flags, false positives | `references/forge-03-sanitizers.md` |
| libFuzzer, AFL++, honggfuzz, Jazzer, Atheris, Go | `references/forge-04-fuzzers.md` |
| Coverage: sancov, llvm-cov, gcov, per-input maps, gates | `references/forge-05-coverage.md` |
| Corpus design, dictionaries, grammars | `references/forge-06-corpus-dictionary.md` |
| Triage: dedup, minimisation, root cause, severity | `references/forge-07-triage.md` |
| CI: budgeted runs, regression corpus, artefacts | `references/forge-08-ci.md` |
| Determinism, pinning, replaying an old crash | `references/forge-09-reproducibility.md` |
| Metrics, budgets, anti-patterns | `references/forge-10-metrics-antipatterns.md` |
| Nothing crashes, or everything does | `references/forge-11-troubleshooting.md` |

### Forge commands

| Command | Does |
|---|---|
| `scripts/forge/forge-init.sh LANG NAME TARGET` | scaffold `fuzz/`, dict, Dockerfile, CI, ANALYSIS.md |
| `scripts/forge/harness-lint.py FILE...` | clock, RNG, network, threads, env, unbounded reads, missing size guard |
| `scripts/forge/dict-build.py TARGET` | dictionary from a binary or a source tree |
| `scripts/forge/seed-gen.py GRAMMAR` | deterministic structured seeds |
| `scripts/forge/corpus-min.py DIR` | collapse duplicates, or keep one seed per coverage set |
| `scripts/forge/triage.py DIR...` | normalise stacks, group duplicates, rank, write crash records |
| `scripts/forge/cov-report.sh --lcov FILE` | coverage summary and threshold gate |
| `scripts/forge/bench.sh -- CMD` | execution rate, variance, flake detection |
| `scripts/forge/selftest.sh` | end-to-end exercise in a throwaway project |

Done when: the harness reaches the intended entry point (verified by coverage), a sanitizer build is
clean on the seed corpus, the lint is clean or explained, `bench.sh` shows under 1% variance, corpus
and dictionary are committed and minimal, the coverage gate is in CI, every crash is triaged, and the
regression corpus holds one input per bug.

---

## Start here — toolchain

```bash
scripts/toolchain/tool-doctor.sh                    # all 208: present, missing, waived
scripts/toolchain/tool-fetch.sh --all               # materialise every pinned upstream at its commit
scripts/toolchain/tool-debs.sh --list               # which pkg: tools have a Debian archive to cache
scripts/toolchain/matrix.py --check                 # matrix agrees with the registry
scripts/toolchain/matrix.py --md > capability.md    # the client-facing table
cp assets/toolchain/toolchain.yaml.example toolchain.yaml
$EDITOR toolchain.yaml                              # waivers, key names, source addresses
SCOPE_TARGETS="api.acme.test" scripts/toolchain/tool-run.sh semgrep-mcp -- <command from the README>
```

All 208 tools are **mandatory**. `tool-doctor.sh` fails on any that is missing and unwaived. A waiver
needs five fields — `tool`, `reason`, `approved_by`, `date`, `expires` — is enforced on expiry, is
printed on every doctor run, and goes into the evidence bundle. A waiver is a decision someone
signed, not a setting.

### The 208 tools

| # | Tool | Transport | Tier | Gate |
|---|---|---|---|---|
| 901 | dnsrecon | `cli` | `core` | `G1` |
| 902 | dnsenum | `cli` | `core` | `G1` |
| 903 | dnsmap | `cli` | `core` | `G1` |
| 904 | fierce | `cli` | `core` | `G1` |
| 905 | dnstwist | `cli` | `core` | `G1` |
| 906 | theHarvester | `cli` | `core` | `G1` |
| 907 | amass | `cli` | `core` | `G1` |
| 908 | subfinder | `cli` | `core` | `G1` |
| 909 | recon-ng | `cli` | `core` | `G1` |
| 910 | spiderfoot | `cli` | `core` | `G1` |
| 911 | metagoofil | `cli` | `core` | `G1` |
| 912 | sherlock | `cli` | `core` | `G1` |
| 913 | nmap | `cli` | `core` | `G1` |
| 914 | masscan | `cli` | `core` | `G2` |
| 915 | netdiscover | `cli` | `core` | `G1` |
| 916 | hping3 | `cli` | `core` | `G2` |
| 917 | p0f | `cli` | `core` | `G1` |
| 918 | enum4linux-ng | `cli` | `core` | `G1` |
| 919 | smbmap | `cli` | `core` | `G1` |
| 920 | sslscan | `cli` | `core` | `G1` |
| 921 | testssl.sh | `cli` | `core` | `G1` |
| 922 | whatweb | `cli` | `core` | `G1` |
| 923 | nikto | `cli` | `core` | `G1` |
| 924 | nuclei | `cli` | `core` | `G1` |
| 925 | gvm | `cli` | `core` | `G1` |
| 926 | searchsploit | `cli` | `core` | `G1` |
| 927 | wapiti | `cli` | `core` | `G1` |
| 928 | zaproxy | `cli` | `core` | `G1` |
| 929 | burpsuite | `cli` | `core` | `G1` |
| 930 | wpscan | `cli` | `core` | `G1` |
| 931 | subjack | `cli` | `core` | `G1` |
| 932 | ffuf | `cli` | `core` | `G1` |
| 933 | gobuster | `cli` | `core` | `G1` |
| 934 | feroxbuster | `cli` | `core` | `G1` |
| 935 | wfuzz | `cli` | `core` | `G2` |
| 936 | sqlmap | `cli` | `core` | `G2` |
| 937 | commix | `cli` | `core` | `G2` |
| 938 | xsstrike | `cli` | `core` | `G2` |
| 939 | beef-xss | `cli` | `core` | `G2` |
| 940 | oscanner | `cli` | `core` | `G1` |
| 941 | sidguesser | `cli` | `core` | `G1` |
| 942 | tnscmd10g | `cli` | `core` | `G1` |
| 943 | sqlitebrowser | `cli` | `core` | `G1` |
| 944 | hashid | `cli` | `core` | `G1` |
| 945 | seclists | `cli` | `core` | `G1` |
| 946 | crunch | `cli` | `core` | `G2` |
| 947 | cewl | `cli` | `core` | `G2` |
| 948 | hashcat | `cli` | `core` | `G2` |
| 949 | john | `cli` | `core` | `G2` |
| 950 | hydra | `cli` | `core` | `G2` |
| 951 | ncrack | `cli` | `core` | `G2` |
| 952 | mimikatz | `cli` | `core` | `G2` |
| 953 | airmon-ng | `cli` | `core` | `G1` |
| 954 | airodump-ng | `cli` | `core` | `G1` |
| 955 | aircrack-ng | `cli` | `core` | `G2` |
| 956 | aireplay-ng | `cli` | `core` | `G2` |
| 957 | kismet | `cli` | `core` | `G1` |
| 958 | hcxdumptool | `cli` | `core` | `G2` |
| 959 | reaver | `cli` | `core` | `G2` |
| 960 | wifite | `cli` | `core` | `G2` |
| 961 | mdk4 | `cli` | `core` | `G2` |
| 962 | wifiphisher | `cli` | `core` | `G2` |
| 963 | airgeddon | `cli` | `core` | `G2` |
| 964 | bluelog | `cli` | `core` | `G1` |
| 965 | bluesnarfer | `cli` | `core` | `G2` |
| 966 | nfc-list | `cli` | `core` | `G1` |
| 967 | mfoc | `cli` | `core` | `G2` |
| 968 | proxmark3 | `cli` | `core` | `G2` |
| 969 | hackrf | `cli` | `core` | `G2` |
| 970 | gnuradio | `cli` | `core` | `G1` |
| 971 | ghidra | `cli` | `core` | `G1` |
| 972 | radare2 | `cli` | `core` | `G1` |
| 973 | rizin | `cli` | `core` | `G1` |
| 974 | cutter | `cli` | `core` | `G1` |
| 975 | gdb | `cli` | `core` | `G1` |
| 976 | apktool | `cli` | `core` | `G1` |
| 977 | jadx | `cli` | `core` | `G1` |
| 978 | binwalk | `cli` | `core` | `G1` |
| 979 | afl-fuzz | `cli` | `core` | `G2` |
| 980 | metasploit-framework | `cli` | `core` | `G2` |
| 981 | msfconsole | `cli` | `core` | `G2` |
| 982 | msfvenom | `cli` | `core` | `G2` |
| 983 | armitage | `cli` | `core` | `G2` |
| 984 | msfpc | `cli` | `core` | `G2` |
| 985 | evil-winrm | `cli` | `core` | `G2` |
| 986 | wireshark | `cli` | `core` | `G1` |
| 987 | tshark | `cli` | `core` | `G1` |
| 988 | tcpdump | `cli` | `core` | `G1` |
| 989 | mitmproxy | `cli` | `core` | `G2` |
| 990 | macchanger | `cli` | `core` | `G2` |
| 991 | dsniff | `cli` | `core` | `G2` |
| 992 | ettercap | `cli` | `core` | `G2` |
| 993 | bettercap | `cli` | `core` | `G2` |
| 994 | responder | `cli` | `core` | `G2` |
| 995 | lynis | `cli` | `core` | `G1` |
| 996 | unix-privesc-check | `cli` | `core` | `G1` |
| 997 | pspy | `cli` | `core` | `G2` |
| 998 | linpeas | `cli` | `core` | `G2` |
| 999 | bloodhound | `cli` | `core` | `G2` |
| 1000 | impacket-scripts | `cli` | `core` | `G2` |
| 1001 | chisel | `cli` | `core` | `G2` |
| 1002 | xfreerdp3 | `cli` | `core` | `G1` |
| 1003 | netexec | `cli` | `core` | `G2` |
| 1004 | weevely | `cli` | `core` | `G2` |
| 1005 | powersploit | `cli` | `core` | `G2` |
| 1006 | autopsy | `cli` | `core` | `G1` |
| 1007 | sleuthkit | `cli` | `core` | `G1` |
| 1008 | foremost | `cli` | `core` | `G1` |
| 1009 | bulk-extractor | `cli` | `core` | `G1` |
| 1010 | ewf-tools | `cli` | `core` | `G1` |
| 1011 | regripper | `cli` | `core` | `G1` |
| 1012 | exiftool | `cli` | `core` | `G1` |
| 1013 | cherrytree | `cli` | `core` | `G1` |
| 1014 | cutycapt | `cli` | `core` | `G1` |
| 1015 | faraday | `cli` | `core` | `G1` |
| 1016 | pipal | `cli` | `core` | `G2` |
| 1017 | set | `cli` | `core` | `G2` |
| 1018 | gophish | `cli` | `core` | `G2` |
| 1019 | king-phisher | `cli` | `core` | `G2` |
| 1020 | evilginx2 | `cli` | `core` | `G2` |
| 01 | HexStrike AI | `mcp-stdio` | `core` | `G2` |
| 02 | Claude-Red | `skills` | `skills` | `G1` |
| 03 | Pentest AI Agents | `skills` | `skills` | `G1` |
| 04 | Burp AI Agent | `mcp-http` | `licensed` | `G1` |
| 05 | Kali MCP Server | `mcp-stdio` | `core` | `G2` |
| 06 | Metasploit MCP | `mcp-stdio` | `core` | `G3` |
| 07 | Mobile Security Framework (MobSF) | `cli` | `core` | `G2` |
| 08 | PingCastle | `cli` | `core` | `G2` |
| 09 | Claude-OSINT | `skills` | `skills` | `G1` |
| 10 | CVE MCP Server | `mcp-stdio` | `core` | `G1` |
| 11 | MCP for Security | `mcp-stdio` | `core` | `G1` |
| 12 | BloodHound MCP | `mcp-stdio` | `core` | `G2` |
| 13 | Shodan MCP | `mcp-stdio` | `api` | `G2` |
| 14 | VirusTotal MCP | `mcp-stdio` | `api` | `G2` |
| 17 | IntelOwl | `cli` | `core` | `G2` |
| 20 | Can I Take Over XYZ | `skills` | `skills` | `G1` |
| 21 | ICS Security Tools | `skills` | `skills` | `G1` |
| 22 | IDA Pro MCP | `mcp-stdio` | `licensed` | `G2` |
| 23 | GhidraMCP | `mcp-http` | `core` | `G2` |
| 24 | JADX AI MCP | `mcp-stdio` | `core` | `G2` |
| 25 | WireMCP | `mcp-stdio` | `core` | `G2` |
| 26 | Binary Ninja MCP | `mcp-stdio` | `licensed` | `G2` |
| 27 | radare2 MCP | `mcp-stdio` | `core` | `G2` |
| 28 | capa | `cli` | `core` | `G1` |
| 29 | EMBA | `cli` | `core` | `G2` |
| 30 | Cybersecurity Skills | `skills` | `skills` | `G1` |
| 31 | Trail of Bits Skills | `skills` | `skills` | `G1` |
| 32 | Security Review | `cli` | `core` | `G1` |
| 33 | Pentest Agents | `skills` | `skills` | `G1` |
| 34 | Bug Bounty Prompts | `skills` | `skills` | `G1` |
| 35 | Semgrep MCP | `mcp-stdio` | `core` | `G1` |
| 36 | zizmor | `cli` | `core` | `G1` |
| 37 | SkillSpector | `cli` | `core` | `G1` |
| 38 | Promptfoo | `cli` | `core` | `G1` |
| 39 | garak | `cli` | `core` | `G1` |
| 40 | Agent Scan | `cli` | `core` | `G1` |
| 41 | MCP Scanner | `cli` | `core` | `G1` |
| 42 | Awesome MCP Security | `skills` | `skills` | `G1` |
| 43 | Prowler | `cli` | `core` | `G1` |
| 44 | ScoutSuite | `cli` | `core` | `G1` |
| 45 | Trivy | `cli` | `core` | `G1` |
| 46 | kube-bench | `cli` | `core` | `G1` |
| 47 | Checkov | `cli` | `core` | `G1` |
| 48 | Cartography | `cli` | `core` | `G1` |
| 49 | Kubescape | `cli` | `core` | `G1` |
| 50 | Falco | `cli` | `core` | `G2` |
| 51 | ScubaGear | `cli` | `core` | `G1` |
| 52 | ScubaGoggles | `cli` | `licensed` | `G1` |
| 53 | Maester | `cli` | `licensed` | `G1` |
| 54 | GuardDuty Tester | `cli` | `api` | `G2` |
| 55 | cloud_enum | `cli` | `core` | `G1` |
| 56 | Kyverno | `cli` | `core` | `G2` |
| 57 | Gatekeeper | `cli` | `core` | `G2` |
| 58 | ROADtools | `cli` | `core` | `G1` |
| 59 | OWASP ZAP | `cli` | `core` | `G1` |
| 62 | testssl.sh | `cli` | `core` | `G1` |
| 63 | Schemathesis | `cli` | `core` | `G2` |
| 65 | checkdmarc | `cli` | `core` | `G1` |
| 66 | Vuls | `cli` | `core` | `G1` |
| 67 | Ansible Hardening | `cli` | `core` | `G2` |
| 68 | zlint | `cli` | `core` | `G1` |
| 69 | Zonemaster | `cli` | `core` | `G1` |
| 70 | PayloadsAllTheThings | `skills` | `core` | `G1` |
| 71 | Nuclei Templates | `skills` | `core` | `G1` |
| 72 | GraphQL Cop | `cli` | `core` | `G1` |
| 73 | websocat | `cli` | `core` | `G1` |
| 74 | Subdominator | `cli` | `core` | `G1` |
| 75 | Gitleaks | `cli` | `core` | `G1` |
| 76 | Syft | `cli` | `core` | `G1` |
| 77 | Grype | `cli` | `core` | `G1` |
| 78 | TruffleHog | `cli` | `core` | `G1` |
| 79 | Cosign | `cli` | `core` | `G1` |
| 80 | Presidio | `cli` | `core` | `G1` |
| 81 | Atomic Red Team | `cli` | `core` | `G3` |
| 82 | Sigma | `skills` | `skills` | `G1` |
| 83 | OWASP WSTG | `skills` | `skills` | `G1` |
| 84 | OWASP ASVS | `skills` | `skills` | `G1` |
| 85 | Hayabusa | `cli` | `core` | `G1` |
| 86 | ComplianceAsCode | `cli` | `core` | `G2` |
| 87 | Elastic Detection Rules | `cli` | `core` | `G1` |
| 88 | YARA Rules | `skills` | `skills` | `G1` |
| 89 | Loki | `cli` | `core` | `G1` |
| 90 | DMARC Report Parser | `cli` | `core` | `G1` |
| 91 | yarGen | `cli` | `core` | `G1` |
| 92 | LOLDrivers | `cli` | `core` | `G1` |
| 93 | Suricata | `cli` | `core` | `G2` |
| 94 | DeTTECT | `cli` | `core` | `G1` |
| 95 | ARTEX | `cli` | `core` | `G3` |

Tiers: 186 `core` tools install from public sources; 5 need a commercial seat or a live tenant you already hold (Burp Suite, IDA Pro, Binary Ninja, M365/Entra, Google Workspace); 3 need a key or cloud credentials (Shodan, VirusTotal, AWS); 14 are prompt bundles with nothing to run. Nothing in this package supplies a licence or a key.

### Toolchain router

| Task | Open |
|---|---|
| Authorisation, tiers, gates, waivers, the ledger, law | `references/toolchain-00-doctrine.md` |
| Testing frameworks: HexStrike, Claude-Red, Pentest AI Agents, Burp, Kali, Metasploit | `references/toolchain-01-security-testing.md` |
| Recon and OSINT: Claude-OSINT, CVE, MCP for Security, BloodHound, Shodan, VirusTotal | `references/toolchain-02-recon-osint.md` |
| Reverse engineering: IDA, Ghidra, JADX, WireMCP, Binary Ninja, radare2 | `references/toolchain-03-reverse-engineering.md` |
| Code security: Cybersecurity Skills, Trail of Bits, Security Review, Pentest Agents, Bug Bounty Prompts, Semgrep | `references/toolchain-04-code-security.md` |
| AI and MCP security: SkillSpector, Promptfoo, garak, Agent Scan, MCP Scanner, Awesome MCP Security | `references/toolchain-05-ai-mcp-security.md` |
| Cloud and containers: Prowler, ScoutSuite, Trivy, kube-bench, Checkov | `references/toolchain-07-cloud-containers.md` |
| Web and host: ZAP, Nuclei, Nikto, testssl.sh | `references/toolchain-08-web-host.md` |
| Secrets and supply chain: Gitleaks, Syft, Grype | `references/toolchain-09-secrets-sbom.md` |
| Detection and standards: Atomic Red Team, Sigma, OWASP WSTG, OWASP ASVS | `references/toolchain-10-detection-standards.md` |
| The engine: ARTEX | `references/toolchain-06-engine.md` |
| Kali toolset (120 tools, usage notes) | `references/toolchain-11-kali-toolset.md` |
| Kali module (the 120 registry rows) | `references/toolchain-12-kali.md` |
| One tool in detail (208 pages) | `assets/toolchain/tools/<slug>/REFERENCE.md` |
| The machine-readable matrix | `assets/toolchain/capability-matrix.csv` |
| Provenance, pins, licences | `assets/toolchain/pins.json`, `vendor/toolchain/NOTICES.md` |

### Toolchain commands

| Command | Does |
|---|---|
| `scripts/toolchain/tool-doctor.sh [--strict\|--md] [SLUG]` | all 208: present, missing, waived, licence gaps |
| `scripts/toolchain/tool-run.sh SLUG -- CMD` | tier → gate → scope → ledger, then run; no `--force` |
| `scripts/toolchain/tool-run.sh SLUG --check` | would this run be allowed, and why not |
| `scripts/toolchain/tool-fetch.sh SLUG [--check\|--bump]` | clone at the pinned commit and verify the SHA |
| `scripts/toolchain/tool-debs.sh [SLUG...\|--list]` | cache the Debian archive for every `pkg:` tool into `vendor/toolchain/<slug>/deb/` |
| `scripts/toolchain/matrix.py [--check\|--md\|--json]` | read, validate or render the capability matrix |
| `scripts/toolchain/selftest.sh` | 25 checks: refusals, waivers, ledger, scope integration |
| `scripts/toolchain/autopilot.sh plan\|run --profile auto\|all` | doctor → fetch → matrix → plan → seal, unattended |

### Gates

| Gate | Proven by | Tools at this gate |
|---|---|---|
| **G1** | scope file validates, target inside it | reads, replays and scans inside the agreed rate; no state change |
| **G2** | G1 + `lab.sh restore` recorded, container id changed | anything that changes state or drives a live session |
| **G3** | G2 + telemetry running + evidence checkpoint | exploitation-adjacent and autonomous work: Metasploit, ARTEX, attack simulation |

`tool-run.sh` reads the gate from `capability-matrix.csv`. It refuses, and logs the refusal as
`tool.deny`, when the gate is closed, the licence is absent, a `$SCOPE_TARGETS` entry is denied, or
the target list is empty. Every run writes `phase=start` and `phase=end` lines to
`evidence/actions.log` and tees output to `evidence/toolchain/<slug>.log`.

Done when: `tool-doctor.sh --strict` exits 0 or every gap carries a signed unexpired waiver, the
matrix validates, every run has a ledger line, every finding cites one, and `NOTICES.md` ships with
any redistribution.

---

---

## Start here — review

Reads public open-source code at a pinned commit, builds it locally, and looks for defects that
crash, return wrong output, or read/write past a buffer. Reports upstream with a patch. Nothing
external is touched.

```bash
git clone --depth=1 --no-single-branch "$URL" /work/repo && cd /work/repo
git fetch --unshallow && SHA=$(git rev-parse HEAD) && git checkout -q "$SHA"
# build before anyone reads a line — devcontainer, build.sh, configure, CMake or Make
ctags -R --output-format=json -f artifacts/index.json .      # symbol index
rg -n 'int main\s*\(|LLVMFuzzerTestOneInput' -tsrc .        # input surface
```

### Review router

| Task | Open |
|---|---|
| Doctrine, principles, vocabulary, the twelve roles, the loop, rubric, orchestration | `references/review-00-doctrine.md` |
| Role prompts — Coordinator, Reviewers A-E, Historian, Skeptic, Reproducer, Chair, Scribe, Reporter | `references/review-01-roles.md` |
| Nine-stage runbook, tool inventory, sandbox contract, artifacts | `references/review-02-runbook.md` |
| The five-tier ladder, gate enforcement, service tier, tool mandates | `references/review-03-ladder.md` |
| Validator, retry ladder, metrics, refusal proofing, build order, handover | `references/review-04-operations.md` |
| Target finder — proven pattern families, where the sweep found hits, what did not work | `references/review-05-target-finder.md` |
| Weakness taxonomy — 30 sections: business logic, AI/ML and agentic, MCP and model context, correctness bugs with no CWE, unknown-pattern hunting | `references/review-06-weakness-taxonomy.md` |
| CWE index — every CWE in the taxonomy, its section, and the engine rule that covers it | `assets/review/cwe-index.csv` |
| Expert panel per layer, Dracarys mode, how to triage the flood | `references/review-07-expert-panel.md` |
| Invariant hunting — the model underneath, trust boundaries, arithmetic, lifetime, error paths, concurrency, normalisation, state machines, source probes, patch forensics, instrumentation, reachability proof | `references/review-08-invariant-hunting.md` |
| Hunt engine — method, review board with CISO chair, invariants, taxonomy, fuzzing | `hunt/references/method.md`, `hunt/references/board.md`, `hunt/references/invariants.md`, `hunt/references/taxonomy.md`, `hunt/references/fuzzing.md` |
| Hunt scripts — rules, flow, taint, forensics, deviation, prediction, coverage, fuzz, dracarys, harden | `hunt/scripts/*.py` (selftest: `python3 hunt/scripts/selftest.py`) |
| Forensic playbook — history-driven sweep, incomplete-fix hunting, stream army, per-language recipes for Go/C/C++/Rust/Python/Java/JS/PHP/Ruby/C#/Swift/SQL/shell, lessons (HLF run) | `references/review-09-forensic-playbook.md` |
| Super-army protocol: 10 fronts, 39-class matrix, completeness gate, DRACARYS, forensic mode | `references/super-army.md` |
| Coverage universe: all languages, devices, platforms, attack surfaces | `references/coverage-universe.md` |
| Upstream-review role army: Coordinator, Reviewers A-E, Historian, Skeptic, Reproducer, Chair, Scribe | `references/upstream-review.md` |
| DRACARYS second wave and noise forensics | `references/dracarys-forensics.md` |
| Prediction engine: 12 signals, ranked hunt queue, calibration | `references/prediction-engine.md` |
| Tool inventory by weakness class, vendored versus external | `references/tool-inventory.md` |

**The two halves complement each other.** `scripts/review/` is the fast pass: the validator, the
pattern sweep, the CWE index, the learning log. `hunt/` is the deep pass: rules with tested
examples, value and taint trackers, deviation mining, proof, two-reviewer verdicts, the board.
Run the fast pass first, then hand every surviving lead to `hunt/scripts/vuln-finder.py`.
| Master preamble, prepended to every role prompt | `assets/review/preamble.md` |
| Finding note schema | `assets/review/finding-note.schema.json` |
| Ledger schema, append-only | `assets/review/ledger.sql` |
| Upstream report template | `assets/review/report-template.md` |
| Metasploit resource scripts for tier 4 | `assets/review/rc/*.rc` |

### Review commands

| Command | Does |
|---|---|
| `scripts/review/validator.py [FILE] [--json]` | accept or reject one agent message: receipts, whitelist, `BYTES: 0`, hedge verbs, 400-word cap |
| `scripts/review/selftest.sh` | 21 checks: assets, validator accept/reject paths, schema, append-only ledger |
| `scripts/review/vuln-finder.py REPO [--out DIR] [--semgrep] [--max N] [--all] [--dracarys] [--forensic] [--learn]` | surface map · proven + broad + MCP + fuzz families · CWE coverage · git forensic → `leads.md`, `leads.json` |

### Review stages

```
intake -> build -> tests -> index+surface -> past fixes -> static -> confirm -> dedup -> patch+report
  SHA      gate     counts     chunks          Historian    semgrep   ASan      OSV     diff + test
```

Done when: the build passes before any reading · tests have a recorded baseline · every surface
entry carries `file:line` · the past-fix search ran · every finding has an ASan trace, a reduced
input under 4 KB, a plain `-O2` result and a patch · the ledger is append-only · the report goes
upstream with no severity claim.


## Layout of this package

```
SKILL.md                  this file: three routers
references/               defense-00..12, forge-00..11, toolchain-00..12, review-00..04
scripts/defense/          scope, lab, telemetry, inventory, findings, evidence, report, teardown
scripts/selftest.sh       runs the defense, forge, toolchain, review and hunt selftests in turn
scripts/forge/            scaffold, lint, dict, corpus, triage, coverage, bench
scripts/toolchain/        doctor, run, fetch, matrix, selftest
assets/defense/           scope.yaml, lab.conf, finding schema, RoE plus pre-flight checklist,
                          report template, advisory, debrief, coverage matrix, MITRE map, selector
assets/forge/             harness templates for seven languages, Dockerfile, CI, grammar, dict
assets/toolchain/         208 × REFERENCE.md and mcp.json, capability matrix, pins, plans, Kali catalogue
assets/review/            master preamble, schemas, report template, tier-4 resource scripts
scripts/review/           message validator, selftest
vendor/toolchain/         30 source snapshots, 208 UPSTREAM.md, 208 LICENSE, NOTICES.md
```

Every script finds the skill root by walking up to this `SKILL.md`, so the tree can be moved,
renamed or nested without editing anything.

## Verify the package

```bash
bash scripts/selftest.sh               # every half in turn: 402 checks, one total
bash scripts/defense/selftest.sh      # 36 checks, no network, no targets touched
bash scripts/forge/selftest.sh        # 27 checks, throwaway project
bash scripts/toolchain/selftest.sh    # 28 checks, no network, refusals and ledger; vendor tree optional
bash scripts/review/selftest.sh       # validator accept/reject paths, schemas
python3 hunt/scripts/selftest.py       # 278 checks, hunt engine
python3 hunt/scripts/super-army-gate.py hunt/assets/super-army-matrix.csv  # INCOMPLETE on blank matrix, exit 1
```

All run entirely in a temporary directory and exit non-zero if any check fails.
