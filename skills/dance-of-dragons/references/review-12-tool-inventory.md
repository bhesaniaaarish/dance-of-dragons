# Tool inventory by class

Author: Aarish Bhesania

Scope: authorised local testing only, in a disposable lab, on code and systems the operator owns or is authorised in writing to test. This inventory maps tool classes to weakness classes for detection, triage, and fix verification. It is not a live-target procedure. Registry of record: `assets/toolchain/capability-matrix.csv` (237 tools, 209 lines including header). Presence of record: `scripts/toolchain/tool-doctor.sh` (bundled, fetched, installed, waived, missing); run it before any engagement and record its output in the evidence bundle. Execution only through `scripts/toolchain/tool-run.sh`, which checks gate, licence, and scope. Gates: G1 scope validated, G2 lab snapshot taken, G3 telemetry and checkpoint active. A missing tool is a gap, not a silent skip: record a waiver in `toolchain.yaml` with reason, approver, date, and expiry, or use the stated fallback and record the substitution. Vendored means a source pack is present in `vendor/toolchain/packs/` (24 packs) or a script is present in this skill; every other entry is external or host supplied and must be installed and version pinned by the operator.

## 1. Native dynamic analysis

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| ASan (AddressSanitizer) | Heap, stack, and global buffer overflow; use after free; use after return; double free; invalid free | G2; every native fuzz and regression run; first build for any parser or protocol handler | External: compiler runtime (Clang/GCC) | Valgrind Memcheck; UBSan plus hardened allocator; waiver with reduced coverage stated |
| UBSan (UndefinedBehaviorSanitizer) | Signed integer overflow; shift errors; null dereference; misaligned access; invalid enum and bool values; division by zero | G2; paired with ASan on all native builds; integer-heavy and length arithmetic code | External: compiler runtime (Clang/GCC) | Compiler warnings at maximum level plus targeted unit tests for boundary values |
| MSan (MemorySanitizer) | Use of uninitialised memory; information disclosure through uninitialised fields and padding | G2; Clang builds where all dependencies can be instrumented; serialisation and output paths | External: Clang runtime | Valgrind Memcheck origin tracking; manual review of output construction |
| TSan (ThreadSanitizer) | Data races; lock order inversion; use after free across threads | G2; concurrent code, shared caches, connection pools; dedicated build, not combined with ASan | External: compiler runtime (Clang/GCC) | Helgrind; stress tests under repeated scheduling; lock discipline review |
| LSan (LeakSanitizer) | Memory leaks at exit; reachable and still reachable allocations | G2; long running services, per request allocation paths, error paths | External: compiler runtime, usually with ASan | Valgrind leak check; allocation counters and soak test with resident set monitoring |
| Valgrind (Memcheck, Helgrind, Callgrind) | Invalid reads and writes; uninitialised use; leaks; races; without recompilation | G2; closed binaries owned by the operator; cases where sanitizer builds are infeasible | External: host package | Sanitizer builds; waiver noting slower and narrower coverage |
| gdb / lldb | Crash triage: faulting instruction, corrupted state, backtrace, register and memory inspection; confirms root cause class | G2; after any sanitizer or fuzzer crash, before filing; core dump analysis in lab | External: host package | Sanitizer report plus core dump symbolisation; rr record and replay if present |

## 2. Fuzzing and test case reduction

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| AFL++ | Memory corruption and assertion failures in native parsers, decoders, protocol state machines; coverage guided | G2; black box or instrumented native targets with a file or stdin harness; long runs in lab | External: host build | libFuzzer or honggfuzz harness; structure aware generators plus sanitizers |
| libFuzzer | Same classes as AFL++ for in-process targets; fast iteration on library entry points | G2; library APIs with a `LLVMFuzzerTestOneInput` harness; continuous integration smoke runs | External: Clang runtime | AFL++ in persistent mode; honggfuzz |
| honggfuzz | Memory corruption in native targets; hardware assisted coverage; network and file modes in lab | G2; targets where AFL++ instrumentation is impractical; multi process targets | External: host build | AFL++; libFuzzer |
| cvise / creduce | Not a detector: reduces a crashing input or source case to a minimal reproducer while preserving the failure predicate | G2; after any crash is confirmed, before reporting; keeps evidence small and reviewable | External: host package | Manual bisection with a scripted predicate; fuzzer built in minimisation |

## 3. Static analysis and code navigation

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| Semgrep | Injection sinks, unsafe deserialisation, weak cryptography, missing authorisation checks, dangerous API use; rule based, multi language | G1; every code front, before manual review; custom rules per invariant | Vendored in part: `semgrep-mcp.tar.xz` bridge pack only; Semgrep engine external | CodeQL; language linters in section 4; ripgrep pattern sweeps with manual confirmation |
| CodeQL | Taint flow from source to sink: injection, path traversal, cross site scripting, unsafe deserialisation; variant analysis across a codebase | G1; after one confirmed finding, to find siblings; large codebases with build capture | External: host installation, licence terms per use | Semgrep taint rules; manual data flow tracing with ctags and ripgrep |
| ctags / tree-sitter / ripgrep | Not detectors: entry point inventory, call graph navigation, sink and source enumeration, invariant site listing | G1; opening move on any codebase; building the attack surface map | External: host packages | Language server references; compiler generated call graphs; grep |

## 4. Language specific tools

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| cargo-fuzz / Clippy (Rust) | Panics, arithmetic overflow in debug checks, unsafe block defects; Clippy: correctness and suspicious pattern lints | G2 for fuzzing, G1 for Clippy; any Rust parser, unsafe code, FFI boundary | External: Rust toolchain | AFL++ against a Rust harness binary; rustc warnings denied in CI |
| Go native fuzzing / gosec / staticcheck (Go) | Panics and invariant breaks in parsers; gosec: weak random, TLS misconfiguration, file permission and injection patterns; staticcheck: correctness defects | G2 for fuzzing, G1 for static tools; Go services and parsers | External: Go toolchain and host binaries | AFL++ or libFuzzer style harness via go-fuzz legacy; `go vet` plus Semgrep Go rules |
| Jazzer / SpotBugs (Java, Kotlin) | Jazzer: deserialisation, injection, and parser defects via coverage guided fuzzing; SpotBugs: null dereference, concurrency, and security pattern defects | G2 for Jazzer, G1 for SpotBugs; JVM parsers, deserialisation surfaces | External: host jars and build plugins | Semgrep Java rules; CodeQL Java queries; manual review of deserialisation allow lists |
| Atheris / Bandit (Python) | Atheris: parser crashes and invariant breaks in native extensions; Bandit: weak cryptography, shell injection, unsafe YAML and pickle, hardcoded secrets | G2 for Atheris, G1 for Bandit; Python services and C extension boundaries | External: pip packages in lab environment | Semgrep Python rules; property based tests with Hypothesis |
| Slither / Mythril (Solidity) | Reentrancy, access control defects, unchecked external calls, arithmetic and oracle misuse patterns; Mythril: symbolic execution for reachable unsafe states | G1 for Slither, G2 for Mythril; contract code owned by the operator, local chain only | External: pip packages | Semgrep Solidity rules; manual invariant review against specification; Foundry invariant tests |
| ESLint security plugins (JavaScript, TypeScript) | Unsafe regular expressions, object injection patterns, dangerous DOM sinks, weak random use | G1; web front ends and Node services in scope | External: npm packages, pinned in lockfile | Semgrep JavaScript rules; CodeQL JavaScript queries |

## 5. Supply chain and secrets

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| Trivy / Grype / OSV-Scanner | Known vulnerable dependencies, vulnerable base images, infrastructure as code misconfiguration classes | G1; every build artefact and lockfile; dependency archaeology front | External: host binaries | Syft SBOM plus manual advisory matching; distribution security tracker queries |
| Syft (SBOM generation) | Not a detector: software bill of materials in SPDX or CycloneDX form for dependency inventory and diffing | G1; before vulnerability matching; release evidence | External: host binary | Lockfile inventory script; Trivy SBOM output mode |
| gitleaks / trufflehog | Committed secrets: keys, tokens, passwords in history and working tree; trufflehog adds verified credential checks against issuer endpoints, lab use only with authorisation | G1; repository opening sweep and pre release gate; history scan, not only head | Vendored in part: `gitleaks.tar.xz` pack; trufflehog external | Semgrep secrets rules; ripgrep high entropy and key format sweeps with manual triage |

## 6. Web, mobile, firmware, and reverse engineering

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| OWASP ZAP / Nikto / Nuclei | Web weakness classes in a lab instance: missing security headers, injection and cross site scripting indicators, known vulnerable component signatures, misconfiguration | G2, lab instance only; after static review, to confirm or refute hypotheses; authenticated crawl where the lab account is supplied | Vendored in part: `nikto.tar.xz` pack; ZAP and Nuclei external | Semgrep and CodeQL findings confirmed by unit and integration tests; manual request review against lab instance |
| MobSF | Mobile weakness classes: insecure storage, weak cryptography, exported components, cleartext traffic configuration, embedded secrets | G1 for static analysis of an owned build; G2 for dynamic analysis on a lab device or emulator | External: host container or installation | JADX plus Semgrep mobile rules; manual manifest and configuration review |
| binwalk / firmware tooling class | Embedded file systems, compressed and encrypted sections, hardcoded credentials and keys in firmware images, outdated components | G1 on an owned firmware image file; G2 for extracted file system analysis in lab | External: host packages | `file`, `strings`, and archive tools; Ghidra on extracted binaries |
| Ghidra / radare2 / IDA / JADX | Not detectors alone: decompilation and disassembly for root cause confirmation, patch diffing, unsafe function and constant recovery in owned binaries and Android packages | G2; binary only components, patch verification, confirming a crash root cause | Vendored in part: MCP bridge packs only (`ghidra-mcp.tar.xz`, `radare2-mcp.tar.xz`, `ida-pro-mcp.tar.xz`, `jadx-mcp.tar.xz`); the host tools themselves external, IDA licence held by operator | objdump, readelf, and strings; compiler output comparison where source exists |

## 7. Kali tool classes

Class level only. Per tool rows, gates, and labels: `references/toolchain-11-kali-toolset.md`, `references/toolchain-12-kali.md`, `assets/toolchain/kali/catalogue.csv`, and the `kali` rows of the capability matrix. Nothing in this section authorises use outside the lab and scope of record.

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| Kali recon class | Asset and exposure inventory defects: forgotten services, stale DNS records, exposed management interfaces in lab scope | G1 for passive and inventory work; G2 for active probing of lab hosts | External: Kali packages; one vendored pack in class, `theharvester.tar.xz` | Manual inventory from scope file; nmap alone; distribution packages outside Kali |
| Kali web class | Web weakness classes as in section 6, plus content discovery and parameter analysis classes against a lab instance | G2, lab instance only | External: Kali packages; Nikto pack vendored, see section 6 | ZAP alone; static analysis confirmation path |
| Kali password class | Weak password policy, weak hash storage, credential reuse within lab accounts; offline analysis of lab hashes only | G2; lab credential material supplied for the engagement; policy verification | External: Kali packages | Hash policy review against configuration; zxcvbn class strength estimation on synthetic samples |
| Kali wireless class | Weak wireless configuration classes: deprecated protocols, weak passphrases, rogue access point detection in a controlled radio environment | G2; lab radio environment with written authorisation covering the frequencies and location | External: Kali packages plus suitable adapter hardware | Configuration review of controller and access point settings; site survey in monitor only mode where authorised |
| Kali forensics class | Evidence handling: disk and memory image analysis, artefact recovery, timeline construction for incident review | G1 on images supplied; analysis copies only, originals hashed and untouched | External: Kali packages | Distribution forensic tools; manual artefact review with hash verification |
| Kali reverse engineering class | Binary weakness confirmation as in section 6: unsafe functions, embedded secrets, patch state | G2; owned binaries in lab | External: Kali packages; MCP bridge packs vendored, see section 6 | Ghidra or radare2 installed outside Kali; objdump and strings |

## 8. Metasploit module classes

Taxonomy reference only. Authorised local lab only, gate G3, through `tool-run.sh`, per `references/toolchain-01-security-testing.md` (Metasploit MCP, G3) and `references/toolchain-11-kali-toolset.md`. One validated proof per finding; no chaining beyond the agreed impact ceiling in scope. This inventory records what each class is for; it contains no module selection or operating procedure.

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| Auxiliary and scanner modules | Exposure and misconfiguration classes: service fingerprinting, weak configuration, information disclosure in lab scope | G3; confirming an exposure hypothesis against a lab host after static and scanner evidence | External: host Metasploit Framework installation | Nuclei templates; nmap scripts in lab; configuration review |
| Exploit modules | Confirms exploitability of a specific known vulnerability class on a lab target at a stated patch level | G3; single validated proof for a finding already evidenced; snapshot restore ready | External: host installation | Vendor advisory plus version evidence; unit level reproducer against owned code |
| Payload modules | Delivery artefact classes for the validated proof above; recorded as evidence artefacts with hashes | G3; only as part of the single validated proof; artefacts stay in the evidence bundle | External: host installation | Benign marker artefact built from owned code; finding stands on crash or version evidence |
| Post modules | Impact confirmation classes on a lab host already compromised by the validated proof: privilege boundary and data access checks | G3; only to bound impact stated in the finding; no persistence, no lateral movement | External: host installation | Manual checks from a lab shell account; configuration and permission review |
| Encoder modules | Artefact transformation classes; relevant only where a detection control in the lab is itself under test | G3; detection engineering tests in lab, with telemetry capture as the object of the test | External: host installation | Unencoded artefact; detection test recorded as not run, with waiver |

## 9. Autonomous engine class

| Tool/class | Detects (weakness classes) | When to use | Vendored in skill / external | Fallback if absent |
|---|---|---|---|---|
| ARTEX type autonomous engine class | Orchestrated multi tool weakness discovery across code and lab surfaces; output treated as hypotheses until independently confirmed | G3 only, per `references/toolchain-06-engine.md`; local supply, licensed deployment held by the operator; scope, snapshot, and telemetry verified before start; every claimed finding reproduced with a section 1 to 6 tool before filing | External: locally supplied licensed deployment; not vendored, no pack in `vendor/toolchain/packs/` | Governed analyser sweep per front with the tools above, SARIF aggregation, and completeness gate; waiver recording the reduced automation |

## 10. Cross-platform OS, AI/MCP and safe autonomous coverage

Use `references/os-ai-toolchain.md` and `assets/os-ai-coverage.csv` to route evidence across iOS,
Android, Windows, Linux, Unix/BSD, macOS, firmware and unknown platforms, and to map LLM-agent and
MCP weaknesses. The supplement points to existing registry entries; it does not add tools or imply
that a platform is covered when its artifact, baseline or tool is unavailable. Every blank becomes
`not-assessed`, `unsupported`, or `unavailable` with a reason.

The Kali, Metasploit, ARTEX and fuzzing sections above remain subject to the existing G1/G2/G3
gates, written RoE, lab snapshot, telemetry and evidence checkpoint. Autonomous selection and
ranking may operate on supplied artifacts, local code and fixtures; it must not autonomously probe
live systems, use credentials, deliver payloads, make changes, or exceed scope. Scanner, ARTEX and
heuristic output is a lead until independently validated. For evidence, retain the raw run and note
tool/build/input versions, exact parameters, scope decision, UTC/clock source, output hash, error and
omitted coverage; a manifest hash alone is not proof of source authenticity or complete custody.

## Reading the inventory

Presence: `tool-doctor.sh` output decides, not this file. A tool listed external and absent on the host is missing until installed or waived. A vendored pack proves source custody and digest against `vendor/toolchain/VENDOR-LOCK.json`; it does not prove the host runtime the pack needs. Gaps: waiver in `toolchain.yaml` with reason, approver, date, and expiry, printed on every doctor run and filed in the evidence bundle. Substitutions: fallback column, recorded with the finding so coverage claims stay honest.

## Authorised pentest tool catalog by class

Local, lab or explicitly authorised targets only, inside scope gates G1-G3.
Catalogue of classes; the 237-tool registry and `tool-doctor.sh` remain the
source of truth for presence, pins and waivers. Every run: input recorded,
output evidence filed raw, false positives verdicted with the exact guard,
fallback named before the run starts.

| Class | Examples | Weakness classes covered | Input needed | Output evidence | False-positive handling | Fallback |
|---|---|---|---|---|---|---|
| Recon | subfinder, amass, theHarvester class | exposed surface, forgotten hosts | authorised domain/scope | host/service inventory JSON | verify ownership and scope per host | manual DNS/CT review |
| Network | nmap class | open services, version exposure, TLS posture | lab/authorised ranges | scan XML plus service banners | banner vs actual version check | manual socket probes in lab |
| Web proxy/scanner | Burp, ZAP class | authz, injection, session, headers | lab instance, test accounts | request/response pairs, alerts | replay manually, name guard | curl scripts plus code read |
| Vuln scanner | Nessus, OpenVAS class | known CVE exposure, misconfig | authorised hosts, credentials optional | report with plugin IDs | version backport check, dedup vs OSV | deps.py plus advisory review |
| Fuzzers | AFL++, libFuzzer, honggfuzz, Jazzer, Atheris, cargo-fuzz, go fuzz | parser crash, memory, panic | harness, seed corpus | crashing input, sanitizer trace | minimise, plain-build check | mutation via fuzz.py |
| SAST | semgrep, CodeQL, Bandit, gosec, staticcheck, clippy, SpotBugs, Slither/Mythril | code-pattern classes per language | source at pinned SHA | SARIF into part 3 | reviewer fills test before valid | rules engine plus reading |
| DAST | ZAP, Nuclei, Nikto class | runtime web/API classes | lab deployment | alerts with evidence requests | manual replay in lab | schema fuzzing localhost |
| IAST | instrumented runtime agents class | reachable sink confirmation | lab build with agent | trace source to sink | confirm default reachability | taint tracker plus PoC |
| SCA/SBOM | Syft, Trivy, Grype, OSV | dependency CVE, licence, age | lockfiles, images | SBOM plus advisory list | reachability of vulnerable function | deps.py offline |
| Secrets | gitleaks, trufflehog class | leaked credentials in history | repo history | redacted findings, locations | test-fixture vs live secret check | git log -S review |
| Container/K8s | Trivy, kube-bench, Checkov, Prowler class | image CVEs, privileged pods, IAM paths | images, manifests, lab cluster | findings with resource IDs | default vs deployed config check | manual manifest review |
| Mobile | MobSF, JADX, apktool class | exported components, storage, IPC | own/authorised app package | static report, component list | reachable vs declared check | manual manifest/code read |
| Firmware | binwalk, Ghidra, radare2 class | update verification, hardcoded secrets, parser robustness | own/authorised firmware image | extracted tree, strings, disassembly refs | test vs production image check | strings plus hex review |
| Wireless | aircrack, kismet class | weak auth, rogue AP in lab | lab radios, authorised space | capture summaries | lab-only confirmation | config review |
| AD/identity lab | BloodHound, impacket class | privilege paths, delegation abuse | lab directory only | graph paths with edges | lab replica verification | IAM graph manual review |
| Metasploit/Kali classes | auxiliary/scanner, exploit, payload, post, encoder classes; Kali categories | validation of confirmed findings in lab | lab target, gate G3, RoE | module run ledger lines | never proof alone; local PoC required | reproducer engineer path |
| Autonomous engine | ARTEX-type class | orchestrated multi-tool runs | lab scope, gate G3, kill switch | run ledger, artefacts | every claim re-verdicted by chair | coordinator plus fronts manually |

Rules: scanner output is leads, never verdicts. No tool run widens scope.
Exploitation-adjacent classes stay gate G3 with telemetry and evidence
checkpoint. Zero confirmed findings after the catalog sweep triggers dracarys
mode in part 3, not a clean declaration.
