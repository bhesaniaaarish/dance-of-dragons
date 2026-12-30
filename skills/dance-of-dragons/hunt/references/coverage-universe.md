# Coverage universe: all languages, all devices, prediction

Author: Aarish Bhesania. Companion to `references/super-army.md`. Authorised work
only, local proof, no live exploitation. Target is 100% matrix coverage with residual
risk stated plainly. No hunt guarantees all 0-days; it guarantees every cell was
checked or named as a gap.

## 1. Per-language hunt packs

Run the pack for every language present, including generated and vendored code.
Each pack: footguns first, then the 39-class matrix through that language's lens.

| Language | Hunt first |
|---|---|
| Go | goroutine per request without bound, channel deadlock/leak, map concurrent write, integer truncation on 32-bit, `defer` in loop, ignored errors, nil map write, slice aliasing, `unsafe`, cgo boundaries, protobuf unknown fields and duplicate fields, JSON duplicate keys, template autoescape bypass, `math/rand` for security, TLS `InsecureSkipVerify`, context without timeout, unbounded `io.ReadAll`, reflection on attacker types |
| Rust | `unsafe` blocks and FFI, panic paths (`unwrap`, indexing, arithmetic in debug vs release overflow), `as` truncation, lifetime extension tricks, `Send`/`Sync` manual impls, async cancellation safety, unbounded channels, deserialization (`serde` untagged enums, duplicate fields), feature-flag combinations never tested together |
| C/C++ | buffer bounds, use-after-free, double-free, uninitialised memory, signed overflow, format strings, type confusion, iterator invalidation, race on shared state, allocator failure paths, length fields trusted over actual buffer, sanitizer builds (ASan/UBSan/MSan/TSan) mandatory before verdicts |
| Java/JVM | deserialization gadgets, XXE, EL/OGNL/SpEL injection, reflection and classloader abuse, integer overflow in sizes, `equals`/`hashCode` contract breaks in security maps, race in singletons, JNDI-style lookups, unsafe `ObjectInputStream`, XML parser defaults, thread-pool exhaustion, `SecureRandom` seeding |
| Python | pickle/marshal/yaml unsafe load, `eval`/`exec` on data, format-string attribute access, path traversal via `os.path.join`, subprocess shell=True, integer fine but memory blow-up via repetition, hash DoS, `random` for tokens, template SSTI, race in check-then-act on files, type confusion from JSON numbers |
| JS/TS/Node | prototype pollution, ReDoS, `eval`/`Function`, unsafe deserialization, JWT algorithm confusion, timing-unsafe compare, event-loop blocking, unbounded streams/buffers, npm supply chain (install scripts, typosquat, lockfile drift), DOM XSS sinks, postMessage origin checks, WebSocket auth |
| Solidity/contracts | reentrancy, unchecked external calls, integer precision/rounding, oracle manipulation, access-control modifiers missing on one twin function, upgradeable proxy storage collision, `tx.origin`, block timestamp dependence, front-running, delegatecall to user address, signature replay across chains |
| SQL | injection through second-order data, dynamic identifiers, LIKE wildcard abuse, transaction isolation anomalies, row-level security bypass via views/functions, mass assignment, unbounded result sets, error-based disclosure |
| Shell/scripts | unquoted expansion, PATH hijack, temp-file races, `curl | sh`, credential leakage in argv/logs, set -e gaps, glob injection |
| Config/YAML/JSON/protobuf | duplicate keys read differently by two parsers, YAML anchors/aliases expansion (billion laughs), unknown enum values, unset fields defaulting permissive, merge-patch semantics, schema evolution breaking old validators, comments vs values, environment override precedence |

Cross-language: parser differentials at every boundary where two implementations
read the same bytes; canonicalisation before signature/hash checks; numbers crossing
languages (float53, int64 to JSON); time, timezone and encoding edges; error messages
as oracle.

## 2. All devices and platforms

| Surface | Hunt first |
|---|---|
| Server/API | pre-auth cost, fan-out, pagination bounds, mass assignment, SSRF, cache poisoning |
| Mobile Android/iOS | exported components, deep-link trust, insecure storage, certificate pinning gaps, IPC, WebView bridges, backup leakage, root/jailbreak checks decided client-side |
| Desktop/server OS: Windows, Linux, Unix/BSD, macOS | service/driver/launch boundaries, policy/ACL and privilege seams, package/update provenance, boot/recovery and platform API differentials; see `references/os-ai-coverage.md` |
| Embedded/IoT/firmware | update signature verification, rollback protection, hardcoded credentials, debug UART/JTAG left enabled, parser robustness on malformed frames, watchdog and recovery paths, secure boot chain |
| Browser/WASM | origin checks, postMessage, sandbox escapes at class level, memory safety of WASM glue code, CSP gaps, storage of tokens |
| Cloud/Kubernetes/containers | IAM graph privilege paths, metadata endpoint reachability, privileged pods, image supply chain, secrets in layers/env, network policy gaps, admission controller bypass |
| CI/CD supply chain | unpinned actions, pull-request workflow token scope, cache poisoning, artefact signing, dependency confusion, build script execution on untrusted input |
| Network protocols | state-machine abuse, downgrade, replay, amplification/reflection, fragmentation, length-field trust, unauthenticated control messages |
| Databases | privilege boundaries, row security, stored procedure definer rights, backup/restore paths, replication trust |
| Message queues | poison messages, duplicate/late/out-of-order delivery, ACL per topic, schema evolution, consumer idempotency |
| AI/ML and MCP/agents | prompt/tool injection from data, tool approval bypass, memory poisoning, output rendered as code/markup, excessive agency, secret leakage through context, MCP server trust boundaries |
| Hardware-adjacent | TPM/HSM interface misuse at class level: key usage policy, attestation verification gaps, fallback when hardware absent. Class level only; no hardware attack development |

A surface present in the target but absent from the matrix is a coverage defect:
add rows before hunting, not after.

## 3. Weakness prediction layer

Forecast before deep audit; rank fronts by predicted yield; re-rank as evidence lands.

Signals per file/module/entry point, scored 0 to 3 each:
- Complexity hotspot: cyclomatic complexity, nesting depth, function length.
- Churn x complexity: recent change volume multiplied by complexity. The single
  strongest predictor; hunt the top decile first.
- Recent-change risk: new code, new entry points, new dependencies, refactors that
  moved validation.
- Author count: many authors or departed sole author raises defect odds.
- Error-handling density: low ratio of checked errors to calls, ignored returns,
  empty catch blocks.
- TODO/FIXME/HACK density, especially near security decisions.
- Copy-paste clones: cloned validation that drifted; one twin fixed, other not.
- Sibling-of-known-CVE: same helper, pattern or author as a past advisory fix.
- Trust-boundary proximity: distance from unauthenticated input; closer scores higher.
- Invariant fragility: security decision depending on ordering, defaults, empty
  collections, enum completeness or caller discipline.

Method: `predict.py REPO` for the base ranking, then apply signals manually per
front. Record predicted rank before hunting; compare with actual yield after.
Bayesian update: a confirmed finding in a class raises sibling probability in the
same module, same author, same pattern and same trust level; re-rank the queue and
dispatch variant hunts immediately, not at the end. A front with high prediction and
zero findings gets a sceptic re-read before it is believed.

## 4. Missing-coverage sweep

Explicit pass, after the main hunt, asking only: what could we have missed?

- Unlisted entry points: routes registered dynamically, reflection-dispatched
  handlers, plugin hooks, callbacks, webhooks, cron/queue consumers, CLI subcommands.
- Generated code: protobuf, ORM, template and codegen output; bugs in the generator
  template replicate everywhere.
- Vendored dependencies: read as target code when reachable; version-check the rest.
- Build scripts and CI: anything executed with credentials or signing keys.
- Test-only code reachable in production: debug handlers, fixtures, seed endpoints,
  feature flags defaulting on, legacy paths kept for compatibility.
- Error and recovery paths: crash recovery, snapshot restore, migration, upgrade and
  downgrade, partial-failure rollback. Poisoned-state recovery is a named probe.
- Admin/debug surface: metrics, pprof, health, admin RPCs; authentication and
  cardinality on each.
- Dormant code: dead-but-compiled paths reachable by config change; mark reachable
  by configuration, not only by default.

Each item found extends the inventory and matrix; the completeness gate reruns.
The sweep is done when it adds nothing twice in a row, or gaps are named.

## 5. Honest completeness reporting

Final report states, with numbers: entry-point coverage %, taxonomy cells checked %,
per-language pack coverage, per-device surface coverage, prediction accuracy
(predicted vs found), rejected leads count, areas not covered, residual risk in
plain words: which class could still hide and where. Target 100% matrix coverage;
anything below is listed cell by cell with reason and owner. Never claim guaranteed
absence of 0-days, never claim 100% safety from 100% matrix coverage: the matrix
bounds the search, it does not bound the bug space.
