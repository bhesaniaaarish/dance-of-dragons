# Weakness taxonomy

One list item is one weakness class. `assets/coverage.csv` gives the method for each item. Use the sections as reading lenses: pick those that the target touches, and record which were read.

---

## Two axes that matter before the list

**By layer**: where the defect physically lives: silicon → firmware → kernel → userspace → network → app → data → cloud → human → physical.

**By root cause**: why it exists: memory unsafety, parsing/neutralization failure, missing check, wrong trust boundary, logic error, resource exhaustion, crypto misuse, configuration, supply chain, concurrency.

**By consequence**: RCE, disclosure, escalation, DoS, forgery, bypass, persistence.

Useful framework mappings: CWE for weakness classes, CAPEC for attack patterns, ATT&CK for adversary technique, OWASP Top 10 / ASVS / API / Mobile / IoT / LLM for web-adjacent checklists, CVSS v4 for scoring, EPSS + CISA KEV for prioritization.

---

## 1. Hardware and silicon

- **Fault injection**: voltage/clock/EM glitching to skip checks (CWE-1313, CWE-1332)
- **Rowhammer** and DRAM bit flips (CWE-1256)
- **Cold boot / DRAM remanence** (CWE-1300)
- **Speculative execution side channels**: Spectre, Meltdown, MDS, Zenbleed family (CWE-1300/CWE-203)
- **Cache and timing side channels**: Prime+Probe, port contention (CWE-208, CWE-385)
- **Power/EM analysis**: DPA/SPA against crypto (CWE-1240)
- **Microarchitectural data sampling** leaks
- **Undocumented debug interfaces**: JTAG, UART, SPI, SWD left enabled (CWE-1191)
- **Bus snooping**: DMA, PCIe, Thunderbolt, FireWire (CWE-1297)
- **Defective RNG hardware**: stuck bits, low entropy (CWE-330, CWE-338)
- **Insecure debug/test states**: unlocked bootloader, test modes (CWE-1244)
- **Counterfeit / re-marked components**
- **Silicon errata** with security impact
- **TPM/secure enclave implementation flaws**: bus sniffing, fault attacks, rollback
- **Physical probe / die-level attack**: microprobing, FIB circuit edit

## 2. Firmware, boot and platform

- **Missing secure boot** or unverified boot chain (CWE-1326, CWE-347)
- **Bootloader unlock / rollback to vulnerable version** (CWE-1328)
- **Unsigned or unverified firmware update** (CWE-494, CWE-345)
- **SMM / UEFI DXE flaws**: SMM callout, SMI handler bugs (CWE-1256)
- **Option ROM / PCIe device firmware trust**
- **ME/PSP/management engine issues**
- **SPI flash descriptor misconfiguration**: read/write protection off
- **Bootkit / implant persistence below the OS**
- **Measured boot attestation bypass**
- **UEFI variable abuse** for persistence
- **Signed-but-vulnerable firmware downgrade** (CWE-757)

## 3. Kernel and OS

- **Privilege escalation** via kernel bug (CWE-269)
- **Missing/incorrect syscall argument validation** (CWE-20)
- **Driver bugs**: IOCTL handlers, `copy_from_user` misuse
- **Kernel pointer leaks / KASLR defeat** (CWE-200)
- **Improper access control on device nodes** (CWE-732)
- **Filesystem bugs**: malformed image parsing
- **Namespace/container isolation escapes** (CWE-693)
- **`/proc`, `/sys` information exposure**
- **Signal and `ptrace` abuse**
- **SUID/SGID misconfiguration** (CWE-250)
- **Insecure temp file creation** (CWE-377)
- **Symlink/hardlink following** (CWE-59, CWE-61)
- **World-writable paths and cron jobs** (CWE-276)
- **Unquoted service paths** (CWE-428)
- **DLL/.so search order hijack** (CWE-427, CWE-426)
- **Kernel module signature bypass**
- **Local DoS via resource exhaustion** (CWE-400)

**Platform-specific host seams** (tag by exact OS/build; see `references/os-ai-coverage.md`)

- **Windows**: service/driver and registry ACL drift; named-pipe/COM impersonation boundaries; reparse-point and installer/updater races; application-control policy gaps.
- **Linux/Unix/BSD**: capabilities, PAM/sudo/polkit and service-manager differences; jail/zone/namespace boundaries; package-maintainer/update paths; platform-specific ACL and filesystem semantics.
- **macOS**: launchd job trust and permissions; TCC/entitlement scope; signing/notarization and Gatekeeper policy; app sandbox and update/recovery boundaries.
- **iOS/Android**: device/app evidence separation; signing, permissions and IPC; boot/update provenance; backup, storage and lifecycle boundaries. Cross-reference section 20 rather than duplicating its existing mobile classes.
- **Unknown/legacy**: unsupported configuration or proprietary format is a coverage gap, not a clean result. Firmware and hardware claims require the corresponding evidence.

## 4. Memory safety (memory corruption)

- **Stack buffer overflow** (CWE-121)
- **Heap buffer overflow** (CWE-122)
- **Out-of-bounds write / read** (CWE-787, CWE-125)
- **Use-after-free** (CWE-416)
- **Double free** (CWE-415)
- **Type confusion** (CWE-843)
- **Integer overflow/underflow → undersized allocation** (CWE-190)
- **Signedness error** (CWE-195)
- **Off-by-one** (CWE-193)
- **Uninitialized memory use** (CWE-457)
- **NULL pointer dereference** (CWE-476)
- **Dangling pointer**
- **Format string** (CWE-134)
- **Stack exhaustion / uncontrolled recursion** (CWE-674)
- **Missing bounds check on length field**
- **Allocator metadata corruption** (unlink, tcache poisoning)
- **Object lifetime bugs in refcounted code**

## 5. Injection and parsing families

- **SQL injection**: classic, blind, time-based, second-order (CWE-89)
- **NoSQL injection**: Mongo operator injection, `$where` (CWE-943)
- **OS command injection** (CWE-78)
- **Argument injection**: option smuggling into CLIs (CWE-88)
- **Code injection / eval** (CWE-94)
- **LDAP injection** (CWE-90)
- **XPath / XQuery injection** (CWE-643)
- **ORM / HQL injection**
- **Server-side template injection** (CWE-1336)
- **Expression-language injection**: SpEL, OGNL, MVEL (CWE-917)
- **Header injection / CRLF / response splitting** (CWE-113, CWE-644)
- **Log injection / log forging** (CWE-117)
- **XML injection / XPath and entity abuse** (CWE-91)
- **XXE**: file read, SSRF, billion laughs (CWE-611)
- **CSV / formula injection** (CWE-1236)
- **Regex injection / ReDoS** (CWE-1333, CWE-730)
- **Email header injection** (CWE-93)
- **SSI injection** (CWE-97)
- **GraphQL injection and query-depth abuse**
- **Prototype pollution** (CWE-1321)
- **Deserialization of untrusted data**: Java, .NET, Python pickle, PHP, Ruby Marshal (CWE-502)
- **Unsafe YAML/XML/pickle loaders**
- **JSON parser differential attacks**
- **Homoglyph / Unicode normalization injection** (CWE-838)
- **Smuggling via parser differentials**: HTTP request smuggling, TE/CL (CWE-444)

## 6. Cross-site and browser-side

- **Reflected XSS** (CWE-79)
- **Stored XSS**
- **DOM XSS** (CWE-79/83)
- **Mutation XSS** (mXSS)
- **XSS via `innerHTML`, `document.write`, `eval`**
- **Cross-site request forgery** (CWE-352)
- **Clickjacking / UI redress** (CWE-1021)
- **Tabnabbing** (`target=_blank` without `noopener`)
- **CORS misconfiguration**: wildcard with credentials, origin reflection (CWE-942)
- **PostMessage origin not validated** (CWE-346)
- **WebSocket origin not validated** (CWE-1385)
- **`document.domain` relaxation**
- **JSONP callback abuse**
- **Cookie tossing / cookie shadowing** (CWE-565)
- **LocalStorage token theft via XSS**
- **Client-side enforcement of server-side checks**
- **Service worker persistence**
- **Browser extension over-permissioning**

## 7. Authentication

- **Missing authentication on a function** (CWE-306)
- **Weak password policy** (CWE-521)
- **Credential stuffing / brute force without lockout** (CWE-307)
- **Username enumeration** (CWE-204)
- **Hardcoded credentials** (CWE-798)
- **Default accounts and passwords** (CWE-1392, CWE-1188)
- **Auth bypass via logic flaw**: step skipping, forced response
- **JWT flaws**: `alg:none`, key confusion, weak HMAC secret, no expiry check, `jku`/`x5u` injection
- **SAML flaws**: XML signature wrapping, comment truncation, assertion replay
- **OAuth/OIDC flaws**: missing `state`, redirect URI wildcard, implicit flow, token leakage in referer, mix-up attack
- **Session fixation** (CWE-384)
- **Session not invalidated on logout/password change** (CWE-613)
- **Predictable session IDs** (CWE-330)
- **Missing `Secure`/`HttpOnly`/`SameSite`** (CWE-614, CWE-1004, CWE-1275)
- **MFA bypass**: code reuse, no rate limit, backup-code weakness, push fatigue
- **Password reset flaws**: token predictability, host header poisoning, no expiry
- **Remember-me token forgery**
- **Certificate-based auth weaknesses**
- **Biometric fallback to password**
- **Reauthentication missing for sensitive actions** (CWE-620)
- **Replay of captured auth** (CWE-294)
- **SSO trust misconfiguration across tenants**

## 8. Authorization and access control

- **IDOR / BOLA**: direct object reference without ownership check (CWE-639)
- **Missing function-level authorization** (CWE-862)
- **Incorrect authorization / privilege check in wrong place** (CWE-863)
- **Privilege escalation: vertical and horizontal**
- **Mass assignment / autobinding** (CWE-915)
- **Forced browsing to hidden endpoints**
- **Path-based access control bypass**: `..;`, trailing slash, case, URL encoding
- **Multi-tenant data bleed**
- **Confused deputy** (CWE-441)
- **TOCTOU on permission checks** (CWE-367)
- **Role definition sprawl / orphan roles**
- **Permission check on client only**
- **Trusting client-supplied role, price, or user ID**
- **Excessive agency in agents/service accounts** (CWE-250)

## 9. Cryptography

- **Broken/obsolete algorithm**: MD5, SHA-1, DES, RC4, ECB mode (CWE-327)
- **Insufficient key length** (CWE-326)
- **Hardcoded or embedded key** (CWE-321)
- **Weak PRNG**: `rand()`, timestamp seeds, UUIDv1 as secret (CWE-330, CWE-338)
- **Static or reused IV/nonce** (CWE-329, CWE-1204)
- **Nonce reuse in AEAD / GCM**
- **Missing certificate validation** (CWE-295)
- **Missing signature verification** (CWE-347)
- **Padding oracle** (CWE-696)
- **Timing side channel in comparison** (CWE-208)
- **Key derivation from password without salt/KDF** (CWE-759, CWE-760)
- **CBC without MAC / encrypt-then-MAC confusion**
- **Rolling your own crypto**
- **Improper key storage in code/config/logs**
- **Downgrade to plaintext** (CWE-757)
- **KDF cost too low** (CWE-916)
- **Length-extension abuse**
- **Entropy starvation in VMs/containers** (CWE-331)

## 10. Data protection and privacy

- **Cleartext transmission** (CWE-319)
- **Cleartext storage of secrets** (CWE-312)
- **Overly broad API responses**: excessive data exposure
- **Sensitive data in URLs, referers, logs** (CWE-532)
- **Verbose errors leaking internals** (CWE-209)
- **Backup/snapshot exposure**
- **Unencrypted database or disk**
- **PII in analytics pipelines**
- **Data retention beyond policy**
- **Cross-tenant cache key collisions**
- **Debug endpoints left on** (CWE-489)
- **Source maps and `.git` published**
- **Metadata leakage in documents/images**

## 11. Business logic

Where the bug is a *valid* code path that does the wrong business thing. No crash, no sanitizer
trace: a lead here is proven by a worked example: request, state before, state after, expected.

**Money and value**

- **Negative quantity / price manipulation**: quantity `-1`, price `0`, amount `-0.01`
- **Trusting client-supplied totals**: `amount`, `price`, `total` read from the request (CWE-602)
- **Float money**: `0.1 + 0.2`, cents stored as float, rounding drift (CWE-681)
- **Currency confusion**: minor units vs major, mixed-currency sum, missing conversion
- **Rounding abuse**: round-down on credit, round-up on debit, repeated small refunds
- **Coupon / discount stacking**: reuse, expired code, discount > total, negative price
- **Proration and partial-period errors**: mid-cycle upgrade, cancellation credit

**State and workflow**

- **Step skipping / out-of-order execution**: jump to step 4 without steps 1-3 (CWE-841)
- **Workflow transition TOCTOU**: check state, then act, on a state that changed (CWE-362)
- **Approval bypass via concurrent edit**: two approvers, one edit, both accepted
- **Terminal bypass**: refund a cancelled order, re-verify a verified account
- **Resume / replay**: a flow resumes from a stored step without verifying it ran
- **Missing idempotency on payments**: a network retry double-charges (CWE-841)
- **Webhook replay**: same event delivered twice, side effect twice
- **Cancellation after use**: refund after delivery, cancel after dispatch

**Limits and abuse**

- **Missing rate limit on a business action**: reset, invite, redeem, transfer (CWE-799)
- **Trial / subscription reset loops**: re-signup, new email, free tier again
- **Referral and points farming**: self-referral, looped reward
- **Quota enforced only client-side**: the server trusts the counter
- **Seat / licence counting off-by-one**: one extra seat, one shared key
- **Volume limits**: bulk import, export, or transfer with no cap (CWE-770)

**Time and ordering**

- **Timezone / date boundary**: end-of-day expiry, UTC vs local, DST
- **Expiry checked after use**: token, coupon, licence valid when used but expired when checked
- **Clock skew**: signed timestamp accepted far in the future
- **Order-of-checks**: charge before validate, ship before authorise

**Access at the object level**

- **IDOR / BOLA**: direct object reference without an ownership check (CWE-639)
- **Mass assignment**: `role`, `is_admin`, `price` bound from the request body (CWE-915)
- **Multi-tenant bleed**: a query without the tenant filter

## 12. Concurrency and state

- **Race condition** (CWE-362)
- **TOCTOU** (CWE-367)
- **Deadlock / livelock** (CWE-833)
- **Missing or improper locking** (CWE-667)
- **Non-atomic check-then-act on shared state**
- **Signal handler reentrancy** (CWE-364)
- **Thread-unsafe library use**
- **Lost update in read-modify-write**
- **State machine desync across replicas**
- **Cache stampede**

## 13. Resource and availability

- **Memory exhaustion / unbounded allocation** (CWE-770)
- **Decompression bomb** (zip, gzip, XML) (CWE-409)
- **Algorithmic complexity attack** (CWE-407)
- **ReDoS** (CWE-1333)
- **Deeply nested JSON/XML recursion** (CWE-674)
- **Connection pool exhaustion**
- **Missing timeouts on remote calls** (CWE-1088)
- **Slowloris / slow-read attacks**
- **File descriptor leak**
- **Disk fill via uploads or logs**
- **Amplification**: DNS, NTP, memcached reflection (CWE-406)
- **Infinite loop on malformed input** (CWE-835)
- **Queue flooding without backpressure**

## 14. File handling

- **Path traversal** (CWE-22, CWE-23)
- **Absolute path injection** (CWE-36)
- **Unrestricted file upload** (CWE-434)
- **Content-type / magic byte mismatch**
- **Double extension and filename injection** (CWE-59, CWE-78 via filename)
- **Archive extraction flaws**: Zip Slip, tar symlink, path overwrite (CWE-409)
- **Race on temp file names**
- **Insecure file permissions on create** (CWE-276)
- **Missing antivirus/content scanning**
- **File inclusion**: LFI/RFI (CWE-98, CWE-829)
- **Predictable upload paths**
- **Parsing of untrusted documents in-process**

## 15. Network and protocol

- **Spoofing**: ARP, DNS, IP, BGP, DHCP (CWE-290, CWE-350)
- **MITM** (CWE-300)
- **Downgrade attacks**: TLS stripping, STARTTLS removal
- **Rogue DHCP/DNS/RA**
- **VLAN hopping**: double tagging, DTP
- **STP manipulation**
- **BGP hijack / route leak**
- **Unauthenticated routing protocols**: OSPF, RIP
- **SNMP default community strings** (CWE-1392)
- **NTP amplification and time spoofing**
- **Reflection and amplification DoS**
- **Fragmentation attacks**: teardrop, overlapping fragments
- **SYN flood and state exhaustion**
- **TCP sequence prediction** (CWE-330)
- **IPv6-specific**: RA flooding, SLAAC spoofing
- **Tunnel and encapsulation abuse**
- **Missing network segmentation / flat networks**
- **Trusting `X-Forwarded-For`** (CWE-348)
- **Host header injection** (CWE-20/CWE-644)
- **TLS misconfiguration**: weak ciphers, expired, missing HSTS (CWE-326, CWE-319)
- **Certificate pinning absent**
- **gRPC/protobuf deserialization issues**
- **Protocol state machine violations**

## 16. Server-side request and trust

- **SSRF** (CWE-918)
- **SSRF to cloud metadata endpoint**
- **Blind SSRF**
- **Open redirect** (CWE-601)
- **DNS rebinding**
- **Confused deputy in proxies**
- **Trusting origin/referer for decisions**
- **Allowlist bypass via URL parsing quirks**: `@`, backslashes, unicode, decimal IPs
- **Cache poisoning**: web cache deception, unkeyed headers/params
- **Cache deception** (static extension tricks)
- **Proxy header trust chains**

## 17. Cloud, containers and orchestration

- **Public object storage buckets** (CWE-732)
- **Over-permissive IAM policy / wildcard actions**
- **Privilege escalation via `iam:PassRole`, `sts:AssumeRole` chains**
- **Metadata service exposure (IMDSv1)**
- **Long-lived static access keys**
- **Container escape**: privileged mode, host mounts, `CAP_SYS_ADMIN`, cgroup release_agent
- **Mounted Docker socket**
- **Kubernetes RBAC over-grant, `system:authenticated` binding**
- **K8s `hostPath`, `hostNetwork`, `hostPID`**
- **Admission controller gaps / no policy engine**
- **Secrets in env vars, ConfigMaps, image layers**
- **Insecure CI runner with cluster creds**
- **Serverless event injection and over-broad execution role**
- **Snapshot and AMI sharing**
- **Orphaned resources and stale service principals**
- **Cross-account trust misconfiguration**
- **Shared tenancy side channels**
- **Logging/monitoring disabled (CloudTrail, VPC flow logs)**
- **Public managed-service endpoints**
- **Terraform/IaC drift and hardcoded secrets**
- **Namespace isolation collapse via shared CRDs/operators**

## 18. Supply chain and build

- **Dependency confusion** (CWE-1104)
- **Typosquatting packages**
- **Malicious maintainer takeover / protestware**
- **Compromised upstream release** (SolarWinds-style)
- **Unpinned dependency versions** (CWE-829)
- **Download without integrity check** (CWE-494)
- **Missing lockfile / non-reproducible builds**
- **Compromised CI/CD pipeline or runner**
- **Build cache poisoning**
- **Artifact registry without signature verification**
- **Secrets in git history**
- **Submodule and vendored code drift**
- **Abandoned/unmaintained components** (CWE-1104)
- **Provenance not verified (SLSA/SBOM ignored)**
- **Compiler and toolchain compromise**
- **Update channel hijack / unsigned auto-update** (CWE-494)
- **Plugin and extension marketplaces**
- **GitHub Actions `pull_request_target` secrets exposure**
- **Long-lived publish tokens**

## 19. Configuration and deployment

- **Insecure defaults** (CWE-1188)
- **Default credentials on admin panels** (CWE-1393)
- **Debug mode in production** (CWE-489)
- **Directory listing enabled**
- **Overly permissive file/dir permissions** (CWE-732, CWE-276)
- **Unnecessary services and open ports** (CWE-1327)
- **Unnecessary features and attack surface** (CWE-1120)
- **Missing security headers**: CSP, HSTS, X-Frame-Options, nosniff
- **Weak or absent CSP**
- **Misconfigured reverse proxy / WAF in detect-only**
- **Backup and `.env` files web-accessible**
- **Admin interface internet-exposed**
- **Auto-scaling without rate limits**
- **Unpatched base images and EOL software** (CWE-1104)
- **Snapshot/AMI containing secrets**
- **Trusting internal network implicitly**
- **CORS wildcard with credentials**

## 20. Client, endpoint and mobile

- **Unsafe deep links / URL scheme hijack**
- **Exported activities, services, receivers, providers (Android)** (CWE-926)
- **Missing ATS / cleartext traffic (iOS, Android)**
- **Insecure local storage**: SQLite, SharedPreferences, plists, keychain misuse
- **Insufficient binary hardening**: no PIE, no ASLR, no stack canary, no RELRO, no CFG (CWE-693)
- **Debuggable build shipped** (CWE-489)
- **Root/jailbreak detection bypass**
- **Missing certificate pinning**
- **WebView `addJavascriptInterface`, `file://` access, `allowUniversalAccessFromFileURLs`**
- **Clipboard and screenshot leakage**
- **Keyboard cache / autocomplete of secrets**
- **Backup enabled with sensitive data**
- **Task hijacking / StrandHogg**
- **Overlay and tapjacking**
- **Pasteboard leakage between apps**
- **Desktop client `file://` and custom protocol handling**
- **Auto-update without signature check**
- **Sideloading and repackaging**

## 21. IoT, embedded, OT/ICS

- **Default and hardcoded device credentials** (CWE-798, CWE-1392)
- **No firmware signing / encryption** (CWE-1326)
- **Hardcoded keys and backdoors in firmware**
- **Extraction of filesystem from flash, secrets recovered**
- **UART/JTAG enabled in production**
- **Unauthenticated MQTT/CoAP/Modbus**
- **Weak provisioning and onboarding**
- **No OTA update integrity check** (CWE-494)
- **Unencrypted local radio**: BLE, Zigbee, LoRa, Z-Wave
- **BLE pairing weaknesses and spoofed peripherals**
- **Cloud API shared across fleet**
- **Mobile app as the only auth, weak token storage**
- **OT protocol insecurity**: Modbus, DNP3, Profinet, CIP
- **Purdue model violations / IT-OT convergence**
- **Safety instrumented system bypass**
- **Physical port and console access**
- **Fleet-wide single point of failure**

## 22. Human, social and organizational

- **Phishing, spearphishing, vishing, quishing**
- **Pretexting and business email compromise**
- **MFA fatigue / push bombing**
- **Helpdesk password reset social engineering**
- **Insider threat: malicious and negligent**
- **Shadow IT**
- **Tailgating and shoulder surfing**
- **USB drop and BadUSB**
- **Credential reuse across services**
- **Password managers defeated by device compromise**
- **Onboarding/offboarding gaps: orphaned accounts**
- **Over-privileged daily accounts**
- **Approval rubber-stamping**
- **Missing patching cadence and ownership**
- **Alert fatigue and undetected dwell time**

## 23. Physical

- **Unlocked server rooms, racks, cabling**
- **Console/keyboard access without auth**
- **Boot from external media enabled**
- **Disk removal without encryption**
- **Dumpster diving for media and docs**
- **Badge cloning (125 kHz, MIFARE Classic)**
- **Lock bypass and door prop**
- **Cable and port tampering, network implant**
- **Power and cooling failure**
- **CCTV blind spots**
- **Device theft and loss**

## 24. AI/ML systems

**Prompt and instruction surface**

- **Direct prompt injection**: user text overrides the system instruction (CWE-1427)
- **Indirect prompt injection**: via documents, web pages, tool output, file names, image text
- **Jailbreak / guardrail bypass**: role-play, encoding, translation, multi-turn drift
- **System prompt leakage**: the instruction is echoed back or extracted (CWE-200)
- **Prompt interpolation**: user text concatenated into the instruction with no delimiter (CWE-1426)
- **Delimiter / role confusion**: fake system or tool messages in user content
- **Context-window overflow**: flooding the window so the instruction is dropped
- **Cross-tenant conversation bleed**: another user's turn in the context (CWE-200)

**Model output handling**

- **Insecure output handling**: model output rendered as HTML, run as code, or passed to a shell (CWE-79, CWE-94)
- **Trusting the model's decision**: an authz or validation step delegated to the model
- **Hallucinated dependency / slopsquatting**: a package name the model invents is installed (CWE-1357)
- **Unvalidated structured output**: JSON/schema from the model used without a check

**Agentic and tool use**

- **Excessive agency**: the agent's tool set is wider than the task (CWE-250)
- **Tool and MCP server trust abuse**: see §27 for the MCP layer
- **Agent filesystem and shell access**: an agent can read or write outside its sandbox
- **Unbounded token consumption DoS**: a loop or a large tool result burns the budget (CWE-400)
- **Runaway loop / retry storm**: no step cap, no budget, no kill switch
- **Approval fatigue / blanket consent**: one approval covers every later call
- **Sub-agent privilege inheritance**: a child agent runs with the parent's credentials

**Retrieval and memory**

- **RAG poisoning**: a poisoned document enters the retrieval set
- **Vector store injection**: an embedding carries an instruction (CWE-1427)
- **Memory poisoning**: a persisted memory survives the session and re-injects later
- **Embedding inversion / training data extraction**: the vector leaks the source text (CWE-200)
- **Sensitive data memorization**: a secret in the training data is recited back

**Model, data and supply chain**

- **Model extraction and distillation**: the API is used to clone the model
- **Adversarial examples and perturbation**: an input shaped to flip the decision
- **Backdoor and trigger injection in weights**: a trigger phrase flips the output
- **Data poisoning in training pipelines**: a poisoned sample changes the model
- **Model supply chain**: `pickle` deserialisation, unsafe custom layers, `trust_remote_code=True`, `torch.load` without `weights_only`
- **Model artifact without a checksum / signature**: an unpinned download (CWE-829)
- **Prompt/guardrail config as code**: a system prompt in a repo, editable by PR (CWE-1357)

**Evaluation and monitoring gaps**

- **No eval on prompt changes**: a prompt edit ships with no regression check
- **No output filter**: nothing inspects the model's reply before the user sees it
- **No audit trail of tool calls**: the agent acted, and nothing logged what (CWE-778)
- **Guardrail bypassed by a fallback path**: the check runs on one route only

## 25. Logging, detection and response gaps

- **Insufficient logging of security events** (CWE-778)
- **Logs writable or deletable by attacker**
- **No centralization / short retention**
- **Sensitive data in logs** (CWE-532)
- **Missing alerting on high-value events**
- **No baseline / anomaly detection**
- **Clock skew breaking correlation**
- **Detection rules not tuned: high false positive**
- **No tested restore for backups**
- **Backups reachable from production**
- **Immutable storage absent (ransomware)**

## 26. Architectural and design-level

- **Missing trust boundary definition**
- **Monolith with shared DB creds**
- **Implicit trust between services**
- **No defense in depth**
- **Fail-open error handling** (CWE-636)
- **Fail-open on auth service timeout**
- **Race between revocation and cache**
- **Single factor guarding high-value action**
- **Security as a bolt-on, not in design**
- **Unmaintainable complexity**
- **No threat model**
- **ToS/compliance drift**

## 27. MCP servers and model context

The tool layer of an LLM agent. The boundary is the tool description, the tool result, and the
conversation state: all of them attacker-influenceable in the wrong design.

**Tool definition and description**

- **Tool poisoning**: instructions hidden in the tool's name, description, or schema (CWE-1427)
- **Rug pull**: the tool definition changes after the user approved it (CWE-1357)
- **Tool shadowing**: one server's description steers calls away from another server's tool
- **Hidden text**: zero-width, homoglyph, or markdown-comment instructions in the description
- **Over-broad schema**: a parameter typed `any`/`string` that becomes a shell or a path

**Tool result and context**

- **Indirect prompt injection via tool output**: the result is read as instructions (CWE-1427)
- **Context poisoning**: retrieved documents or memories carry the instruction
- **Memory poisoning**: a persisted memory survives the session and re-injects later
- **Cross-session / cross-tenant context bleed** (CWE-200)
- **Context-window overflow**: flooding the window drops the system prompt or the guardrail
- **System prompt / guardrail leakage** (CWE-200)
- **Output rendered as HTML or executed**: model output reaches a browser or a shell (CWE-79)

**Transport, identity and authority**

- **Token passthrough**: the MCP server forwards the client's token to a third party (CWE-522)
- **No authentication on the MCP endpoint**, stdio or HTTP (CWE-306)
- **Confused deputy**: the server uses its own credential for a caller's request (CWE-441)
- **No origin validation / DNS rebinding** on an HTTP MCP endpoint (CWE-346)
- **Excessive agency**: the agent's tool set is wider than the task (CWE-250)
- **Approval fatigue / blanket consent**: one approval covers every future call

**Tool implementation**

- **Tool argument to shell**: `subprocess(..., shell=True)` with a parameter (CWE-78)
- **Tool argument to path**: join with no normalisation (CWE-22)
- **Resource URI traversal**: `file://` or `..` in a resource read (CWE-22)
- **URL parameter to fetch**: SSRF from the tool layer (CWE-918)
- **Unbounded loop / huge result**: the tool can be made to burn tokens or memory (CWE-400)
- **Error text echoed back**: stack traces and paths enter the model context (CWE-209)

**Supply chain and configuration**

- **Unpinned MCP server version**: a `npx`/`uvx` latest, no lockfile (CWE-829)
- **Config launches an arbitrary command**: `command`/`args` from a repo file (CWE-829)
- **Secret in the MCP config**: token in `.mcp.json` committed to the repo (CWE-798)

**Protocol, authorization and state-machine gaps** (validate against the target's exact MCP revision)

- **JSON-RPC framing/correlation defects**: malformed or duplicate fields, notification/response confusion, request-ID reuse, schema differentials or parser disagreement.
- **Capability/version confusion**: downgrade, unsafe fallback, stale capability cache, or a feature invoked without the expected negotiated boundary.
- **Resource and roots authorization**: server reads outside the granted roots; URI normalization, scheme or symlink/reparse behavior differs between validation and use.
- **Sampling/elicitation authority**: server-initiated model calls or user-input requests exceed the approved task, expose hidden context, or bypass per-action consent.
- **Consent and delegated-identity defects**: approval not bound to exact client, tool, version, arguments, resource, target or expiry; stale approval replay; per-client consent omitted.
- **OAuth flow defects**: redirect mismatch, state/CSRF failure, audience confusion, token passthrough or consent-cookie cross-client bleed.
- **Session and tool-state races**: cross-tenant/session reuse, concurrent approval changes, cancellation/retry/idempotency bugs, replay or stale tool-definition execution.
- **Transport boundary gaps**: missing HTTP origin/host validation or authentication, unsafe local stdio command/environment resolution, or unauthenticated remote trust.
- **Audit/provenance loss**: tool/server/schema/model version changes or delegated identity absent from the record, blocking independent reconstruction.
- **Resource and output boundary failures**: unbounded prompts/tool results, recursion/fan-out, unsafe rendering, error leakage, or sensitive context sent to an unapproved sink.


## 28. Correctness bugs: no CWE required

This skill looks for code that "could misbehave: crash, return wrong output". A wrong answer
is a bug even when no CWE class fits. These are the shapes that keep showing up in the sweep and
in the review-05 table: a lead here is valid with **no CWE**, and the engine keeps it.

**Wrong value**

- Copy-paste of the wrong variable: `file1` printed for a `file2` failure, `len_a` passed where `len_b` belongs
- Wrong constant: off-by-one bound, wrong stride, wrong magic, wrong field index
- Wrong operator: `<` where `<=`, `&&` where `||`, `=` in a condition
- Truncation: a wide value stored in a narrow field before use (`atoi` into `uint16_t`, `size_t` into `int`)
- Sign error: `-1` treated as success, unsigned subtraction underflow
- Unit mismatch: bytes vs elements, seconds vs milliseconds, host vs network byte order
- Format typo: `%sn`, missing `\n`, wrong conversion specifier for the argument type

**Wrong control flow**

- Missing `break` in a `switch`: falls through into the next case
- Inverted condition: `if (!ok)` where `if (ok)` was meant, wrong early return
- Dead branch: condition can never be true (`if (p == NULL)` after an allocator that never returns NULL)
- Unreachable cleanup: a `return` before the `free`/`unlock`, a `goto` label in the wrong order
- Loop that discards the last element: `< n - 1` where `n` was meant
- Error path that continues: `if (err) { log(); }` then uses the failed result
- Exit code 0 on failure: `usage()` that returns success, a `main` that never propagates the error

**Wrong state**

- State set before the work succeeds, or never reset after a failure
- Flag checked once and reused after the value changed
- Counter that is not decremented on one path
- Idempotency missing: a retry repeats the side effect

**Dead or misleading code**

- Comment says one thing, code does another
- TODO / FIXME / XXX left on a path that matters
- Test asserts the buggy behaviour, so the fix breaks the suite
- Unused variable that was meant to be the check

**Platform-conditional correctness**

- Path separator, normalization, case-folding, Unicode and environment expansion differ across OS/filesystem.
- Symlink, hardlink and Windows reparse-point semantics; atomic replacement, locking and permission inheritance vary by platform.
- Platform API error/return values, service lifecycle, signals, cancellation and restart ordering diverge.
- Locale, timezone, clock, 32/64-bit width, alignment and endianness assumptions fail on one supported build.
- Policy/configuration precedence differs among defaults, environment, registry/profile, service manager, build flags and package scripts.


## 29. Unknown patterns: hunting what has no name

The list above is finite; the bug you find will often not match any row. These are the heuristics
for the class nobody has named yet: the lead still counts with no CWE, and a new family is added to
`references/method.md` the first time one of them finds something.

**Start from the invariant, not the class.** Write what must hold (`len <= sizeof(buf)`,
`owner == caller`, `state == ACTIVE`, `offset + size <= file_len`) at a `file:line`. Then ask who can
falsify it. If the invariant has no name, the bug has no name either.

**Look for the missing twin.** Every check has a sibling call site. The most common real bug is a
check present in one branch and absent in the other. Diff the call sites of a helper before reading
its body.

**Read the awkward code.** The `#ifdef` maze, the retry loop with three flags, the `_v2` function
with an apologetic comment, the 40-line refactor with 2 lines of validation. Someone fought the
design there.

**Follow the newest code.** The last ~60 commits, the newest files, the newest endpoints. Fresh
code has the fewest eyes on it.

**Follow the error path.** Coverage tools show it cold and reviewers skim it. `goto cleanup`,
`defer`, `errdefer`, `try/finally`, `except:`: check the order is the exact reverse of the
allocations, with nothing freed twice on a shared label.

**Follow the second parser.** Two components that parse the same bytes differently (proxy vs
origin, linter vs extractor, validator vs consumer) is a whole family of bugs. Find the second
parser and diff the two interpretations.

**Follow the state, not the request.** Draw the state machine from the enum and the DB column, then
find the edge in the code that is not in the design: resume, replay, out-of-band mutation, terminal
bypass, missing idempotency.

**Follow the arithmetic to the end.** Not "find the overflow": find the divergence between the size
used to allocate and the size used to copy. They are usually different expressions in different
functions.

**Follow the trust boundary.** Map every crossing before reading any logic. Ask: who validates here,
what form do they validate, and which downstream component re-derives meaning from a different
representation.

**Ask what the compiler cannot check.** "Freed exactly once", "lock held on return", "buffer valid
until the callback completes", "the allowlist was checked at check time and used at use time".
These are the ones reviewers never trace.

**Record the miss.** A dead end is a coverage fact. Keep a find journal: shape, file, verdict , 
and re-read it before the next target. Your own past misses are the best corpus you will ever have.

**The rule for adding a family.** Add a pattern to `method.md` only once it has
produced a real candidate in a sweep. An unproven pattern is noise, and a noisy engine gets ignored.


---

## Where to go deeper

- **CWE Top 25** and the full CWE tree for weakness classes with IDs
- **CAPEC** for how each is actually attacked
- **ATT&CK** for adversary sequencing and persistence
- **OWASP ASVS** if you want verifiable requirements rather than a list
- **CVSS v4** for scoring, plus EPSS and CISA KEV for "what to fix first"

One caveat worth stating plainly: "every possible" is unbounded. New classes appear at every layer, and most real incidents are combinations: a config gap plus a logic flaw plus a missing check. The list is a map of the terrain, not a checklist you can finish.
