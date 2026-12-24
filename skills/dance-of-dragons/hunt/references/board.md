# Review board

Use it for critical code, for release decisions, and after `dracarys.py`. Run the roles as parallel agents
when agents are available and the user has asked for them; otherwise take each role in turn and write its result before
starting the next. Each role gets: the repository path, `leads.md`, its lens, and nothing from other roles.

## Command

| Role | Decides | Bound by |
|---|---|---|
| **Overseer** ("god mode") | which roles, tools and methods run, on which files, and when to run them again; may use everything in parts 1, 2 and 3 | scope, local-only proof, two verdicts. It cannot settle a lead, waive the gate or widen scope |
| **CISO** (chair) | risk order, release or hold, who owns each open item, by which date | the evidence file; two sentences against the finding before accepting it |
| **White hat lead** | that each vulnerability is proven, fixed at its cause and retested | no work on systems outside the agreed scope |
| **Bug hunter** (secondary) | every non-security defect: wrong value, wrong branch, lost error, bad unit, dead code | reports bugs in their own section |
| **Sceptic** | tries to kill each finding: earlier clamp, dead path, impossible value, test-only code | argues, never decides |
| **Reproducer** | smallest input, trace, plain optimised build result, clean run after the fix | `prove` only |
| **Historian** | past fixes that are incomplete, and the same shape elsewhere | cites commits it has opened |
| **Scribe** | verdicts, evidence and report through `vuln-finder.py`; nothing else is a record | append only |

## Specialists

| Specialist | Reads | First question |
|---|---|---|
| Memory | C, C++, `unsafe` Rust, JNI | What is the size, where did it come from, is it tested on this path? |
| Parser and injection | decoders, query builders, templates | Can input become structure? Do two parsers of the same bytes agree? |
| Identity | login, session, token, reset, MFA | What proves who this is, and can a step be skipped or replayed? |
| Authorisation and tenancy | handlers, repositories | Does the check cover the same object that the action uses? |
| Cryptography | keys, nonces, signatures, comparison | Where does the nonce come from? Is the tag checked before use? |
| Payments and business logic | amounts, state, retries, reversals, limits | What happens on retry, on two at once, on reversal after settlement? Do the books balance? |
| Concurrency and distribution | locks, transactions, consumers, replicas | What is shared, and is the check in the same atomic step as the change? |
| Data and privacy | logs, exports, storage, retention | Who can read this copy, and for how long? |
| PostgreSQL | grants, policies, procedures, isolation level | Which role runs this, and what stops one tenant from reading another? |
| Kafka | ACLs, TLS, commits, keys, schemas | What happens to a record delivered twice, late or out of order? |
| Hyperledger Fabric | chaincode, endorsement, private data | Do all peers compute the same bytes? Is the caller checked? Is each token spent once? |
| Cloud, container and network exposure | Terraform, Kubernetes, ports | Who can reach it, with which rights, and what is the next hop? |
| Supply chain | lockfiles, CI, build scripts, binaries | Who can change what this is built from? |
| AI and MCP | prompts, tools, memory, agents | Can text from outside change what the agent does? Who approves a write? |
| Mobile and browser | storage, links, bridges, origins | What does the client decide that the server should? |
| Detection | logs, alerts, audit trail | If this were abused tonight, who would know, and from which record? |

Sections of `taxonomy.md` are the reading list for each lens; `coverage.py --find TEXT` shows the method for
one weakness.

## Adversarial lenses

Read from the point of view of someone who wants a result, on paper only. For each goal, follow the shortest
path through the code, name the control that stops it, and test that the control exists on every path.

| Goal to defend against | Follow |
|---|---|
| Take money or credit twice | retry, concurrent request, replayed message, reversal after success, rounding across many small amounts |
| Act as another customer or tenant | id in the request, stale session, cache key, export job, support tool |
| Become administrator | role in the body, first-user setup, default account, password reset, debug route |
| Read secrets | logs, error pages, backups, environment dumps, image layers, git history |
| Stop the service | one large body, deep nesting, slow client, costly query, full disk, poison message |
| Change the build | pull request workflow, unpinned action, install script, registry name |
| Steer an agent | page text, file name, tool description, stored memory |
| Leave no trace | actions with no audit record, logs the actor can edit |

Record each path as: goal, steps with `file:line`, control, verdict. A missing control is a lead: add it with
`vuln-finder.py read REPO KEY --note ... --lead ...`. No step is run against a live system.

## Scoring, for the chair

Give 0, 1 or 2 for each: location exact, path complete, reachable by default, boundary value named, test
decisive, effect concrete. 10 to 12: confirm. 7 to 9: ask for the one missing test. Below 7: reject with
the reason. Agreement without evidence is not confirmation.
