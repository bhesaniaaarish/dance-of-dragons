# Review — the expert panel and Dracarys mode

Two things make the engine find what a single pass misses: an expert per layer, and a mode that
fires every family when the careful pass comes back empty.

## The expert panel

After the pattern sweep, spawn the experts whose layers the target actually touches. An expert is a
lens, not a new agent type: same preamble, same ladder, one layer of
`references/review-06-weakness-taxonomy.md` each.

| Expert | Layers | Asks | First sweep |
|---|---|---|---|
| **Silicon / firmware** | 1, 2 | Is there a trust anchor, and is it checked before the code runs? | `rg -n 'secure_boot\|verify_signature\|efi_\|tpm'` |
| **Kernel / OS** | 3 | Does this cross a privilege boundary, and is the argument validated there? | `rg -n 'copy_from_user\|ioctl\|setuid\|prctl'` |
| **Memory safety** | 4 | What is the length, where does it come from, and is it checked on this path? | `rg -n 'memcpy\|strcpy\|alloca\|realloc\|free\('` |
| **Parser / injection** | 5 | Is input ever reinterpreted as code, query, or structure? | `rg -n 'eval\|system\|exec\|sprintf\|pickle\|yaml\.load'` |
| **Browser / client** | 6 | Is the origin checked, and is the check on the server? | `rg -n 'innerHTML\|document\.write\|postMessage\|Access-Control'` |
| **Identity** | 7 | What proves the caller is who they say, and can it be skipped? | `rg -n 'jwt\|session\|oauth\|saml\|verify\s*=\s*False'` |
| **Authorization** | 8 | Who is allowed, and where is that decided — client or server? | `rg -n 'is_admin\|role\|permission\|owner_id'` |
| **Crypto** | 9 | Which primitive, which mode, which key, and where does the nonce come from? | `rg -n 'md5\|sha1\|ecb\|random\(\)\|InsecureSkipVerify'` |
| **Data / privacy** | 10 | What is stored, where, for how long, and who can read it? | `rg -n 'password\|secret\|token\|log\.'` |
| **Logic** | 11 | Can the order of steps be changed, skipped, or repeated? | read the state machine |
| **Concurrency** | 12 | Can two actors reach this at once, and what is shared? | `rg -n 'lock\|mutex\|sleep\|volatile\|thread'` |
| **Resource** | 13 | What is unbounded — size, depth, count, time? | `rg -n 'while\s*\(1\)\|recursion\|malloc\|read\('` |
| **Filesystem** | 14 | Does a path come from input, and is it normalised? | `rg -n 'open\(\|fopen\|realpath\|/tmp/'` |
| **Network / protocol** | 15, 16 | Does the parser agree with the sender on length, framing, and trust? | `rg -n 'recv\|Content-Length\|Transfer-Encoding\|urlopen'` |
| **Cloud / container** | 17 | What is the blast radius of this credential, and who assumes it? | `rg -n 'iam\|AssumeRole\|privileged\|hostPath'` |
| **Supply chain** | 18 | Who can change what this builds from? | `rg -n 'curl .*\| sh\|pip install\|npm install'` |
| **Configuration** | 19 | What is the default, and is the safe setting the default? | `rg -n 'debug\s*=\s*True\|0\.0\.0\.0\|verify\s*=\s*False'` |
| **Endpoint / mobile** | 20 | What runs on the client, and is it trusted? | `rg -n 'SharedPreferences\|localStorage\|WebView'` |
| **ICS / embedded** | 21 | Can a malformed frame fault the device, and what is read-only? | read the protocol parser |
| **AI / ML** | 24 | Can input steer the model past its policy, or poison what it learns from? | `rg -n 'prompt\|system_prompt\|pickle\.load\|torch\.load'` |
| **Detection gaps** | 25 | Would this leave a log line — and does anything watch it? | `rg -n 'log\.\|logger\|audit'` |
| **Architecture** | 26 | What is assumed to be safe that no code proves? | read the trust boundaries |

Each expert returns the same shape: `file:line` · the value or shape that breaks it · the test that
would settle it · verdict (`not a defect` with a reason, or `candidate` with the one-line fix).

## Dracarys mode

Fire everything, then triage. Use it when the careful pass returns nothing and the target is worth
more effort — not instead of the careful pass.

```bash
scripts/review/vuln-finder.py REPO --dracarys --out leads/
```

What changes:

- **every family runs**, the 12 proven ones and the broad ones, with **no hit cap**;
- **leads with no CWE are emitted** — a `TODO`/`FIXME` on an error path, a swallowed exception, an
  unvalidated `argv` read are leads even when no CWE class fits;
- the output adds a **family table** and an **expert column** so each lead points at the expert who
  owns it;
- `leads.md` gets a `DRACARYS` header with total hits and the count per family.

What it is not: a finding. A Dracarys run produces leads by the hundred — every one still goes
through `sed -n` read → verdict, and nothing is claimed without a sanitizer trace. The flood is the
point: cheap recall first, then precision by reading.

Rules for the flood:

1. Dedupe by `file:line` before reading — one hit per line, the first family wins.
2. Read the file, not the line: `sed -n '1,40p'` around it.
3. Write the verdict in the same table the careful pass uses.
4. A family with zero hits is a coverage fact, not a miss — record it.
5. If a family keeps producing candidates on this codebase, promote it to
   `references/review-05-target-finder.md` with the example.

## When nothing is found — the learning loop

A clean sweep is a coverage fact, not a clean bill of health. Run the loop:

```bash
scripts/review/vuln-finder.py REPO --dracarys --learn --out leads/
```

`--learn` writes `learning.md` beside the leads, with: whether the run found nothing, the families
that returned zero, the taxonomy CWEs that still have no rule, and the next steps.

1. **Check what was newly reported.** For the package and ecosystem, query OSV and read the last
   month of commits:
   `curl -s https://api.osv.dev/v1/query -d '{"package":{"name":"<pkg>","ecosystem":"<eco>"}}'`
   `git log --oneline --since="30 days" --grep='fix\|overflow\|bounds\|uaf' -i`
2. **If an advisory exists** — take its shape, add it as a family in
   `references/review-05-target-finder.md` with the example, re-run. That is the auto-cover step:
   the next sweep carries the pattern.
3. **If no advisory exists** — pick an uncovered CWE from `learning.md` (or
   `assets/review/cwe-index.csv`), write its `rg` family, re-run.
4. **Record the gap** — `learning.md` is the record. Re-read it before the next target; your own
   past misses are the best corpus you will ever have.
5. **Promote only what worked** — a family that found a real candidate goes to review-05 with the
   example; a family that found nothing stays a lens, not a rule.

The point of the loop: every empty sweep makes the next one sharper, instead of the engine being
the same engine on the hundredth repo as it was on the first.
