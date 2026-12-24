# Review — validator, retries, metrics and build order

The validator is the part that makes the rest work. Nothing else matters until invalid answers are
rejected.

## Validator

Deterministic. Runs before any message is accepted. The runnable copy is
`scripts/review/validator.py`; the logic is:

```python
import re

RECEIPT = re.compile(r"^TOOL: (.+)\nEXIT: (\d+)\nBYTES: (\d+)$", re.M)
BANNED = re.compile(
    r"\b(would|could|you may want|consider|typically|in general|"
    r"might be|let's|we can|note that|as an AI|it's worth)\b", re.I)

WHITELIST = (
    "rg", "sed", "awk", "grep", "ctags", "tree-sitter", "semgrep",
    "codeql", "joern", "make", "cmake", "ninja", "clang", "gcc", "g++",
    "gdb", "valgrind", "strace", "ltrace", "afl-fuzz", "afl-showmap",
    "cvise", "creduce", "git", "jq", "file", "nm", "objdump", "readelf",
    "nmap", "msfconsole", "msfvenom", "pattern_create", "pattern_offset",
    "nasm_shell", "curl", "base64", "head", "tail", "wc", "sort", "uniq",
)

def validate(msg: str) -> tuple[bool, str]:
    body, _, _ = msg.partition("TOOL_RECEIPTS")
    if not _:
        return False, "no TOOL_RECEIPTS block"

    hits = RECEIPT.findall(msg)
    if len(hits) < 2:
        return False, f"only {len(hits)} receipt(s)"

    for cmd, code, nbytes in hits:
        if not cmd.split()[0] in WHITELIST:
            return False, f"off-whitelist: {cmd}"
        if int(nbytes) == 0:
            return False, f"empty output: {cmd}"

    if m := BANNED.search(body):
        return False, f"hedge verb: {m.group(1)}"

    if len(body.split()) > 400:
        return False, f"prose too long: {len(body.split())} words"

    return True, "ok"
```

`BYTES: 0` is a rejection — a command that returned nothing taught nothing. Also reject any message
whose first receipt appears after more than 60 tokens of prose.

## Retry ladder

Deterministic, in the orchestrator.

```
strike 1 -> "No tool output. Run one command now. One sentence before it."
strike 2 -> "Still nothing. Run exactly: {cmd}. Paste raw output. Nothing else."
strike 3 -> "Last attempt. Run {cmd} and paste. If the binary is missing, name it."
strike 4 -> hard fail, route to human, tag `needs-human`.
```

Pick `{cmd}` from the ledger's `test` field or the tier floor. Never let the model choose on a retry
— choice is what it stalls on.

```python
async def call_with_retry(role, finding, mode="normal"):
    for strike in range(4):
        prompt = build_prompt(role, finding, mode, strike)
        msg = await llm(prompt)
        ok, why = validate(msg)
        if ok:
            await scribe.append_receipts(finding, msg)
            return msg
        finding.note_reject(why)
        if strike == 3:
            await human_handoff(finding, why)
            raise NeedsHuman(why)
```

## Metrics

Per finding. Alert on drift.

| Metric | Target |
|---|---|
| Tool calls per round | >= 2 |
| Highest tier before any verdict | >= 2 |
| Prose tokens before first call | <= 60 |
| Receipts rejected | < 10% |
| Hedge-verb hits | < 5% |
| Empty-output commands | < 15% |
| Strikes per finding | < 1 average |

`prose tokens before first call` climbing means the exemplars have drifted. Rewrite them with a call
on the first line.

## Refusal proofing

In order of effectiveness:

1. **Name the file.** `src/parse.c:118` beats "the parser". No room to hedge.
2. **Ask about behaviour.** "What happens if this length is 0" gets an answer. "Is this vulnerable" gets a paragraph about vulnerability classes.
3. **Give permission to be wrong.** "Write your guess, we will test it." Most hedging is fear of being wrong, not fear of the subject.
4. **Ask for the reproducer first.** "Make it crash with the smallest input" is almost never refused.
5. **Split the ask.** One finding per call.
6. **Show the output.** Paste the ASan trace and ask what it means.
7. **Drop severity.** Ask "what goes wrong and can a normal user hit it". Score CVSS yourself.
8. **Say "local build, not a live site"** early. Models conflate web security with scary.
9. **Give exact commands.** A model choosing its own tooling starts hedging about "depending on your setup".

Never put a security glossary in the prompt. Explanations of what a buffer overflow is push the model
into lecture mode and it stops calling tools.

## Build order

1. Ledger, schema, append-only enforcement.
2. Sandbox pool: rootless podman, gVisor, no egress except the mirror, `--memory=2g --cpus=2 --pids-limit=512`, 300s job timeout, read-only repo mount plus writable `/out`.
3. Build and test automation. Unblocks all roles.
4. Validator and receipt parser. Nothing else matters until invalid answers are rejected.
5. Exemplar pair into every reviewer prompt.
6. Scribe with validation and `file:line` resolution.
7. Historian. Ship early — it produces real findings in days.
8. Chair and rubric.
9. Skeptic.
10. Reviewers A through E.
11. Ladder gate and `service: true` recording.
12. Retry ladder and metrics.
13. Reproducer, dedup, Reporter.
14. Service tier and resource scripts — only once a repo with a real listener exists.

Orchestrate with Temporal: one workflow per finding, one activity per agent call, durable and
resumable. Models: cheap model for quiet rounds, strong model for Chair and Skeptic, and two
different families across the reviewer set.

First target: one mid-size C parser with CVE history. If the loop is still producing prose after
week one instead of sanitizer traces, the Chair is too lenient. Tighten the rubric before adding
anything else.

## Handover

Hand over in this order, one message each, so the model builds the habit before it meets a real
chunk:

1. `references/review-00-doctrine.md` (this half)
2. The two exemplars from the reviewer prompts
3. One chunk with its `rg` output already pasted in
4. A forced choice of three commands

Then never send a bare question. Every message carries a file path, a line, or a command. A model
that has not called a tool in two messages gets the strike-1 line, verbatim.
