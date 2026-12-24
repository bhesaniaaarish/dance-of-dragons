# Review — upstream report template

Reporter writes from the ledger only. Max 500 words excluding diffs. No severity claim, no CVSS.

```markdown
# <what happens> in <function>

**Version:** <tag> / commit <sha>
**Build:** <exact command>

## Reproduce

    <commands>

Input attached (`input.bin`, <n> bytes).

## Observed

    <trace, trimmed to relevant frames>

## Expected

<one sentence>

## Cause

<file:line> — `<expression>`. `<value>` breaks it because <reason>. Three
sentences maximum.

## Reachability

<default config, or the exact enabling option>

## Patch

    <unified diff>

## Regression test

    <diff>
```
