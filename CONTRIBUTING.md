# Contributing

## Ground rules

1. **Stay inside the scope of the skill.** `defense` validates and evidences; `forge`
   instruments code the contributor owns. A pull request that adds weaponisation, C2,
   evasion, persistence, exfiltration or anti-forensics is closed without discussion.
2. **No new runtime dependencies.** Python 3 standard library and POSIX shell only.
   PyYAML is optional and always has a fallback path.
3. **Everything is tested.** New script means a case in `tests/run.sh` or a unit test.
4. **Pinned versions.** Any tool added to an install group needs an exact version in
   `references/10-tooling.md` and in the group's install fragment.

## Workflow

```bash
git checkout -b feat/scope-ipv6
# edit
tests/run.sh all
git commit -m "scope: handle bracketed IPv6 with zone ids"
```

## Style

- Shell: `#!/usr/bin/env bash`, `set -uo pipefail` (never bare `set -e` in scripts that
  collect diagnostics), quote every expansion, `local` for function variables,
  `printf` over `echo`. Must pass `shellcheck --severity=warning`.
- Python: 100-column lines, type hints on public functions, no `print` outside `main`
  except user-facing output, must pass `ruff check --select E,F,W,B`.
- Markdown: one H1, frontmatter on every `SKILL.md`, relative links only.

## Adding a reference

1. Create `references/NN-topic.md` with an H1 and a two-line purpose statement.
2. Add the row to the router table in `SKILL.md` — `tests/structure.py` fails if a
   reference is not routed or a routed file does not exist.
3. Keep it under ~200 lines; if it grows past that, split it.

## Versioning

Bump `version:` in both `SKILL.md` files and add a `CHANGELOG.md` entry in the same commit.
`tests/structure.py` checks the three agree.
