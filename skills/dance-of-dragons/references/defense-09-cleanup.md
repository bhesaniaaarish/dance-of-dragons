# 09 — Cleanup and restore

Purpose: leave the estate exactly as you found it, and be able to prove it. Teardown is a
phase, not an afterthought.

## 1. The checklist

`cleanup.sh` walks this list. Dry-run by default; `--apply` executes.

| # | Item | Verify |
|---|---|---|
| 1 | Telemetry stopped, files closed | `telemetry.sh status` shows stopped |
| 2 | Lab containers removed | `lab.sh list` empty for the engagement |
| 3 | Test accounts disabled or deleted | directory query per account |
| 4 | Test resources in cloud deleted | tag filter query returns zero |
| 5 | Engagement roles and keys deleted | IAM/role listing shows none |
| 6 | Credentials rotated where shared | rotation record in `actions.log` |
| 7 | Test data removed from target systems | the canary object is gone |
| 8 | Proxy and scanner configs archived then removed | archive in evidence, local config gone |
| 9 | Local temp and build directories purged | `$TMPDIR` clean for the engagement |
| 10 | Evidence hashed and sealed | `evidence.sh verify` clean |
| 11 | Retention date agreed and recorded | present in `report.md` |
| 12 | Teardown report signed | `teardown-report.md` exists |

## 2. Order matters

Rotate and revoke **before** you delete the evidence of what was issued. If you delete the
record first, you cannot prove what still exists.

```
stop telemetry ─> revoke credentials ─> delete test resources ─> delete lab
     ─> purge local temp ─> hash evidence ─> write teardown report ─> sign
```

## 3. Test accounts

Every account created for the engagement is listed in `inventory/identities.jsonl` with
`"engagement_created": true`. Cleanup reads that list, so there is one source of truth. An
account with no entry is an account that will be forgotten.

## 4. Cloud resources

Tag everything you create at creation time, never at cleanup time:

```bash
aws ec2 run-instances --tag-specifications \
  'ResourceType=instance,Tags=[{Key=dod-engagement,Value=acme-2026-q1}]' ...
```

Cleanup then queries the tag, not a mental list. Any resource without the tag is either not
yours or was created wrong — record it and tell the client rather than deleting it.

## 5. The teardown report

`cleanup.sh --apply` writes `teardown-report.md`:

```markdown
# Teardown — acme-2026-q1
Date: 2026-12-24T11:40:00Z
Operator: <name>

| Item | Action | Verified by |
|---|---|---|
| Lab containers | removed (2) | lab.sh list |
| Test account svc-dod-01 | disabled | entra query |
| Role dod-readonly | deleted | iam list-roles |
| S3 bucket dod-canary-acme | deleted | s3api head-bucket -> 404 |
| Evidence bundle | sealed, sha256 3f9c... | evidence.sh verify |
| Retention | delete raw evidence 2027-01-23 | checkpoint.json |
```

Signed by the operator and countersigned by the client contact. That signature is what closes
the engagement.

## 6. When cleanup cannot complete

Record the blocker, the owner, and a date. Common cases:

| Blocker | Handling |
|---|---|
| Client's change process blocks deletion | schedule it, leave the item open in the report |
| A test resource is now in use by the client | do not delete; hand over ownership in writing |
| A credential cannot be rotated | escalate to the client's security lead the same day |
| Evidence must be retained for legal reasons | extend retention in writing, note the reason |

An open teardown item is not a failure; an unrecorded one is.

## 7. Final gate

The engagement is closed when `checkpoint.sh status` shows `restore` as the last phase and
`cleanup.sh --check` exits 0.
