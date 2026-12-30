# 07 — Detection validation

Purpose: prove whether the blue team would see the behaviour, and measure it. This is the
half of the work that most assessments skip, and the half clients value most.

## 1. The loop

```
pick technique ─> agree window ─> run test ─> wait ─> query telemetry ─> record MTTD
       ^                                                                    │
       └────────────── gap? -> finding, or tune the detection <────────────┘
```

One technique at a time. Two tests running together cannot be attributed.

## 2. What to run

Use only tests that are non-destructive and reversible, with written agreement:

| Class | Example | Reversible |
|---|---|---|
| Identity | failed logins from a test account, MFA denial | yes |
| Cloud control plane | create and immediately delete a test resource in a sandbox account | yes |
| Network | connection attempts to a closed port on a scoped host | yes |
| Endpoint | an atomic test that writes and removes a marker file | yes |
| Data access | read of a canary object with an audit trail | yes |
| Policy | an attempt that should be denied by SCP/conditional access | yes |

Anything requiring persistence, credential theft, or a live payload is out of scope for this
skill. Write the gap into the report as "not tested, by design" — an honest gap is worth more
than a fabricated detection rate.

## 3. Measurement

Record per test:

```json
{"test":"T-003","technique":"T1110.003","started":"...","detected":"...","mttd_seconds":184,
 "source":"entra signin logs -> sentinel","alert":"Brute force - low confidence","closed":true}
```

Metrics that go in the report:

| Metric | Definition |
|---|---|
| Detection rate | detected ÷ tests run |
| MTTD | median time from test start to alert |
| False-positive proxy | alerts generated per test that were unrelated |
| Coverage by tactic | tests per ATT&CK tactic, so gaps are visible |
| Blind spots | telemetry sources that produced nothing at all |

## 3a. The coverage matrix

One row per test, written as the test finishes, in `evidence/coverage.csv`:

```csv
technique,host,executed,detected,time_to_detect,rule,gap_owner
T1110.003,idp-test-account,yes,no,,,identity-team
T1595,edge-firewall,yes,yes,184,fw-deny-rule,network-team
T1078,idp-test-account,no,no,,,identity-team
```

`scripts/defense/coverage.sh record TECHNIQUE HOST EXECUTED DETECTED [MTTD] [RULE] [OWNER]`
appends a row, `coverage.sh summary` prints tests, detection rate, median MTTD and the
untested count, and `coverage.sh gaps` lists every row that is `not-run` or `missed` with
the owner to chase. `assets/defense/purple-coverage.csv` is the starting file.

Three rules keep the matrix honest:

| Rule | Why |
|---|---|
| Every row names a gap owner | an unowned gap is a finding nobody fixes |
| `executed: no` rows stay in the file | the untested set is the most useful column in the report |
| The matrix is the denominator | a detection rate without its test list is not a measurement |

`assets/defense/mitre-map.csv` maps each technique this skill can test safely to a
permitted test class and a reference file. If a technique is not on that map, it is not
testable under this skill's rules — write it in the report as "not tested, by design".

## 4. Querying the telemetry

Ask for the query, not the screenshot. A saved query is repeatable; a screenshot is not.
Store it under `evidence/detections/<test-id>/query.txt` with the result set as JSON.

| Source | Typical query |
|---|---|
| Entra / Okta | sign-in logs filtered by the test account, `resultType`, IP |
| AWS CloudTrail | `eventName` + `userIdentity.arn` of the test role |
| Azure Activity | `operationName` + caller |
| GCP audit | `protoPayload.methodName` |
| EDR | process name and command line of the atomic test |
| Network | pcap filter matching the test connection |

## 5. Writing the finding

Detection findings are different from vulnerability findings:

| Field | Content |
|---|---|
| Title | "No alert on N failed MFA challenges from a single account" |
| Asset | the telemetry source and the control it should cover |
| Evidence | test id, query, result set, expected alert, observed absence |
| Impact | time an intruder has before a human notices |
| Remediation | the specific rule, log source, or retention change |

Severity: a blind spot on an identity control plane is usually high; a missing low-value
network alert is low. Do not inflate a detection gap to critical without a scenario.

## 6. Anti-patterns

- Running tests without telling the SOC. That is a false positive you created.
- Claiming "no detection" after querying one index. Check every source that should have it.
- Reporting detection rate without the test list. The denominator is the finding.
- Testing with real malware or a real C2. Never — use atomic, benign tests only.
- Leaving test artefacts. Each test's cleanup is part of the test.
