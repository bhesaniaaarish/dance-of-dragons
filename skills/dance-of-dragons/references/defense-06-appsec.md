# 06 — Web and API

Purpose: a repeatable harness for reviewing HTTP surfaces, with the request log as evidence.

## 1. The harness

| Property | Implementation |
|---|---|
| Scoped | every request through `scope-guard.sh filter`, one origin at a time |
| Isolated | test accounts per role; never a real user's session |
| Instrumented | every request/response recorded to `telemetry/http/<ts>.jsonl` |
| Mapped | endpoint inventory from OpenAPI/GraphQL schema first, crawl second |
| Artefacted | each finding keeps the exact request, response and timestamp |
| Seeded | prior findings and the schema's parameter list drive the next round |
| Repeatable | a replay file per finding, re-runnable in seconds |

## 2. Order

1. **Schema.** Fetch `/openapi.json`, `/swagger.json`, GraphQL introspection (if enabled).
   Turn it into `inventory/endpoints.jsonl`.
2. **Auth matrix.** For each endpoint, the four cells: no auth, low-priv, high-priv, other
   tenant. Record status codes. Divergence is the finding.
3. **Parameter surface.** Query, path, header, body, cookie, multipart. One parameter class
   per pass, so you can attribute a behaviour change.
4. **Session handling.** Cookie flags, token lifetime, refresh behaviour, logout
   invalidation, concurrent session policy.
5. **Rate limiting.** Measure the threshold with a small, polite ramp; stop at the first 429.
   Record the observed limit, not an estimate.
6. **Error handling.** Force errors with malformed input; check for stack traces, versions,
   internal hostnames.
7. **Business logic.** State machines: order, refund, approval. Walk with test accounts only.

## 3. Auth matrix template

| Endpoint | anon | user A | user B | admin | expected |
|---|---|---|---|---|---|
| `GET /v1/invoices/{id}` | 401 | 200 (own) | 403 | 200 | 403 for B |
| `PATCH /v1/users/{id}` | 401 | 200 (own) | 403 | 200 | 403 for B |
| `GET /admin/metrics` | 401 | 403 | 403 | 200 | as shown |

A row where user B gets 200 is a broken object authorisation finding. Capture both responses.

## 4. Mapping to a standard

Report against one framework consistently. OWASP Top 10 (2021) for applications, OWASP API
Security Top 10 (2023) for APIs. Store the code in `finding.json:category` so the report can
group.

| OWASP API (2023) | Typical evidence |
|---|---|
| API1 Broken object level authorisation | two-account response pair |
| API2 Broken authentication | token handling, session invalidation test |
| API3 Broken object property level authorisation | mass assignment: extra field accepted |
| API4 Unrestricted resource consumption | observed limit or its absence, measured politely |
| API5 Broken function level authorisation | role matrix divergence |
| API6 Unrestricted access to sensitive business flows | flow walked with test accounts |
| API7 SSRF | inbound request on your own listener |
| API8 Security misconfiguration | headers, CORS, TLS, error output |
| API9 Improper inventory management | old API version reachable and unpatched |
| API10 Unsafe consumption of third-party APIs | trust boundary in the integration |

## 5. Recording requests

A finding's repro directory holds a replayable artefact:

```
evidence/findings/F-0001/repro/
  request.http        # method, path, headers (secrets redacted), body
  response.txt        # status line, headers, body (truncated with a marker)
  timing.txt          # UTC start, duration
  replay.sh           # curl one-liner, scope-guarded
```

`replay.sh` must start with `scripts/defense/scope-guard.sh exec --` so it cannot be run out of scope
later by someone who found the file.

## 6. Rate and load discipline

| Action | Ceiling |
|---|---|
| Discovery crawl | 2 rps, 2 concurrent, depth 3, same origin only |
| Auth matrix | 5 rps |
| Rate-limit measurement | ramp 1→10 rps in steps of 1, stop at first 429 |
| Anything above | written agreement, scheduled window, second person watching |

Never run a load test. "Unrestricted resource consumption" is proven by the absence of a
limit and a single expensive request, not by exhausting the service.

## 7. Anti-patterns

- Automated scanner output pasted into the report. Re-verify every item, then write your own.
- Testing with a real customer's account "because it was available".
- CORS wildcard reported without the credentialed-request distinction.
- Reporting a missing header as high. It is low or info unless you can show the exploit path.
- Leaving a test account behind. Teardown covers accounts explicitly (`defense-09-cleanup.md`).
