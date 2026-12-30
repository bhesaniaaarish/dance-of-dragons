# 02 — Discovery

Purpose: build an accurate inventory of what exists, without touching anything outside scope
and without generating the traffic that gets an engagement suspended.

## 1. Passive first

| Source | Gets you | Caveats |
|---|---|---|
| Certificate transparency (crt.sh) | subdomains, historical names | includes dead and third-party hosts — verify scope |
| DNS history (SecurityTrails, VirusTotal) | past A/MX/TXT records | stale data, provider terms apply |
| Public code (GitHub, npm, PyPI) | hostnames, internal URLs, sometimes keys | never use a found key; report its location |
| Job postings, docs, status pages | technology and vendor stack | inference, mark as unverified |
| Shodan/Censys/FOFA | exposed services and banners | the index may be old; re-verify in scope |
| ASN and netblock data | owned ranges | gives you the CIDRs to put in scope.yaml |

Passive results go into `inventory/hosts.jsonl` with `"source": "passive"` and
`"verified": false`. Nothing passive is a finding on its own.

## 2. Active discovery

Every active command goes through the guard:

```bash
printf '%s\n' api.acme.test app.acme.test \
  | scripts/defense/scope-guard.sh filter \
  | scripts/defense/inventory.sh hosts --source active
```

Rules:

- Resolve names yourself, then check the **resolved address** against scope as well as the
  name. A wildcard DNS record can point a scoped name at an out-of-scope address.
- Respect `limits.max_rps` and `limits.max_concurrency` from the scope file.
- Never run a broad port sweep against a CIDR unless the CIDR is in `allow` with those ports.
- Prefer a small, deliberate port set per asset class over a full 65535 sweep.

## 3. Inventory format

`inventory/hosts.jsonl`:

```json
{"ts":"2026-12-20T06:20:00Z","host":"api.acme.test","addrs":["10.20.0.11"],"source":"active","verified":true,"tags":["edge"]}
```

`inventory/ports.jsonl`:

```json
{"ts":"...","host":"api.acme.test","addr":"10.20.0.11","port":443,"proto":"tcp","state":"open","banner":"nginx/1.24.0","tls":{"cn":"api.acme.test","issuer":"Acme Internal CA"}}
```

`inventory/endpoints.jsonl`:

```json
{"ts":"...","origin":"https://api.acme.test","method":"GET","path":"/v1/users/{id}","auth":"bearer","status":200,"source":"spec"}
```

Prefer an OpenAPI/GraphQL schema as the endpoint source: it is authoritative, cheap, and
generates better coverage than crawling.

## 4. Identity inventory

`inventory/identities.jsonl` — accounts, roles, service principals, keys:

```json
{"ts":"...","provider":"entra","kind":"service_principal","id":"...","name":"ci-deploy","roles":["Contributor"],"last_seen":"2026-11-02","mfa":null,"owner":null}
```

Read-only directory or cloud API access is enough for this. Do not enumerate passwords, do not
attempt credential stuffing, do not test lockout by brute force — one deliberate lockout test
with written agreement is the ceiling.

## 5. Coverage map

The inventory *is* the coverage map. At the end of discovery, compare:

| Question | If the answer is no |
|---|---|
| Does every allow entry appear in `hosts.jsonl`? | the asset is unreachable or the scope is stale — record which |
| Does every endpoint class have at least one representative? | add one before validation |
| Does every identity with a privileged role have an owner? | that is a finding in itself |
| Is there an asset class with no telemetry source? | that is a detection gap, feed `07` |

## 6. Anti-patterns

- Crawling a scoped site with recursion depth unlimited — you will leave scope through links.
- Using a public scanner's "safe" preset as an excuse to skip the guard.
- Treating a CDN edge IP as the asset. The asset is the origin; the edge belongs to the CDN.
- Recording only open ports. Closed and filtered states are how you argue the sweep was
  limited.
