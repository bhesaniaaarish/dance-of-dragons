# Where the ideas come from

Read in December 2026. Ideas only; no code or text was copied.

| Source | What it showed | Where it is here |
|---|---|---|
| DARPA AIxCC, systematic study (arXiv 2602.07666) and the open systems Atlantis, Buttercup, RoboDuck | stability and accuracy decided the result, more than new technique | resumable stages, each failure recorded and contained; proofs repeated |
| Google Naptime and Big Sleep | variants of past fixes are the best starting point; verification must be exact | `lineage.py`, `proof.py` |
| Google Mantis | history mining, critic and reviewer apart, acceptance criteria before reproduction | `claim.py`, `skeptic.py` |
| Cloudflare, "Build your own vulnerability harness" | cells of area and attack class, gap filling, attacker and boundary first, a judge that cannot file, proof on unchanged source, shallow runs repeated, a channel for wishes | `cells.py`, `claim.py packet`, `dragon.py --wish` |
| Code-Augur (arXiv 2606.18619) | write the reason for "safe" into the code and let a fuzzer attack it | `assume.py` |
| OpenAnt (arXiv 2606.19149) | cut the tree by reachability, judge as an attacker, count only harm to someone else | `witness.py`, `claim.py` |
| Trail of Bits skills, W. Woodruff's triage brocards | restate the claim, no finding without a threat model, no power that the attacker already has | `claim.py` |
| Snyk agent-scan and others | toxic flows between tools, shadowing, rug pulls | `toolmap.py`, `aimcp.py` |
| OSS-Fuzz-Gen, Buttercup | coverage and plateau decide the next harness | `scripts/forge/campaign.py` |
