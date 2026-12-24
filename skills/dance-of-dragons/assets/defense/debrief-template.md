# Debrief — {{CLIENT}}

**Engagement:** {{ENGAGEMENT}}
**Date:** {{DATE}}
**Attendees:** {{ATTENDEES}}
**Chair:** {{CHAIR}}

<!-- The debrief is a conversation, not a second report. Thirty to forty-five
     minutes, the client's technical owners in the room, the report already sent
     so nobody is reading it for the first time. -->

## 1. What we set out to do

Two sentences: the question the client asked, and the scope that was agreed.

## 2. What we found

The three findings that change a decision this quarter. Name the control that
failed, not the person. One slide or one page, no more.

| Priority | Finding | Control that failed | Consequence if unchanged |
|---|---|---|---|
| | | | |

## 3. How we found it

The path, in plain language, in the order it happened: entry, discovery,
validation, evidence. Keep it honest — say where a gate or a limit changed what we
did, and say where we got lucky.

## 4. What you saw

The detection results, including the ones that worked. Detection rate, median time
to detect, and the alerts that fired correctly. Give the blue team its credit in
the room; it is the cheapest way to get the gaps fixed.

## 5. What you did not see

The blind spots, with the gap owner named and the specific rule, log source or
retention change that closes each one. This is the section the client will act on.

| Gap | Technique or path | Owner | Fix | Target date |
|---|---|---|---|---|
| | | | | |

## 6. Not tested, by design

Everything in scope that we deliberately did not test, and why: destructive tests
declined, third-party systems excluded, production constraints, time. An honest
gap is worth more than a fabricated coverage number.

## 7. Top five actions by consequence

1.
2.
3.
4.
5.

## 8. Retest

What a retest would cover, what it would cost in days, and the date it is proposed
for. A retest that only re-runs the original findings is a compliance exercise;
propose the two adjacent paths as well.

## 9. Cleanup sign-off

- Test accounts disabled or handed over: ☐
- Credentials issued during the engagement rotated: ☐
- Artefacts removed and verified per `teardown-report.md`: ☐
- Evidence retention date agreed and written down: ☐
- Manifest hash handed over: ☐

Client sign-off: ______________________  Date: __________

Assessor: ____________________________  Date: __________
