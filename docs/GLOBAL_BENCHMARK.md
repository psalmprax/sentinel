# SentinelNG next to national and network fraud services

This page compares what SentinelNG does with the services banks already rely on: the national
switch (NIBSS in Nigeria), scheme-level standards (Pay.UK in the UK) and a payment network's
fraud products (Mastercard). Every SentinelNG statement points to the code or measurement behind it.
Nothing here is a detection-rate comparison: that needs the same payments, the same alert volume and
confirmed outcomes, which `scripts/benchmark.py` measures on a bank's own history (see
[BENCHMARK.md](BENCHMARK.md)). Until that has been run with a bank, no claim of "better than" holds.

These services mostly complement a bank's own engine rather than compete with it: a bank keeps NIBSS
or Pay.UK for name checks and scheme rules, and can feed a network score into SentinelNG
(`payee_risk_score` on `/v1/score`) instead of choosing between them.

## Where each sits

| | National switch (NIBSS) | Scheme standards (Pay.UK) | Network products (Mastercard) | SentinelNG |
|---|---|---|---|---|
| What it is | Runs the instant-payment rail, BVN and the industry fraud desk | Sets payment standards such as Confirmation of Payee | Scores payments across its network, traces mule flows | A bank's own decision engine, run in the bank's environment |
| Sees | Every NIP payment between banks | Name-check results, scheme data | Payments its network carries | The bank's own payments, sessions and staff activity, plus what consortium members share |
| Decides | Scheme rules; banks decide on their customers | Nothing itself: banks act on the check | Returns a score; the bank decides | Approve, review, step-up or freeze per payment, with reasons |

## What SentinelNG adds, with evidence

**Authorised push-payment scams and mule accounts.**
- Session signals from the bank's app: a call in progress, remote-control apps, screen sharing, pasted
  payee details (`app/session_intel.py`).
- Scam wording in narrations, with phrase mining in eleven languages (`app/warning_lab.py`).
- Customer warnings shown before release.
- Receiving-bank mule detection: many new payers into one account, new accounts collecting, dormant
  accounts waking up (`app/decisioning.py`).

**Step-up that can't be talked around.**
- `POST /v1/authorize` (`app/access_risk.py`) never offers an SMS code after a SIM swap, or while a call,
  remote control or screen sharing is active: in a coached scam that code is read out to the fraudster.
- It never offers a device-bound factor on a device the account hasn't used before.
- When nothing is safe it answers DENY with a verified call-back.
- What it doesn't do: it can't read handset hardware identifiers (modern Android and iOS don't expose
  IMEIs to apps). Device trust comes from device binding, Play Integrity / App Attest verdicts and the
  account's own history.

**Insider risk from the bank's audit trail.** `app/insider_risk.py` scores staff on observed events against
their peers:
- accounts looked up or changed shortly before they were defrauded;
- contact-detail changes ahead of a takeover;
- override and lookup volumes;
- bulk exports;
- activity on their own linked accounts.

It needs the bank to send its core-banking audit events.

**Sharing between banks without sharing customer data.**
- Consortium indicators are hashed (`app/consortium.py`).
- Private set intersection lets banks find accounts in common without revealing their lists
  (`app/federation_psi.py`, [FEDERATION.md](FEDERATION.md)).
- Recalls and traced-funds holds go across banks (`app/recall.py`, `app/funds_tracer.py`).

The value grows with the number of member banks: one bank alone gets little from it.

**Regulatory output.** goAML reports per investigation and per period (`app/goaml.py`). The jurisdiction
packs carry return formats and reporting thresholds (`app/jurisdictions/`), which the bank's compliance
team must confirm.

**Data residency.** SentinelNG runs where the bank runs it, so payment data need not leave the bank's
environment.

## What the incumbents have that SentinelNG does not

- **Network reach.** A switch or a card network sees payments across every bank. SentinelNG sees one bank,
  plus what consortium members choose to share.
- **Track record.** These services have years of operation and published results. SentinelNG's models have
  so far been trained on synthetic and public data; no bank pilot has reported results yet.
- **Certification and operations.** PCI DSS assessments, regulator relationships and 24/7 operations exist
  for them; for SentinelNG they are still to come (see [PCI_DSS.md](PCI_DSS.md), a self-assessment).

## Speed

Measured, not promised ([PERFORMANCE.md](PERFORMANCE.md)): about 25 decisions a second per worker with full
sanctions screening on a 2-vCPU machine, p50 39 ms with one client. The Go edge forwards each payment to this
full decision within a 150 ms budget and decides with its own rules only when the core can't answer in time
(`sentinel-ng-go/core.go`).
