# Research behind the 2.7 detection and reporting changes

What outside evidence was found, and what it changed in the engine. Sources are listed at the
end of each section.

## 1. Where the money is lost

**Findings.** In the UK, push-payment scam losses rose 19% to £576.4m in 2025. Investment scams
were the largest share (£221.5m, up 40%). Purchase scams were 71% of cases but £118.1m of losses,
romance scams £39.2m, and invoice and mandate redirection £41.3m across 2,305 cases. In the US,
the FTC recorded $15.9bn of reported fraud losses in 2025. Investment scams were again the largest
category ($7.9bn), with impersonation the most reported. Bank transfers and crypto carry the
largest losses.

**What changed.** Early detection of investment and romance scams became the priority, since it
was the weakest area in the synthetic benchmark. Purchase scams are many but small, and nearly
invisible from the sender's side, so they rely on receiving-account signals (section 3).

Sources: UK Finance, *Annual Fraud Report 2026* and press release (June 2026); FTC testimony to the
Joint Economic Committee and Consumer Sentinel data (2026).

## 2. Payee-name checks: the schemes' own codes

**Findings.** The EU Verification of Payee inter-PSP API returns `MTCH`, `CMTC` (close match, with
the holder's name), `NMTC` and `NOAP` (verification not possible). An identification-code check
cannot return a close match. UK Confirmation of Payee returns reason codes, including `MBAM`
(close match), `BANM`/`PANM` (name matches but the account is business/personal), `BAMM`/`PAMM`,
`ANNM` (no match), `AC01` (account doesn't exist) and `IVCR`, `ACNS`, `OPTO`, `CASS`, `SCNS`, `SCNF`
(the check couldn't be completed).

**What changed.** Payments accept the raw scheme code (`payee_check_code`). The engine derives the
verdict and, from CoP, whether the payee account is personal or business. `AC01` raises
`PAYEE_ACCOUNT_NOT_FOUND`. The provider adapter understands the codes too.

Sources: EPC, *VOP Inter-PSP API Specifications* (EPC103-24) and *VOP Scheme Rulebook* (EPC218-23);
provider CoP documentation compiling the Pay.UK reason codes.

## 3. Catching investment and romance scams before the third payment

**Findings.**

* The strongest early signal is the receiving account. Network models used by UK banks score the
  payee's activity across institutions (names, payment values, links to other accounts), and give
  receiving banks the same score to stop mule accounts.
* Investment-scam guidance: real investment firms take money into corporate, not personal,
  accounts. A customer's first-ever crypto purchase is a known starting point, as are fees
  demanded before a "withdrawal".

**What changed.**

* `payee_risk_score` (0–100) from such a network or consortium model raises `PAYEE_RISK_HIGH`
  (+10 / +20 / +35).
* `INVESTMENT_TO_PERSONAL_ACCOUNT` fires when investment wording or a crypto payee meets a personal
  account (from CoP).
* `FIRST_EVER_CRYPTO_PAYMENT` fires on the customer's first payment ever to a crypto-asset provider.
* `EARLY_ESCALATION` flags the second, much larger payment to a payee first paid this week, when
  there's an investment context. Before, only the third was caught.

Synthetic benchmark: investment scams caught rose from 45% to 54%, with precision up and false
positives per fraud caught down. The synthetic data doesn't carry the new payee fields, so their
effect still needs real data to measure.

Sources: Mastercard newsroom and press release on Consumer Fraud Risk (2023–2024); industry
investment-scam detection guides (Group-IB, Outseer, ABA Banking Journal, 2026).

## 4. Mules: catch them on the incoming payment

**Findings.** In a UK study, less than 15% of the money remained in mule accounts after 24 hours.
UK reimbursement rules make receiving banks pay half of APP scam losses, and expect them to look
for signs of coercion in incoming payment patterns. New mule accounts show bursts of activity soon
after opening. Regulators now ask firms to monitor inbound as well as outbound payments.

**What changed.**

* Incoming payments are now checked for mule behaviour.
* `NEW_ACCOUNT_COLLECTING` flags an account opened in the last 90 days that receives money from
  three or more new payers in a day.
* `INBOUND_FAN_IN` flags five or more new payers in a day.
* Either holds the incoming funds for review before they can be sent on.

Sources: RUSI study as reported by Outseer (2025); FCA multi-firm review on money mules (updated
2025); LexisNexis Risk Solutions mule research and Metro Bank case study; ICBA on inbound fraud
(2026).

## 5. Laundering shapes and public benchmarks

**Findings.** IBM's AMLworld (NeurIPS 2023) is the standard public AML benchmark: six datasets up
to about 180m transactions, around 0.1% laundering. Laundering appears as motifs: fan-out, fan-in,
cycles, scatter-gather, gather-scatter, bipartite and stack. The leading practical method mines
these patterns into transaction features and feeds a gradient-boosted model. SAML-D (IEEE ICEBE
2023) adds 28 typologies, 9.5m transactions, geographies and high-risk payment types.

**What changed.**

* New motif signals: `ROUND_TRIP_CYCLE` (money going back round within 7 days, up to three hops),
  `SCATTER_GATHER_PATTERN` (accounts fed by one source all paying one receiver) and `FAN_OUT_BURST`
  (money split across six or more new payees in a day).
* As reason codes they also become features for the outcome-trained model, which is the same
  approach as the graph-feature methods above.
* The benchmark reads AMLworld and SAML-D directly (`--amlworld`, `--samld`). These are
  independent of Sentinel, unlike the synthetic scenarios.

Sources: Altman et al., *Realistic Synthetic Financial Transactions for Anti-Money Laundering
Models*, NeurIPS 2023 Datasets and Benchmarks; the Kaggle dataset page; BlazingAML (2026) on
pattern mining with gradient boosting; Oztas et al., *Enhancing Anti-Money Laundering: Development
of a Synthetic Transaction Monitoring Dataset*, IEEE ICEBE 2023.

## 6. Filing formats

**Findings.**

* FinCEN SARs are filed as a BSA XML batch (`fc2:EFilingBatchXML`, form type `SARX`).
  * Each activity needs six or more parties: transmitter 35, transmitter contact 37, filing
    institution 30, contact office 8, institution where the activity occurred 34, and subjects 33.
  * The classification codes include fraud 3 (ACH 320, advance fee 322, card 305, wire 312, other
    3999), money laundering 8 (funnel account 824), other suspicious activity 9 (account takeover
    920, elder financial exploitation 921) and cyber event 11.
  * The narrative is up to five 4,000-character blocks.
* goAML reports need exactly one of `t_from_my_client` / `t_from` and one of `t_to_my_client` /
  `t_to`, and in a bi-party transaction one side must be the reporting bank's client.

**What changed.**

* The US pack exports a real SARX batch, built to that structure. Filer details come from
  `FINCEN_*`; the CSV worksheet is still available.
* goAML now puts the bank's client on the correct side for incoming payments, adds institution
  details, and maps indicators to the FIU's own code list (`GOAML_INDICATOR_MAP`) instead of
  inventing them.

Both still need validating against the regulator's XSD and test environment before the first
production filing.

Sources: FinCEN, *FinCEN SAR XML Schema User Guide* (v1.7, April 2026) and *Required Schemas for
BSA XML Batch Reporting*; goAML XML reporting specifications published by FIUs (Switzerland, Malta,
Uganda, Denmark, Cyprus).

## 7. India (UPI)

**Findings.**

* The main UPI scam methods are:
  * fake collect requests ("approve to receive money");
  * screen-sharing or remote-access apps installed during fake support calls;
  * "digital arrest" (police, CBI or RBI impersonation, keeping the victim on a video call);
  * QR codes;
  * SIM swap;
  * collect requests disguised as coming from the victim's own bank.
* Mule networks carry the proceeds through four to six hops. NPCI's MuleHunter has flagged over
  4.7 lakh mule accounts, and one CBI operation found about 8.5 lakh.

**What changed.**

* `IMPERSONATING_PAYEE_NAME`: a payee calling itself a bank, support desk, KYC team or authority.
  It weighs most on a personal account or a collect request.
* A `DIGITAL_ARREST` typology, with its wording ("parcel seized", "Aadhaar misuse", "safe custody").
* An India pack (INR, UPI/IMPS/NEFT, FIU-IND worksheet, Asia/Kolkata).

Sources: Gridlines, FraudIntel, Business Today (PwC study), IGRS and NITI Aayog material on UPI
fraud (2026).

## 8. Brazil (Pix and MED 2.0)

**Findings.**

* MED 2.0 (Resolução BCB nº 493/2025) became mandatory on 2 February 2026.
  * It traces Pix fraud through up to five layers of accounts, not just the first.
  * It blocks suspect amounts automatically, for up to 11 days.
  * Victims can contest within the bank's app, up to 80 days after the payment.
* Fraudsters also abuse MED against merchants who were legitimately paid.

**What changed.**

* **The fund tracer was rewritten.** It was missing exactly the cases MED 2.0 exists for:
  * it ignored time, so a payment made before the stolen money arrived counted as forwarding it;
  * it dropped splits, so a mule sending 1,000,000 on in five transfers of 200,000 was lost;
  * it could only freeze whole accounts.

  It now follows the money in time order, first-in-first-out, down every branch to five hops.
* **Time-limited holds.** It places holds on just the traced amount still in each account
  (`RECOVERY_HOLD_DAYS`, default 11), and payments out of those accounts go to review.
* **Night limit.** A Brazil pack applies Pix's R$1,000 overnight limit (20:00 to 06:00 local time)
  as a general night-limit control any market can switch on.

Sources: Banco Central do Brasil via Agência Brasil (September 2026); Transfeera, Topaz and legal
commentary on MED 2.0 (2026).

## 9. Kenya (M-Pesa)

**Findings.**

* The common scams are:
  * the fake "sent to you by mistake" SMS (no money ever arrived; the victim "sends it back");
  * SIM swap (up 327% at Safaricom from 2024 to 2025, from a small base);
  * fake agents;
  * paybill numbers one digit off a real one.
* Safaricom masks the sender's number on notifications since March 2026.
* In a SIM-swap case in June 2026, the High Court ruled that a bank and Safaricom cannot rely on the
  PIN having been entered when the pattern of transactions was obviously suspicious.

**What changed.**

* `REFUND_WITHOUT_RECEIPT`: a "refund" or "reversal" when no matching payment arrived that week.
  The wording is matched in Swahili as well.
* `PAYEE_ACCOUNT_LOOKALIKE`: a new account number one character off one the customer pays regularly.
* A `FAKE_AGENT_PAYBILL` typology.
* A Kenya pack (KES, M-Pesa/PesaLink, goAML for the FRC, Africa/Nairobi).

Sources: People Daily (21 November 2026), Scambuster Kenya, Paybill KE and other consumer guides
(2026); Wikipedia's SIM swap article (Safaricom figures).

## 10. Scams coached over the phone

**Findings.**

* A coached victim passes every authentication check. What gives them away is behaviour:
  * an active call during the session;
  * long pauses (listening);
  * account details typed one character at a time, as if read out;
  * a payee added in the same session;
  * remote access;
  * a push for the maximum amount.
* Each cue has innocent explanations, so they count together, not alone.
* AI agents running scams won't hesitate, so these cues will weaken over time.

**What changed.**

* The session SDK can now report `payee_added_this_session`, `longest_pause_ms` and
  `beneficiary_typing`, which feed `DICTATED_PAYEE_DETAILS`, `HESITATION_ON_PAYMENT` and
  `PAYEE_ADDED_IN_SESSION`.
* On a call, dictation or hesitation counts as pressure for `SCAM_COACHING_PATTERN`.
* `AT_LIMIT_PAYMENT` flags a new payee paid at the customer's maximum instant limit.

Sources: Sardine, Oscilar, Fraudio, Sign3 and Zigram on behavioural signals (2026); Thomson
Reuters, *Deception in the AI Age 2026*.

## Not yet researched

Not yet studied: deepfake voice and video detection; other African, Gulf and Southeast Asian
mobile-money and instant-payment systems (Ghana, Nigeria's NIBSS, UAE, Indonesia, the Philippines);
MED abuse against merchants; and the Kaggle IEEE-CIS card data.
