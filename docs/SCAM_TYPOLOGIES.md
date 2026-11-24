# Scam and fraud typologies

Generated from `app/typologies.py` (the code is the source of truth). Each typology lists the signals
that detect it, strongest first; `GET /v1/typologies/coverage` reports which of them your deployment
actually raises and what data or integration is missing. Every decision response names the likely
typologies (`typologies`), and customer warnings are specific to the scam where one is identified.
docs/RESEARCH.md explains the evidence behind the signals.

43 typologies; scam wording in 16 languages (ar, de, en, es, fr, ha, hi, id, it, nl, pcm, pt, sw, tl, tr, yo).

New scams appear constantly. Add typologies with `TYPOLOGY_EXTRA_PATH` and wording with `SCAM_LEXICON_PATH`
(JSON, see the module docstring) without a release.

## Authorised push-payment scams (the customer is tricked into paying)

| Typology | How the money is stolen | Signals | Regions / rails | Needs |
|---|---|---|---|---|
| **Safe-account / bank impersonation** (`SAFE_ACCOUNT`) | A caller posing as the bank's fraud team, police or regulator says the account is compromised and has the customer move money to a 'safe account'. | `SCAM_COACHING_PATTERN`, `SCAM_NARRATIVE:SAFE_ACCOUNT`, `ACCOUNT_DRAIN`, `IMPERSONATING_PAYEE_NAME`, `ACTIVE_CALL_DURING_PAYMENT`, `DICTATED_PAYEE_DETAILS`, `AT_LIMIT_PAYMENT`, `PAYEE_NAME_MISMATCH`, `FIRST_TIME_BENEFICIARY`, `REMOTE_ACCESS_TOOL` | GLOBAL | session SDK, sender_balance |
| **Police, tax or government impersonation** (`POLICE_GOV_IMPERSONATION`) | Someone claiming to be police, tax (IRS, HMRC, FIRS), customs or immigration demands an urgent payment or fine to avoid arrest. | `SCAM_NARRATIVE:AUTHORITY`, `ACTIVE_CALL_DURING_PAYMENT`, `SOCIAL_ENGINEERING_MARKER`, `FIRST_TIME_BENEFICIARY` | GLOBAL | description, session SDK |
| **Investment and crypto scam (incl. 'pig butchering')** (`INVESTMENT`) | A fake platform, adviser or new online 'friend' promises high or guaranteed returns; the victim pays more and more, often via a crypto exchange, and can never withdraw. | `ESCALATING_PAYMENTS_NEW_PAYEE`, `INVESTMENT_TO_PERSONAL_ACCOUNT`, `SCAM_NARRATIVE:INVESTMENT`, `EARLY_ESCALATION`, `FIRST_EVER_CRYPTO_PAYMENT`, `CRYPTO_ON_RAMP`, `PAYEE_RISK_HIGH`, `AMOUNT_SPIKE_VS_PROFILE`, `FIRST_TIME_BENEFICIARY`, `CONSORTIUM_REPORTED` | GLOBAL | vasp_name or mcc, description, payee_check_code / payee_account_type, payee_risk_score |
| **Romance scam** (`ROMANCE`) | Someone met online builds a relationship, then needs money for a ticket, visa, hospital bill or customs fee; requests repeat and grow. | `ESCALATING_PAYMENTS_NEW_PAYEE`, `SCAM_NARRATIVE:ROMANCE`, `SCAM_NARRATIVE:ADVANCE_FEE`, `EARLY_ESCALATION`, `PAYEE_RISK_HIGH`, `FIRST_TIME_BENEFICIARY`, `CROSS_BORDER_NEW_PAYEE` | GLOBAL | description, receiver_country |
| **Purchase / marketplace scam** (`PURCHASE`) | Goods, a pet, tickets or a car advertised online are paid for by bank transfer and never arrive. | `PAYEE_RISK_HIGH`, `SCAM_NARRATIVE:PURCHASE`, `MULE_FAN_IN_PATTERN`, `CONSORTIUM_REPORTED`, `PAYEE_NAME_MISMATCH`, `FIRST_TIME_BENEFICIARY` | GLOBAL | payee_risk_score, description, payee_name_verdict |
| **Rental / accommodation deposit scam** (`RENTAL_DEPOSIT`) | A flat or holiday home that doesn't exist (or isn't theirs) is 'reserved' with a deposit. | `SCAM_NARRATIVE:RENTAL`, `FIRST_TIME_BENEFICIARY`, `MULE_FAN_IN_PATTERN`, `PAYEE_NAME_MISMATCH` | GLOBAL | description |
| **Invoice / mandate redirection (business e-mail compromise)** (`INVOICE_REDIRECTION`) | A criminal who has read a supplier's or solicitor's e-mail sends 'new bank details'; the next invoice is paid to the criminal. | `PAYEE_DETAILS_CHANGED`, `PAYEE_NAME_MISMATCH`, `SCAM_NARRATIVE:BANK_DETAILS_CHANGE`, `PAYEE_ACCOUNT_NOT_FOUND`, `FIRST_TIME_BENEFICIARY`, `AMOUNT_SPIKE_VS_PROFILE` | GLOBAL | receiver_name, payee_name_verdict |
| **Payroll / salary diversion** (`PAYROLL_DIVERSION`) | A criminal posing as an employee asks HR to change the salary account, and the next payroll run pays them. | `PAYEE_DETAILS_CHANGED`, `PAYEE_NAME_MISMATCH`, `FIRST_TIME_BENEFICIARY` | GLOBAL | receiver_name, payee_name_verdict |
| **CEO / executive impersonation (incl. deepfake voice and video)** (`CEO_FRAUD`) | An e-mail, call or video call impersonating a director orders an urgent, confidential transfer. | `SCAM_NARRATIVE:CONFIDENTIAL_URGENT`, `FIRST_TIME_BENEFICIARY`, `AMOUNT_SPIKE_VS_PROFILE`, `CROSS_BORDER_NEW_PAYEE` | GLOBAL | description, receiver_country |
| **Advance-fee fraud (incl. '419', inheritance, loan fee, customs release)** (`ADVANCE_FEE`) | A fee, tax or 'clearance charge' must be paid to release a much larger sum, a loan, a parcel or an inheritance. | `SCAM_NARRATIVE:ADVANCE_FEE`, `SCAM_NARRATIVE:PRIZE`, `FIRST_TIME_BENEFICIARY`, `CROSS_BORDER_NEW_PAYEE` | GLOBAL | description |
| **Prize, lottery and giveaway scam** (`PRIZE_LOTTERY`) | The victim has 'won' something and must pay to collect it. | `SCAM_NARRATIVE:PRIZE`, `FIRST_TIME_BENEFICIARY`, `REQUEST_TO_PAY_NEW_REQUESTER` | GLOBAL | description, initiation |
| **Job, task and 'like-for-money' scam** (`JOB_TASK`) | A remote job pays small sums for simple online tasks, then requires 'deposits' to unlock bigger earnings. | `SCAM_NARRATIVE:JOB`, `ESCALATING_PAYMENTS_NEW_PAYEE`, `CRYPTO_ON_RAMP`, `FIRST_TIME_BENEFICIARY` | GLOBAL | description |
| **Family emergency / 'Hi Mum' / new-number scam** (`FAMILY_EMERGENCY`) | A message from a 'child' or relative on a new number needs money urgently for a bill or a broken phone. | `SCAM_NARRATIVE:FAMILY`, `SOCIAL_ENGINEERING_MARKER`, `FIRST_TIME_BENEFICIARY`, `PAYEE_NAME_MISMATCH` | GLOBAL | description, payee_name_verdict |
| **Tech-support / refund-overpayment scam** (`TECH_SUPPORT`) | A fake support agent installs remote-access software, 'refunds' too much and asks for the difference back. | `REMOTE_ACCESS_TOOL`, `SCREEN_BEING_SHARED`, `SCAM_NARRATIVE:REFUND`, `REFUND_REQUEST_PATTERN` | GLOBAL | session SDK |
| **'Sent to you by mistake' reversal scam** (`ACCIDENTAL_PAYMENT`) | Money arrives (often stolen, or a fake alert is sent) and the victim is pressed to 'send it back' to a different account; the victim becomes a mule or loses their own money. | `REFUND_REQUEST_PATTERN`, `REFUND_WITHOUT_RECEIPT`, `SCAM_NARRATIVE:REFUND`, `FIRST_TIME_BENEFICIARY` | GLOBAL, NG, KE, GH, IN (NIP, M-PESA, UPI) | — |
| **Fake credit alert / fake payment confirmation** (`FAKE_ALERT`) | A buyer shows a forged SMS or screenshot of a payment that never happened and takes the goods or 'refund'. | `REFUND_WITHOUT_RECEIPT`, `REFUND_REQUEST_PATTERN`, `SCAM_NARRATIVE:REFUND` | NG, GH, KE, IN, GLOBAL | — |
| **Recovery scam (re-victimisation)** (`RECOVERY`) | Victims of a first scam are contacted by 'lawyers' or 'agencies' who will recover the money for a fee. | `SCAM_NARRATIVE:RECOVERY`, `SCAM_NARRATIVE:ADVANCE_FEE`, `FIRST_TIME_BENEFICIARY` | GLOBAL | — |
| **Fake charity / disaster appeal** (`CHARITY`) | After a disaster or during a religious festival, donations go to a fake charity. | `SCAM_NARRATIVE:CHARITY`, `FIRST_TIME_BENEFICIARY`, `MULE_FAN_IN_PATTERN`, `PAYEE_NAME_MISMATCH` | GLOBAL | — |
| **Sextortion and blackmail** (`SEXTORTION`) | The victim is threatened with publication of intimate images unless they pay, often repeatedly. | `ESCALATING_PAYMENTS_NEW_PAYEE`, `CRYPTO_ON_RAMP`, `FIRST_TIME_BENEFICIARY` | GLOBAL | — |
| **Fake loan app / loan fee scam** (`LOAN_APP`) | A loan is 'approved' but an insurance or processing fee must be paid first; or an illegal lending app harasses borrowers. | `SCAM_NARRATIVE:LOAN`, `SCAM_NARRATIVE:ADVANCE_FEE`, `FIRST_TIME_BENEFICIARY` | IN, NG, KE, ID, PH, GLOBAL | — |
| **Collect-request / QR 'receive money' scam** (`REQUEST_TO_PAY_SCAM`) | The victim is told to approve a payment request or scan a QR code 'to receive money', and pays instead. | `REQUEST_TO_PAY_NEW_REQUESTER`, `IMPERSONATING_PAYEE_NAME`, `SCAM_NARRATIVE:PRIZE`, `SCAM_NARRATIVE:REFUND` | IN, BR, GLOBAL (UPI, PIX, RTP) | initiation |
| **QR code swap ('quishing')** (`QR_SWAP`) | A fraudster's QR sticker is placed over a merchant's or parking meter's, diverting the payment. | `PAYEE_NAME_MISMATCH`, `MULE_FAN_IN_PATTERN` | GLOBAL (PIX, UPI, NQR, PAYNOW) | initiation, payee_name_verdict |
| **'Digital arrest' (police, CBI, customs or RBI impersonation on a video call)** (`DIGITAL_ARREST`) | The victim is told they are under investigation (a parcel with drugs, Aadhaar misuse, money laundering) and kept on a video call for hours or days, paying 'verification' or 'safe custody' amounts to mule accounts. | `SCAM_NARRATIVE:AUTHORITY`, `IMPERSONATING_PAYEE_NAME`, `ACTIVE_CALL_DURING_PAYMENT`, `SCAM_COACHING_PATTERN`, `ESCALATING_PAYMENTS_NEW_PAYEE`, `ACCOUNT_DRAIN`, `FIRST_TIME_BENEFICIARY` | IN, GLOBAL (UPI, IMPS, NEFT) | — |
| **Lookalike paybill, till or fake agent** (`FAKE_AGENT_PAYBILL`) | A paybill or till number one digit off a real one, or a fake agent stall, takes payments meant for a utility, school or merchant. | `PAYEE_ACCOUNT_LOOKALIKE`, `IMPERSONATING_PAYEE_NAME`, `PAYEE_NAME_MISMATCH`, `FIRST_TIME_BENEFICIARY` | KE, UG, TZ, GH, GLOBAL (M-PESA, MOBILE MONEY) | — |
| **Pix scams (fake relative, scheduled Pix, fake bank agent)** (`PIX_SCAM`) | Brazil's instant Pix is targeted with WhatsApp impersonation of relatives and fake bank staff. | `SCAM_NARRATIVE:FAMILY`, `SCAM_COACHING_PATTERN`, `SCAM_NARRATIVE:SAFE_ACCOUNT`, `IMPERSONATING_PAYEE_NAME`, `NIGHT_LIMIT_EXCEEDED`, `FIRST_TIME_BENEFICIARY`, `ACCOUNT_DRAIN` | BR (PIX) | — |
| **Elder financial exploitation** (`ELDER_EXPLOITATION`) | Older customers are targeted by impersonation, romance and investment scams, or exploited by someone close. | `ACCOUNT_DRAIN`, `AMOUNT_SPIKE_VS_PROFILE`, `FIRST_TIME_BENEFICIARY`, `ACTIVE_CALL_DURING_PAYMENT` | GLOBAL | sender_balance, customer age band (bank-held) |

## Account takeover (the criminal pays from the customer's account)

| Typology | How the money is stolen | Signals | Regions / rails | Needs |
|---|---|---|---|---|
| **SIM swap / port-out** (`SIM_SWAP`) | The criminal moves the victim's number to a new SIM, receives the one-time codes and empties the account. | `SIM_SWAP_RECENT`, `SIM_SWAP_DETECTED`, `NEW_DEVICE_FOR_CUSTOMER`, `ACCOUNT_DRAIN`, `FIRST_TIME_BENEFICIARY` | GLOBAL | sender_phone + SIM_SWAP_API_URL (CAMARA), ussd_imsi |
| **Phishing, smishing and vishing (stolen log-ins and codes)** (`PHISHING_ATO`) | A fake site, SMS or call harvests credentials or one-time codes; the criminal logs in from their own device. | `NEW_DEVICE_FOR_CUSTOMER`, `NEW_DEVICE_LIMIT`, `AUTOMATION_OR_EMULATOR`, `IMPOSSIBLE_TRAVEL`, `ACCOUNT_DRAIN`, `FIRST_TIME_BENEFICIARY` | GLOBAL | device_fingerprint, session SDK |
| **Remote-access takeover** (`REMOTE_ACCESS_ATO`) | The victim is persuaded to install a screen-sharing app; the criminal operates the banking app themselves. | `REMOTE_ACCESS_TOOL`, `SCREEN_BEING_SHARED`, `IMPERSONATING_PAYEE_NAME`, `ACCOUNT_DRAIN`, `FIRST_TIME_BENEFICIARY` | GLOBAL | session SDK |
| **Banking malware (overlay, accessibility abuse, on-device fraud)** (`MALWARE`) | A trojan overlays the bank's app or uses accessibility services to make payments on the victim's own device. | `TAMPERED_APP_OR_DEVICE`, `AUTOMATION_OR_EMULATOR`, `COMPROMISED_DEVICE`, `PASTED_PAYMENT_DETAILS` | GLOBAL | session SDK with attestation |
| **Insider / employee fraud** (`INSIDER`) | Staff misuse access to move customer money or change contact details before a takeover. | `DORMANT_ACCOUNT`, `ACCOUNT_DRAIN`, `FIRST_TIME_BENEFICIARY` | GLOBAL | core-banking change events |

## Card fraud

| Typology | How the money is stolen | Signals | Regions / rails | Needs |
|---|---|---|---|---|
| **Card-not-present fraud** (`CNP`) | Stolen card details are used online. | `POSSIBLE_CARD_TESTING`, `BLACKLISTED_IP_GEOGRAPHY`, `NEW_DEVICE_FOR_CUSTOMER`, `VELOCITY_LIMIT_EXCEEDED` | GLOBAL (CARD) | 3-D Secure results |
| **Card testing / BIN attack** (`CARD_TESTING`) | Bots try many small purchases to find valid card numbers. | `POSSIBLE_CARD_TESTING`, `AUTOMATION_OR_EMULATOR`, `VELOCITY_LIMIT_EXCEEDED` | GLOBAL (CARD) | card authorisation stream |
| **Skimming and ATM cash-out** (`SKIMMING`) | Cards cloned at compromised ATMs or POS terminals are cashed out elsewhere. | `IMPOSSIBLE_TRAVEL`, `BLACKLISTED_TERMINAL`, `TERMINAL_LOCATION_MISMATCH`, `VELOCITY_LIMIT_EXCEEDED` | GLOBAL (ATM, POS) | terminal_id, location |
| **POS / mobile-money agent fraud** (`POS_AGENT`) | A rogue agent or merchant runs fake withdrawals, swaps cards or overcharges. | `BLACKLISTED_TERMINAL`, `TERMINAL_LOCATION_MISMATCH`, `MULE_FAN_IN_PATTERN`, `VELOCITY_LIMIT_EXCEEDED` | NG, KE, GH, UG, TZ, IN (POS, M-PESA) | terminal_id, mcc |

## First-party fraud

| Typology | How the money is stolen | Signals | Regions / rails | Needs |
|---|---|---|---|---|
| **Friendly fraud / false claim** (`FIRST_PARTY_CHARGEBACK`) | The customer makes a payment and later claims it was unauthorised or a scam. | `NO_SCAM_SIGNALS_ON_CLAIM` | GLOBAL | dispute history |
| **Bust-out and loan stacking** (`BUST_OUT`) | Credit is built up, then every line is drawn at once and the customer disappears. | `ACCOUNT_DRAIN`, `VELOCITY_LIMIT_EXCEEDED`, `AMOUNT_SPIKE_VS_PROFILE` | GLOBAL | — |

## Identity fraud at onboarding

| Typology | How the money is stolen | Signals | Regions / rails | Needs |
|---|---|---|---|---|
| **Synthetic or stolen identity at onboarding** (`SYNTHETIC_ID`) | Accounts are opened with fabricated or stolen identities, often to receive scam proceeds. | `ONBOARDING_VELOCITY_BURST`, `BVN_VERIFICATION_FAILED`, `THROWAWAY_EMAIL_DOMAIN`, `ANONYMOUS_IP_SOURCE`, `IDENTITY_UNVERIFIED` | GLOBAL | identity provider, liveness |

## Money mules and laundering

| Typology | How the money is stolen | Signals | Regions / rails | Needs |
|---|---|---|---|---|
| **Money mule account** (`MONEY_MULE`) | An account (often recruited through a 'job' or rented out) collects scam proceeds and passes them on. | `NEW_ACCOUNT_COLLECTING`, `RAPID_PASS_THROUGH`, `MULE_FAN_IN_PATTERN`, `INBOUND_FAN_IN`, `SCATTER_GATHER_PATTERN`, `INFLOW_SPIKE_VS_PROFILE`, `CONSORTIUM_REPORTED`, `KNOWN_MULE_NETWORK_LINK`, `POTENTIAL_AML_LAYERING_PATTERN` | GLOBAL | — |
| **Layering through round trips and scatter-gather** (`LAYERING`) | Funds are cycled through several accounts, or split out and gathered back, to hide where they came from. | `ROUND_TRIP_CYCLE`, `SCATTER_GATHER_PATTERN`, `FAN_OUT_BURST`, `RAPID_PASS_THROUGH` | GLOBAL | — |
| **Structuring / smurfing** (`STRUCTURING`) | Amounts are split to stay just under a reporting threshold. | `STRUCTURING_BELOW_THRESHOLD`, `ROUND_SUM_STRUCTURING_SUSPICION`, `FAN_OUT_BURST`, `VELOCITY_LIMIT_EXCEEDED` | GLOBAL | — |
| **Crypto off-ramp / sanctioned wallets** (`CRYPTO_CASH_OUT`) | Proceeds are moved to crypto exchanges, mixers or sanctioned wallets. | `SANCTIONED_WALLET_MATCH`, `CHAIN_INTEL_HIGH_RISK_WALLET`, `HIGH_RISK_CRYPTO_VASP`, `CRYPTO_ON_RAMP`, `RAPID_PASS_THROUGH` | GLOBAL | vasp_name or mcc, crypto_asset |
| **Sanctions evasion** (`SANCTIONS_EVASION`) | A designated person or company, or a front for one, is party to the payment. | `SANCTIONS_POTENTIAL_MATCH`, `SANCTIONS_HIT`, `SANCTIONED_WALLET_MATCH` | GLOBAL | sender_name / receiver_name, sanctions lists loaded |

## Scam wording families

| Family | Points | Languages |
|---|---|---|
| `URGENCY` | 30 | ar, de, en, es, fr, ha, hi, id, it, nl, pcm, pt, sw, tl, tr, yo |
| `SAFE_ACCOUNT` | 30 | de, en, es, fr, it, nl, pt, tr |
| `AUTHORITY` | 25 | de, en, es, fr, hi, pt |
| `INVESTMENT` | 20 | de, en, es, fr, hi, id, it, pcm, pt, sw, tr |
| `ROMANCE` | 15 | de, en, es, fr, pt |
| `ADVANCE_FEE` | 25 | de, en, es, fr, pcm, pt |
| `PRIZE` | 25 | de, en, es, fr, hi, pt, sw |
| `JOB` | 20 | en, es, fr, hi, id, pt |
| `FAMILY` | 15 | de, en, es, fr, nl, pt |
| `REFUND` | 10 | de, en, es, fr, hi, pcm, pt, sw, tr |
| `PURCHASE` | 5 | de, en, es, fr, pt |
| `RENTAL` | 5 | de, en, es, fr, nl, pt |
| `BANK_DETAILS_CHANGE` | 25 | de, en, es, fr, it, nl, pt |
| `CONFIDENTIAL_URGENT` | 15 | de, en, es, fr, pt |
| `RECOVERY` | 25 | de, en, es, fr |
| `CHARITY` | 5 | de, en, es, fr, pt |
| `LOAN` | 20 | en, fr, hi, id, pt, sw |

Phrases are deliberately specific ("guaranteed return", not "investment"; "holding deposit", not
"rent"): bare words like bitcoin, rent, recharge or a tax office's name would flag normal payments.
