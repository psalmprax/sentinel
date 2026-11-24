"""Fraud and scam typologies: what each one looks like and which signals detect it.

The catalogue covers the ways money is stolen worldwide: authorised push-payment scams (the
victim is tricked into paying), account takeover (the criminal pays from the victim's
account), card fraud, first-party fraud and the money-mule and laundering patterns that carry
the proceeds away, including the variants specific to a region's payment rails.

It is used three ways:

* ``infer(reasons)`` names the likely typologies behind a decision, so the analyst sees "looks
  like invoice redirection" rather than a list of codes, and the customer warning can be
  specific to the scam.
* ``narration_signals(text)`` reads the payment reference in 16 languages for the words each
  scam family uses (an "investment" with "guaranteed returns", a "customs fee", a "safe
  account").
* ``coverage()`` reports, for each typology, which of its signals this deployment can raise
  and what data is missing (a field the bank doesn't send, an integration not configured), so
  gaps are visible instead of assumed covered.

New scams appear constantly. Add one with ``TYPOLOGY_EXTRA_PATH`` (JSON in the shape of
``CATALOGUE`` entries), or extend the lexicon with ``SCAM_LEXICON_PATH``, without a release.
"""
from __future__ import annotations

import json
import logging
import math
import os
import re
import unicodedata
from dataclasses import asdict, dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("sentinel.typologies")


@dataclass(frozen=True)
class Typology:
    code: str
    name: str
    family: str                      # APP_SCAM | ACCOUNT_TAKEOVER | CARD | FIRST_PARTY | MULE_LAUNDERING | IDENTITY
    how: str                         # how the money is stolen, in one sentence
    indicators: Tuple[str, ...]      # reason codes that point to it (strongest first)
    regions: Tuple[str, ...] = ("GLOBAL",)
    rails: Tuple[str, ...] = ()
    data_needed: Tuple[str, ...] = ()  # payload fields / integrations its detection relies on
    warning: str = ""                # what to tell the customer, plainly
    prior: float = 1.0               # how common it is relative to others with the same signals


def _t(code, name, family, how, indicators, regions=("GLOBAL",), rails=(), data=(), warning="", prior=1.0):
    return Typology(code, name, family, how, tuple(indicators), tuple(regions), tuple(rails), tuple(data), warning,
                    prior)


APP, ATO, CARD, FIRST, MULE, IDENT = "APP_SCAM", "ACCOUNT_TAKEOVER", "CARD", "FIRST_PARTY", "MULE_LAUNDERING", "IDENTITY"

CATALOGUE: List[Typology] = [
    # ── Authorised push-payment scams: the customer is tricked into paying ──
    _t("SAFE_ACCOUNT", "Safe-account / bank impersonation", APP,
       "A caller posing as the bank's fraud team, police or regulator says the account is compromised and has the "
       "customer move money to a 'safe account'.",
       ["SCAM_COACHING_PATTERN", "SCAM_NARRATIVE:SAFE_ACCOUNT", "ACCOUNT_DRAIN", "IMPERSONATING_PAYEE_NAME",
        "ACTIVE_CALL_DURING_PAYMENT", "DICTATED_PAYEE_DETAILS", "AT_LIMIT_PAYMENT", "PAYEE_NAME_MISMATCH",
        "FIRST_TIME_BENEFICIARY", "REMOTE_ACCESS_TOOL"],
       data=["session SDK", "sender_balance"],
       warning="Your bank will never ask you to move money to keep it safe. Hang up and call the number on your card."),
    _t("POLICE_GOV_IMPERSONATION", "Police, tax or government impersonation", APP,
       "Someone claiming to be police, tax (IRS, HMRC, FIRS), customs or immigration demands an urgent payment or "
       "fine to avoid arrest.",
       ["SCAM_NARRATIVE:AUTHORITY", "ACTIVE_CALL_DURING_PAYMENT", "SOCIAL_ENGINEERING_MARKER", "FIRST_TIME_BENEFICIARY"],
       data=["description", "session SDK"],
       warning="Police and tax offices never demand payment by bank transfer, gift card or crypto over the phone."),
    _t("INVESTMENT", "Investment and crypto scam (incl. 'pig butchering')", APP,
       "A fake platform, adviser or new online 'friend' promises high or guaranteed returns; the victim pays more and "
       "more, often via a crypto exchange, and can never withdraw.",
       ["ESCALATING_PAYMENTS_NEW_PAYEE", "INVESTMENT_TO_PERSONAL_ACCOUNT", "SCAM_NARRATIVE:INVESTMENT",
        "EARLY_ESCALATION", "FIRST_EVER_CRYPTO_PAYMENT", "CRYPTO_ON_RAMP", "PAYEE_RISK_HIGH", "AMOUNT_SPIKE_VS_PROFILE",
        "FIRST_TIME_BENEFICIARY", "CONSORTIUM_REPORTED"],
       data=["vasp_name or mcc", "description", "payee_check_code / payee_account_type", "payee_risk_score"],
       warning="Guaranteed or very high returns are a sign of a scam. Check the firm with your financial regulator first."),
    _t("ROMANCE", "Romance scam", APP,
       "Someone met online builds a relationship, then needs money for a ticket, visa, hospital bill or customs fee; "
       "requests repeat and grow.",
       ["ESCALATING_PAYMENTS_NEW_PAYEE", "SCAM_NARRATIVE:ROMANCE", "SCAM_NARRATIVE:ADVANCE_FEE", "EARLY_ESCALATION",
        "PAYEE_RISK_HIGH", "FIRST_TIME_BENEFICIARY", "CROSS_BORDER_NEW_PAYEE"],
       data=["description", "receiver_country"],
       warning="Never send money to someone you have only met online, however long you have been talking."),
    _t("PURCHASE", "Purchase / marketplace scam", APP,
       "Goods, a pet, tickets or a car advertised online are paid for by bank transfer and never arrive.",
       ["PAYEE_RISK_HIGH", "SCAM_NARRATIVE:PURCHASE", "MULE_FAN_IN_PATTERN", "CONSORTIUM_REPORTED",
        "PAYEE_NAME_MISMATCH", "FIRST_TIME_BENEFICIARY"],
       data=["payee_risk_score", "description", "payee_name_verdict"],
       warning="Pay for goods from strangers with a card or the platform's own checkout, which can protect you."),
    _t("RENTAL_DEPOSIT", "Rental / accommodation deposit scam", APP,
       "A flat or holiday home that doesn't exist (or isn't theirs) is 'reserved' with a deposit.",
       ["SCAM_NARRATIVE:RENTAL", "FIRST_TIME_BENEFICIARY", "MULE_FAN_IN_PATTERN", "PAYEE_NAME_MISMATCH"],
       data=["description"],
       warning="Never pay a deposit before viewing a property and checking the landlord or agent."),
    _t("INVOICE_REDIRECTION", "Invoice / mandate redirection (business e-mail compromise)", APP,
       "A criminal who has read a supplier's or solicitor's e-mail sends 'new bank details'; the next invoice is paid "
       "to the criminal.",
       ["PAYEE_DETAILS_CHANGED", "PAYEE_NAME_MISMATCH", "SCAM_NARRATIVE:BANK_DETAILS_CHANGE", "PAYEE_ACCOUNT_NOT_FOUND",
        "FIRST_TIME_BENEFICIARY", "AMOUNT_SPIKE_VS_PROFILE"],
       data=["receiver_name", "payee_name_verdict"],
       warning="Bank details changed by e-mail? Call the supplier on a number you already have before paying."),
    _t("PAYROLL_DIVERSION", "Payroll / salary diversion", APP,
       "A criminal posing as an employee asks HR to change the salary account, and the next payroll run pays them.",
       ["PAYEE_DETAILS_CHANGED", "PAYEE_NAME_MISMATCH", "FIRST_TIME_BENEFICIARY"],
       data=["receiver_name", "payee_name_verdict"],
       warning="Confirm salary account changes with the employee in person or on a number on file.", prior=0.8),
    _t("CEO_FRAUD", "CEO / executive impersonation (incl. deepfake voice and video)", APP,
       "An e-mail, call or video call impersonating a director orders an urgent, confidential transfer.",
       ["SCAM_NARRATIVE:CONFIDENTIAL_URGENT", "FIRST_TIME_BENEFICIARY", "AMOUNT_SPIKE_VS_PROFILE",
        "CROSS_BORDER_NEW_PAYEE"],
       data=["description", "receiver_country"],
       warning="Confirm urgent payment instructions from executives through a second, known channel."),
    _t("ADVANCE_FEE", "Advance-fee fraud (incl. '419', inheritance, loan fee, customs release)", APP,
       "A fee, tax or 'clearance charge' must be paid to release a much larger sum, a loan, a parcel or an inheritance.",
       ["SCAM_NARRATIVE:ADVANCE_FEE", "SCAM_NARRATIVE:PRIZE", "FIRST_TIME_BENEFICIARY", "CROSS_BORDER_NEW_PAYEE"],
       data=["description"],
       warning="Nobody legitimate asks you to pay a fee to receive money, a prize or a loan."),
    _t("PRIZE_LOTTERY", "Prize, lottery and giveaway scam", APP,
       "The victim has 'won' something and must pay to collect it.",
       ["SCAM_NARRATIVE:PRIZE", "FIRST_TIME_BENEFICIARY", "REQUEST_TO_PAY_NEW_REQUESTER"],
       data=["description", "initiation"],
       warning="You can't win a lottery you didn't enter, and real prizes never cost money to collect."),
    _t("JOB_TASK", "Job, task and 'like-for-money' scam", APP,
       "A remote job pays small sums for simple online tasks, then requires 'deposits' to unlock bigger earnings.",
       ["SCAM_NARRATIVE:JOB", "ESCALATING_PAYMENTS_NEW_PAYEE", "CRYPTO_ON_RAMP", "FIRST_TIME_BENEFICIARY"],
       data=["description"],
       warning="A real employer never asks you to pay to work or to unlock your earnings."),
    _t("FAMILY_EMERGENCY", "Family emergency / 'Hi Mum' / new-number scam", APP,
       "A message from a 'child' or relative on a new number needs money urgently for a bill or a broken phone.",
       ["SCAM_NARRATIVE:FAMILY", "SOCIAL_ENGINEERING_MARKER", "FIRST_TIME_BENEFICIARY", "PAYEE_NAME_MISMATCH"],
       data=["description", "payee_name_verdict"],
       warning="Call your relative on their old number before sending money to a new account."),
    _t("TECH_SUPPORT", "Tech-support / refund-overpayment scam", APP,
       "A fake support agent installs remote-access software, 'refunds' too much and asks for the difference back.",
       ["REMOTE_ACCESS_TOOL", "SCREEN_BEING_SHARED", "SCAM_NARRATIVE:REFUND", "REFUND_REQUEST_PATTERN"],
       data=["session SDK"],
       warning="Close any app that lets someone see or control your device. Real companies don't ask for refunds by transfer."),
    _t("ACCIDENTAL_PAYMENT", "'Sent to you by mistake' reversal scam", APP,
       "Money arrives (often stolen, or a fake alert is sent) and the victim is pressed to 'send it back' to a "
       "different account; the victim becomes a mule or loses their own money.",
       ["REFUND_REQUEST_PATTERN", "REFUND_WITHOUT_RECEIPT", "SCAM_NARRATIVE:REFUND", "FIRST_TIME_BENEFICIARY"],
       regions=("GLOBAL", "NG", "KE", "GH", "IN"), rails=("NIP", "M-PESA", "UPI"),
       warning="If money arrived by mistake, ask your bank to reverse it. Never send it on to another account."),
    _t("FAKE_ALERT", "Fake credit alert / fake payment confirmation", APP,
       "A buyer shows a forged SMS or screenshot of a payment that never happened and takes the goods or 'refund'.",
       ["REFUND_WITHOUT_RECEIPT", "REFUND_REQUEST_PATTERN", "SCAM_NARRATIVE:REFUND"],
       regions=("NG", "GH", "KE", "IN", "GLOBAL"),
       warning="Check your balance in your banking app, never an SMS or screenshot, before handing over goods."),
    _t("RECOVERY", "Recovery scam (re-victimisation)", APP,
       "Victims of a first scam are contacted by 'lawyers' or 'agencies' who will recover the money for a fee.",
       ["SCAM_NARRATIVE:RECOVERY", "SCAM_NARRATIVE:ADVANCE_FEE", "FIRST_TIME_BENEFICIARY"],
       warning="Nobody can recover scammed money for an upfront fee. Report it to your bank and the police."),
    _t("CHARITY", "Fake charity / disaster appeal", APP,
       "After a disaster or during a religious festival, donations go to a fake charity.",
       ["SCAM_NARRATIVE:CHARITY", "FIRST_TIME_BENEFICIARY", "MULE_FAN_IN_PATTERN", "PAYEE_NAME_MISMATCH"],
       warning="Give through a registered charity's own website."),
    _t("SEXTORTION", "Sextortion and blackmail", APP,
       "The victim is threatened with publication of intimate images unless they pay, often repeatedly.",
       ["ESCALATING_PAYMENTS_NEW_PAYEE", "CRYPTO_ON_RAMP", "FIRST_TIME_BENEFICIARY"],
       warning="Don't pay: payments rarely end the threats. Report it to the police; help is confidential."),
    _t("LOAN_APP", "Fake loan app / loan fee scam", APP,
       "A loan is 'approved' but an insurance or processing fee must be paid first; or an illegal lending app "
       "harasses borrowers.",
       ["SCAM_NARRATIVE:LOAN", "SCAM_NARRATIVE:ADVANCE_FEE", "FIRST_TIME_BENEFICIARY"],
       regions=("IN", "NG", "KE", "ID", "PH", "GLOBAL"),
       warning="Legitimate lenders take fees out of the loan; they never ask you to pay before you receive it."),
    _t("REQUEST_TO_PAY_SCAM", "Collect-request / QR 'receive money' scam", APP,
       "The victim is told to approve a payment request or scan a QR code 'to receive money', and pays instead.",
       ["REQUEST_TO_PAY_NEW_REQUESTER", "IMPERSONATING_PAYEE_NAME", "SCAM_NARRATIVE:PRIZE", "SCAM_NARRATIVE:REFUND"],
       regions=("IN", "BR", "GLOBAL"), rails=("UPI", "PIX", "RTP"), data=["initiation"],
       warning="Approving a request or scanning a code always sends money. You never need to do it to receive money."),
    _t("QR_SWAP", "QR code swap ('quishing')", APP,
       "A fraudster's QR sticker is placed over a merchant's or parking meter's, diverting the payment.",
       ["PAYEE_NAME_MISMATCH", "MULE_FAN_IN_PATTERN"],
       regions=("GLOBAL",), rails=("PIX", "UPI", "NQR", "PAYNOW"), data=["initiation", "payee_name_verdict"],
       warning="Check the name shown before you confirm a QR payment.",
       prior=0.6),  # a name mismatch alone is far more often another scam; QR context confirms it
    _t("DIGITAL_ARREST", "'Digital arrest' (police, CBI, customs or RBI impersonation on a video call)", APP,
       "The victim is told they are under investigation (a parcel with drugs, Aadhaar misuse, money laundering) "
       "and kept on a video call for hours or days, paying 'verification' or 'safe custody' amounts to mule accounts.",
       ["SCAM_NARRATIVE:AUTHORITY", "IMPERSONATING_PAYEE_NAME", "ACTIVE_CALL_DURING_PAYMENT", "SCAM_COACHING_PATTERN",
        "ESCALATING_PAYMENTS_NEW_PAYEE", "ACCOUNT_DRAIN", "FIRST_TIME_BENEFICIARY"],
       regions=("IN", "GLOBAL"), rails=("UPI", "IMPS", "NEFT"),
       warning="No police force, court or the RBI arrests anyone on a video call or asks for money to 'verify' it. "
               "Hang up and call 1930."),
    _t("FAKE_AGENT_PAYBILL", "Lookalike paybill, till or fake agent", APP,
       "A paybill or till number one digit off a real one, or a fake agent stall, takes payments meant for a "
       "utility, school or merchant.",
       ["PAYEE_ACCOUNT_LOOKALIKE", "IMPERSONATING_PAYEE_NAME", "PAYEE_NAME_MISMATCH", "FIRST_TIME_BENEFICIARY"],
       regions=("KE", "UG", "TZ", "GH", "GLOBAL"), rails=("M-PESA", "MOBILE MONEY"),
       warning="Check the paybill or till number against the official one before you pay."),
    _t("PIX_SCAM", "Pix scams (fake relative, scheduled Pix, fake bank agent)", APP,
       "Brazil's instant Pix is targeted with WhatsApp impersonation of relatives and fake bank staff.",
       ["SCAM_NARRATIVE:FAMILY", "SCAM_COACHING_PATTERN", "SCAM_NARRATIVE:SAFE_ACCOUNT", "IMPERSONATING_PAYEE_NAME",
        "NIGHT_LIMIT_EXCEEDED", "FIRST_TIME_BENEFICIARY", "ACCOUNT_DRAIN"],
       regions=("BR",), rails=("PIX",),
       warning="Desconfie de pedidos de Pix urgentes por WhatsApp. Ligue para a pessoa antes de pagar."),
    _t("ELDER_EXPLOITATION", "Elder financial exploitation", APP,
       "Older customers are targeted by impersonation, romance and investment scams, or exploited by someone close.",
       ["ACCOUNT_DRAIN", "AMOUNT_SPIKE_VS_PROFILE", "FIRST_TIME_BENEFICIARY", "ACTIVE_CALL_DURING_PAYMENT"],
       data=["sender_balance", "customer age band (bank-held)"],
       warning="If someone is pressing you to pay, stop and talk to someone you trust first.",
       prior=0.7),  # a victim profile rather than a mechanism: named only when nothing more specific fits
    # ── Account takeover: the criminal pays from the victim's account ──
    _t("SIM_SWAP", "SIM swap / port-out", ATO,
       "The criminal moves the victim's number to a new SIM, receives the one-time codes and empties the account.",
       ["SIM_SWAP_RECENT", "SIM_SWAP_DETECTED", "NEW_DEVICE_FOR_CUSTOMER", "ACCOUNT_DRAIN", "FIRST_TIME_BENEFICIARY"],
       data=["sender_phone + SIM_SWAP_API_URL (CAMARA)", "ussd_imsi"],
       warning="Your SIM was recently changed. If you didn't do this, call your bank and mobile operator now."),
    _t("PHISHING_ATO", "Phishing, smishing and vishing (stolen log-ins and codes)", ATO,
       "A fake site, SMS or call harvests credentials or one-time codes; the criminal logs in from their own device.",
       ["NEW_DEVICE_FOR_CUSTOMER", "NEW_DEVICE_LIMIT", "AUTOMATION_OR_EMULATOR", "IMPOSSIBLE_TRAVEL",
        "ACCOUNT_DRAIN", "FIRST_TIME_BENEFICIARY"],
       data=["device_fingerprint", "session SDK"],
       warning="Never share a one-time code. Your bank will never ask for it."),
    _t("REMOTE_ACCESS_ATO", "Remote-access takeover", ATO,
       "The victim is persuaded to install a screen-sharing app; the criminal operates the banking app themselves.",
       ["REMOTE_ACCESS_TOOL", "SCREEN_BEING_SHARED", "IMPERSONATING_PAYEE_NAME", "ACCOUNT_DRAIN",
        "FIRST_TIME_BENEFICIARY"],
       data=["session SDK"]),
    _t("MALWARE", "Banking malware (overlay, accessibility abuse, on-device fraud)", ATO,
       "A trojan overlays the bank's app or uses accessibility services to make payments on the victim's own device.",
       ["TAMPERED_APP_OR_DEVICE", "AUTOMATION_OR_EMULATOR", "COMPROMISED_DEVICE", "PASTED_PAYMENT_DETAILS"],
       data=["session SDK with attestation"]),
    _t("INSIDER", "Insider / employee fraud", ATO,
       "Staff misuse access to move customer money or change contact details before a takeover.",
       ["DORMANT_ACCOUNT", "ACCOUNT_DRAIN", "FIRST_TIME_BENEFICIARY"],
       data=["core-banking change events"], prior=0.6),
    # ── Card ──
    _t("CNP", "Card-not-present fraud", CARD,
       "Stolen card details are used online.",
       ["POSSIBLE_CARD_TESTING", "BLACKLISTED_IP_GEOGRAPHY", "NEW_DEVICE_FOR_CUSTOMER", "VELOCITY_LIMIT_EXCEEDED"],
       rails=("CARD",), data=["3-D Secure results"]),
    _t("CARD_TESTING", "Card testing / BIN attack", CARD,
       "Bots try many small purchases to find valid card numbers.",
       ["POSSIBLE_CARD_TESTING", "AUTOMATION_OR_EMULATOR", "VELOCITY_LIMIT_EXCEEDED"], rails=("CARD",),
       data=["card authorisation stream"]),
    _t("SKIMMING", "Skimming and ATM cash-out", CARD,
       "Cards cloned at compromised ATMs or POS terminals are cashed out elsewhere.",
       ["IMPOSSIBLE_TRAVEL", "BLACKLISTED_TERMINAL", "TERMINAL_LOCATION_MISMATCH", "VELOCITY_LIMIT_EXCEEDED"],
       rails=("ATM", "POS"),
       data=["terminal_id", "location"]),
    _t("POS_AGENT", "POS / mobile-money agent fraud", CARD,
       "A rogue agent or merchant runs fake withdrawals, swaps cards or overcharges.",
       ["BLACKLISTED_TERMINAL", "TERMINAL_LOCATION_MISMATCH", "MULE_FAN_IN_PATTERN", "VELOCITY_LIMIT_EXCEEDED"],
       regions=("NG", "KE", "GH", "UG", "TZ", "IN"), rails=("POS", "M-PESA"), data=["terminal_id", "mcc"]),
    # ── First-party ──
    _t("FIRST_PARTY_CHARGEBACK", "Friendly fraud / false claim", FIRST,
       "The customer makes a payment and later claims it was unauthorised or a scam.",
       ["NO_SCAM_SIGNALS_ON_CLAIM"], data=["dispute history"]),
    _t("BUST_OUT", "Bust-out and loan stacking", FIRST,
       "Credit is built up, then every line is drawn at once and the customer disappears.",
       ["ACCOUNT_DRAIN", "VELOCITY_LIMIT_EXCEEDED", "AMOUNT_SPIKE_VS_PROFILE"],
       prior=0.6),  # first-party credit abuse: rarer than a scam emptying a current account
    _t("SYNTHETIC_ID", "Synthetic or stolen identity at onboarding", IDENT,
       "Accounts are opened with fabricated or stolen identities, often to receive scam proceeds.",
       ["ONBOARDING_VELOCITY_BURST", "BVN_VERIFICATION_FAILED", "THROWAWAY_EMAIL_DOMAIN", "ANONYMOUS_IP_SOURCE",
        "IDENTITY_UNVERIFIED"],
       data=["identity provider", "liveness"]),
    # ── Mules and laundering ──
    _t("MONEY_MULE", "Money mule account", MULE,
       "An account (often recruited through a 'job' or rented out) collects scam proceeds and passes them on.",
       ["NEW_ACCOUNT_COLLECTING", "RAPID_PASS_THROUGH", "MULE_FAN_IN_PATTERN", "INBOUND_FAN_IN",
        "SCATTER_GATHER_PATTERN", "INFLOW_SPIKE_VS_PROFILE", "CONSORTIUM_REPORTED", "KNOWN_MULE_NETWORK_LINK",
        "POTENTIAL_AML_LAYERING_PATTERN"]),
    _t("LAYERING", "Layering through round trips and scatter-gather", MULE,
       "Funds are cycled through several accounts, or split out and gathered back, to hide where they came from.",
       ["ROUND_TRIP_CYCLE", "SCATTER_GATHER_PATTERN", "FAN_OUT_BURST", "RAPID_PASS_THROUGH"]),
    _t("STRUCTURING", "Structuring / smurfing", MULE,
       "Amounts are split to stay just under a reporting threshold.",
       ["STRUCTURING_BELOW_THRESHOLD", "ROUND_SUM_STRUCTURING_SUSPICION", "FAN_OUT_BURST", "VELOCITY_LIMIT_EXCEEDED"]),
    _t("CRYPTO_CASH_OUT", "Crypto off-ramp / sanctioned wallets", MULE,
       "Proceeds are moved to crypto exchanges, mixers or sanctioned wallets.",
       ["SANCTIONED_WALLET_MATCH", "CHAIN_INTEL_HIGH_RISK_WALLET", "HIGH_RISK_CRYPTO_VASP", "CRYPTO_ON_RAMP",
        "RAPID_PASS_THROUGH"], data=["vasp_name or mcc", "crypto_asset"]),
    _t("SANCTIONS_EVASION", "Sanctions evasion", MULE,
       "A designated person or company, or a front for one, is party to the payment.",
       ["SANCTIONS_POTENTIAL_MATCH", "SANCTIONS_HIT", "SANCTIONED_WALLET_MATCH"],
       data=["sender_name / receiver_name", "sanctions lists loaded"]),
]


# ───────────────────────────── narration lexicon ─────────────────────────────
# Words and phrases each scam family uses in payment references, by language. Matched on
# accent-free lower case with word boundaries. Kept short and specific: generic words
# ("payment", "money") would flag everything.
LEXICON: Dict[str, Dict[str, List[str]]] = {
    "URGENCY": {
        "en": ["urgent", "urgently", "immediately", "right now", "asap", "act now", "final notice", "within 24 hours"],
        "pcm": ["sharp sharp", "quick quick", "now now"],
        "fr": ["urgent", "immediatement", "tout de suite"], "pt": ["urgente", "imediatamente", "agora mesmo"],
        "es": ["urgente", "inmediatamente", "ahora mismo"], "de": ["dringend", "sofort", "eilig"],
        "it": ["urgente", "subito", "immediatamente"], "nl": ["dringend", "onmiddellijk"],
        "sw": ["haraka", "sasa hivi"], "hi": ["turant", "jaldi"], "id": ["segera", "mendesak"],
        "tl": ["agad", "madalian"], "ar": ["عاجل", "فورا", "ajil"], "tr": ["acil", "hemen"],
        "yo": ["kiakia", "lesekese"], "ha": ["gaggawa", "yanzu yanzu"],
    },
    "SAFE_ACCOUNT": {
        "en": ["safe account", "secure account", "protect your money", "account compromised", "fraud department",
               "holding account"],
        "fr": ["compte securise", "compte de securite"],
        "pt": ["conta segura", "conta de seguranca", "central de seguranca", "estorno de seguranca"],
        "es": ["cuenta segura", "cuenta de seguridad"], "de": ["sicheres konto", "sicherheitskonto"],
        "it": ["conto sicuro"], "nl": ["veilige rekening"], "tr": ["guvenli hesap"],
    },
    "AUTHORITY": {
        # Phrases of impersonation, not the agencies' names: paying the tax office is normal.
        "en": ["arrest warrant", "avoid arrest", "tax refund fee", "customs release fee", "immigration fee",
               "interpol", "police clearance fee", "court case fee", "digital arrest"],
        "fr": ["mandat d arret", "eviter l arrestation"], "pt": ["mandado de prisao", "evitar prisao"],
        "es": ["orden de arresto", "evitar arresto"], "de": ["haftbefehl", "festnahme vermeiden"],
        "hi": ["digital arrest", "arrest warrant", "parcel seized", "drugs parcel", "aadhaar misuse",
               "money laundering case", "rbi verification", "safe custody", "supreme court order"],
    },
    "INVESTMENT": {
        # Promises of returns, not the asset: buying bitcoin or investing is normal.
        "en": ["guaranteed return", "guaranteed profit", "double your money", "daily profit", "withdrawal fee",
               "trading bonus", "binary option", "mining contract", "profit withdrawal", "unlock withdrawal"],
        "pcm": ["money doubling", "double your money"], "fr": ["rendement garanti", "profit garanti"],
        "pt": ["rendimento garantido", "lucro garantido", "taxa de saque"],
        "es": ["rendimiento garantizado", "ganancia garantizada"], "de": ["garantierte rendite"],
        "it": ["rendimento garantito"], "sw": ["faida ya uhakika"], "hi": ["guaranteed return", "double paisa"],
        "id": ["keuntungan pasti"], "tr": ["garantili kazanc"],
    },
    "ROMANCE": {
        "en": ["my love", "sweetheart", "darling", "flight ticket", "visa fee", "hospital bill", "stranded"],
        "fr": ["mon amour", "billet d avion"], "pt": ["meu amor", "passagem"], "es": ["mi amor", "boleto de avion"],
        "de": ["mein schatz", "flugticket"],
    },
    "ADVANCE_FEE": {
        "en": ["clearance fee", "release fee", "processing fee", "customs clearance", "inheritance", "beneficiary fund",
               "transfer charge", "activation fee", "unlock fee", "certificate fee"],
        "pcm": ["clearing fee"], "fr": ["frais de dossier", "frais de deblocage", "heritage"],
        "pt": ["taxa de liberacao", "heranca"], "es": ["tasa de liberacion", "herencia"],
        "de": ["bearbeitungsgebuhr", "freigabegebuhr", "erbschaft"],
    },
    "PRIZE": {
        "en": ["you have won", "winner", "lottery", "prize", "jackpot", "giveaway", "lucky draw", "promo winner"],
        "fr": ["gagnant", "loterie"], "pt": ["ganhador", "premio", "sorteio"], "es": ["ganador", "loteria", "premio"],
        "de": ["gewinner", "gewinnspiel", "lotterie"], "sw": ["mshindi", "zawadi"], "hi": ["inaam", "lottery"],
    },
    "JOB": {
        "en": ["job registration fee", "job deposit", "task deposit", "task fee", "like and earn", "unlock task",
               "training fee for job"],
        "fr": ["frais d inscription emploi"], "pt": ["taxa da tarefa", "deposito da tarefa"],
        "es": ["deposito de tarea"], "hi": ["task deposit", "part time job fee"], "id": ["deposit tugas"],
    },
    "FAMILY": {
        "en": ["hi mum", "hi mom", "hi dad", "new number", "lost my phone", "broke my phone"],
        "pt": ["troquei de numero", "numero novo", "oi mae", "oi pai", "celular novo", "perdi meu celular"], "es": ["cambie de numero", "hola mama"],
        "de": ["neue nummer", "hallo mama", "hallo papa"], "fr": ["nouveau numero", "maman"],
        "nl": ["nieuw nummer", "hoi mam"],
    },
    "REFUND": {
        "en": ["refund", "reversal", "reverse", "sent by mistake", "wrong transfer", "overpaid", "overpayment",
               "send back", "return the money"],
        "pcm": ["abeg reverse", "mistake transfer"], "fr": ["remboursement", "erreur de virement"],
        "pt": ["estorno", "reembolso", "pix errado", "devolver"], "es": ["reembolso", "devolucion", "por error"],
        "de": ["ruckerstattung", "fehluberweisung", "zuruck"],
        "hi": ["galti se", "wapas", "galti se bhej diya"], "tr": ["yanlislikla gonderdim", "geri gonder"],
        "sw": ["nimekosea", "rudisha", "nimetuma kimakosa", "rudisha pesa", "tuma kwa makosa"],
    },
    "PURCHASE": {
        "en": ["puppy deposit", "car deposit", "delivery fee", "shipping fee", "courier fee"],
        "fr": ["frais de livraison"], "pt": ["taxa de entrega", "sinal"], "es": ["envio", "anticipo"],
        "de": ["anzahlung", "versandkosten"],
    },
    "RENTAL": {
        "en": ["holding deposit", "viewing fee", "rent deposit"], "fr": ["depot de garantie"], "pt": ["caucao"],
        "es": ["fianza"], "de": ["mietkaution", "besichtigungsgebuhr"], "nl": ["borg"],
    },
    "BANK_DETAILS_CHANGE": {
        "en": ["new bank details", "updated account", "new account details", "changed our bank", "remit to"],
        "fr": ["nouveau rib", "nouvelles coordonnees bancaires"], "pt": ["nova conta", "novos dados bancarios"],
        "es": ["nueva cuenta", "nuevos datos bancarios"], "de": ["neue bankverbindung", "neue kontodaten"],
        "it": ["nuovo iban"], "nl": ["nieuw rekeningnummer"],
    },
    "CONFIDENTIAL_URGENT": {
        "en": ["confidential", "acquisition", "do not discuss", "ceo request", "director approved"],
        "fr": ["confidentiel"], "de": ["vertraulich"], "es": ["confidencial"], "pt": ["confidencial"],
    },
    "RECOVERY": {
        "en": ["recover your funds", "fund recovery", "recovery fee", "asset recovery"],
        "fr": ["recuperation des fonds"], "es": ["recuperacion de fondos"], "de": ["geld zuruckholen"],
    },
    "CHARITY": {
        "en": ["donation", "relief fund", "orphanage", "charity"], "fr": ["don", "orphelinat"],
        "pt": ["doacao"], "es": ["donacion"], "de": ["spende"],
    },
    "LOAN": {
        "en": ["loan fee", "loan insurance", "loan processing", "loan approval"], "hi": ["loan fee"],
        "sw": ["mkopo"], "id": ["pinjaman"], "fr": ["frais de pret"], "pt": ["taxa de emprestimo"],
    },
}

# How strongly each family's wording points to a scam on its own (points for SCAM_NARRATIVE).
NARRATIVE_POINTS = {"SAFE_ACCOUNT": 30, "AUTHORITY": 25, "INVESTMENT": 20, "ROMANCE": 15, "ADVANCE_FEE": 25,
                    "PRIZE": 25, "JOB": 20, "FAMILY": 15, "REFUND": 10, "PURCHASE": 5, "RENTAL": 5,
                    "BANK_DETAILS_CHANGE": 25, "CONFIDENTIAL_URGENT": 15, "RECOVERY": 25, "CHARITY": 5, "LOAN": 20}


UNSEGMENTED_RANGES = ((0x0E00, 0x0EFF), (0x1000, 0x109F), (0x1780, 0x17FF), (0x3040, 0x30FF), (0x3400, 0x4DBF),
                      (0x4E00, 0x9FFF), (0xAC00, 0xD7AF))   # Thai, Lao, Myanmar, Khmer, kana, CJK, Hangul syllables


def unsegmented(text: str) -> bool:
    """True when the text is mostly in a script written without spaces between words (Thai, Chinese...),
    so word boundaries cannot be used to find a phrase in it."""
    letters = [ch for ch in text if ch.isalpha()]
    if not letters:
        return False
    hits = sum(1 for ch in letters if any(lo <= ord(ch) <= hi for lo, hi in UNSEGMENTED_RANGES))
    return hits * 2 >= len(letters)


def _fold(text: str) -> str:
    """Lower case; accents dropped from Latin letters ("déblocage" = "deblocage"); everything that is not
    a letter, digit or mark becomes a space. Marks on other scripts are part of the word (Devanagari and
    Thai vowel signs, Arabic hamza) and are kept."""
    out, latin = [], False
    for ch in unicodedata.normalize("NFKD", text.casefold()):
        cat = unicodedata.category(ch)
        if cat.startswith("M"):
            if not latin:
                out.append(ch)
            continue
        latin = ord(ch) < 0x250
        out.append(ch if cat[0] in "LN" or ch == "_" else " ")
    return " ".join(unicodedata.normalize("NFC", "".join(out)).split())


@lru_cache(maxsize=1)
def _compiled() -> Dict[str, re.Pattern]:
    lexicon = {family: {lang: list(words) for lang, words in langs.items()} for family, langs in LEXICON.items()}
    from .warning_lab import _lexicon_cache

    for family, langs in _lexicon_cache["phrases"].items():      # analyst-approved phrases (warning_lab.py)
        for lang, words in langs.items():
            lexicon.setdefault(family, {}).setdefault(lang, []).extend(words)
    path = os.getenv("SCAM_LEXICON_PATH", "").strip()
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                for family, langs in json.load(handle).items():
                    for lang, words in langs.items():
                        lexicon.setdefault(family.upper(), {}).setdefault(lang, []).extend(words)
        except (OSError, ValueError, AttributeError) as exc:
            logger.error("Could not load SCAM_LEXICON_PATH %s: %s", path, exc)
    out = {}
    for family, langs in lexicon.items():
        terms = sorted({_fold(w) for words in langs.values() for w in words if _fold(w)}, key=len, reverse=True)
        spaced = [re.escape(t) for t in terms if not unsegmented(t)]
        unspaced = [re.escape(t) for t in terms if unsegmented(t)]        # matched anywhere: no word breaks
        parts = ([r"(?<!\w)(?:" + "|".join(spaced) + r")(?!\w)"] if spaced else []) + unspaced
        out[family] = re.compile("(" + "|".join(parts or [r"(?!)"]) + ")")
    return out


def narration_signals(text: Optional[str]) -> List[Tuple[str, str]]:
    """(family, matched words) for each scam family whose wording appears in ``text``."""
    if not text:
        return []
    from .warning_lab import approved_phrases

    approved_phrases()                     # refreshes the compiled lexicon when analysts change phrases
    folded = _fold(text)
    hits = []
    for family, pattern in _compiled().items():
        match = pattern.search(folded)
        if match:
            hits.append((family, match.group(1)))
    return hits


# ───────────────────────────── inference ─────────────────────────────

def _extra_key() -> Tuple[str, float]:
    path = os.getenv("TYPOLOGY_EXTRA_PATH", "").strip()
    try:
        return path, (os.path.getmtime(path) if path else 0.0)
    except OSError:
        return path, -1.0


def catalogue() -> Tuple[Typology, ...]:
    """Built-in typologies plus any in TYPOLOGY_EXTRA_PATH (re-read when the file changes)."""
    return _catalogue(_extra_key())


@lru_cache(maxsize=4)
def _catalogue(key: Tuple[str, float]) -> Tuple[Typology, ...]:
    items = list(CATALOGUE)
    path = key[0]
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                for raw in json.load(handle):
                    items.append(_t(raw["code"], raw["name"], raw.get("family", APP), raw.get("how", ""),
                                    raw.get("indicators", []), raw.get("regions", ["GLOBAL"]), raw.get("rails", []),
                                    raw.get("data_needed", []), raw.get("warning", "")))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            logger.error("Could not load TYPOLOGY_EXTRA_PATH %s: %s", path, exc)
    return tuple(items)


def _codes(reasons: Sequence[Dict]) -> Set[str]:
    codes = set()
    for r in reasons:
        if r.get("points", 0) <= 0 and not str(r.get("code", "")).startswith("POLICY:"):
            continue
        code = str(r["code"])
        codes.add(code)
        if code.startswith("POLICY:"):
            codes.add(code[7:])
        family = r.get("family")
        if family:
            codes.add(f"{code}:{family}")
        codes.update(r.get("related", []))
    return codes


# Signals too common to name a scam on their own: they add weight, they don't identify.
GENERIC_SIGNALS = {"FIRST_TIME_BENEFICIARY", "AMOUNT_SPIKE_VS_PROFILE", "NEW_DEVICE_FOR_CUSTOMER",
                   "VELOCITY_LIMIT_EXCEEDED", "NEW_CHANNEL_FOR_CUSTOMER", "SOCIAL_ENGINEERING_MARKER"}


def _specificity() -> Dict[str, float]:
    return _specificity_for(_extra_key())


@lru_cache(maxsize=4)
def _specificity_for(_key: Tuple[str, float]) -> Dict[str, float]:
    """How much an indicator singles out a typology: 1.0 if one typology lists it, less the more share it.

    A narrative naming the investment family points at one scam; a payee-name mismatch is shared by invoice
    redirection, payroll diversion, purchase, rental and agent scams, so on its own it says less about which.
    """
    listed: Dict[str, int] = {}
    for typ in catalogue():
        for code in set(typ.indicators):
            listed[code] = listed.get(code, 0) + 1
    return {code: 1.0 / (1.0 + math.log(n)) for code, n in listed.items()}


def infer(reasons: Sequence[Dict], region: Optional[str] = None, limit: int = 3) -> List[Dict]:
    """The typologies the reasons point to, most likely first.

    Each indicator weighs by its position (the first is the typology's signature) and a
    typology needs at least one of its first three indicators, so a lone generic signal
    ("first-time beneficiary") doesn't name a scam by itself.
    """
    codes = _codes(reasons)
    region = (region or "").upper()
    signature = codes - GENERIC_SIGNALS
    ranked = []
    for typ in catalogue():
        if region and "GLOBAL" not in typ.regions and region not in typ.regions:
            continue
        matched = [code for code in typ.indicators if code in codes]
        if not matched or not any(code in signature for code in typ.indicators[:3]):
            continue
        specific = _specificity()
        weight = sum(specific.get(code, 1.0) / (1 + typ.indicators.index(code) * 0.5) for code in matched)
        # The same yardstick for every typology (its four strongest signals), so a long, thorough
        # indicator list isn't penalised and a short one isn't favoured
        possible = sum(1.0 / (1 + i * 0.5) for i in range(4))
        confidence = min(0.95, (0.25 + 0.7 * weight / possible + 0.05 * (len(matched) - 1)) * typ.prior)
        ranked.append({"code": typ.code, "name": typ.name, "family": typ.family, "confidence": round(confidence, 2),
                       "matched": matched, "warning": typ.warning or None})
    ranked.sort(key=lambda t: (-t["confidence"], -len(t["matched"])))
    return ranked[:limit]


def coverage(implemented: Set[str], available_data: Dict[str, bool]) -> Dict:
    """Per typology: which of its signals this deployment raises, and what is missing."""
    rows = []
    for typ in catalogue():
        live = [code for code in typ.indicators if code.split(":")[0] in implemented]
        missing_data = [d for d in typ.data_needed if not available_data.get(d, False)]
        status = ("COVERED" if live and not missing_data and len(live) >= min(2, len(typ.indicators))
                  else "PARTIAL" if live else "NOT_COVERED")
        rows.append({**{k: v for k, v in asdict(typ).items() if k not in ("warning",)},
                     "live_indicators": live, "missing_data": missing_data, "status": status})
    summary = {s: sum(1 for r in rows if r["status"] == s) for s in ("COVERED", "PARTIAL", "NOT_COVERED")}
    return {"typologies": len(rows), "summary": summary, "items": rows}


# Words a payee name uses to pass itself off as an institution (folded, word-bounded). A real bank
# or authority is paid at its published business account, not a personal one or by collect request.
IMPERSONATION_TERMS = [
    "bank", "banco", "banque", "fraud team", "fraud department", "security team", "customer care", "customer service",
    "support", "helpdesk", "help desk", "kyc", "refund", "reversal", "verification", "safe account", "escrow",
    "police", "policia", "polizei", "court", "customs", "tax office", "irs", "hmrc", "efcc", "firs", "rbi", "npci",
    "sebi", "cbi", "trai", "safaricom", "mpesa", "m pesa", "central bank", "banco central", "receita federal",
    "interpol", "fbi", "home office", "government", "ministry",
]


@lru_cache(maxsize=1)
def _impersonation_re() -> re.Pattern:
    terms = sorted({_fold(t) for t in IMPERSONATION_TERMS}, key=len, reverse=True)
    return re.compile(r"(?<!\w)(" + "|".join(re.escape(t) for t in terms) + r")(?!\w)")


def impersonation_terms(name: Optional[str]) -> Optional[str]:
    """The institution word a payee name uses, if any."""
    if not name:
        return None
    match = _impersonation_re().search(_fold(name))
    return match.group(1) if match else None
