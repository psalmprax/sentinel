"""Payee-name check results, from the schemes' own codes.

Banks run the name check before the payment (UK Confirmation of Payee, EU Verification of Payee,
Nigeria's NIP name inquiry) and can send either our verdict or the scheme's raw code as
``payee_check_code``. The raw code carries more: UK CoP also says whether the account is personal
or business, which matters for investment scams (real investment firms don't take money into a
personal account).

EU VoP (EPC VOP Inter-PSP API, partyNameMatch): MTCH match, CMTC close match (the holder's name is
returned), NMTC no match, NOAP verification not possible. UK CoP (Pay.UK reason codes): MBAM close
match; BANM / PANM name matches but the account is business / personal; BAMM / PAMM close match on
a business / personal account; ANNM no match; AC01 account doesn't exist; IVCR, ACNS, OPTO, CASS,
SCNS, SCNF the check couldn't be completed (account not located, not supported, opted out,
switched, sort code not supported / not found).
"""
from __future__ import annotations

from typing import Dict, Optional, Tuple

# code -> (verdict, account type or None, meaning)
CODES: Dict[str, Tuple[str, Optional[str], str]] = {
    # EU VoP
    "MTCH": ("MATCH", None, "Name matches"),
    "CMTC": ("CLOSE_MATCH", None, "Close match; the holder's name was returned"),
    "NMTC": ("NO_MATCH", None, "Name does not match"),
    "NOAP": ("UNAVAILABLE", None, "Verification not possible"),
    # UK CoP
    "MBAM": ("CLOSE_MATCH", None, "There may be a match on the account name"),
    "BANM": ("CLOSE_MATCH", "business", "Name matches, but it is a business account"),
    "PANM": ("CLOSE_MATCH", "personal", "Name matches, but it is a personal account"),
    "BAMM": ("CLOSE_MATCH", "business", "Close match on a business account"),
    "PAMM": ("CLOSE_MATCH", "personal", "Close match on a personal account"),
    "ANNM": ("NO_MATCH", None, "Account name does not match"),
    "AC01": ("ACCOUNT_NOT_FOUND", None, "Account does not exist or the number is wrong"),
    "IVCR": ("UNAVAILABLE", None, "Account could not be located from the secondary reference"),
    "ACNS": ("UNAVAILABLE", None, "Account not supported for the name check"),
    "OPTO": ("UNAVAILABLE", None, "The payee has opted out of the name check"),
    "CASS": ("UNAVAILABLE", None, "Account was switched to another bank"),
    "SCNS": ("UNAVAILABLE", None, "Sort code not supported for the name check"),
    "SCNF": ("UNAVAILABLE", None, "Sort code not found"),
}

VERDICTS = ("MATCH", "CLOSE_MATCH", "NO_MATCH", "ACCOUNT_NOT_FOUND", "UNAVAILABLE")


def interpret(code: Optional[str]) -> Optional[Tuple[str, Optional[str], str]]:
    if not code:
        return None
    return CODES.get(str(code).strip().upper())
