"""SMS and USSD length rules, by character encoding.

One SMS holds 160 characters in the GSM 7-bit alphabet, or 70 in UCS-2 (needed for Arabic, Devanagari, and
Latin letters GSM lacks such as ç, ã, á, ê). One USSD screen holds 182 GSM characters, or 80 in UCS-2.
Characters from the GSM extension table (€ [ ] { } ^ ~ | \\) take two places.
"""
from __future__ import annotations

import unicodedata

GSM7_BASIC = set("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                 "ÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
GSM7_EXTENDED = set("^{}\\[~]|€\f")

SMS_LIMITS = {"GSM-7": 160, "UCS-2": 70}
USSD_LIMITS = {"GSM-7": 182, "UCS-2": 80}


def encoding(text: str) -> str:
    return "GSM-7" if all(ch in GSM7_BASIC or ch in GSM7_EXTENDED for ch in text) else "UCS-2"


def length(text: str) -> int:
    """Places the text takes in its encoding (UTF-16 code units for UCS-2)."""
    if encoding(text) == "GSM-7":
        return sum(2 if ch in GSM7_EXTENDED else 1 for ch in text)
    return len(text.encode("utf-16-le")) // 2


def fits_sms(text: str) -> bool:
    return length(text) <= SMS_LIMITS[encoding(text)]


def ussd_limit(text: str) -> int:
    return USSD_LIMITS[encoding(text)]


TYPOGRAPHIC = {"’": "'", "‘": "'", "“": '"', "”": '"', "«": '"', "»": '"', "–": "-", "—": "-", "…": "...",
               " ": " ", " ": " "}


def fold_to_gsm(text: str) -> str:
    """Latin text in the GSM alphabet: letters GSM lacks lose their accent (ç→c, ã→a, ê→e), typographic
    quotes become plain ones. Accents GSM has (é, è, à, ñ, ü...) are kept. Non-Latin scripts are left alone."""
    out = []
    for ch in text:
        ch = TYPOGRAPHIC.get(ch, ch)
        if ch in GSM7_BASIC or ch in GSM7_EXTENDED:
            out.append(ch)
            continue
        base = unicodedata.normalize("NFD", ch)[0]
        out.append(base if base in GSM7_BASIC else ch)
    return "".join(out)
