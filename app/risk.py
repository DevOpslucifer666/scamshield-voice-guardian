"""Deterministic scam-risk engine for ScamShield Voice Guardian.

No network, no model, no randomness: the same transcript always produces
the same assessment. This is the safety core of the product; an optional
LLM may rephrase advice (see llm.py) but can never change the verdict.

Markets:
  - "us":    English; banking / investment / impersonation patterns
             (IRS, Social Security, gift cards, wire, Zelle, crypto).
  - "india": English + Hindi/Hinglish; UPI / OTP / KYC / banking /
             impersonation patterns.
Market is auto-detected from vocabulary when not supplied.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# ---------------------------------------------------------------- language
_DEVANAGARI = re.compile(r"[\u0900-\u097F]")
_HINGLISH_MARKERS = {
    "mera", "meri", "aapka", "aapki", "aap", "batao", "bataiye", "paisa",
    "paise", "khata", "khate", "turant", "nahi", "nahin", "hai", "hain",
    "kripya", "kijiye", "karna", "hoga", "jayega", "raha", "rahi", "bol",
    "wala", "wali", "chahiye", "abhi", "jaldi", "band", "inaam", "sarkari",
}


_HINGLISH_STRONG = {
    "batao", "bataiye", "turant", "khata", "khate", "paisa", "paise",
    "kripya", "kijiye", "jayega", "chahiye", "inaam", "sarkari",
    "giraftar", "bhejo", "kaato",
}


def detect_language(text: str) -> str:
    """Return 'hi' (Devanagari), 'hinglish' (roman Hindi) or 'en'."""
    if _DEVANAGARI.search(text):
        return "hi"
    tokens = set(re.findall(r"[a-z]+", text.lower()))
    # One unmistakable Hindi word (batao, turant, khata...) is enough;
    # weaker/shared words need two, so plain English stays English.
    if tokens & _HINGLISH_STRONG or len(tokens & _HINGLISH_MARKERS) >= 2:
        return "hinglish"
    return "en"


# ------------------------------------------------------------------ market
_INDIA_HINTS = [
    "upi", "rupees", "rupee", "₹", "aadhaar", "aadhar", "pan card", "kyc",
    "paytm", "phonepe", "gpay", "google pay", "rbi", "reserve bank",
    "sbi", "hdfc", "icici", "otp batao", "khata", "paisa",
]
_US_HINTS = [
    "irs", "social security", "ssn", "medicare", "gift card", "zelle",
    "venmo", "wire transfer", "federal reserve", "treasury", "dollars",
    "sheriff", "warrant",
]


def detect_market(text: str, language: str) -> str:
    low = text.lower()
    india = sum(1 for h in _INDIA_HINTS if h in low)
    us = sum(1 for h in _US_HINTS if h in low)
    if language in ("hi", "hinglish"):
        india += 2
    if india == 0 and us == 0:
        return "unknown"
    return "india" if india >= us else "us"


# ----------------------------------------------------------------- signals
# (category, weight, [regex patterns]) — weights are additive, capped at 100.
_SIGNALS: list[tuple[str, int, list[str]]] = [
    ("credential_request", 40, [
        r"\b(share|tell|give|send|read out|batao|bataiye|bata)\b[^.]{0,30}"
        r"\b(otp|one[- ]time (password|code|pin)|pin|cvv|password|passcode|"
        r"verification code|security code)\b",
        r"\b(otp|pin|cvv|password|passcode)\b[^.]{0,20}"
        r"\b(batao|bataiye|share|bhejo|send|tell)\b",
        r"\bwhat is (the|your) (otp|pin|code|password)\b",
        r"(ओटीपी|पासवर्ड|पिन)\s*(बताओ|बताइए|भेजो|दो)",
        r"\b(enter|type|dial)\b[^.]{0,25}\b(pin|otp|password)\b[^.]{0,25}"
        r"\b(on|in|into)\b",
        # Hallmark UPI scam: a PIN is only ever entered to SEND money,
        # never to receive a refund/prize.
        r"\b(enter|type)\b[^.]{0,25}\b(pin|otp)\b[^.]{0,30}"
        r"\b(receive|refund|claim|get|credit)\b",
    ]),
    ("payment_pressure", 30, [
        r"\b(gift cards?|wire (transfer|money)|bitcoin|crypto(currency)?|"
        r"zelle|venmo|cash app)\b[^.]{0,40}\b(pay|send|buy|transfer|now)\b",
        r"\b(pay|send|transfer|bhejo|bhej)\b[^.]{0,40}"
        r"\b(gift cards?|bitcoin|crypto|upi|money|paisa|paise|fee|amount)\b",
        r"\b(scan|scanning)\b[^.]{0,20}\b(qr|code)\b",
        r"\b(collect request|upi collect|payment request)\b[^.]{0,30}"
        r"\b(accept|approve|pin)\b",
        r"\b(processing fee|refund fee|advance fee|security deposit)\b",
        r"(पैसे|पैसा|रुपये)\s*(भेजो|भेजिए|ट्रांसफर)",
        r"\b(paisa|paise|money)\b[^.]{0,20}\b(bhejo|bhej do|send|"
        r"transfer)\b",
        r"\bqr\s*(scan|code)\b[^.]{0,20}\b(karo|kijiye|scan)\b",
    ]),
    ("remote_access", 30, [
        r"\b(anydesk|teamviewer|quicksupport|screen ?shar(e|ing)|"
        r"remote access|install (this|the) app|download (this|the) app)\b",
    ]),
    ("impersonation", 20, [
        r"\b(bank officer|bank official|calling from (the )?bank|"
        r"from your bank|fraud department|security department)\b",
        r"\b(irs|internal revenue|social security administration|medicare|"
        r"federal (agent|officer)|police officer|sheriff)\b",
        r"\b(rbi|reserve bank|customer care|customs officer|cbi|"
        r"income tax department)\b",
        r"\b(bank se bol raha|bank se call|adhikari|officer bol raha)\b",
        r"(बैंक से|पुलिस|अधिकारी)\s*(बोल|कॉल|हूँ|हूं)",
    ]),
    ("urgency_threat", 20, [
        r"\b(immediately|urgent(ly)?|right now|within \d+ (minutes|hours)|"
        r"last chance|final warning|act now)\b",
        r"\b(account|card|khata)\b[^.]{0,30}"
        r"\b(blocked|suspended|frozen|closed|band|deactivated)\b",
        r"\b(arrest|arrested|warrant|legal action|court case|jail)\b",
        r"\b(turant|abhi ke abhi|jaldi karo|band ho jayega|"
        r"block ho jayega|giraftar)\b",
        r"(तुरंत|अभी|जल्दी|खाता बंद|गिरफ्तार)",
    ]),
    ("too_good_to_be_true", 20, [
        r"\b(guaranteed returns?|double (your )?money|paisa double|"
        r"100% profit|risk[- ]free (investment|returns?))\b",
        r"\b(you (have )?won|lottery|prize money|lucky draw|inaam)\b",
        r"\b(investment|trading|stock tips?)\b[^.]{0,40}"
        r"\b(guaranteed|assured|fixed \d+%|daily profit)\b",
        r"(पैसा डबल|इनाम|लॉटरी)",
    ]),
    ("secrecy_isolation", 15, [
        r"\b(don'?t|do not|never)\b[^.]{0,25}"
        r"\b(tell anyone|hang up|disconnect|call (the )?bank|inform)\b",
        r"\b(stay on (the )?line|keep this (secret|confidential)|"
        r"kisi ko mat batao|phone mat kaato)\b",
    ]),
    ("suspicious_link", 15, [
        r"\b(click (on )?(this|the) link|open (this|the) link|"
        r"link par click|link kholo)\b",
        r"https?://\S+",
    ]),
    ("kyc_account_lure", 25, [
        r"\b(kyc|aadhaar|pan card)\b[^.]{0,35}"
        r"\b(update|verify|expired|pending|complete|link)\b",
        r"\b(refund|reward points?|cashback)\b[^.]{0,35}"
        r"\b(claim|receive|expire|credit)\b",
    ]),
]

# Safety/educational statements must not be scored as attacks:
# "We will never ask for your OTP", "Do not share your PIN with anyone".
_SAFETY_STATEMENT = re.compile(
    r"\b(never ask|will not ask|won'?t ask|do not share|don'?t share|"
    r"never share|bank never|we never|not ask you|"
    r"kabhi nahi mangta|mat batao|mat share)\b", re.I)

# Caller describing a code they requested themselves is normal banking.
_SELF_REQUESTED = re.compile(
    r"\b(i|maine)\b[^.]{0,30}\b(requested|asked for|generated|"
    r"login kar raha|khud manga)\b", re.I)


@dataclass
class Assessment:
    text: str
    score: int
    level: RiskLevel
    language: str
    market: str
    signals: list[str] = field(default_factory=list)
    context_escalated: bool = False

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level.value,
            "language": self.language,
            "market": self.market,
            "signals": self.signals,
            "context_escalated": self.context_escalated,
        }


def _level_for(score: int) -> RiskLevel:
    if score >= 70:
        return RiskLevel.CRITICAL
    if score >= 40:
        return RiskLevel.HIGH
    if score >= 15:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def assess(text: str, market: str | None = None) -> Assessment:
    """Score one utterance. Deterministic; safe on empty/garbage input."""
    text = (text or "").strip()
    language = detect_language(text)
    resolved_market = market or detect_market(text, language)
    if not text:
        return Assessment(text, 0, RiskLevel.LOW, language, resolved_market)

    low = text.lower()
    safety_statement = bool(_SAFETY_STATEMENT.search(low))
    self_requested = bool(_SELF_REQUESTED.search(low))

    score, signals = 0, []
    for category, weight, patterns in _SIGNALS:
        if category == "credential_request" and (safety_statement
                                                 or self_requested):
            continue
        if any(re.search(p, low) for p in patterns):
            score += weight
            signals.append(category)

    # A bare mention of OTP/PIN with no request verb is worth a caution,
    # not an alarm (educational questions, bank SMS narration).
    if "credential_request" not in signals and not safety_statement \
            and re.search(r"\b(otp|one[- ]time password)\b", low):
        score += 10
        signals.append("credential_mention")

    score = min(score, 100)
    return Assessment(text, score, _level_for(score), language,
                      resolved_market, signals)


class Conversation:
    """Follow-up context for one call.

    Scammers escalate across turns ("hello, bank calling" -> "share OTP").
    A later turn inherits a decaying share of the worst prior score, and
    repeated pressure categories escalate the verdict. A single benign
    turn after a critical one never resets the call to LOW instantly.
    """

    def __init__(self, market: str | None = None):
        self.market = market
        self.history: list[Assessment] = []

    def turn(self, text: str) -> Assessment:
        current = assess(text, market=self.market)
        if self.market is None and current.market != "unknown":
            self.market = current.market
        if self.history:
            worst_prior = max(a.score for a in self.history)
            inherited = int(worst_prior * 0.6)
            repeated = set(current.signals) & {
                s for a in self.history for s in a.signals}
            bonus = 10 if repeated else 0
            combined = min(100, max(current.score, inherited) + bonus
                           if current.score >= 15 else current.score)
            if combined > current.score:
                current = Assessment(
                    current.text, combined, _level_for(combined),
                    current.language, self.market or current.market,
                    current.signals, context_escalated=True)
        self.history.append(current)
        return current

    @property
    def worst_level(self) -> RiskLevel:
        if not self.history:
            return RiskLevel.LOW
        return max((a.level for a in self.history),
                   key=lambda lvl: list(RiskLevel).index(lvl))
