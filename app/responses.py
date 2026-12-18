"""Safety-first spoken responses.

Hard rule: ScamShield NEVER asks the caller for an OTP, PIN, password,
CVV or account number, in any language, at any risk level. Responses only
warn, explain, and always speak a phone number the caller can dial
(Akram's rule, 18 Dec 2026): India 1930; USA FTC 1-877-382-4357 and,
for tax/IRS scams, IRS 800-829-1040. Never tell a caller to visit a
website — an elder in panic needs a number, spoken slowly and repeated.
"""
from __future__ import annotations

from .risk import Assessment, RiskLevel

# India: National Cyber Crime helpline 1930.
# US: FTC 1-877-382-4357; IRS 800-829-1040 for tax impersonation.
_EN = {
    RiskLevel.LOW: (
        "That sounds low risk, but stay careful. A real bank will never "
        "ask for your one-time code, PIN or password. If anything feels "
        "off, hang up and call the number on the back of your card."
    ),
    RiskLevel.MEDIUM: (
        "Be careful — that has some warning signs of a scam. Do not share "
        "any code, PIN or password, and do not click links or install "
        "apps the caller suggests. Verify independently using the number "
        "on the back of your card."
    ),
    RiskLevel.HIGH: (
        "Warning: this is very likely a scam. Hang up now. Do not share "
        "any one-time code, PIN or password, and do not send money. "
        "Call your bank yourself using the number on the back of your card."
    ),
    RiskLevel.CRITICAL: (
        "Stop. This is almost certainly a scam in progress. Hang up "
        "immediately, do not share any code or PIN, and do not transfer "
        "money. Then call your bank on the number printed on your card "
        "and report the number that called you."
    ),
}

_HI = {  # Devanagari Hindi
    RiskLevel.LOW: (
        "यह कम जोखिम वाला लगता है, फिर भी सावधान रहें। असली बैंक कभी "
        "आपका ओटीपी, पिन या पासवर्ड नहीं मांगता। शक हो तो कॉल काटकर "
        "अपने कार्ड के पीछे लिखे नंबर पर खुद कॉल करें।"
    ),
    RiskLevel.MEDIUM: (
        "सावधान रहें — इसमें धोखाधड़ी के कुछ संकेत हैं। कोई कोड, पिन या "
        "पासवर्ड साझा न करें, लिंक पर क्लिक न करें और कॉलर के कहने पर "
        "कोई ऐप इंस्टॉल न करें। बैंक के आधिकारिक नंबर से खुद जांच करें।"
    ),
    RiskLevel.HIGH: (
        "चेतावनी: यह बहुत संभवतः धोखाधड़ी है। अभी कॉल काट दें। कोई "
        "ओटीपी, पिन या पासवर्ड साझा न करें और पैसे न भेजें। अपने कार्ड "
        "के पीछे लिखे नंबर पर बैंक को खुद कॉल करें।"
    ),
    RiskLevel.CRITICAL: (
        "रुकिए। यह लगभग निश्चित रूप से चलती हुई धोखाधड़ी है। तुरंत कॉल "
        "काट दें, कोई कोड या पिन साझा न करें और पैसे ट्रांसफर न करें। "
        "फिर बैंक को कार्ड पर छपे नंबर से कॉल करें।"
    ),
}

_HINGLISH = {  # Roman Hindi, matches how many callers actually speak
    RiskLevel.LOW: (
        "Ye kam risk wala lagta hai, phir bhi savdhaan rahein. Asli bank "
        "kabhi aapka OTP, PIN ya password nahi mangta. Shak ho to call "
        "kaat kar card ke peeche wale number par khud call karein."
    ),
    RiskLevel.MEDIUM: (
        "Savdhaan rahein — isme fraud ke kuch sanket hain. Koi code, PIN "
        "ya password share na karein, link par click na karein, aur caller "
        "ke kehne par app install na karein. Bank ke official number se "
        "khud check karein."
    ),
    RiskLevel.HIGH: (
        "Warning: ye bahut zyada chance hai ki fraud hai. Abhi call kaat "
        "dein. Koi OTP, PIN ya password share na karein aur paise na "
        "bhejein. Card ke peeche likhe number par bank ko khud call karein."
    ),
    RiskLevel.CRITICAL: (
        "Rukiye. Ye lagbhag pakka fraud chal raha hai. Turant call kaat "
        "dein, koi code ya PIN share na karein, paise transfer na karein. "
        "Phir bank ko card par chhape number se call karein."
    ),
}

_TABLES = {"en": _EN, "hi": _HI, "hinglish": _HINGLISH}

GREETINGS = {
    "en": (
        "Hello, this is ScamShield Voice Guardian. Tell me what the caller "
        "said to you, and I will check it for scam warning signs. I will "
        "never ask for your code, PIN or password."
    ),
    "hi": (
        "नमस्ते, यह स्कैमशील्ड वॉइस गार्जियन है। कॉलर ने आपसे जो कहा, "
        "वह मुझे बताइए, मैं धोखाधड़ी के संकेत जांचूंगा। मैं कभी आपका "
        "कोड, पिन या पासवर्ड नहीं मांगूंगा।"
    ),
    "hinglish": (
        "Namaste, ye ScamShield Voice Guardian hai. Caller ne aapko jo "
        "kaha wo mujhe bataiye, main fraud ke sanket check karunga. Main "
        "kabhi aapka code, PIN ya password nahi mangunga."
    ),
}


def _phone_guidance(assessment: Assessment) -> str:
    """A dialable number, spoken slowly and repeated. Never a website."""
    lang = assessment.language
    market = assessment.market
    if market == "india" or lang in ("hi", "hinglish"):
        if lang == "hi":
            return (" मदद के लिए साइबर अपराध हेल्पलाइन 1930 पर कॉल करें। "
                    "मैं धीरे-धीरे फिर से बोलता हूँ: एक, नौ, तीन, शून्य।")
        if lang == "hinglish":
            return (" Madad ke liye cyber crime helpline 1930 par call "
                    "karein. Main dheere-dheere phir se bolta hu: "
                    "ek, nau, teen, shunya.")
        return (" For help, call the cyber crime helpline 1930. "
                "I will repeat slowly: 1, 9, 3, 0.")
    if market == "us":
        text = (" To report this scam, call the FTC at 1-877-382-4357. "
                "I will repeat slowly: 1, 8, 7, 7, 3, 8, 2, 4, 3, 5, 7.")
        low = assessment.text.lower()
        if any(k in low for k in ("irs", "internal revenue", "tax")):
            text += (" To check with the real IRS, call 800-829-1040. "
                     "I will repeat slowly: 8, 0, 0, 8, 2, 9, 1, 0, 4, 0.")
        return text
    # Market unknown: give both numbers, labelled, rather than a website.
    return (" For help in India, call 1930: 1, 9, 3, 0. "
            "In the USA, call the FTC at 1-877-382-4357: "
            "1, 8, 7, 7, 3, 8, 2, 4, 3, 5, 7.")


def respond(assessment: Assessment) -> str:
    table = _TABLES.get(assessment.language, _EN)
    return table[assessment.level] + _phone_guidance(assessment)


def greeting(language: str = "en") -> str:
    return GREETINGS.get(language, GREETINGS["en"])
