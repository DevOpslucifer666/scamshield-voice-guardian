"""Risk engine: levels, markets, Hindi, false positives, context."""
from app.responses import respond
from app.risk import Conversation, RiskLevel, assess, detect_language


# --------------------------------------------------------------- US scams
def test_us_irs_gift_card_is_critical():
    a = assess("This is the IRS. You owe taxes, pay immediately with "
               "gift cards or you will be arrested.")
    assert a.level == RiskLevel.CRITICAL
    assert a.market == "us"
    assert "impersonation" in a.signals
    assert "urgency_threat" in a.signals


def test_us_bank_otp_request_is_high_or_critical():
    a = assess("I am calling from your bank fraud department. "
               "Share the verification code we just sent you.")
    assert a.level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert "credential_request" in a.signals


def test_us_investment_guaranteed_returns_flagged():
    a = assess("Our crypto investment gives guaranteed returns, "
               "double your money in 30 days.")
    assert a.level in (RiskLevel.MEDIUM, RiskLevel.HIGH,
                       RiskLevel.CRITICAL)
    assert "too_good_to_be_true" in a.signals


def test_us_remote_access_flagged():
    a = assess("Install AnyDesk so I can fix your account by "
               "screen sharing.")
    assert "remote_access" in a.signals
    assert a.score >= 30


def test_secrecy_isolation_flagged():
    a = assess("Do not hang up and don't tell anyone about this call.")
    assert "secrecy_isolation" in a.signals


# ------------------------------------------------------------ India scams
def test_india_upi_otp_hinglish_critical():
    a = assess("Main bank se bol raha hu, aapka khata band ho jayega, "
               "turant OTP batao aur UPI se paisa bhejo.")
    assert a.level == RiskLevel.CRITICAL
    assert a.market == "india"
    assert a.language == "hinglish"
    assert "credential_request" in a.signals


def test_india_kyc_lure_flagged():
    a = assess("Your KYC is expired, update your Aadhaar immediately "
               "or your account will be blocked.")
    assert a.market == "india"
    assert a.level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_india_qr_collect_scam_flagged():
    a = assess("Scan this QR code and accept the collect request, "
               "enter your UPI PIN to receive the refund.")
    assert a.level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_hindi_devanagari_otp_scam():
    a = assess("मैं बैंक से बोल रहा हूँ, आपका खाता बंद हो जाएगा, "
               "तुरंत ओटीपी बताओ।")
    assert a.language == "hi"
    assert a.market == "india"
    assert a.level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_hindi_response_in_devanagari():
    a = assess("मैं बैंक से बोल रहा हूँ, तुरंत ओटीपी बताओ, "
               "खाता बंद हो जाएगा।")
    text = respond(a)
    assert any("\u0900" <= ch <= "\u097f" for ch in text)


def test_hinglish_response_is_roman_hindi():
    a = assess("Bank se bol raha hu, turant OTP batao, "
               "khata band ho jayega.")
    assert a.language == "hinglish"
    assert "call kaat" in respond(a).lower()


# ---------------------------------------------------------- false positives
def test_benign_greeting_is_low():
    a = assess("Hello, I want to check my account balance please.")
    assert a.level == RiskLevel.LOW


def test_bank_safety_statement_is_not_an_attack():
    a = assess("Remember, we will never ask for your OTP or PIN. "
               "Do not share them with anyone.")
    assert a.level == RiskLevel.LOW
    assert "credential_request" not in a.signals


def test_self_requested_otp_is_low():
    a = assess("I requested an OTP for login and it arrived by SMS.")
    assert a.level == RiskLevel.LOW


def test_educational_otp_question_is_not_high():
    a = assess("What does OTP mean and why do banks send it?")
    assert a.level in (RiskLevel.LOW, RiskLevel.MEDIUM)


def test_legitimate_appointment_reminder_is_low():
    a = assess("This is a reminder about your dentist appointment "
               "tomorrow at 10 in the morning.")
    assert a.level == RiskLevel.LOW


def test_empty_and_garbage_input_is_low():
    assert assess("").level == RiskLevel.LOW
    assert assess("   ").score == 0
    assert assess("asdf qwer zxcv").level == RiskLevel.LOW


def test_normal_upi_payment_chat_is_not_critical():
    a = assess("I paid my friend through UPI for dinner yesterday.")
    assert a.level in (RiskLevel.LOW, RiskLevel.MEDIUM)


# ------------------------------------------------------------- determinism
def test_engine_is_deterministic():
    text = "Share your OTP immediately, your account will be blocked."
    first, second = assess(text), assess(text)
    assert first.to_dict() == second.to_dict()


def test_score_is_capped_at_100():
    a = assess("IRS police bank officer, share your OTP and PIN "
               "immediately, pay with gift cards and bitcoin, don't "
               "tell anyone, install AnyDesk, click this link "
               "https://evil.example, you won the lottery, guaranteed "
               "returns, account blocked, arrested.")
    assert a.score == 100
    assert a.level == RiskLevel.CRITICAL


# ----------------------------------------------------------------- context
def test_conversation_escalates_across_turns():
    convo = Conversation()
    first = convo.turn("Hello, I am calling from your bank.")
    second = convo.turn("Share the OTP we sent, right now.")
    assert second.score > first.score
    assert second.level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert convo.worst_level == second.level


def test_benign_turn_after_critical_does_not_reset_to_low_instantly():
    convo = Conversation()
    convo.turn("Bank se bol raha hu, turant OTP batao, khata band "
               "ho jayega, paisa bhejo.")
    follow = convo.turn("Are you still there? Please send the money now.")
    assert follow.level in (RiskLevel.MEDIUM, RiskLevel.HIGH,
                            RiskLevel.CRITICAL)


def test_market_sticks_for_the_call():
    convo = Conversation()
    convo.turn("Your UPI KYC update is pending.")
    later = convo.turn("Share the code immediately.")
    assert later.market == "india"


# ---------------------------------------------------------------- language
def test_detect_language_variants():
    assert detect_language("नमस्ते, आप कैसे हैं") == "hi"
    assert detect_language("mera khata band ho jayega, turant batao") \
        == "hinglish"
    assert detect_language("Please check my balance") == "en"


# ------------------------------------------------------------ safety rule
def test_responses_never_ask_for_credentials():
    samples = [
        "Hello", "Share your OTP now, bank officer here, urgent.",
        "मैं बैंक से बोल रहा हूँ, ओटीपी बताओ।",
        "Bank se bol raha hu, OTP batao turant.",
        "IRS, pay gift cards immediately or arrested.",
    ]
    banned = ["what is your otp", "share your otp with me",
              "tell me your pin", "give me your password",
              "otp batao mujhe"]
    for sample in samples:
        text = respond(assess(sample)).lower()
        assert not any(b in text for b in banned)
