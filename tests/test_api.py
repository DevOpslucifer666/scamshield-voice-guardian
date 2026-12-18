"""HTTP + WebSocket surface: health, analyze, TwiML, ConversationRelay."""
import base64
import hashlib
import hmac

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["version"] == "0.1.0"


def test_analyze_us_scam():
    r = client.post("/analyze", json={
        "text": "This is the IRS, pay immediately with gift cards "
                "or you will be arrested."})
    assert r.status_code == 200
    body = r.json()
    assert body["level"] == "CRITICAL"
    assert body["market"] == "us"
    assert "1-877-382-4357" in body["response"]  # FTC phone, spoken
    assert "800-829-1040" in body["response"]  # IRS phone for tax scam
    assert ".gov" not in body["response"]  # never a website
    assert "website" not in body["response"].lower()
    assert body["response_source"] == "deterministic"


def test_analyze_india_hindi_scam():
    r = client.post("/analyze", json={
        "text": "मैं बैंक से बोल रहा हूँ, तुरंत ओटीपी बताओ, "
                "खाता बंद हो जाएगा।"})
    body = r.json()
    assert body["language"] == "hi"
    assert body["market"] == "india"
    assert body["level"] in ("HIGH", "CRITICAL")
    assert "1930" in body["response"]


def test_analyze_benign_is_low():
    r = client.post("/analyze", json={"text": "What are your hours?"})
    assert r.json()["level"] == "LOW"


def test_voice_returns_conversation_relay_twiml(monkeypatch):
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://guardian.example.com")
    monkeypatch.delenv("TWILIO_AUTH_TOKEN", raising=False)
    r = client.post("/voice", data={"CallSid": "CAtest",
                                    "From": "+10000000000"})
    assert r.status_code == 200
    assert "text/xml" in r.headers["content-type"]
    assert "<ConversationRelay" in r.text
    assert 'url="wss://guardian.example.com/ws"' in r.text
    assert "welcomeGreeting=" in r.text
    assert "never ask" in r.text  # greeting states the safety rule


def test_voice_rejects_bad_twilio_signature(monkeypatch):
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "test-token-not-real")
    r = client.post("/voice", data={"CallSid": "CAtest"},
                    headers={"X-Twilio-Signature": "bogus"})
    assert r.status_code == 403


def test_voice_accepts_valid_twilio_signature(monkeypatch):
    token = "test-token-not-real"
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", token)
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://guardian.example.com")
    params = {"CallSid": "CAtest", "From": "+10000000000"}
    url = "http://testserver/voice"
    payload = url + "".join(k + params[k] for k in sorted(params))
    signature = base64.b64encode(
        hmac.new(token.encode(), payload.encode(),
                 hashlib.sha1).digest()).decode()
    r = client.post("/voice", data=params,
                    headers={"X-Twilio-Signature": signature})
    assert r.status_code == 200
    assert "<ConversationRelay" in r.text


def test_websocket_setup_and_prompt_flow():
    with client.websocket_connect("/ws") as ws:
        ws.send_json({"type": "setup", "callSid": "CAtest",
                      "from": "+10000000000", "to": "+10000000001"})
        greeting = ws.receive_json()
        assert greeting["type"] == "text"
        assert "ScamShield" in greeting["token"]

        ws.send_json({"type": "prompt",
                      "voicePrompt": "Bank se bol raha hu, turant OTP "
                                     "batao, khata band ho jayega.",
                      "lang": "en-IN"})
        reply = ws.receive_json()
        assert reply["type"] == "text"
        assert reply["last"] is True
        assert "call kaat" in reply["token"].lower()


def test_websocket_context_escalates():
    with client.websocket_connect("/ws") as ws:
        ws.send_json({"type": "setup", "callSid": "CAtest"})
        ws.receive_json()
        ws.send_json({"text": "Hello, calling from your bank."})
        first = ws.receive_json()
        ws.send_json({"text": "Share the OTP immediately or your "
                              "account will be blocked."})
        second = ws.receive_json()
        assert second["assessment"]["score"] > \
            first["assessment"]["score"]
        assert second["assessment"]["level"] in ("HIGH", "CRITICAL")


def test_websocket_dtmf_gets_voice_guidance():
    with client.websocket_connect("/ws") as ws:
        ws.send_json({"type": "dtmf", "digit": "1"})
        reply = ws.receive_json()
        assert "voice" in reply["token"].lower()


def test_every_response_speaks_a_phone_number_never_website():
    samples = [
        "What are your hours?",
        "This is the IRS, pay immediately with gift cards or arrest.",
        "Bank se bol raha hu, turant OTP batao, khata band ho jayega.",
        "मैं बैंक से बोल रहा हूँ, तुरंत ओटीपी बताओ।",
        "Share the OTP immediately or your account will be blocked.",
    ]
    for text in samples:
        body = client.post("/analyze", json={"text": text}).json()
        resp = body["response"]
        assert any(n in resp for n in
                   ("1930", "1-877-382-4357", "800-829-1040")), resp
        assert ".gov" not in resp and "http" not in resp
        assert "website" not in resp.lower()


def test_hindi_caller_gets_hindi_english_caller_gets_english():
    hi = client.post("/analyze", json={
        "text": "मैं बैंक से बोल रहा हूँ, तुरंत ओटीपी बताओ, "
                "खाता बंद हो जाएगा।"}).json()
    assert hi["language"] == "hi"
    assert "1930" in hi["response"]
    assert "कॉल" in hi["response"]
    en = client.post("/analyze", json={
        "text": "This is the IRS, pay immediately with gift cards "
                "or you will be arrested."}).json()
    assert en["language"] == "en"
    assert "call the FTC" in en["response"]
    hinglish = client.post("/analyze", json={
        "text": "OTP batao turant."}).json()
    assert hinglish["language"] == "hinglish"
    assert "1930" in hinglish["response"]
