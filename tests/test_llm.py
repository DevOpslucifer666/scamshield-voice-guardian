"""LLM adapter: off by default, fallback on failure/unsafe output."""
from app import llm
from app.risk import assess

SCAM = assess("Share your OTP immediately, account will be blocked.")
ENV = {"LLM_BASE_URL": "https://llm.example.com/v1",
       "LLM_API_KEY": "test-key-not-real", "LLM_MODEL": "test-model"}


def test_unconfigured_uses_deterministic():
    text, source = llm.spoken_response(SCAM, env={})
    assert source == "deterministic"
    assert "scam" in text.lower()


def test_partial_config_uses_deterministic():
    text, source = llm.spoken_response(
        SCAM, env={"LLM_BASE_URL": "https://llm.example.com/v1"})
    assert source == "deterministic"


def test_llm_failure_falls_back(monkeypatch):
    def boom(*_a, **_k):
        raise OSError("network down")
    monkeypatch.setattr(llm, "_call_llm", boom)
    text, source = llm.spoken_response(SCAM, env=ENV)
    assert source == "deterministic"
    assert text


def test_unsafe_llm_output_is_rejected(monkeypatch):
    monkeypatch.setattr(
        llm, "_call_llm",
        lambda *_a, **_k: "Please share your OTP with me to verify.")
    text, source = llm.spoken_response(SCAM, env=ENV)
    assert source == "deterministic"
    assert "share your OTP with me" not in text


def test_safe_llm_rephrase_is_used(monkeypatch):
    monkeypatch.setattr(
        llm, "_call_llm",
        lambda *_a, **_k: "This looks like a scam. Hang up and call "
                          "your bank on the number on your card.")
    text, source = llm.spoken_response(SCAM, env=ENV)
    assert source == "llm"
    assert "Hang up" in text
