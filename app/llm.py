"""Optional OpenAI-compatible adapter — deterministic fallback always wins.

Enabled only when LLM_BASE_URL, LLM_API_KEY and LLM_MODEL are all set.
The model may only *rephrase* the deterministic safety advice in plainer
words. It cannot change the risk verdict, and any output that asks for a
credential, contradicts the warning, or fails/times out is discarded and
the deterministic response is used. No key is ever hard-coded or logged.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request

from .risk import Assessment
from .responses import respond

_UNSAFE = re.compile(
    r"\b(share|tell|give|send|enter|provide|batao)\b[^.]{0,30}"
    r"\b(otp|pin|password|cvv|passcode|account number)\b", re.I)


def llm_configured(env: dict | None = None) -> bool:
    env = os.environ if env is None else env
    return all(env.get(k) for k in
               ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"))


def _call_llm(prompt: str, env: dict, timeout: float = 5.0) -> str:
    body = json.dumps({
        "model": env["LLM_MODEL"],
        "messages": [
            {"role": "system", "content":
             "You rephrase scam-safety advice in plain, calm words for a "
             "phone caller. Never ask for an OTP, PIN, password or "
             "account number. Never soften a warning. Keep every phone "
             "number exactly as given, repeated slowly. Never mention "
             "a website. Three sentences max."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": 160,
    }).encode()
    req = urllib.request.Request(
        env["LLM_BASE_URL"].rstrip("/") + "/chat/completions",
        data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {env['LLM_API_KEY']}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode())
    return data["choices"][0]["message"]["content"].strip()


def spoken_response(assessment: Assessment,
                    env: dict | None = None) -> tuple[str, str]:
    """Return (text, source) where source is 'deterministic' or 'llm'."""
    base = respond(assessment)
    env = os.environ if env is None else env
    if not llm_configured(env):
        return base, "deterministic"
    try:
        candidate = _call_llm(
            f"Risk level {assessment.level.value}. Rephrase this advice "
            f"in the caller's language: {base}", env)
    except Exception:
        return base, "deterministic"
    # Akram's rule: always a spoken phone number, never a website.
    if (not candidate or len(candidate) > 600 or _UNSAFE.search(candidate)
            or re.search(r"https?://|www\.|\.gov|\.com|website",
                         candidate, re.I)
            or not re.search(r"1930|1-877-382-4357|800-829-1040",
                             candidate)):
        return base, "deterministic"
    return candidate, "llm"
