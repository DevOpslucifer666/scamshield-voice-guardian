"""ScamShield Voice Guardian — FastAPI voice gateway.

Twilio surface:
  POST /voice   TwiML webhook for an incoming call. Returns
                <Connect><ConversationRelay .../></Connect> pointing at
                the /ws WebSocket on this service.
  WS   /ws      ConversationRelay session. Twilio sends JSON events
                (setup / prompt / interrupt / dtmf); we reply with
                {"type": "text", "token": ..., "last": true} which
                Twilio speaks to the caller.
Local/demo surface:
  GET  /health  liveness + version
  POST /analyze {"text": ..., "market": "us"|"india"} -> assessment JSON

Security: if TWILIO_AUTH_TOKEN is set in the environment, /voice
validates the X-Twilio-Signature header (HMAC-SHA1, Twilio's documented
algorithm) and rejects unsigned requests. The token is read from the
environment only — never hard-coded, never logged, never returned.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from xml.sax.saxutils import escape

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

from . import __version__
from .llm import llm_configured, spoken_response
from .responses import greeting
from .risk import Conversation, assess

app = FastAPI(title="ScamShield Voice Guardian", version=__version__)


class AnalyzeRequest(BaseModel):
    text: str
    market: str | None = None


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "scamshield-voice-guardian",
            "version": __version__, "llm_adapter": llm_configured()}


@app.post("/analyze")
def analyze(req: AnalyzeRequest) -> dict:
    assessment = assess(req.text, market=req.market)
    text, source = spoken_response(assessment)
    return {**assessment.to_dict(), "response": text,
            "response_source": source}


def _public_ws_url(request: Request) -> str:
    base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    if base:
        return base.replace("https://", "wss://").replace(
            "http://", "ws://") + "/ws"
    host = request.headers.get("x-forwarded-host") or \
        request.headers.get("host", "localhost:8000")
    proto = request.headers.get("x-forwarded-proto", "https")
    scheme = "wss" if proto == "https" else "ws"
    return f"{scheme}://{host}/ws"


def _valid_twilio_signature(url: str, params: dict, signature: str,
                            token: str) -> bool:
    payload = url + "".join(k + params[k] for k in sorted(params))
    digest = hmac.new(token.encode(), payload.encode(),
                      hashlib.sha1).digest()
    expected = base64.b64encode(digest).decode()
    return hmac.compare_digest(expected, signature or "")


@app.post("/voice")
async def voice(request: Request):
    form = dict(await request.form())
    token = os.environ.get("TWILIO_AUTH_TOKEN", "")
    if token:
        url = str(request.url)
        signature = request.headers.get("x-twilio-signature", "")
        if not _valid_twilio_signature(url, form, signature, token):
            return PlainTextResponse("invalid signature", status_code=403)
    ws_url = escape(_public_ws_url(request), {'"': "&quot;"})
    welcome = escape(greeting("en"), {'"': "&quot;"})
    twiml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<Response><Connect>"
        f'<ConversationRelay url="{ws_url}" '
        f'welcomeGreeting="{welcome}" />'
        "</Connect></Response>"
    )
    return PlainTextResponse(twiml, media_type="text/xml")


async def _say(ws: WebSocket, text: str) -> None:
    await ws.send_json({"type": "text", "token": text, "last": True})


@app.websocket("/ws")
async def conversation_relay(ws: WebSocket) -> None:
    await ws.accept()
    conversation = Conversation()
    try:
        while True:
            event = await ws.receive_json()
            kind = event.get("type", "")
            if kind == "setup":
                # callSid / from / to arrive here; we keep no PII.
                await _say(ws, greeting("en"))
            elif kind == "prompt":
                spoken = event.get("voicePrompt", "") or ""
                assessment = conversation.turn(spoken)
                text, _source = spoken_response(assessment)
                await _say(ws, text)
            elif kind == "dtmf":
                await _say(ws, "I work by voice. Please tell me what "
                               "the caller said to you.")
            elif kind == "interrupt":
                continue
            elif "text" in event:  # local test clients
                assessment = conversation.turn(str(event["text"]))
                text, _source = spoken_response(assessment)
                await ws.send_json({
                    "type": "text", "token": text, "last": True,
                    "assessment": assessment.to_dict()})
            else:
                await _say(ws, greeting("en"))
    except WebSocketDisconnect:
        return


@app.exception_handler(Exception)
async def unhandled(_request: Request, _exc: Exception):
    # A voice caller must never hear a stack trace; fail safe and generic.
    return JSONResponse({"error": "internal error"}, status_code=500)
