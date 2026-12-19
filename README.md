# ScamShield Voice Guardian

**Now live on Agensi:** https://www.agensi.io/skills/scamshield-voice-guardian — $9.52, elder-first voice scam protection.

**A Twilio voice agent that helps callers spot a scam while it is happening —
in English and Hindi, for the US and India.**

Built for the Twilio Voice AI Hackathon, Track 1 (Voice AI Agent).

You call the number, describe what a suspicious caller just said to you
("bank se bol raha hai, OTP maang raha hai…"), and ScamShield scores the
scam risk live, explains the warning signs out loud, and tells you exactly
what to do next. It never asks for your OTP, PIN, password or account
number — that is the first thing it says, and a hard rule in the code.

## Why two markets, one engine

| | United States | India |
|---|---|---|
| Languages | English | English, Hindi (Devanagari), Hinglish (roman Hindi) |
| Typical scams | IRS / Social Security impersonation, bank fraud-department calls, gift-card & wire payments, crypto "guaranteed returns" | UPI collect-request & QR scams, OTP/KYC lures, bank-officer impersonation, "account band ho jayega" pressure |
| Report to | Number on the back of your card, reportfraud.ftc.gov | Number on the back of your card, cyber crime helpline **1930**, cybercrime.gov.in |

The risk engine is shared; vocabulary, market detection and spoken advice
are market- and language-specific. A PIN entered "to receive a refund" is
scored as the hallmark UPI scam it is, because a PIN is only ever entered
to *send* money.

## How it works

```
Caller ──phone──▶ Twilio number ──POST /voice──▶ TwiML <ConversationRelay>
                                                      │ wss
Twilio STT/TTS ◀────────────── WS /ws ────────────────┘
                                  │
                    ┌─────────────▼──────────────┐
                    │ Conversation (per-call      │
                    │ context, escalation memory) │
                    └─────────────┬──────────────┘
                    ┌─────────────▼──────────────┐
                    │ Deterministic risk engine   │  9 signal categories,
                    │ LOW/MEDIUM/HIGH/CRITICAL    │  weighted, capped 100
                    └─────────────┬──────────────┘
                    ┌─────────────▼──────────────┐
                    │ Safety-first response       │  en / hi / hinglish
                    │ (+ optional LLM rephrase)   │  never asks credentials
                    └────────────────────────────┘
```

Design choices that matter for a safety product:

- **Deterministic verdict.** The same transcript always gets the same
  score. No model can talk the agent out of a warning, and every verdict
  is explainable as a list of named signals (`credential_request`,
  `impersonation`, `urgency_threat`, `payment_pressure`, `remote_access`,
  `too_good_to_be_true`, `secrecy_isolation`, `suspicious_link`,
  `kyc_account_lure`).
- **False-positive guards.** "We will never ask for your OTP", a
  self-requested login code, and educational questions are scored LOW —
  covered by tests, because crying wolf destroys trust.
- **Conversation context.** Scammers escalate across turns. A later turn
  inherits a decaying share of the worst prior score, repeated pressure
  escalates, and one benign sentence never resets a critical call to LOW.
- **Optional LLM, on a leash.** With `LLM_BASE_URL` / `LLM_API_KEY` /
  `LLM_MODEL` set (any OpenAI-compatible endpoint), a model may only
  *rephrase* the deterministic advice. Unsafe, over-long, failed or
  timed-out output is discarded and the deterministic response is spoken.
  With no env vars, the service runs fully offline-deterministic.
- **Twilio signature validation.** When `TWILIO_AUTH_TOKEN` is set,
  `POST /voice` verifies `X-Twilio-Signature` (HMAC-SHA1) and rejects
  unsigned requests. Secrets come from the environment only.
- **No PII kept.** Call SIDs/numbers from the ConversationRelay `setup`
  event are not stored; conversation state lives only for the call.

## Endpoints

| Route | Purpose |
|---|---|
| `POST /voice` | Twilio voice webhook → TwiML `<Connect><ConversationRelay …/></Connect>` |
| `WS /ws` | ConversationRelay session (`setup` / `prompt` / `interrupt` / `dtmf` in, `{"type":"text",…}` out) |
| `POST /analyze` | `{"text": "…", "market": "us"\|"india"}` → score, level, signals, spoken response (demo/testing) |
| `GET /health` | Liveness, version, whether the LLM adapter is configured |

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --port 8000
curl -s localhost:8000/health
curl -s -X POST localhost:8000/analyze -H 'Content-Type: application/json' \
  -d '{"text":"Bank se bol raha hu, turant OTP batao, khata band ho jayega"}'
```

Docker:

```bash
docker build -t scamshield-voice-guardian .
docker run --rm -p 8000:8000 --env-file .env scamshield-voice-guardian
```

Configuration is via environment only — see `.env.example`
(`PUBLIC_BASE_URL`, optional `TWILIO_AUTH_TOKEN`, optional LLM trio).
Never commit a filled `.env`.

## Test it

```bash
.venv/bin/python -m pytest -q
```

40 tests cover: US and India scam scripts at every risk level, Devanagari
Hindi and Hinglish detection + responses, false positives (safety
statements, self-requested OTP, benign calls), determinism, score
capping, cross-turn escalation, TwiML shape, Twilio signature
accept/reject, the ConversationRelay WebSocket flow, and LLM-adapter
fallback on failure or unsafe output.

## Connect a live Twilio number

1. Deploy this service anywhere with a public HTTPS URL (or tunnel to it
   for local testing) and set `PUBLIC_BASE_URL` to that URL.
2. In the Twilio Console, buy/provision a voice number and set its
   **Voice webhook** to `POST https://<your-host>/voice`.
3. Set `TWILIO_AUTH_TOKEN` in the service environment so webhook
   signatures are validated.
4. Call the number. ScamShield greets you, states it will never ask for
   a code/PIN/password, and assesses whatever you describe.
5. Note: trial accounts can only call verified numbers and play a trial
   notice; upgrade/verify recipients before a public demo.

## Demo script outline (under 3 minutes)

1. **Hook (0:00–0:10)** — "A stranger just asked my mother for her OTP.
   She called ScamShield instead." Phone rings.
2. **US call (0:10–1:00)** — IRS impersonation + gift-card pressure →
   CRITICAL warning spoken, signals shown on screen.
3. **India call (1:00–1:50)** — Hindi/Hinglish UPI + OTP pressure →
   CRITICAL warning in the caller's language, 1930 helpline given.
4. **False-positive check (1:50–2:20)** — "My bank says it will never
   ask for my OTP" → LOW, calm reassurance. Trust, not alarm fatigue.
5. **Close (2:20–3:00)** — architecture in one slide: deterministic
   engine, ConversationRelay, optional LLM rephrase; repo + test count.

## Project layout

```
app/
  risk.py       deterministic 4-level engine, language/market detection,
                per-call Conversation context
  responses.py  safety-first spoken advice (en / hi / hinglish)
  llm.py        optional OpenAI-compatible rephrase adapter + fallback
  main.py       FastAPI: /voice TwiML, /ws ConversationRelay,
                /analyze, /health, signature validation
tests/          pytest suite (risk, API/WebSocket, LLM fallback)
Dockerfile      python:3.12-slim, non-root, healthcheck
.env.example    configuration template — no real values
```

## License

MIT © 2026 Akram Yakoob Ali Khan — see [LICENSE](LICENSE).
