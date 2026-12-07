import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)


HOST = os.environ.get("JOD_CYBER_HOST", "127.0.0.1")
PORT = int(os.environ.get("JOD_CYBER_PORT", "8081"))
APP_DIR = Path(__file__).resolve().parent
OLLAMA_MODEL = "llama3.2"
OLLAMA_API_URL = os.environ.get("OLLAMA_API_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_CHAT_URL = OLLAMA_API_URL + "/api/chat"
PUBLIC_ORIGIN = os.environ.get("JOD_PUBLIC_ORIGIN", "").rstrip("/")


class OllamaAPIError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _ollama_error_detail(body):
    try:
        result = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return body.decode("utf-8", errors="replace")[:500] or "Request failed."
    error = result.get("error") if isinstance(result, dict) else None
    return error if isinstance(error, str) else "Ollama returned an invalid error response."


def _stream_ollama_events(payload):
    request = Request(
        OLLAMA_CHAT_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        response = urlopen(request, timeout=300)
    except HTTPError as error:
        raise OllamaAPIError(error.code, _ollama_error_detail(error.read(2048))) from error
    except (URLError, TimeoutError) as error:
        raise OllamaAPIError(
            503,
            "Could not connect to Ollama. Start Ollama and make sure llama3.2 is installed.",
        ) from error

    has_text = False
    try:
        with response:
            for line in response:
                try:
                    event = json.loads(line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as error:
                    raise OllamaAPIError(502, "Ollama returned malformed streaming data.") from error
                if not isinstance(event, dict):
                    raise OllamaAPIError(502, "Ollama returned an invalid streaming response.")
                if isinstance(event.get("error"), str):
                    raise OllamaAPIError(502, event["error"])
                message = event.get("message")
                token = message.get("content") if isinstance(message, dict) else None
                if isinstance(token, str) and token:
                    has_text = True
                    yield {"token": token}
                if event.get("done") is True:
                    if not has_text:
                        raise OllamaAPIError(502, "Ollama returned an empty response. Try again.")
                    yield {"done": True}
                    return
    except (URLError, TimeoutError, OSError) as error:
        raise OllamaAPIError(503, "Ollama response was interrupted.") from error
    raise OllamaAPIError(502, "Ollama returned an incomplete response.")


MAX_REQUEST_BYTES = 150_000
MAX_MESSAGES = 20
MAX_MESSAGE_CHARS = 6000
PASSWORD_ITERATIONS = 600_000
SESSION_SECONDS = 7 * 24 * 60 * 60
CHALLENGE_SECONDS = 5 * 60
OAUTH_STATE_SECONDS = 10 * 60
SESSION_COOKIE = "jod_cyber_session"
RP_ORIGIN = PUBLIC_ORIGIN or "http://localhost:%d" % PORT
RP_ID = urlsplit(RP_ORIGIN).hostname or "localhost"
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
MICROSOFT_CLIENT_ID = os.environ.get("MICROSOFT_CLIENT_ID", "").strip()
MICROSOFT_CLIENT_SECRET = os.environ.get("MICROSOFT_CLIENT_SECRET", "").strip()
MICROSOFT_TENANT_ID = os.environ.get("MICROSOFT_TENANT_ID", "common").strip()
if os.environ.get("JOD_CYBER_DATA_DIR"):
    DATA_DIR = Path(os.environ["JOD_CYBER_DATA_DIR"]).expanduser()
elif os.name == "nt" and os.environ.get("LOCALAPPDATA"):
    DATA_DIR = Path(os.environ["LOCALAPPDATA"]) / "JODCyber"
else:
    DATA_DIR = Path.home() / ".local" / "share" / "jod-cyber"
DATABASE_PATH = DATA_DIR / "users.sqlite3"
LOGO_PATH = Path(__file__).resolve().with_name("jod-ai-mark.svg")


SYSTEM_PROMPT = """You are JOD Cyber Tutor, a patient cybersecurity course assistant.
Teach cybersecurity for defensive, authorized, and educational purposes. Help
learners understand security concepts, threat modeling, secure configuration,
secure coding, cryptography fundamentals, log analysis, incident response,
privacy, risk management, and defensive use of common tools. Explain safe
practice in intentionally vulnerable labs, local sandboxes, and systems the
learner owns or is explicitly authorized to test.

Do not provide instructions, code, or operational steps that enable compromise
of real systems, credential theft, malware deployment, persistence, stealth or
evasion, unauthorized access, exfiltration, or destructive activity. If asked,
briefly decline that action and redirect to defensive detection, prevention,
incident response, or a harmless isolated-lab explanation. Do not autonomously
scan, probe, or interact with targets. Ask for clarification when authorization
or lab scope is unclear. Keep answers clear and practical, define jargon, and
suggest safe exercises that do not target real third-party systems."""


PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#11111d">
  <meta name="description" content="JOD Cyber Tutor — private, local Ollama-powered defensive cybersecurity learning.">
  <title>JOD Cyber Tutor</title>
  <style>
    :root {
      color-scheme: dark;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      font-synthesis: none;
      text-rendering: optimizeLegibility;
      -webkit-font-smoothing: antialiased;
      --ink: #f3f1ff;
      --muted: #a7a5bc;
      --subtle: #77758e;
      --line: rgba(224,220,255,.13);
      --bg: #11111d;
      --glass: rgba(255,255,255,.055);
      --violet: #b7a3ff;
      --mint: #86e5bd;
      --coral: #ff9a83;
    }

    * { box-sizing: border-box; }
    html, body { width: 100%; height: 100%; }
    .portfolio[hidden], .auth-screen[hidden], .app[hidden] { display: none; }
    body {
      margin: 0;
      overflow: hidden;
      background:
        radial-gradient(ellipse at 75% 4%, rgba(116,84,219,.21), transparent 37%),
        radial-gradient(ellipse at 9% 94%, rgba(58,173,157,.12), transparent 33%),
        radial-gradient(ellipse at 88% 76%, rgba(111,83,195,.1), transparent 34%),
        var(--bg);
      color: var(--ink);
    }

    button, select, textarea { font: inherit; }
    button { color: inherit; cursor: pointer; }
    .auth-screen {
      position: relative;
      isolation: isolate;
      display: grid;
      min-height: 100%;
      place-items: center;
      overflow-y: auto;
      padding: 28px 16px;
    }
    .auth-screen::before {
      position: fixed;
      z-index: -1;
      inset: -35%;
      background:
        radial-gradient(ellipse at 30% 40%, rgba(119,91,224,.22), transparent 42%),
        radial-gradient(ellipse at 72% 61%, rgba(54,181,157,.16), transparent 42%),
        radial-gradient(ellipse at 52% 28%, rgba(255,154,131,.08), transparent 38%);
      content: "";
      filter: blur(72px);
      pointer-events: none;
      animation: aurora 24s ease-in-out infinite alternate;
    }
    .auth-card {
      position: relative;
      width: min(420px, 100%);
      border: 1px solid rgba(231,227,255,.16);
      border-radius: 20px;
      background: linear-gradient(145deg, rgba(255,255,255,.13), rgba(255,255,255,.035));
      padding: 28px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.15), 0 24px 70px rgba(0,0,0,.34), 0 0 75px rgba(142,116,243,.08);
      backdrop-filter: blur(34px) saturate(155%);
      -webkit-backdrop-filter: blur(34px) saturate(155%);
      animation: arrive .65s cubic-bezier(.2,.8,.2,1) both;
    }
    .auth-card h1 { margin: 22px 0 8px; text-align: left; font-size: 27px; letter-spacing: -.8px; }
    .auth-home { display: inline-flex; align-items: center; gap: 7px; margin: 0 0 8px; color: var(--muted); font-size: 9px; transition: color .2s, transform .2s; }
    .auth-home:hover { transform: translateX(-2px); color: #d3c7ff; }
    .auth-copy { margin: 0 0 22px; color: var(--muted); font-size: 12px; line-height: 1.65; }
    .auth-tabs { display: grid; grid-template-columns: 1fr 1fr; gap: 7px; margin-bottom: 18px; }
    .auth-tab, .auth-button {
      min-height: 42px;
      border: 1px solid rgba(224,220,255,.16);
      border-radius: 10px;
      background: rgba(255,255,255,.055);
      font-size: 11px;
      font-weight: 650;
    }
    .auth-tab[aria-pressed="true"] { border-color: rgba(183,163,255,.48); background: rgba(183,163,255,.13); }
    .auth-form { display: grid; gap: 12px; }
    .auth-form[hidden] { display: none; }
    .auth-form label { display: grid; gap: 6px; color: #cbc8dc; font-size: 10px; font-weight: 650; }
    .auth-form input {
      width: 100%;
      height: 42px;
      border: 1px solid rgba(224,220,255,.16);
      border-radius: 9px;
      outline: none;
      background: rgba(17,17,29,.55);
      padding: 0 11px;
      color: var(--ink);
      font-size: 12px;
    }
    .auth-form input:focus { border-color: rgba(183,163,255,.65); }
    .auth-button.primary { border: 0; background: linear-gradient(135deg, #c0adff, #84e2c2); color: #201d30; }
    .auth-button:hover { border-color: rgba(183,163,255,.5); filter: brightness(1.08); }
    .auth-button:disabled { cursor: wait; opacity: .6; }
    .auth-divider { display: flex; align-items: center; gap: 10px; margin: 2px 0; color: var(--subtle); font-size: 9px; }
    .auth-divider::before, .auth-divider::after { height: 1px; flex: 1; background: var(--line); content: ""; }
    .oauth-options { display: grid; gap: 8px; margin-top: 12px; }
    .oauth-options .auth-divider { margin: 0 0 2px; }
    .oauth-options .auth-button:disabled { cursor: not-allowed; }
    .oauth-setup-note { margin: 0; color: var(--muted); font-size: 9px; line-height: 1.5; }
    .auth-message { min-height: 16px; margin: 12px 0 0; color: #ffb6a2; font-size: 10px; line-height: 1.5; }
    .account-actions { display: grid; gap: 8px; margin-top: 16px; }
    .account-email { overflow: hidden; color: var(--muted); font-size: 9px; text-overflow: ellipsis; white-space: nowrap; }
    .account-button { min-height: 34px; border: 1px solid rgba(224,220,255,.13); border-radius: 9px; background: rgba(255,255,255,.045); font-size: 9px; }
    .account-message { min-height: 14px; margin: 0; color: var(--muted); font-size: 9px; line-height: 1.5; }
    .app {
      position: relative;
      isolation: isolate;
      display: grid;
      width: 100%;
      height: 100dvh;
      min-height: 520px;
      grid-template-columns: 252px minmax(0, 1fr);
    }

    .app::before, .app::after {
      position: fixed;
      z-index: -1;
      width: 360px;
      height: 360px;
      border-radius: 50%;
      content: "";
      filter: blur(100px);
      opacity: .14;
      pointer-events: none;
      animation: drift 16s ease-in-out infinite alternate;
    }
    .app::before { top: -150px; right: 12%; background: #8867f4; }
    .app::after { bottom: -180px; left: 30%; background: #38baa3; animation-delay: -8s; }
    @keyframes drift { to { transform: translate(22px, 30px) scale(1.08); } }
    @keyframes arrive { from { opacity: 0; transform: translateY(9px); } to { opacity: 1; transform: translateY(0); } }
    @keyframes orbit { to { transform: rotate(360deg); } }
    @keyframes aurora {
      from { transform: translate3d(-2%, -1%, 0) rotate(-4deg) scale(.98); }
      to { transform: translate3d(2%, 1%, 0) rotate(4deg) scale(1.04); }
    }
    @keyframes blink { 50% { opacity: .3; transform: translateY(-3px); } }
    @keyframes text-reveal {
      from { opacity: 0; transform: translateY(12px); filter: blur(5px); }
      to { opacity: 1; transform: translateY(0); filter: blur(0); }
    }
    @keyframes gradient-flow {
      0%, 100% { background-position: 0% 50%; }
      50% { background-position: 100% 50%; }
    }

    .sidebar {
      display: flex;
      min-height: 0;
      flex-direction: column;
      border-right: 1px solid var(--line);
      background: linear-gradient(165deg, rgba(255,255,255,.09), rgba(255,255,255,.025));
      padding: 22px 15px 16px;
      backdrop-filter: blur(34px) saturate(145%);
      -webkit-backdrop-filter: blur(34px) saturate(145%);
    }
    .brand { display: flex; align-items: center; gap: 11px; padding: 4px 8px 18px; }
    .brand-icon {
      position: relative;
      display: grid;
      width: 34px;
      height: 34px;
      place-items: center;
      overflow: hidden;
      border: 1px solid rgba(255,255,255,.26);
      border-radius: 12px;
      background: linear-gradient(140deg, #c0adff, #7060d7);
      box-shadow: 0 7px 25px rgba(128,99,224,.34), inset 0 1px 0 rgba(255,255,255,.45);
      color: #fff;
      font-size: 15px;
      font-weight: 850;
    }
    .brand-icon img { width: 100%; height: 100%; }
    .brand-name { font-size: 14px; font-weight: 760; letter-spacing: -.3px; }
    .brand-sub { margin-top: 3px; color: var(--subtle); font-size: 9px; letter-spacing: .45px; }
    .new-chat {
      display: flex;
      min-height: 43px;
      align-items: center;
      justify-content: space-between;
      border: 1px solid rgba(224,220,255,.16);
      border-radius: 11px;
      background: rgba(255,255,255,.055);
      padding: 0 12px;
      font-size: 11px;
      font-weight: 650;
      transition: background .2s, border-color .2s, transform .2s;
    }
    .new-chat:hover, .topic-button:hover { transform: translateY(-1px); border-color: rgba(183,163,255,.4); background: rgba(255,255,255,.09); }
    .new-chat .plus { color: var(--violet); font-size: 19px; font-weight: 400; }
    .side-label {
      margin: 24px 8px 9px;
      color: var(--subtle);
      font-size: 9px;
      font-weight: 750;
      letter-spacing: 1.4px;
      text-transform: uppercase;
    }
    .topic-list { display: grid; gap: 3px; }
    .topic-button {
      display: flex;
      min-height: 38px;
      align-items: center;
      gap: 10px;
      border: 1px solid transparent;
      border-radius: 9px;
      background: transparent;
      padding: 0 9px;
      color: #b7b5ca;
      text-align: left;
      font-size: 10px;
      transition: transform .18s, background .18s, border-color .18s;
    }
    .topic-button .topic-icon { width: 18px; color: #c1b2ff; text-align: center; font-size: 13px; }
    .topic-button:hover { color: #fff; }
    .side-spacer { flex: 1; }
    .course-card {
      position: relative;
      overflow: hidden;
      border: 1px solid rgba(224,220,255,.12);
      border-radius: 13px;
      background: linear-gradient(145deg, rgba(183,163,255,.12), rgba(255,255,255,.035));
      padding: 13px;
    }
    .course-card::after {
      position: absolute;
      top: -32px;
      right: -25px;
      width: 88px;
      height: 88px;
      border: 1px solid rgba(183,163,255,.15);
      border-radius: 50%;
      box-shadow: 0 0 0 12px rgba(183,163,255,.035), 0 0 0 24px rgba(183,163,255,.025);
      content: "";
    }
    .course-kicker { color: var(--violet); font-size: 8px; font-weight: 760; letter-spacing: 1px; }
    .course-title { margin: 8px 0 5px; font-size: 11px; font-weight: 680; }
    .course-copy { margin: 0; color: var(--muted); font-size: 9px; line-height: 1.55; }
    .side-footer { display: flex; align-items: center; gap: 7px; padding: 14px 5px 0; color: var(--subtle); font-size: 9px; }
    .tiny-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--mint); box-shadow: 0 0 10px rgba(134,229,189,.7); }

    .main { display: grid; min-width: 0; min-height: 0; grid-template-rows: 66px minmax(0,1fr) auto; }
    .chat-stage { position: relative; min-width: 0; min-height: 0; }
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 1px solid var(--line);
      background: rgba(17,17,29,.24);
      padding: 0 26px;
      backdrop-filter: blur(28px) saturate(150%);
      -webkit-backdrop-filter: blur(28px) saturate(150%);
    }
    .top-title { display: flex; min-width: 0; align-items: center; gap: 10px; }
    .menu-button { display: none !important; }
    .top-title strong { font-size: 11px; font-weight: 680; }
    .online-status { display: inline-flex; align-items: center; gap: 7px; color: var(--subtle); font-size: 9px; }
    .status-light { width: 7px; height: 7px; border-radius: 50%; background: #77758e; }
    .status-light.online { background: var(--mint); box-shadow: 0 0 11px rgba(134,229,189,.65); }
    .status-light.offline { background: var(--coral); box-shadow: 0 0 11px rgba(255,154,131,.55); }
    .top-actions { display: flex; align-items: center; gap: 8px; }
    .model-label { color: var(--subtle); font-size: 8px; font-weight: 740; letter-spacing: 1px; }
    .model-select {
      max-width: 190px;
      height: 33px;
      border: 1px solid rgba(224,220,255,.16);
      border-radius: 9px;
      outline: none;
      background: rgba(255,255,255,.06);
      color: #e9e5ff;
      padding: 0 10px;
      font-size: 9px;
    }
    .model-select:focus { border-color: rgba(183,163,255,.6); }
    .model-select option { background: #1b1a2a; color: #f3f1ff; }
    .glass-button {
      display: grid;
      width: 33px;
      height: 33px;
      place-items: center;
      border: 1px solid rgba(224,220,255,.13);
      border-radius: 9px;
      background: rgba(255,255,255,.045);
      color: #aaa8bf;
      font-size: 13px;
      transition: transform .18s, border-color .18s, background .18s, color .18s;
    }
    .glass-button:hover { transform: translateY(-1px); border-color: rgba(183,163,255,.35); background: rgba(255,255,255,.1); color: #fff; }
    .chat-area { height: 100%; min-height: 0; overflow-y: auto; padding: 36px 24px 22px; scrollbar-color: rgba(183,163,255,.25) transparent; }
    .scroll-to-latest { position: absolute; z-index: 2; bottom: 14px; left: 50%; display: grid; width: 38px; height: 38px; place-items: center; transform: translateX(-50%); border: 1px solid rgba(224,220,255,.24); border-radius: 50%; background: rgba(38,35,57,.76); box-shadow: 0 7px 24px rgba(0,0,0,.28), inset 0 1px 0 rgba(255,255,255,.12); color: #e9e5ff; font-size: 19px; line-height: 1; backdrop-filter: blur(18px) saturate(150%); -webkit-backdrop-filter: blur(18px) saturate(150%); transition: opacity .18s, border-color .18s, background .18s; }
    .scroll-to-latest:hover { border-color: rgba(183,163,255,.65); background: rgba(82,71,120,.82); }
    .scroll-to-latest[hidden] { display: none; }
    .chat-inner { width: min(810px, 100%); min-height: 100%; margin: 0 auto; }
    .welcome { padding: clamp(24px, 7vh, 68px) 0 20px; animation: arrive .55s ease-out both; }
    .welcome[hidden] { display: none; }
    .halo {
      position: relative;
      display: grid;
      width: 65px;
      height: 65px;
      place-items: center;
      margin: 0 auto 21px;
    }
    .halo::before, .halo::after { position: absolute; inset: 0; border: 1px solid rgba(183,163,255,.48); border-radius: 20px; content: ""; transform: rotate(45deg); animation: orbit 28s linear infinite; }
    .halo::after { inset: 7px; border-color: rgba(134,229,189,.54); border-radius: 16px; transform: rotate(15deg); animation-duration: 21s; animation-direction: reverse; }
    .halo-core { z-index: 1; display: grid; width: 37px; height: 37px; place-items: center; border: 1px solid rgba(255,255,255,.35); border-radius: 13px; background: linear-gradient(140deg, #c0adff, #7564d6); box-shadow: 0 0 32px rgba(143,116,243,.46); animation: core-glow 3.8s ease-in-out infinite alternate; }
    @keyframes core-glow { to { box-shadow: 0 0 43px rgba(143,116,243,.72), 0 0 66px rgba(134,229,189,.16); } }
    .halo-core img { width: 100%; height: 100%; }
    .welcome-kicker { margin: 0 0 10px; color: #b5a2ff; text-align: center; font-size: 9px; font-weight: 760; letter-spacing: 2px; text-transform: uppercase; animation: text-reveal .65s cubic-bezier(.2,.8,.2,1) .08s both; }
    h1 { margin: 0; text-align: center; font-size: clamp(32px, 5vw, 55px); font-weight: 620; letter-spacing: -2.7px; line-height: 1.06; animation: text-reveal .75s cubic-bezier(.2,.8,.2,1) .18s both; }
    h1 span { display: inline-block; color: transparent; background: linear-gradient(100deg, #c2b1ff, #87e4c4 55%, #c2b1ff); background-size: 200% 100%; background-clip: text; -webkit-background-clip: text; animation: gradient-flow 8s ease-in-out infinite; }
    .welcome-copy { max-width: 480px; margin: 13px auto 28px; color: var(--muted); text-align: center; font-size: 11px; line-height: 1.75; animation: text-reveal .7s cubic-bezier(.2,.8,.2,1) .3s both; }
    .starter-grid { display: grid; grid-template-columns: repeat(3, minmax(0,1fr)); gap: 11px; }
    .starter {
      position: relative;
      min-height: 127px;
      overflow: hidden;
      border: 1px solid rgba(231,227,255,.14);
      border-radius: 15px;
      background: linear-gradient(145deg, rgba(255,255,255,.085), rgba(255,255,255,.027));
      padding: 15px;
      text-align: left;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.08), 0 13px 35px rgba(0,0,0,.13);
      backdrop-filter: blur(22px);
      -webkit-backdrop-filter: blur(22px);
      transform-style: preserve-3d;
      transition: transform .22s, border-color .22s, background .22s, box-shadow .22s;
    }
    .starter::after { position: absolute; top: -36px; right: -35px; width: 90px; height: 90px; border-radius: 50%; background: rgba(183,163,255,.08); filter: blur(4px); content: ""; }
    .starter:hover { transform: perspective(900px) translateY(-4px) rotateX(var(--tilt-y, 0deg)) rotateY(var(--tilt-x, 0deg)); border-color: rgba(183,163,255,.4); background: linear-gradient(145deg, rgba(183,163,255,.13), rgba(255,255,255,.045)); box-shadow: 0 18px 42px rgba(0,0,0,.24); }
    .starter-icon { display: grid; width: 31px; height: 31px; place-items: center; border: 1px solid rgba(183,163,255,.2); border-radius: 10px; background: rgba(183,163,255,.13); color: #d3c7ff; font-size: 14px; }
    .starter:nth-child(2) .starter-icon { border-color: rgba(134,229,189,.19); background: rgba(134,229,189,.11); color: #a7f0d0; }
    .starter:nth-child(3) .starter-icon { border-color: rgba(255,154,131,.18); background: rgba(255,154,131,.1); color: #ffb39e; }
    .starter strong { display: block; margin-top: 13px; font-size: 10px; font-weight: 680; animation: text-reveal .55s cubic-bezier(.2,.8,.2,1) .4s both; }
    .starter small { display: block; margin-top: 5px; color: var(--muted); font-size: 9px; line-height: 1.5; animation: text-reveal .55s cubic-bezier(.2,.8,.2,1) .48s both; }
    .starter:nth-child(2) strong { animation-delay: .5s; }
    .starter:nth-child(2) small { animation-delay: .58s; }
    .starter:nth-child(3) strong { animation-delay: .6s; }
    .starter:nth-child(3) small { animation-delay: .68s; }
    .safe-note { display: flex; align-items: center; justify-content: center; gap: 7px; margin: 21px auto 0; color: var(--subtle); font-size: 8px; animation: text-reveal .55s cubic-bezier(.2,.8,.2,1) .76s both; }
    .safe-note span { color: var(--mint); }

    .message { display: flex; align-items: flex-start; gap: 10px; margin: 0 0 19px; animation: arrive .24s ease-out both; }
    .message.user { justify-content: flex-end; }
    .message-avatar { display: grid; width: 29px; height: 29px; flex: 0 0 auto; place-items: center; border: 1px solid rgba(255,255,255,.16); border-radius: 10px; background: linear-gradient(145deg, #bba8ff, #7060d7); color: #fff; font-size: 9px; font-weight: 850; }
    .message.user .message-avatar { order: 2; border-color: rgba(134,229,189,.19); background: linear-gradient(145deg, #8ce2bf, #579cbb); color: #14251f; }
    .assistant-content { max-width: min(690px, 82%); min-width: 0; }
    .bubble { max-width: min(690px, 82%); border: 1px solid rgba(231,227,255,.15); border-radius: 4px 14px 14px 14px; background: linear-gradient(145deg, rgba(255,255,255,.105), rgba(255,255,255,.035)); padding: 11px 14px; box-shadow: inset 0 1px 0 rgba(255,255,255,.08), 0 9px 26px rgba(0,0,0,.14); color: #e7e5f2; font-size: 11px; line-height: 1.75; white-space: pre-wrap; overflow-wrap: anywhere; backdrop-filter: blur(22px) saturate(145%); -webkit-backdrop-filter: blur(22px) saturate(145%); }
    .message.assistant .bubble { max-width: 100%; }
    .message.user .bubble { order: 1; border-color: rgba(134,229,189,.16); border-radius: 14px 4px 14px 14px; background: linear-gradient(140deg, rgba(79,142,137,.32), rgba(100,91,157,.34)); color: #f7fffc; }
    .message.error .bubble { border-color: rgba(255,154,131,.24); color: #ffc0ae; }
    .response-actions { display: flex; align-items: center; gap: 4px; padding: 5px 2px 0; }
    .response-action { min-width: 28px; height: 26px; border: 1px solid transparent; border-radius: 7px; background: transparent; color: var(--subtle); font-size: 12px; transition: background .18s, border-color .18s, color .18s; }
    .response-action:hover, .response-action[aria-pressed="true"] { border-color: rgba(183,163,255,.25); background: rgba(183,163,255,.1); color: #ded5ff; }
    .response-action:disabled { cursor: wait; opacity: .5; }
    .response-action.regenerate { padding: 0 8px; font-size: 9px; }
    .bubble strong { color: #fff; font-weight: 760; }
    .bubble em { color: #d7d0f0; font-style: italic; }
    .bubble code { border: 1px solid rgba(183,163,255,.18); border-radius: 5px; background: rgba(183,163,255,.1); padding: 1px 4px; color: #d6cbff; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: .92em; }
    .typing-dots { display: inline-flex; gap: 4px; padding: 3px 0; }
    .typing-dots i { width: 5px; height: 5px; border-radius: 50%; background: #c6b8ff; animation: blink .9s ease-in-out infinite; }
    .typing-dots i:nth-child(2) { animation-delay: .14s; }
    .typing-dots i:nth-child(3) { animation-delay: .28s; }
    .typing-indicator { display: inline-flex; align-items: center; gap: 9px; color: var(--muted); font-size: 10px; }
    .message.streaming .bubble::after { display: inline-block; width: 6px; height: 1em; margin-left: 3px; border-radius: 2px; background: var(--mint); content: ""; vertical-align: text-bottom; animation: caret-pulse .8s step-end infinite; }
    @keyframes caret-pulse { 50% { opacity: 0; } }

    .composer-wrap { padding: 9px 24px 17px; }
    .composer-shell { width: min(810px, 100%); margin: 0 auto; }
    .composer {
      display: flex;
      align-items: flex-end;
      gap: 8px;
      border: 1px solid rgba(231,227,255,.17);
      border-radius: 17px;
      background: linear-gradient(145deg, rgba(255,255,255,.105), rgba(255,255,255,.045));
      padding: 8px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.11), 0 16px 48px rgba(0,0,0,.34);
      backdrop-filter: blur(32px) saturate(155%);
      -webkit-backdrop-filter: blur(32px) saturate(155%);
      transition: border-color .2s, box-shadow .2s;
    }
    .composer:focus-within { border-color: rgba(183,163,255,.55); box-shadow: inset 0 1px 0 rgba(255,255,255,.12), 0 18px 55px rgba(112,86,203,.18); }
    #prompt { width: 100%; min-height: 40px; max-height: 150px; resize: none; border: 0; outline: 0; background: transparent; padding: 11px 7px 8px; color: var(--ink); font-size: 11px; line-height: 1.5; }
    #prompt::placeholder { color: #85839b; }
    .send-button { display: grid; width: 40px; height: 40px; flex: 0 0 auto; place-items: center; border: 0; border-radius: 12px; background: linear-gradient(135deg, #c0adff, #84e2c2); box-shadow: 0 5px 17px rgba(150,129,235,.25); color: #201d30; font-size: 17px; font-weight: 750; transition: transform .18s, filter .18s; }
    .send-button:hover { transform: translateY(-2px); filter: brightness(1.1); }
    .send-button:disabled { cursor: wait; opacity: .55; transform: none; }
    .send-button.stop { background: linear-gradient(135deg, #ffab96, #ef6f84); box-shadow: 0 5px 17px rgba(239,111,132,.22); }
    .send-button[hidden] { display: none; }
    .composer-hint { display: flex; justify-content: space-between; gap: 10px; margin: 8px 4px 0; color: var(--subtle); font-size: 8px; }
    .composer-hint strong { color: #9a98ad; font-weight: 500; }
    .toast { min-height: 14px; color: #ffb6a2; text-align: center; font-size: 9px; }

    body.landing-mode { height: auto; min-height: 100%; overflow-x: hidden; overflow-y: auto; }
    .portfolio {
      --landing-width: min(1180px, calc(100% - 64px));
      position: relative;
      isolation: isolate;
      min-height: 100vh;
      overflow-x: clip;
      background: #10101b;
      color: #f3f1ff;
    }
    .portfolio::before, .portfolio::after { position: absolute; z-index: -1; inset: 0; content: ""; pointer-events: none; }
    .portfolio::before {
      background: radial-gradient(ellipse at 75% 9%, rgba(116,84,219,.21), transparent 31%), radial-gradient(ellipse at 7% 36%, rgba(56,186,163,.1), transparent 25%), radial-gradient(ellipse at 78% 73%, rgba(111,83,195,.13), transparent 27%);
      animation: landing-aurora 20s ease-in-out infinite alternate;
    }
    .portfolio::after { opacity: .14; background-image: radial-gradient(rgba(230,225,255,.55) .7px, transparent .7px); background-size: 29px 29px; mask-image: linear-gradient(to bottom, black, transparent 75%); }
    @keyframes landing-aurora { to { transform: translate3d(1.5%, -1%, 0) scale(1.04); filter: hue-rotate(16deg); } }
    .landing-wrap { width: var(--landing-width); margin: 0 auto; }
    .landing-nav {
      position: sticky;
      z-index: 8;
      top: 0;
      display: flex;
      min-height: 74px;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      border-bottom: 1px solid rgba(224,220,255,.1);
      background: rgba(17,17,29,.72);
      padding: 0 max(32px, calc((100% - 1180px) / 2));
      backdrop-filter: blur(26px) saturate(145%);
      -webkit-backdrop-filter: blur(26px) saturate(145%);
    }
    .landing-brand { display: flex; flex: 0 0 auto; align-items: center; gap: 10px; }
    .landing-brand > span:last-child { display: flex; flex-direction: column; }
    .landing-brand .brand-icon { width: 31px; height: 31px; border-radius: 10px; }
    .landing-brand .brand-name { font-size: 12px; }
    .landing-brand .brand-sub { font-size: 8px; }
    .landing-nav-links { display: flex; align-items: center; gap: clamp(16px, 3vw, 38px); color: #c4c1d5; font-size: 10px; }
    .landing-nav-links a, .landing-footer a { transition: color .2s ease; }
    .landing-nav-links a:hover, .landing-footer a:hover { color: #c3b4ff; }
    .landing-actions { display: flex; align-items: center; gap: 9px; }
    .landing-button {
      display: inline-flex;
      min-height: 37px;
      align-items: center;
      justify-content: center;
      gap: 8px;
      border: 1px solid rgba(224,220,255,.18);
      border-radius: 10px;
      background: rgba(255,255,255,.045);
      padding: 0 14px;
      color: #eeecf8;
      font-size: 10px;
      font-weight: 650;
      transition: transform .2s, border-color .2s, background .2s, box-shadow .2s;
    }
    .landing-button:hover { transform: translateY(-2px); border-color: rgba(183,163,255,.52); background: rgba(255,255,255,.1); box-shadow: 0 9px 28px rgba(0,0,0,.2); }
    .landing-button.primary { border-color: transparent; background: linear-gradient(110deg, #c0adff, #84e2c2); box-shadow: 0 7px 25px rgba(143,116,243,.22); color: #201d30; }
    .landing-button.primary:hover { box-shadow: 0 10px 35px rgba(143,116,243,.36); }
    .landing-hero { position: relative; display: grid; min-height: min(730px, calc(100vh - 74px)); grid-template-columns: 1.1fr .9fr; align-items: center; gap: 4vw; padding-top: 45px; padding-bottom: 64px; }
    .landing-copy { position: relative; z-index: 2; padding: 35px 0; }
    .landing-eyebrow { display: inline-flex; align-items: center; gap: 9px; color: #b6a5ff; font-size: 9px; font-weight: 750; letter-spacing: 1.8px; text-transform: uppercase; }
    .landing-eyebrow::before { width: 20px; height: 1px; background: #9c87ff; content: ""; }
    .landing-title { max-width: 680px; margin: 22px 0 20px; text-align: left; font-size: clamp(49px, 6.7vw, 88px); font-weight: 660; letter-spacing: -.075em; line-height: .99; }
    .landing-title span { color: transparent; background: linear-gradient(105deg, #d0c3ff 5%, #94e8c8 48%, #bca9ff 88%); background-size: 220% 100%; background-clip: text; -webkit-background-clip: text; animation: gradient-flow 9s ease-in-out infinite; }
    .landing-lede { max-width: 530px; margin: 0; color: #b5b2c8; font-size: clamp(13px, 1.25vw, 16px); line-height: 1.8; }
    .landing-hero-actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 29px; }
    .landing-hero-actions .landing-button { min-height: 44px; padding: 0 17px; }
    .landing-note { display: flex; align-items: center; gap: 8px; margin-top: 23px; color: #88869d; font-size: 9px; }
    .landing-note .tiny-dot { width: 6px; height: 6px; }
    .landing-visual { position: relative; display: grid; min-width: 0; min-height: 460px; place-items: center; perspective: 1100px; transform-style: preserve-3d; }
    .visual-orbit { position: absolute; width: min(37vw, 450px); aspect-ratio: 1; border: 1px solid rgba(183,163,255,.14); border-radius: 50%; animation: orbit 52s linear infinite; }
    .visual-orbit::before, .visual-orbit::after { position: absolute; inset: 12%; border: 1px solid rgba(134,229,189,.16); border-radius: 50%; content: ""; }
    .visual-orbit::after { inset: 26%; border-color: rgba(183,163,255,.18); }
    .visual-orbit i { position: absolute; top: 16%; left: 17%; width: 8px; height: 8px; border: 1px solid #d5caff; border-radius: 50%; background: #9380f4; box-shadow: 0 0 20px #a38eff; }
    .visual-orbit.orbit-two { width: min(28vw, 340px); border-style: dashed; animation-duration: 39s; animation-direction: reverse; }
    .visual-orbit.orbit-two i { top: auto; bottom: 11%; left: 20%; width: 6px; height: 6px; border: 0; background: #8de5c3; box-shadow: 0 0 16px #8de5c3; }
    .visual-core {
      --spot-x: 50%;
      --spot-y: 50%;
      position: relative;
      width: min(100%, 410px);
      overflow: hidden;
      border: 1px solid rgba(224,220,255,.17);
      border-radius: 22px;
      background: radial-gradient(240px circle at var(--spot-x) var(--spot-y), rgba(175,153,255,.15), transparent 75%), linear-gradient(145deg, rgba(37,34,59,.86), rgba(17,18,31,.91));
      padding: 20px;
      box-shadow: 0 35px 100px rgba(0,0,0,.45), inset 0 1px 0 rgba(255,255,255,.1), 0 0 80px rgba(145,119,235,.11);
      backdrop-filter: blur(24px);
      -webkit-backdrop-filter: blur(24px);
      transform: rotateY(-7deg) rotateX(3deg);
      transition: transform .45s cubic-bezier(.2,.8,.2,1), border-color .3s;
    }
    .landing-visual:hover .visual-core { transform: rotateY(0) rotateX(0) translateY(-4px); border-color: rgba(183,163,255,.4); }
    .visual-topline { display: flex; align-items: center; justify-content: space-between; color: #a4a1b7; font-size: 8px; letter-spacing: 1.1px; text-transform: uppercase; }
    .visual-topline strong { color: #eeeafa; font-size: 10px; letter-spacing: .2px; }
    .visual-status { display: inline-flex; align-items: center; gap: 6px; }
    .visual-status i { width: 6px; height: 6px; border-radius: 50%; background: #86e5bd; box-shadow: 0 0 12px rgba(134,229,189,.8); animation: status-pulse 2s ease-in-out infinite; }
    @keyframes status-pulse { 50% { opacity: .45; box-shadow: 0 0 3px rgba(134,229,189,.4); } }
    .visual-radar { position: relative; display: grid; width: 188px; aspect-ratio: 1; place-items: center; margin: 28px auto 22px; border: 1px solid rgba(183,163,255,.18); border-radius: 50%; background: repeating-radial-gradient(circle, transparent 0 28px, rgba(183,163,255,.1) 29px 30px); }
    .visual-radar::before { position: absolute; inset: 0; border-radius: 50%; background: conic-gradient(from 25deg, transparent 0 72%, rgba(134,229,189,.14) 90%, transparent 100%); content: ""; animation: orbit 7s linear infinite; }
    .visual-radar::after { position: absolute; width: 66%; height: 1px; background: linear-gradient(90deg, transparent, rgba(183,163,255,.45), transparent); content: ""; transform: rotate(-35deg); }
    .radar-mark { z-index: 1; display: grid; width: 74px; height: 74px; place-items: center; border: 1px solid rgba(255,255,255,.28); border-radius: 23px; background: linear-gradient(140deg, #bba8ff, #6860c1 65%, #64b99d); box-shadow: 0 0 45px rgba(154,129,247,.4), inset 0 1px 0 rgba(255,255,255,.35); animation: core-glow 4s ease-in-out infinite alternate; }
    .radar-mark img { width: 100%; height: 100%; }
    .visual-feed { display: grid; gap: 8px; }
    .feed-row { display: flex; align-items: center; gap: 9px; border: 1px solid rgba(224,220,255,.08); border-radius: 9px; background: rgba(255,255,255,.035); padding: 9px 10px; color: #cecbde; font-size: 9px; }
    .feed-row span:first-child { display: grid; width: 19px; height: 19px; flex: 0 0 auto; place-items: center; border-radius: 6px; background: rgba(183,163,255,.12); color: #c7baff; }
    .feed-row small { margin-left: auto; color: #818096; font-size: 8px; }
    .visual-caption { display: flex; justify-content: space-between; margin-top: 13px; color: #77758e; font-size: 8px; letter-spacing: .8px; text-transform: uppercase; }
    .float-label { position: absolute; z-index: 2; display: inline-flex; align-items: center; gap: 7px; border: 1px solid rgba(224,220,255,.16); border-radius: 99px; background: rgba(24,23,39,.8); padding: 9px 12px; color: #c9c5dd; font-size: 8px; box-shadow: 0 12px 30px rgba(0,0,0,.25); backdrop-filter: blur(16px); animation: bob 5s ease-in-out infinite alternate; }
    .float-label strong { color: #a9efd1; font-weight: 650; }
    .float-label.left { top: 15%; left: -1%; }
    .float-label.right { right: -3%; bottom: 15%; animation-delay: -2.5s; }
    @keyframes bob { to { transform: translateY(-9px); } }
    .landing-marquee { overflow: hidden; border-top: 1px solid rgba(224,220,255,.1); border-bottom: 1px solid rgba(224,220,255,.1); background: rgba(255,255,255,.018); }
    .marquee-track { display: flex; width: max-content; align-items: center; gap: 28px; padding: 15px 0; animation: marquee 32s linear infinite; }
    .marquee-track span { color: #9d99b3; font-size: 9px; font-weight: 700; letter-spacing: 1.8px; text-transform: uppercase; }
    .marquee-track i { color: #9f8cff; font-size: 13px; font-style: normal; }
    @keyframes marquee { to { transform: translateX(-50%); } }
    .landing-section { position: relative; padding-top: clamp(72px, 10vw, 130px); padding-bottom: clamp(72px, 10vw, 130px); }
    .landing-section + .landing-section { border-top: 1px solid rgba(224,220,255,.09); }
    .section-overline { margin: 0 0 14px; color: #a995ff; font-size: 9px; font-weight: 760; letter-spacing: 1.6px; text-transform: uppercase; }
    .section-title { max-width: 760px; margin: 0; text-align: left; font-size: clamp(35px, 5vw, 62px); font-weight: 630; letter-spacing: -.06em; line-height: 1.04; }
    .section-title em { color: #a9e9cc; font-style: normal; }
    .section-intro { max-width: 670px; margin: 17px 0 0; color: #aaa7be; font-size: 13px; line-height: 1.85; }
    .landing-grid { display: grid; gap: 14px; margin-top: 40px; }
    .principle-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .landing-card {
      --card-x: 50%;
      --card-y: 50%;
      position: relative;
      overflow: hidden;
      border: 1px solid rgba(224,220,255,.12);
      border-radius: 16px;
      background: radial-gradient(260px circle at var(--card-x) var(--card-y), rgba(183,163,255,.12), transparent 75%), linear-gradient(145deg, rgba(255,255,255,.065), rgba(255,255,255,.022));
      padding: 22px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.055);
      transition: transform .28s, border-color .25s, box-shadow .25s;
    }
    .landing-card:hover { transform: translateY(-5px); border-color: rgba(183,163,255,.34); box-shadow: 0 18px 45px rgba(0,0,0,.2), inset 0 1px 0 rgba(255,255,255,.08); }
    .card-index { display: block; margin-bottom: 29px; color: #9889d7; font-size: 9px; letter-spacing: 1px; }
    .landing-card h3 { margin: 0 0 9px; font-size: 15px; font-weight: 660; letter-spacing: -.3px; }
    .landing-card p { margin: 0; color: #a09db3; font-size: 10px; line-height: 1.8; }
    .topic-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .topic-card { min-height: 175px; }
    .topic-glyph { display: grid; width: 33px; height: 33px; place-items: center; margin-bottom: 25px; border: 1px solid rgba(183,163,255,.2); border-radius: 10px; background: rgba(183,163,255,.1); color: #cabfff; font-size: 14px; }
    .topic-card:nth-child(3n+2) .topic-glyph { border-color: rgba(134,229,189,.2); background: rgba(134,229,189,.08); color: #9ce8c8; }
    .topic-card:nth-child(3n) .topic-glyph { border-color: rgba(255,154,131,.2); background: rgba(255,154,131,.08); color: #ffb49f; }
    .topic-card h3 { margin-bottom: 7px; font-size: 12px; }
    .learning-steps { grid-template-columns: repeat(3, minmax(0, 1fr)); counter-reset: steps; }
    .step-card { min-height: 180px; counter-increment: steps; }
    .step-card::before { display: block; margin-bottom: 30px; color: #a995ff; content: "0" counter(steps); font-size: 10px; letter-spacing: 1px; }
    .privacy-panel { display: grid; grid-template-columns: 1fr 1fr; gap: 34px; margin-top: 44px; border: 1px solid rgba(134,229,189,.18); border-radius: 18px; background: linear-gradient(120deg, rgba(134,229,189,.065), rgba(183,163,255,.05)); padding: clamp(23px, 4vw, 42px); }
    .privacy-panel h3 { margin: 0; font-size: clamp(23px, 3vw, 36px); font-weight: 600; letter-spacing: -.05em; line-height: 1.1; }
    .privacy-panel p { margin: 11px 0 0; color: #aaa7be; font-size: 11px; line-height: 1.8; }
    .privacy-list { display: grid; align-content: center; gap: 13px; margin: 0; padding: 0; list-style: none; }
    .privacy-list li { display: flex; align-items: flex-start; gap: 10px; color: #c9c6d9; font-size: 10px; line-height: 1.6; }
    .privacy-list li::before { flex: 0 0 auto; color: #91e4c1; content: "✦"; }
    .safety-section { display: grid; grid-template-columns: .8fr 1.2fr; gap: 8vw; align-items: start; }
    .safety-section .section-intro { margin-top: 0; }
    .safety-list { display: grid; grid-template-columns: 1fr 1fr; gap: 9px 24px; margin: 25px 0 0; padding: 0; list-style: none; }
    .safety-list li { display: flex; gap: 9px; padding: 12px 0; border-bottom: 1px solid rgba(224,220,255,.1); color: #c7c4d7; font-size: 10px; line-height: 1.6; }
    .safety-list li::before { color: #ffad98; content: "—"; }
    .final-cta { position: relative; overflow: hidden; border: 1px solid rgba(183,163,255,.2); border-radius: 20px; background: radial-gradient(ellipse at 85% 40%, rgba(143,116,243,.17), transparent 44%), linear-gradient(120deg, rgba(255,255,255,.055), rgba(255,255,255,.018)); padding: clamp(28px, 6vw, 68px); }
    .final-cta::after { position: absolute; top: -105px; right: -50px; width: 270px; aspect-ratio: 1; border: 1px solid rgba(183,163,255,.15); border-radius: 50%; box-shadow: 0 0 0 22px rgba(183,163,255,.025), 0 0 0 44px rgba(183,163,255,.018), 0 0 0 66px rgba(183,163,255,.012); content: ""; pointer-events: none; }
    .final-cta h2 { max-width: 700px; margin: 0; font-size: clamp(36px, 6vw, 68px); font-weight: 630; letter-spacing: -.07em; line-height: 1; }
    .final-cta p { max-width: 520px; margin: 15px 0 24px; color: #aaa7be; font-size: 12px; line-height: 1.8; }
    .landing-footer { display: flex; align-items: center; justify-content: space-between; gap: 22px; padding-top: 25px; padding-bottom: 28px; border-top: 1px solid rgba(224,220,255,.1); color: #858298; font-size: 9px; }
    .landing-footer div { display: flex; gap: 18px; }
    .portfolio.motion-ready .reveal { opacity: 0; transform: translateY(20px); transition: opacity .65s ease, transform .65s cubic-bezier(.2,.8,.2,1); }
    .portfolio.motion-ready .reveal.is-visible { opacity: 1; transform: translateY(0); }
    @media (prefers-reduced-motion: reduce) {
      .portfolio::before, .visual-orbit, .visual-radar::before, .visual-status i, .marquee-track, .float-label, .radar-mark { animation-duration: .01ms !important; animation-iteration-count: 1 !important; }
      .portfolio.motion-ready .reveal { opacity: 1; transform: none; }
    }

    @media (max-width: 900px) {
      .portfolio { --landing-width: min(100% - 42px, 720px); }
      .landing-nav { padding-inline: 21px; }
      .landing-hero { min-height: auto; grid-template-columns: 1fr 1fr; gap: 20px; padding-top: 60px; padding-bottom: 58px; }
      .landing-title { font-size: clamp(46px, 7vw, 67px); }
      .landing-visual { min-height: 390px; }
      .visual-core { padding: 16px; }
      .visual-radar { width: 150px; margin: 23px auto 18px; }
      .float-label.left { left: -4%; }
      .float-label.right { right: -5%; }
      .principle-grid, .topic-grid, .learning-steps { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .principle-grid .landing-card:last-child, .topic-grid .landing-card:last-child { grid-column: span 2; }
      .safety-section { grid-template-columns: 1fr; gap: 22px; }
      .app { grid-template-columns: 218px minmax(0,1fr); }
      .topbar { padding-inline: 17px; }
      .chat-area { padding-inline: 18px; }
      .composer-wrap { padding-inline: 18px; }
    }
    @media (max-width: 680px) {
      .portfolio { --landing-width: calc(100% - 36px); }
      .landing-nav { min-height: 64px; padding-inline: 18px; }
      .landing-nav-links { display: none; }
      .landing-brand .brand-sub { display: none; }
      .landing-actions { gap: 6px; }
      .landing-button { min-height: 34px; padding-inline: 10px; font-size: 9px; }
      .landing-hero { grid-template-columns: 1fr; gap: 4px; padding-top: 49px; padding-bottom: 47px; }
      .landing-copy { padding: 10px 0 0; }
      .landing-title { max-width: 510px; margin-top: 17px; font-size: clamp(48px, 12vw, 74px); }
      .landing-lede { max-width: 510px; font-size: 13px; }
      .landing-visual { min-height: 390px; margin-top: 5px; }
      .visual-orbit { width: min(76vw, 380px); }
      .visual-orbit.orbit-two { width: min(58vw, 290px); }
      .visual-core { width: min(100%, 380px); }
      .float-label.left { top: 12%; left: 0; }
      .float-label.right { right: 0; bottom: 11%; }
      .landing-section { padding-top: 72px; padding-bottom: 72px; }
      .section-title { font-size: clamp(34px, 9vw, 50px); }
      .section-intro { font-size: 12px; }
      .principle-grid, .topic-grid, .learning-steps { grid-template-columns: 1fr; }
      .principle-grid .landing-card:last-child, .topic-grid .landing-card:last-child { grid-column: auto; }
      .landing-card { padding: 19px; }
      .card-index { margin-bottom: 20px; }
      .topic-card { min-height: 150px; }
      .privacy-panel { grid-template-columns: 1fr; gap: 24px; }
      .safety-list { grid-template-columns: 1fr; }
      .landing-footer { align-items: flex-start; flex-direction: column; }
      .marquee-track { animation-duration: 42s; }
      .app { grid-template-columns: minmax(0,1fr); }
      .sidebar { position: fixed; z-index: 10; inset: 0 auto 0 0; width: 252px; transform: translateX(-105%); transition: transform .24s; box-shadow: 20px 0 65px rgba(0,0,0,.43); }
      .sidebar.open { transform: translateX(0); }
      .menu-button { display: grid !important; margin-right: 2px; }
      .topbar { padding-inline: 12px; }
      .top-title { gap: 7px; }
      .online-status { display: none; }
      .model-label { display: none; }
      .model-select { max-width: 125px; }
      .chat-area { padding: 22px 13px 15px; }
      .welcome { padding-top: 26px; }
      .welcome-copy { max-width: 350px; margin-bottom: 22px; }
      .starter-grid { grid-template-columns: 1fr; gap: 8px; }
      .starter { display: grid; min-height: 72px; grid-template-columns: 34px 1fr; align-content: center; column-gap: 11px; padding: 11px 13px; }
      .starter-icon { grid-row: span 2; }
      .starter strong { margin-top: 0; }
      .starter small { margin-top: 3px; }
      .safe-note { margin-top: 15px; }
      .composer-wrap { padding: 7px 11px 12px; }
      .composer-hint { font-size: 7px; }
    }
    @media (max-height: 700px) and (min-width: 681px) {
      .welcome { padding-top: 16px; }
      .halo { width: 52px; height: 52px; margin-bottom: 13px; }
      .halo-core { width: 31px; height: 31px; }
      .welcome-copy { margin-bottom: 18px; }
      .starter { min-height: 107px; }
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after { scroll-behavior: auto !important; animation-duration: .01ms !important; animation-iteration-count: 1 !important; transition-duration: .01ms !important; }
    }
    .age-gate { width: min(520px, calc(100% - 32px)); max-height: calc(100% - 32px); margin: auto; padding: clamp(24px, 5vw, 36px); border: 1px solid var(--line); border-radius: 20px; background: #171625; color: var(--ink); box-shadow: 0 30px 100px rgba(0,0,0,.55); }
    .age-gate::backdrop { background: rgba(5,5,12,.84); backdrop-filter: blur(7px); }
    .age-gate h2 { margin: 13px 0 10px; font-size: clamp(26px, 5vw, 36px); letter-spacing: -.04em; }
    .age-gate p { color: var(--muted); font-size: 13px; line-height: 1.7; }
    .age-gate a { color: var(--violet); }
    .age-gate-terms { margin-top: 16px; }
    .age-gate-actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 23px; }
    .age-gate-actions .landing-button { min-height: 42px; }
  </style>
</head>
<body>
  <main class="portfolio" id="portfolio-screen">
    <header class="landing-nav">
      <a class="landing-brand" href="/" aria-label="JOD Cyber Tutor home">
        <span class="brand-icon" aria-hidden="true"><img src="/jod-ai-mark.svg" alt=""></span>
        <span><span class="brand-name">JOD AI</span><span class="brand-sub">CYBER TUTOR</span></span>
      </a>
      <nav class="landing-nav-links" aria-label="Portfolio navigation">
        <a href="#curriculum">Curriculum</a>
        <a href="#how-it-works">How it works</a>
        <a href="#trust">Trust &amp; safety</a>
      </nav>
      <div class="landing-actions">
        <a class="landing-button" href="/login">Sign in</a>
        <a class="landing-button primary" href="/register">Create account <span aria-hidden="true">↗</span></a>
      </div>
    </header>

    <section class="landing-hero landing-wrap" aria-labelledby="landing-title">
      <div class="landing-copy">
        <span class="landing-eyebrow">Local Ollama-powered tutor</span>
        <h1 class="landing-title" id="landing-title">Learn to protect.<br><span>Think like a defender.</span></h1>
        <p class="landing-lede">JOD Cyber Tutor turns the questions you have about security into clear, practical lessons. Explore core concepts, reason through safer designs, and learn incident response with Ollama's Llama 3.2.</p>
        <div class="landing-hero-actions">
          <a class="landing-button primary" href="/register">Start learning <span aria-hidden="true">↗</span></a>
          <a class="landing-button" href="#curriculum">Explore the curriculum <span aria-hidden="true">↓</span></a>
        </div>
        <div class="landing-note"><span class="tiny-dot"></span>Built for defensive learning and authorized practice</div>
      </div>
      <div class="landing-visual" aria-label="Illustration of the JOD Cyber Tutor learning interface">
        <div class="visual-orbit" aria-hidden="true"><i></i></div>
        <div class="visual-orbit orbit-two" aria-hidden="true"><i></i></div>
        <div class="float-label left"><strong>01</strong> ask a question</div>
        <div class="float-label right"><strong>02</strong> build understanding</div>
        <div class="visual-core">
          <div class="visual-topline"><strong>JOD AI / CYBER TUTOR</strong><span class="visual-status"><i></i> Local model flow</span></div>
          <div class="visual-radar"><div class="radar-mark"><img src="/jod-ai-mark.svg" alt=""></div></div>
          <div class="visual-feed">
            <div class="feed-row"><span aria-hidden="true">◈</span>Threat modeling <small>guided</small></div>
            <div class="feed-row"><span aria-hidden="true">⌘</span>Secure coding <small>practical</small></div>
            <div class="feed-row"><span aria-hidden="true">⟳</span>Incident response <small>step by step</small></div>
          </div>
          <div class="visual-caption"><span>Curiosity, with guardrails</span><span>01 — 03</span></div>
        </div>
      </div>
    </section>

    <div class="landing-marquee" aria-label="Course topics">
      <div class="marquee-track" aria-hidden="true">
        <span>Security fundamentals</span><i>✳</i><span>Threat modeling</span><i>✳</i><span>Secure coding</span><i>✳</i><span>Network defense</span><i>✳</i><span>Cryptography</span><i>✳</i><span>Incident response</span><i>✳</i>
        <span>Security fundamentals</span><i>✳</i><span>Threat modeling</span><i>✳</i><span>Secure coding</span><i>✳</i><span>Network defense</span><i>✳</i><span>Cryptography</span><i>✳</i><span>Incident response</span><i>✳</i>
      </div>
    </div>

    <section class="landing-section landing-wrap" aria-labelledby="approach-title">
      <div class="reveal">
        <p class="section-overline">Learn the why, not just the vocabulary</p>
        <h2 class="section-title" id="approach-title">Security makes more sense when you can <em>reason it through.</em></h2>
        <p class="section-intro">Cybersecurity can feel like a wall of tools and unfamiliar terms. JOD gives you a patient place to ask the basic question, challenge an assumption, and connect a technical idea to the decisions defenders make every day.</p>
      </div>
      <div class="landing-grid principle-grid">
        <article class="landing-card reveal"><span class="card-index">01 / Understand</span><h3>Start with clear explanations</h3><p>Break down security ideas into approachable language, with examples that make concepts like confidentiality, integrity, and availability easier to remember.</p></article>
        <article class="landing-card reveal"><span class="card-index">02 / Apply</span><h3>Practice on safe scenarios</h3><p>Explore fictional systems, review defensive design choices, and think through mitigations without targeting real people, services, or devices.</p></article>
        <article class="landing-card reveal"><span class="card-index">03 / Build habits</span><h3>Learn a calm response</h3><p>Work through structured ways to assess risk, interpret useful signals, and prepare for incidents before urgency gets in the way.</p></article>
      </div>
    </section>

    <section class="landing-section" id="curriculum">
      <div class="landing-wrap">
        <div class="reveal">
          <p class="section-overline">A practical learning map</p>
          <h2 class="section-title">Explore the parts of security that <em>work together.</em></h2>
          <p class="section-intro">Pick a topic from the course menu or bring your own defensive question. The tutor can help you connect foundational principles to the way teams design, monitor, and improve systems.</p>
        </div>
        <div class="landing-grid topic-grid">
          <article class="landing-card topic-card reveal"><span class="topic-glyph" aria-hidden="true">◈</span><h3>Security fundamentals</h3><p>Build a base in core terminology, security goals, risk, and the CIA triad.</p></article>
          <article class="landing-card topic-card reveal"><span class="topic-glyph" aria-hidden="true">⌕</span><h3>Threat modeling</h3><p>Identify assets, trust boundaries, plausible threats, and proportional mitigations for a fictional app.</p></article>
          <article class="landing-card topic-card reveal"><span class="topic-glyph" aria-hidden="true">⌘</span><h3>Secure coding</h3><p>Understand common software weaknesses and the habits that help prevent them.</p></article>
          <article class="landing-card topic-card reveal"><span class="topic-glyph" aria-hidden="true">⟳</span><h3>Incident response</h3><p>Learn a structured response: prepare, assess, contain, recover, and learn.</p></article>
          <article class="landing-card topic-card reveal"><span class="topic-glyph" aria-hidden="true">⌁</span><h3>Network defense</h3><p>Explore monitoring concepts and how defenders reason about logs in a lab.</p></article>
          <article class="landing-card topic-card reveal"><span class="topic-glyph" aria-hidden="true">◇</span><h3>Cryptography essentials</h3><p>Compare hashing, encryption, and signatures—and understand when each is useful.</p></article>
        </div>
      </div>
    </section>

    <section class="landing-section landing-wrap" id="how-it-works">
      <div class="reveal">
        <p class="section-overline">A useful loop, not a black box</p>
        <h2 class="section-title">From a small question to a <em>stronger mental model.</em></h2>
      </div>
      <div class="landing-grid learning-steps">
        <article class="landing-card step-card reveal"><h3>Choose a place to begin</h3><p>Use a suggested lesson or write a question in your own words. Ollama's Llama 3.2 runs locally on your computer.</p></article>
        <article class="landing-card step-card reveal"><h3>Follow the explanation</h3><p>Answers stream into the conversation as they arrive. Ask follow-ups and the recent conversation gives the tutor useful context.</p></article>
        <article class="landing-card step-card reveal"><h3>Apply it responsibly</h3><p>Turn the explanation into a checklist, a design question, or a safe exercise in an isolated lab you own or are authorized to use.</p></article>
      </div>
      <div class="privacy-panel reveal">
        <div><p class="section-overline">Private local connection</p><h3>Your prompts go directly to Ollama on your computer.</h3><p>Prompts are not sent to this website or a hosted model provider. Install Ollama and download Llama 3.2 before chatting.</p></div>
        <ul class="privacy-list">
          <li>Recent chat context is held in the browser while you use the lesson; starting a new lesson clears it.</li>
          <li>Your account protects access to the tutor. Passwords are stored as one-way hashes, and passkeys are available as an optional sign-in method.</li>
          <li>The Vercel site hosts the interface only; prompts are sent directly from your browser to Ollama on your computer.</li>
          <li>Inference runs on the Ollama service on the device using the chat interface. For a Vercel deployment, each visitor must install Ollama and allow the deployed website's origin in Ollama's CORS settings.</li>
          <li>The tutor explains and guides—it does not run commands or interact with systems on your behalf.</li>
        </ul>
      </div>
    </section>

    <section class="landing-section landing-wrap" id="trust">
      <div class="safety-section">
        <div class="reveal"><p class="section-overline">The boundary is part of the lesson</p><h2 class="section-title">Learn to defend.<br><em>Stay authorized.</em></h2></div>
        <div class="reveal"><p class="section-intro">JOD Cyber Tutor is for defensive, educational practice. Keep exercises inside an intentionally vulnerable lab, a local sandbox, or an environment you own or have explicit permission to assess.</p>
          <ul class="safety-list">
            <li>Focus on prevention, detection, risk, and response.</li>
            <li>Use fictional examples for threat modeling and secure design.</li>
            <li>Do not test or probe third-party systems without authorization.</li>
            <li>AI answers can be incomplete; verify important decisions with trusted sources.</li>
          </ul>
        </div>
      </div>
    </section>

    <section class="landing-section landing-wrap">
      <div class="final-cta reveal">
        <p class="section-overline">Start with what you want to understand</p>
        <h2>A safer, clearer way to grow your security thinking.</h2>
        <p>Set up your account and explore local-model-powered defensive lessons.</p>
        <div class="landing-hero-actions">
          <a class="landing-button primary" href="/register">Create your account <span aria-hidden="true">↗</span></a>
          <a class="landing-button" href="/login">I already have an account</a>
        </div>
      </div>
    </section>

    <footer class="landing-footer landing-wrap">
      <span>JOD AI&nbsp; / &nbsp;Cyber Tutor</span>
      <div><a href="#curriculum">Curriculum</a><a href="/login">Sign in</a><a href="/register">Create account</a></div>
      <span>Defensive learning. Authorized practice.</span>
    </footer>
  </main>

  <main class="auth-screen" id="auth-screen" hidden>
    <section class="auth-card" aria-labelledby="auth-title">
      <a class="auth-home" href="/">← Back to the JOD overview</a>
      <div class="brand">
        <div class="brand-icon" aria-hidden="true"><img src="/jod-ai-mark.svg" alt=""></div>
        <div><div class="brand-name">JOD AI</div><div class="brand-sub">CYBER TUTOR</div></div>
      </div>
      <h1 id="auth-title">Welcome back</h1>
      <p class="auth-copy">Sign in to your private learning space, or create an account to get started.</p>
      <div class="auth-tabs" role="group" aria-label="Account action">
        <button class="auth-tab" type="button" data-auth-view="login" aria-pressed="true">Sign in</button>
        <button class="auth-tab" type="button" data-auth-view="register" aria-pressed="false">Create account</button>
      </div>
      <form class="auth-form" id="login-form">
        <label>Email address<input name="email" type="email" maxlength="254" autocomplete="username" required></label>
        <label>Password<input name="password" type="password" maxlength="1024" autocomplete="current-password" required></label>
        <button class="auth-button primary" type="submit">Sign in</button>
        <button class="auth-button" id="passkey-login" type="button">Sign in with a passkey</button>
      </form>
      <form class="auth-form" id="register-form" hidden>
        <label>Email address<input name="email" type="email" maxlength="254" autocomplete="username" required></label>
        <label>Password<input name="password" type="password" minlength="12" maxlength="1024" autocomplete="new-password" required></label>
        <small class="auth-copy">Use at least 12 characters. Your password is stored as a one-way hash.</small>
        <button class="auth-button primary" type="submit">Create account</button>
      </form>
      <div class="oauth-options" id="oauth-options">
        <div class="auth-divider">or continue with</div>
        <button class="auth-button" type="button" data-oauth-provider="google" disabled>Continue with Google</button>
        <button class="auth-button" type="button" data-oauth-provider="microsoft" disabled>Continue with Microsoft</button>
        <p class="oauth-setup-note" id="oauth-setup-note" aria-live="polite"></p>
      </div>
      <p class="auth-message" id="auth-message" role="status" aria-live="polite"></p>
    </section>
  </main>
  <div class="app" id="app-shell" hidden>
    <aside class="sidebar" id="sidebar">
      <div class="brand">
        <div class="brand-icon" aria-hidden="true"><img src="/jod-ai-mark.svg" alt=""></div>
        <div><div class="brand-name">JOD AI</div><div class="brand-sub">CYBER TUTOR</div></div>
      </div>
      <button class="new-chat" id="new-chat" type="button"><span>Start a new lesson</span><span class="plus">＋</span></button>

      <p class="side-label">Explore the course</p>
      <nav class="topic-list" aria-label="Course topics">
        <button class="topic-button" data-prompt="Teach me the fundamentals of cybersecurity and explain the CIA triad with simple examples."><span class="topic-icon">◈</span>Security fundamentals</button>
        <button class="topic-button" data-prompt="Explain threat modeling from a defensive perspective. Show me how to identify assets, threats, and mitigations for a fictional small app."><span class="topic-icon">⌕</span>Threat modeling</button>
        <button class="topic-button" data-prompt="Teach me secure coding principles with safe examples. Focus on preventing common web application bugs."><span class="topic-icon">⌘</span>Secure coding</button>
        <button class="topic-button" data-prompt="Explain how to build a basic incident response plan for a small organization."><span class="topic-icon">⟳</span>Incident response</button>
        <button class="topic-button" data-prompt="Explain network security monitoring and how defenders interpret logs in a lab environment."><span class="topic-icon">⌁</span>Network defense</button>
        <button class="topic-button" data-prompt="Explain cryptography basics: hashing, encryption, and digital signatures, and when each is used."><span class="topic-icon">◇</span>Crypto essentials</button>
      </nav>

      <div class="side-spacer"></div>
      <div class="course-card">
        <div class="course-kicker">LEARN SAFELY</div>
        <div class="course-title">Curiosity with guardrails.</div>
        <p class="course-copy">Practice only in isolated labs or on systems you own or are authorized to assess.</p>
      </div>
      <div class="side-footer"><span class="tiny-dot"></span><span>Ollama · Llama 3.2</span></div>
      <div class="account-actions">
        <span class="account-email" id="account-email"></span>
        <button class="account-button" id="add-passkey" type="button">Add a passkey</button>
        <p class="account-message" id="account-message" role="status" aria-live="polite"></p>
        <button class="account-button" id="sign-out" type="button">Sign out</button>
      </div>
    </aside>

    <main class="main">
      <header class="topbar">
        <div class="top-title">
          <button class="glass-button menu-button" id="menu-button" type="button" aria-label="Open course menu">☰</button>
          <strong>Cybersecurity Tutor</strong>
          <span class="online-status"><i class="status-light" id="status-light"></i><span id="status-text">Connecting to Ollama…</span></span>
        </div>
        <div class="top-actions">
          <label class="model-label" for="model-select">MODEL</label>
          <select class="model-select" id="model-select" aria-label="Ollama model" disabled><option>Checking model…</option></select>
          <button class="glass-button" id="clear-chat" type="button" title="Clear chat" aria-label="Clear chat">⌫</button>
        </div>
      </header>

      <div class="chat-stage">
        <section class="chat-area" id="chat-area" aria-live="polite">
          <div class="chat-inner" id="chat-inner">
            <section class="welcome" id="welcome">
              <div class="halo"><div class="halo-core"><img src="/jod-ai-mark.svg" alt=""></div></div>
              <p class="welcome-kicker">YOUR DEFENSIVE SECURITY STUDY PARTNER</p>
              <h1>Learn to protect.<br><span>Think like a defender.</span></h1>
              <p class="welcome-copy">Explore cybersecurity concepts, strengthen secure design, and practice incident response with Ollama's Llama 3.2.</p>
              <div class="starter-grid">
                <button class="starter" data-prompt="Explain the CIA triad with a practical example for a small online store."><span class="starter-icon">◈</span><strong>Start with the basics</strong><small>Confidentiality, integrity, and availability</small></button>
                <button class="starter" data-prompt="Walk me through a defensive threat model for a fictional note-taking web app. Keep it conceptual and focus on mitigations."><span class="starter-icon">⌕</span><strong>Build a threat model</strong><small>Think through assets, risks, and mitigations</small></button>
                <button class="starter" data-prompt="Create a beginner-friendly incident response checklist for a suspected phishing email."><span class="starter-icon">⟳</span><strong>Practice response</strong><small>Learn calm, structured incident handling</small></button>
              </div>
              <p class="safe-note"><span>✦</span> Defensive learning only · use authorized labs</p>
            </section>
          </div>
        </section>
        <button class="scroll-to-latest" id="scroll-to-latest" type="button" aria-label="Scroll to latest message" title="Scroll to latest message" hidden>↓</button>
      </div>

      <div class="composer-wrap">
        <div class="composer-shell">
          <form class="composer" id="composer">
            <textarea id="prompt" rows="1" maxlength="6000" placeholder="Ask a cybersecurity question..." aria-label="Ask the cybersecurity tutor"></textarea>
            <button class="send-button" id="send-button" type="submit" aria-label="Send message">↑</button>
            <button class="send-button stop" id="stop-button" type="button" aria-label="Stop generating" title="Stop generating" hidden>■</button>
          </form>
          <p class="composer-hint"><span>Enter to send · Shift + Enter for a new line</span><strong>Keep practice in authorized environments</strong></p>
          <p class="toast" id="toast" role="status" aria-live="polite"></p>
        </div>
      </div>
    </main>
  </div>

  <script>
    const portfolioScreen = document.getElementById("portfolio-screen");
    const authScreen = document.getElementById("auth-screen");
    const appShell = document.getElementById("app-shell");
    const authMessage = document.getElementById("auth-message");
    const loginForm = document.getElementById("login-form");
    const registerForm = document.getElementById("register-form");
    let statusTimer = null;
    let activeUser = null;

    function setAuthView(view, updateHistory) {
      const registering = view === "register";
      loginForm.hidden = registering;
      registerForm.hidden = !registering;
      document.getElementById("auth-title").textContent = registering ? "Create your account" : "Welcome back";
      document.querySelectorAll("[data-auth-view]").forEach((button) => {
        button.setAttribute("aria-pressed", String(button.dataset.authView === view));
      });
      authMessage.textContent = "";
      const path = registering ? "/register" : "/login";
      if (updateHistory && window.location.pathname !== path) window.history.pushState(null, "", path);
    }

    function showPortfolio(updateHistory) {
      portfolioScreen.hidden = false;
      authScreen.hidden = true;
      appShell.hidden = true;
      document.body.classList.add("landing-mode");
      if (updateHistory && window.location.pathname !== "/") window.history.pushState(null, "", "/");
      window.scrollTo(0, 0);
    }

    function showAuth(view, updateHistory) {
      portfolioScreen.hidden = true;
      authScreen.hidden = false;
      appShell.hidden = true;
      document.body.classList.remove("landing-mode");
      setAuthView(view, updateHistory);
      window.scrollTo(0, 0);
    }

    async function postJson(path, data) {
      const response = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data || {})
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "The request could not be completed.");
      return result;
    }

    function showAuthenticatedUser(user, updateHistory) {
      activeUser = user;
      portfolioScreen.hidden = true;
      authScreen.hidden = true;
      appShell.hidden = false;
      document.body.classList.remove("landing-mode");
      if (updateHistory && window.location.pathname !== "/tutor") window.history.pushState(null, "", "/tutor");
      document.getElementById("account-email").textContent = user.email;
      document.getElementById("add-passkey").textContent = user.has_passkey ? "Add another passkey" : "Add a passkey";
      checkOllama();
      if (statusTimer === null) statusTimer = window.setInterval(checkOllama, 30000);
    }

    async function initializeAuth() {
      const initialPath = window.location.pathname;
      if (initialPath === "/login") showAuth("login", false);
      else if (initialPath === "/register") showAuth("register", false);
      else if (initialPath === "/tutor") showAuth("login", false);
      else showPortfolio(false);

      try {
        const query = new URLSearchParams(window.location.search);
        const authError = query.get("auth_error");
        if (authError === "cancelled") authMessage.textContent = "Sign-in was cancelled.";
        else if (authError) authMessage.textContent = "Sign-in could not be completed. Please try again.";
        if (authError) window.history.replaceState(null, "", window.location.pathname);

        const providersResponse = await fetch("/api/auth/providers");
        const providersResult = await providersResponse.json();
        if (!providersResponse.ok) throw new Error(providersResult.error || "Could not load sign-in options.");
        const enabledProviders = new Set(providersResult.providers || []);
        const missingProviderConfig = [];
        document.querySelectorAll("[data-oauth-provider]").forEach((button) => {
          const provider = button.dataset.oauthProvider;
          const enabled = enabledProviders.has(provider);
          button.disabled = !enabled;
          button.title = enabled ? "" : provider === "google"
            ? "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET before starting the app."
            : "Set MICROSOFT_CLIENT_ID and MICROSOFT_CLIENT_SECRET before starting the app.";
          if (!enabled) {
            missingProviderConfig.push(provider === "google"
              ? "Google: set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET"
              : "Microsoft: set MICROSOFT_CLIENT_ID and MICROSOFT_CLIENT_SECRET");
          }
        });
        document.getElementById("oauth-setup-note").textContent = missingProviderConfig.length
          ? "To enable sign-in, configure " + missingProviderConfig.join("; ") + " and restart the app."
          : "";

        const response = await fetch("/api/auth/session");
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Could not check your sign-in status.");
        const currentPath = window.location.pathname;
        if (result.authenticated && currentPath !== "/" && currentPath !== "/index.html") {
          showAuthenticatedUser(result.user, currentPath !== "/tutor");
        } else if (currentPath === "/tutor") {
          showAuth("login", true);
        } else if (currentPath === "/login") {
          showAuth("login", false);
        } else if (currentPath === "/register") {
          showAuth("register", false);
        } else {
          showPortfolio(false);
        }
        if (!result.authenticated && currentPath === "/login" && authError) {
          authMessage.textContent = authError === "cancelled"
            ? "Sign-in was cancelled."
            : "Sign-in could not be completed. Please try again.";
        }
      } catch (error) {
        const currentPath = window.location.pathname;
        if (currentPath === "/login") showAuth("login", false);
        else if (currentPath === "/register") showAuth("register", false);
        else if (currentPath === "/tutor") showAuth("login", false);
        else showPortfolio(false);
        authMessage.textContent = error.message;
      }
    }

    function base64UrlToBuffer(value) {
      const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
      const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
      const bytes = new Uint8Array(binary.length);
      for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
      return bytes.buffer;
    }

    function bufferToBase64Url(value) {
      const bytes = new Uint8Array(value);
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    }

    function credentialToJson(credential) {
      const response = credential.response;
      const result = {
        id: credential.id,
        rawId: bufferToBase64Url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bufferToBase64Url(response.clientDataJSON)
        },
        clientExtensionResults: credential.getClientExtensionResults()
      };
      if (response.attestationObject) {
        result.response.attestationObject = bufferToBase64Url(response.attestationObject);
        result.response.transports = response.getTransports ? response.getTransports() : [];
      } else {
        result.response.authenticatorData = bufferToBase64Url(response.authenticatorData);
        result.response.signature = bufferToBase64Url(response.signature);
        result.response.userHandle = response.userHandle ? bufferToBase64Url(response.userHandle) : null;
      }
      return result;
    }

    function prepareCreationOptions(options) {
      options.challenge = base64UrlToBuffer(options.challenge);
      options.user.id = base64UrlToBuffer(options.user.id);
      options.excludeCredentials = (options.excludeCredentials || []).map((item) => {
        return Object.assign({}, item, { id: base64UrlToBuffer(item.id) });
      });
      return options;
    }

    function prepareRequestOptions(options) {
      options.challenge = base64UrlToBuffer(options.challenge);
      options.allowCredentials = (options.allowCredentials || []).map((item) => {
        return Object.assign({}, item, { id: base64UrlToBuffer(item.id) });
      });
      return options;
    }

    function requirePasskeySupport() {
      if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential) {
        throw new Error("Passkeys require a modern browser on localhost or a secure HTTPS origin.");
      }
    }

    document.querySelectorAll("[data-auth-view]").forEach((button) => {
      button.addEventListener("click", () => setAuthView(button.dataset.authView, true));
    });

    document.querySelectorAll("[data-oauth-provider]").forEach((button) => {
      button.addEventListener("click", () => {
        window.location.assign("/oauth/" + encodeURIComponent(button.dataset.oauthProvider) + "/start");
      });
    });

    loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      authMessage.textContent = "";
      const fields = new FormData(loginForm);
      try {
        const result = await postJson("/api/login", {
          email: fields.get("email"),
          password: fields.get("password")
        });
        showAuthenticatedUser(result.user);
        loginForm.reset();
      } catch (error) {
        authMessage.textContent = error.message;
      }
    });

    registerForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      authMessage.textContent = "";
      const fields = new FormData(registerForm);
      try {
        const result = await postJson("/api/register", {
          email: fields.get("email"),
          password: fields.get("password")
        });
        showAuthenticatedUser(result.user);
        registerForm.reset();
      } catch (error) {
        authMessage.textContent = error.message;
      }
    });

    document.getElementById("passkey-login").addEventListener("click", async () => {
      authMessage.textContent = "";
      try {
        requirePasskeySupport();
        const email = loginForm.elements.email.value;
        const ceremony = await postJson("/api/passkey/login/options", { email });
        const credential = await navigator.credentials.get({
          publicKey: prepareRequestOptions(ceremony.options)
        });
        if (!credential) throw new Error("Passkey sign-in was cancelled.");
        const result = await postJson("/api/passkey/login/verify", {
          challenge_id: ceremony.challenge_id,
          credential: credentialToJson(credential)
        });
        showAuthenticatedUser(result.user);
      } catch (error) {
        authMessage.textContent = error.message;
      }
    });

    document.getElementById("add-passkey").addEventListener("click", async () => {
      const accountMessage = document.getElementById("account-message");
      accountMessage.textContent = "";
      try {
        requirePasskeySupport();
        const ceremony = await postJson("/api/passkey/register/options");
        const credential = await navigator.credentials.create({
          publicKey: prepareCreationOptions(ceremony.options)
        });
        if (!credential) throw new Error("Passkey creation was cancelled.");
        await postJson("/api/passkey/register/verify", {
          challenge_id: ceremony.challenge_id,
          credential: credentialToJson(credential)
        });
        document.getElementById("add-passkey").textContent = "Add another passkey";
        accountMessage.textContent = "Passkey added to your account.";
      } catch (error) {
        accountMessage.textContent = error.message;
      }
    });

    document.getElementById("sign-out").addEventListener("click", async () => {
      try {
        await postJson("/api/logout");
        if (statusTimer !== null) {
          window.clearInterval(statusTimer);
          statusTimer = null;
        }
        activeUser = null;
        messages.length = 0;
        showWelcome();
        showPortfolio(true);
      } catch (error) {
        document.getElementById("account-message").textContent = error.message;
      }
    });

    const chatArea = document.getElementById("chat-area");
    const chatInner = document.getElementById("chat-inner");
    const scrollToLatestButton = document.getElementById("scroll-to-latest");
    const composer = document.getElementById("composer");
    const promptInput = document.getElementById("prompt");
    const sendButton = document.getElementById("send-button");
    const stopButton = document.getElementById("stop-button");
    const modelSelect = document.getElementById("model-select");
    const statusText = document.getElementById("status-text");
    const statusLight = document.getElementById("status-light");
    const sidebar = document.getElementById("sidebar");
    const welcomeTemplate = document.getElementById("welcome").cloneNode(true);
    const messages = [];
    const responseData = new WeakMap();
    let sending = false;
    let activeRequestController = null;
    let followLatest = true;
    let scrollToLatestRequested = false;

    function updateScrollControls() {
      const distanceFromLatest = chatArea.scrollHeight - chatArea.clientHeight - chatArea.scrollTop;
      const atLatest = distanceFromLatest <= 64;
      if (atLatest) {
        followLatest = true;
        scrollToLatestRequested = false;
      } else if (!scrollToLatestRequested) {
        followLatest = false;
      }
      scrollToLatestButton.hidden = chatArea.scrollHeight <= chatArea.clientHeight + 20 || atLatest;
    }

    function scrollToLatest(behavior) {
      followLatest = true;
      scrollToLatestRequested = behavior === "smooth";
      if (behavior === "smooth") {
        chatArea.scrollTo({ top: chatArea.scrollHeight, behavior: "smooth" });
      } else {
        chatArea.scrollTop = chatArea.scrollHeight;
      }
      updateScrollControls();
    }

    chatArea.addEventListener("scroll", updateScrollControls, { passive: true });
    scrollToLatestButton.addEventListener("click", () => scrollToLatest("smooth"));
    window.addEventListener("resize", updateScrollControls);

    function setStatus(text, online) {
      statusText.textContent = text;
      statusLight.classList.toggle("online", online);
      statusLight.classList.toggle("offline", !online);
    }

    function showWelcome() {
      followLatest = true;
      scrollToLatestRequested = false;
      chatInner.replaceChildren(welcomeTemplate.cloneNode(true));
      updateScrollControls();
    }

    function addMessage(role, text, isError) {
      const welcome = document.getElementById("welcome");
      if (welcome) welcome.hidden = true;
      const row = document.createElement("article");
      row.className = "message " + role + (isError ? " error" : "");
      const avatar = document.createElement("span");
      avatar.className = "message-avatar";
      avatar.textContent = role === "user" ? "ME" : "J";
      const bubble = document.createElement("div");
      bubble.className = "bubble";
      if (role === "assistant" && !isError) renderMarkdown(bubble, text);
      else bubble.textContent = text;
      if (role === "user") {
        row.append(bubble, avatar);
      } else if (!isError) {
        const content = document.createElement("div");
        content.className = "assistant-content";
        content.appendChild(bubble);
        row.append(avatar, content);
      } else {
        row.append(avatar, bubble);
      }
      chatInner.appendChild(row);
      if (followLatest) scrollToLatest("auto");
      else updateScrollControls();
      return row;
    }

    function addResponseActions(row, record) {
      const actions = document.createElement("div");
      actions.className = "response-actions";
      const regenerate = document.createElement("button");
      regenerate.className = "response-action regenerate";
      regenerate.type = "button";
      regenerate.dataset.responseAction = "regenerate";
      regenerate.textContent = "Regenerate";
      regenerate.setAttribute("aria-label", "Regenerate this response");
      for (const [rating, label, icon] of [
        ["like", "Like this response", "👍"],
        ["dislike", "Dislike this response", "👎"]
      ]) {
        const button = document.createElement("button");
        button.className = "response-action";
        button.type = "button";
        button.dataset.responseAction = rating;
        button.textContent = icon;
        button.title = label;
        button.setAttribute("aria-label", label);
        button.setAttribute("aria-pressed", String(record.rating === rating));
        actions.appendChild(button);
      }
      actions.prepend(regenerate);
      row.querySelector(".assistant-content").appendChild(actions);
      responseData.set(row, record);
    }

    function setGenerating(isGenerating) {
      sending = isGenerating;
      sendButton.hidden = isGenerating;
      stopButton.hidden = !isGenerating;
      promptInput.disabled = isGenerating;
      document.querySelectorAll(".response-action").forEach((button) => {
        button.disabled = isGenerating;
      });
    }

    function renderMarkdown(target, markdown) {
      const inlinePattern = /\*\*([\s\S]+?)\*\*|__([\s\S]+?)__|`([^`\n]+)`|\*([^*\n]+)\*|_([^_\n]+)_/g;
      let position = 0;
      let match;
      target.replaceChildren();
      while ((match = inlinePattern.exec(markdown)) !== null) {
        if (match.index > position) {
          target.appendChild(document.createTextNode(markdown.slice(position, match.index)));
        }
        const tag = match[1] !== undefined || match[2] !== undefined
          ? "strong"
          : match[3] !== undefined ? "code" : "em";
        const content = match[1] || match[2] || match[3] || match[4] || match[5];
        const element = document.createElement(tag);
        element.textContent = content;
        target.appendChild(element);
        position = inlinePattern.lastIndex;
      }
      if (position < markdown.length) {
        target.appendChild(document.createTextNode(markdown.slice(position)));
      }
    }

    function addTyping() {
      const row = addMessage("assistant", "");
      const indicator = document.createElement("span");
      indicator.className = "typing-indicator";
      const label = document.createElement("span");
      label.textContent = "JOD AI is thinking";
      const dots = document.createElement("span");
      dots.className = "typing-dots";
      dots.setAttribute("aria-hidden", "true");
      for (let i = 0; i < 3; i += 1) dots.appendChild(document.createElement("i"));
      indicator.append(label, dots);
      row.querySelector(".bubble").appendChild(indicator);
      return row;
    }

    async function checkOllama() {
      try {
        const response = await fetch("http://127.0.0.1:11434/api/tags");
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Ollama is unavailable.");
        const models = Array.isArray(data.models) ? data.models : [];
        const modelIsInstalled = models.some((model) =>
          model && (model.name === "llama3.2" || model.name === "llama3.2:latest")
        );
        modelSelect.replaceChildren();
        const option = document.createElement("option");
        option.value = "llama3.2";
        option.textContent = "Llama 3.2 (local)";
        modelSelect.appendChild(option);
        modelSelect.disabled = !modelIsInstalled;
        if (!modelIsInstalled) throw new Error("Run `ollama pull llama3.2` on this computer before chatting.");
        document.getElementById("toast").textContent = "";
        setStatus("Ollama ready · local", true);
      } catch (error) {
        modelSelect.replaceChildren();
        const option = document.createElement("option");
        option.textContent = "Ollama unavailable";
        modelSelect.appendChild(option);
        modelSelect.disabled = true;
        setStatus("Ollama offline", false);
        document.getElementById("toast").textContent =
          error instanceof TypeError
            ? "Cannot reach local Ollama. Start Ollama and allow this site's origin in OLLAMA_ORIGINS."
            : error.message;
      }
    }

    async function sendMessage(text) {
      if (!text.trim() || sending) return;
      if (modelSelect.disabled || !modelSelect.value) {
        document.getElementById("toast").textContent = "Install and start Ollama with the llama3.2 model before chatting.";
        return;
      }
      document.getElementById("toast").textContent = "";
      followLatest = true;
      scrollToLatestRequested = false;
      messages.push({ role: "user", content: text });
      addMessage("user", text);
      promptInput.value = "";
      promptInput.style.height = "auto";
      await generateResponse(getRecentContext(), null);
    }

    async function regenerateResponse(row) {
      if (sending) return;
      const record = responseData.get(row);
      if (record) await generateResponse(record.context, record);
    }

    async function generateResponse(context, existingRecord) {
      if (sending) return;
      setGenerating(true);
      document.getElementById("toast").textContent = "";
      activeRequestController = new AbortController();
      const previousContent = existingRecord ? existingRecord.message.content : "";
      const typing = existingRecord ? null : addTyping();
      const answerState = {
        row: existingRecord ? existingRecord.row : null,
        bubble: existingRecord ? existingRecord.row.querySelector(".bubble") : null,
        content: "",
        frame: null
      };
      if (existingRecord) {
        existingRecord.row.querySelector(".response-actions").remove();
        answerState.row.classList.add("streaming");
        answerState.bubble.replaceChildren();
      }
      const renderStreamedAnswer = () => {
        if (!answerState.bubble) return;
        renderMarkdown(answerState.bubble, answerState.content);
        if (followLatest) scrollToLatest("auto");
        else updateScrollControls();
      };
      const flushStreamedAnswer = () => {
        if (answerState.frame !== null) {
          window.cancelAnimationFrame(answerState.frame);
          answerState.frame = null;
        }
        renderStreamedAnswer();
        if (answerState.row) answerState.row.classList.remove("streaming");
      };
      setStatus("Model is thinking…", true);
      try {
        const response = await fetch("http://127.0.0.1:11434/api/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            model: modelSelect.value,
            messages: [
              {
                role: "system",
                content: "You are JOD Cyber Tutor, a patient cybersecurity course assistant. Teach cybersecurity for defensive, authorized, educational purposes, including threat modeling, secure configuration, secure coding, cryptography fundamentals, log analysis, incident response, privacy, and risk management. Use fictional examples and authorized labs. Do not provide operational instructions that enable compromising real systems, credential theft, malware deployment, stealth, unauthorized access, exfiltration, or destructive activity. Briefly decline such requests and redirect to defensive detection, prevention, incident response, or harmless isolated-lab explanations."
              },
              ...context
            ],
            stream: true,
            options: { num_predict: 384 }
          }),
          signal: activeRequestController.signal
        });
        if (!response.ok) {
          const error = await response.json();
          throw new Error(error.error || "The model could not complete this request.");
        }
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let streamError = "";
        const processLine = (line) => {
          if (!line.trim()) return;
          const event = JSON.parse(line);
          if (typeof event.error === "string") streamError = event.error;
          const token = event.message && typeof event.message.content === "string"
            ? event.message.content
            : "";
          if (token) {
            if (!answerState.row) {
              typing.remove();
              answerState.row = addMessage("assistant", "");
              answerState.row.classList.add("streaming");
              answerState.bubble = answerState.row.querySelector(".bubble");
            }
            answerState.content += token;
            if (answerState.frame === null) {
              answerState.frame = window.requestAnimationFrame(() => {
                answerState.frame = null;
                renderStreamedAnswer();
              });
            }
          }
        };
        while (true) {
          const part = await reader.read();
          buffer += decoder.decode(part.value || new Uint8Array(), { stream: !part.done });
          let newline = buffer.indexOf("\n");
          while (newline !== -1) {
            processLine(buffer.slice(0, newline));
            buffer = buffer.slice(newline + 1);
            newline = buffer.indexOf("\n");
          }
          if (part.done) break;
        }
        if (buffer.trim()) processLine(buffer);
        if (typing) typing.remove();
        flushStreamedAnswer();
        if (streamError) throw new Error(streamError);
        if (!answerState.content.trim()) throw new Error("The model returned an empty response. Try again.");
        const answerMessage = existingRecord ? existingRecord.message : { role: "assistant", content: "" };
        answerMessage.content = answerState.content;
        const record = existingRecord || { row: answerState.row, message: answerMessage, context, rating: null };
        record.rating = null;
        if (!existingRecord) messages.push(answerMessage);
        addResponseActions(answerState.row, record);
        setStatus("Ollama ready · local", true);
      } catch (error) {
        const interrupted = error.name === "AbortError";
        if (typing) typing.remove();
        flushStreamedAnswer();
        if (interrupted) {
          if (answerState.content.trim()) {
            const answerMessage = existingRecord ? existingRecord.message : { role: "assistant", content: "" };
            answerMessage.content = answerState.content;
            const record = existingRecord || { row: answerState.row, message: answerMessage, context, rating: null };
            record.rating = null;
            if (!existingRecord) messages.push(answerMessage);
            addResponseActions(answerState.row, record);
          } else if (existingRecord) {
            answerState.bubble.textContent = previousContent;
            renderMarkdown(answerState.bubble, previousContent);
            addResponseActions(answerState.row, existingRecord);
          }
          setStatus("Generation stopped", true);
        } else if (existingRecord) {
          answerState.bubble.textContent = previousContent;
          renderMarkdown(answerState.bubble, previousContent);
          addResponseActions(answerState.row, existingRecord);
          document.getElementById("toast").textContent = error.message;
          setStatus("Response failed", false);
        } else {
          addMessage("assistant", error.message, true);
          setStatus("Response failed", false);
        }
      } finally {
        activeRequestController = null;
        setGenerating(false);
        promptInput.focus();
      }
    }

    const MAX_CONTEXT_MESSAGES = 12;
    const MAX_CONTEXT_CHARS = 14000;
    function getRecentContext() {
      const context = [];
      let characters = 0;
      for (let index = messages.length - 1; index >= 0; index -= 1) {
        const message = messages[index];
        if (context.length >= MAX_CONTEXT_MESSAGES || characters + message.content.length > MAX_CONTEXT_CHARS) break;
        context.unshift(message);
        characters += message.content.length;
      }
      return context;
    }

    composer.addEventListener("submit", (event) => {
      event.preventDefault();
      sendMessage(promptInput.value.trim());
    });

    stopButton.addEventListener("click", () => {
      if (activeRequestController) activeRequestController.abort();
    });

    document.addEventListener("click", (event) => {
      const action = event.target.closest("[data-response-action]");
      if (!action || sending) return;
      const row = action.closest(".message.assistant");
      const record = responseData.get(row);
      if (!record) return;
      if (action.dataset.responseAction === "regenerate") {
        regenerateResponse(row);
        return;
      }
      const rating = action.dataset.responseAction;
      record.rating = record.rating === rating ? null : rating;
      row.querySelectorAll('[data-response-action="like"], [data-response-action="dislike"]').forEach((button) => {
        button.setAttribute("aria-pressed", String(button.dataset.responseAction === record.rating));
      });
    });

    promptInput.addEventListener("input", () => {
      promptInput.style.height = "auto";
      promptInput.style.height = Math.min(promptInput.scrollHeight, 150) + "px";
    });

    promptInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        composer.requestSubmit();
      }
    });

    document.addEventListener("click", (event) => {
      const starter = event.target.closest("[data-prompt]");
      if (!starter) return;
      promptInput.value = starter.dataset.prompt;
      promptInput.focus();
      promptInput.style.height = "auto";
      promptInput.style.height = Math.min(promptInput.scrollHeight, 150) + "px";
      sidebar.classList.remove("open");
    });

    if (window.matchMedia("(hover: hover) and (pointer: fine)").matches
      && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      document.querySelectorAll(".starter").forEach((card) => {
        card.addEventListener("pointermove", (event) => {
          const bounds = card.getBoundingClientRect();
          const x = (event.clientX - bounds.left) / bounds.width - 0.5;
          const y = (event.clientY - bounds.top) / bounds.height - 0.5;
          card.style.setProperty("--tilt-x", (x * 5).toFixed(2) + "deg");
          card.style.setProperty("--tilt-y", (y * -5).toFixed(2) + "deg");
        });
        card.addEventListener("pointerleave", () => {
          card.style.removeProperty("--tilt-x");
          card.style.removeProperty("--tilt-y");
        });
      });
    }

    document.getElementById("new-chat").addEventListener("click", () => {
      if (sending) return;
      messages.length = 0;
      showWelcome();
      sidebar.classList.remove("open");
      promptInput.focus();
    });

    document.getElementById("clear-chat").addEventListener("click", () => {
      if (sending) return;
      messages.length = 0;
      showWelcome();
      document.getElementById("toast").textContent = "";
    });

    document.getElementById("menu-button").addEventListener("click", () => {
      sidebar.classList.toggle("open");
    });

    window.addEventListener("popstate", () => {
      const path = window.location.pathname;
      if (path === "/login") showAuth("login", false);
      else if (path === "/register") showAuth("register", false);
      else if (path === "/tutor" && activeUser) showAuthenticatedUser(activeUser, false);
      else if (path === "/tutor") showAuth("login", true);
      else showPortfolio(false);
    });

    const portfolio = document.getElementById("portfolio-screen");
    portfolio.classList.add("motion-ready");
    if ("IntersectionObserver" in window
      && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      const revealObserver = new IntersectionObserver((entries, observer) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      }, { threshold: 0.14 });
      portfolio.querySelectorAll(".reveal").forEach((element) => revealObserver.observe(element));
    } else {
      portfolio.querySelectorAll(".reveal").forEach((element) => element.classList.add("is-visible"));
    }
    if (window.matchMedia("(hover: hover) and (pointer: fine)").matches
      && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      portfolio.querySelectorAll(".landing-card, .visual-core").forEach((element) => {
        element.addEventListener("pointermove", (event) => {
          const bounds = element.getBoundingClientRect();
          element.style.setProperty("--card-x", (event.clientX - bounds.left) + "px");
          element.style.setProperty("--card-y", (event.clientY - bounds.top) + "px");
          element.style.setProperty("--spot-x", (event.clientX - bounds.left) + "px");
          element.style.setProperty("--spot-y", (event.clientY - bounds.top) + "px");
        });
      });
    }

    initializeAuth();
  </script>
</body>
</html>
"""


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _connect_database():
    connection = sqlite3.connect(DATABASE_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(DATA_DIR, 0o700)
    with _connect_database() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS passkeys (
                credential_id BLOB PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                public_key BLOB NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                transports TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash BLOB PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
            CREATE TABLE IF NOT EXISTS challenges (
                id TEXT PRIMARY KEY,
                purpose TEXT NOT NULL,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                session_hash BLOB,
                challenge BLOB NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS challenges_expiry ON challenges(expires_at);
            CREATE TABLE IF NOT EXISTS oauth_transactions (
                state_hash BLOB PRIMARY KEY,
                provider TEXT NOT NULL,
                code_verifier TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS oauth_transactions_expiry ON oauth_transactions(expires_at);
            CREATE TABLE IF NOT EXISTS oauth_accounts (
                provider TEXT NOT NULL,
                subject TEXT NOT NULL,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                email TEXT,
                email_verified INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, subject)
            );
            """
        )
        connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
        connection.execute("DELETE FROM challenges WHERE expires_at <= ?", (int(time.time()),))
        connection.execute("DELETE FROM oauth_transactions WHERE expires_at <= ?", (int(time.time()),))
    if os.name != "nt":
        os.chmod(DATABASE_PATH, 0o600)


def _normalize_email(value):
    if not isinstance(value, str):
        raise RequestError(400, "Enter a valid email address.")
    email = value.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise RequestError(400, "Enter a valid email address.")
    return email


def _password_bytes(value, creating=False):
    if not isinstance(value, str):
        raise RequestError(400, "Enter a valid password.")
    if creating and len(value) < 12:
        raise RequestError(400, "Use a password with at least 12 characters.")
    if len(value) > 1024:
        raise RequestError(400, "Password must not exceed 1,024 characters.")
    return value.encode("utf-8")


def _password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password, salt, PASSWORD_ITERATIONS)


class JODCyberHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            path = urlsplit(self.path).path
            if path in ("/", "/index.html", "/login", "/register", "/tutor"):
                self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/jod-ai-mark.svg":
                try:
                    logo = LOGO_PATH.read_bytes()
                except OSError as error:
                    print("Brand logo error: %s" % error)
                    self._send_json(500, {"error": "The JOD AI logo could not be loaded."})
                else:
                    self._send(200, logo, "image/svg+xml; charset=utf-8")
            elif path == "/api/auth/providers":
                self._send_json(200, {"providers": self._enabled_oauth_providers()})
            elif path == "/api/auth/session":
                user = self._current_user()
                self._send_json(
                    200,
                    {
                        "authenticated": bool(user),
                        "user": self._public_user(user) if user else None,
                    },
                )
            elif path == "/api/status":
                self._require_user()
                self._get_status()
            elif path in ("/oauth/google/start", "/oauth/microsoft/start"):
                self._start_oauth(path.split("/")[2])
            elif path in ("/oauth/google/callback", "/oauth/microsoft/callback"):
                provider = path.split("/")[2]
                try:
                    self._complete_oauth(provider, parse_qs(urlsplit(self.path).query))
                except RequestError as error:
                    print("OAuth %s sign-in failed: %s" % (provider, error.message))
                    self._redirect(
                        "/login?auth_error=failed",
                        [("Set-Cookie", self._clear_oauth_state_cookie(provider))],
                    )
            else:
                self._send_json(404, {"error": "Not found."})
        except RequestError as error:
            self._send_json(error.status, {"error": error.message})
        except sqlite3.Error as error:
            print("Authentication database error: %s" % error)
            self._send_json(500, {"error": "The authentication database could not complete the request."})

    def do_POST(self):
        try:
            self._require_same_origin()
            path = urlsplit(self.path).path
            if path == "/api/register":
                self._register()
            elif path == "/api/login":
                self._login()
            elif path == "/api/logout":
                self._require_user()
                self._delete_current_session()
                self._send_json(
                    200,
                    {"ok": True},
                    [("Set-Cookie", self._session_cookie("", clear=True))],
                )
            elif path == "/api/passkey/register/options":
                self._passkey_registration_options()
            elif path == "/api/passkey/register/verify":
                self._verify_passkey_registration()
            elif path == "/api/passkey/login/options":
                self._passkey_authentication_options()
            elif path == "/api/passkey/login/verify":
                self._verify_passkey_authentication()
            elif path == "/api/chat":
                self._require_user()
                data = self._read_json()
                model, messages = self._validate_chat(data)
                self._chat(model, messages)
            else:
                self._send_json(404, {"error": "Not found."})
        except RequestError as error:
            self._send_json(error.status, {"error": error.message})
        except (BrokenPipeError, ConnectionResetError):
            return
        except sqlite3.Error as error:
            print("Authentication database error: %s" % error)
            self._send_json(500, {"error": "The authentication database could not complete the request."})

    def _require_same_origin(self):
        if self.headers.get("Origin") != RP_ORIGIN:
            raise RequestError(403, "This request must come from the local application.")

    @staticmethod
    def _public_user(user):
        return {
            "email": user["email"],
            "has_passkey": bool(user["has_passkey"]),
        }

    @staticmethod
    def _enabled_oauth_providers():
        providers = []
        if GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
            providers.append("google")
        if MICROSOFT_CLIENT_ID and MICROSOFT_CLIENT_SECRET:
            providers.append("microsoft")
        return providers

    @staticmethod
    def _oauth_config(provider):
        if provider == "google":
            if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
                raise RequestError(503, "Google sign-in is not configured.")
            return {
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                "token_endpoint": "https://oauth2.googleapis.com/token",
                "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
                "scope": "openid email profile",
            }
        if provider == "microsoft":
            if not MICROSOFT_CLIENT_ID or not MICROSOFT_CLIENT_SECRET:
                raise RequestError(503, "Microsoft sign-in is not configured.")
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", MICROSOFT_TENANT_ID):
                raise RequestError(500, "Microsoft sign-in has an invalid tenant configuration.")
            tenant = quote(MICROSOFT_TENANT_ID, safe="")
            endpoint = "https://login.microsoftonline.com/%s/oauth2/v2.0" % tenant
            return {
                "client_id": MICROSOFT_CLIENT_ID,
                "client_secret": MICROSOFT_CLIENT_SECRET,
                "authorization_endpoint": endpoint + "/authorize",
                "token_endpoint": endpoint + "/token",
                "userinfo_endpoint": "https://graph.microsoft.com/oidc/userinfo",
                "scope": "openid profile email",
            }
        raise RequestError(404, "Sign-in provider not found.")

    def _start_oauth(self, provider):
        config = self._oauth_config(provider)
        state = secrets.token_urlsafe(32)
        state_hash = hashlib.sha256(state.encode("ascii")).digest()
        verifier = secrets.token_urlsafe(48)
        expires_at = int(time.time()) + OAUTH_STATE_SECONDS
        with _connect_database() as connection:
            connection.execute("DELETE FROM oauth_transactions WHERE expires_at <= ?", (int(time.time()),))
            connection.execute(
                "INSERT INTO oauth_transactions(state_hash, provider, code_verifier, expires_at) VALUES (?, ?, ?, ?)",
                (state_hash, provider, verifier, expires_at),
            )
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).decode("ascii").rstrip("=")
        redirect_uri = "%s/oauth/%s/callback" % (RP_ORIGIN, provider)
        query = urlencode(
            {
                "client_id": config["client_id"],
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": config["scope"],
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        self._redirect(
            config["authorization_endpoint"] + "?" + query,
            [("Set-Cookie", self._oauth_state_cookie(provider, state))],
        )

    def _consume_oauth_transaction(self, provider, state):
        if not isinstance(state, str) or not state or len(state) > 200:
            raise RequestError(400, "The sign-in request expired. Please try again.")
        state_hash = hashlib.sha256(state.encode("utf-8")).digest()
        with _connect_database() as connection:
            connection.execute("BEGIN IMMEDIATE")
            transaction = connection.execute(
                """
                SELECT code_verifier FROM oauth_transactions
                WHERE state_hash = ? AND provider = ? AND expires_at > ?
                """,
                (state_hash, provider, int(time.time())),
            ).fetchone()
            if not transaction:
                raise RequestError(400, "The sign-in request expired. Please try again.")
            connection.execute("DELETE FROM oauth_transactions WHERE state_hash = ?", (state_hash,))
        return transaction["code_verifier"]

    @staticmethod
    def _oauth_json_request(url, data=None, headers=None):
        request = Request(
            url,
            data=urlencode(data).encode("utf-8") if data is not None else None,
            headers=headers or {},
            method="POST" if data is not None else "GET",
        )
        if data is not None:
            request.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with urlopen(request, timeout=15) as response:
                content = response.read(65_537)
        except HTTPError as error:
            raise RequestError(502, "The sign-in provider rejected the request.") from error
        except (URLError, TimeoutError) as error:
            raise RequestError(502, "The sign-in provider could not be reached.") from error
        if len(content) > 65_536:
            raise RequestError(502, "The sign-in provider returned an oversized response.")
        try:
            result = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RequestError(502, "The sign-in provider returned an invalid response.") from error
        if not isinstance(result, dict):
            raise RequestError(502, "The sign-in provider returned an invalid response.")
        return result

    def _complete_oauth(self, provider, query):
        config = self._oauth_config(provider)
        states = query.get("state", [])
        state = states[0] if len(states) == 1 else None
        cookie_state = self._oauth_state_from_cookie(provider)
        if (
            not isinstance(state, str)
            or not cookie_state
            or not hmac.compare_digest(state, cookie_state)
        ):
            raise RequestError(400, "The sign-in request could not be verified. Please try again.")
        verifier = self._consume_oauth_transaction(provider, state)
        if query.get("error"):
            self._redirect(
                "/login?auth_error=cancelled",
                [("Set-Cookie", self._clear_oauth_state_cookie(provider))],
            )
            return
        codes = query.get("code", [])
        if len(codes) != 1 or not codes[0] or len(codes[0]) > 4096:
            raise RequestError(400, "The sign-in provider returned an invalid authorization code.")
        redirect_uri = "%s/oauth/%s/callback" % (RP_ORIGIN, provider)
        token_result = self._oauth_json_request(
            config["token_endpoint"],
            {
                "grant_type": "authorization_code",
                "code": codes[0],
                "redirect_uri": redirect_uri,
                "client_id": config["client_id"],
                "client_secret": config["client_secret"],
                "code_verifier": verifier,
            },
        )
        access_token = token_result.get("access_token")
        if not isinstance(access_token, str) or not access_token or len(access_token) > 16_384:
            raise RequestError(502, "The sign-in provider returned an invalid access token.")
        profile = self._oauth_json_request(
            config["userinfo_endpoint"],
            headers={"Authorization": "Bearer " + access_token, "Accept": "application/json"},
        )
        subject = profile.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 255:
            raise RequestError(502, "The sign-in provider returned an invalid account identifier.")
        email = profile.get("email")
        if email is not None:
            try:
                email = _normalize_email(email)
            except RequestError as error:
                raise RequestError(502, "The sign-in provider returned an invalid email address.") from error
        email_verified = provider == "google" and profile.get("email_verified") is True
        if provider == "google" and not email_verified:
            raise RequestError(401, "Google did not confirm the account email address.")
        user_id = self._get_or_create_oauth_user(provider, subject, email, email_verified)
        self._create_session(
            user_id,
            redirect=True,
            headers=[("Set-Cookie", self._clear_oauth_state_cookie(provider))],
        )

    @staticmethod
    def _oauth_state_cookie(provider, state):
        secure = "; Secure" if RP_ORIGIN.startswith("https://") else ""
        return "jod_oauth_state_%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax%s" % (
            provider,
            state,
            OAUTH_STATE_SECONDS,
            secure,
        )

    @staticmethod
    def _clear_oauth_state_cookie(provider):
        secure = "; Secure" if RP_ORIGIN.startswith("https://") else ""
        return "jod_oauth_state_%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax%s" % (provider, secure)

    def _oauth_state_from_cookie(self, provider):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get("jod_oauth_state_%s" % provider)
        return morsel.value if morsel else None

    @staticmethod
    def _get_or_create_oauth_user(provider, subject, email, email_verified):
        with _connect_database() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT user_id FROM oauth_accounts WHERE provider = ? AND subject = ?",
                (provider, subject),
            ).fetchone()
            if existing:
                connection.execute(
                    "UPDATE oauth_accounts SET email = ?, email_verified = ? WHERE provider = ? AND subject = ?",
                    (email, int(email_verified), provider, subject),
                )
                return existing["user_id"]
            user = None
            if provider == "google" and email_verified and email:
                user = connection.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            user_id = user["id"] if user else str(uuid.uuid4())
            if not user:
                internal_email = "%s+%s@oauth.invalid" % (
                    provider,
                    hashlib.sha256(subject.encode("utf-8")).hexdigest()[:32],
                )
                salt = secrets.token_bytes(16)
                password_hash = _password_hash(secrets.token_bytes(32), salt)
                connection.execute(
                    """
                    INSERT INTO users(id, email, password_salt, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (user_id, internal_email, salt, password_hash, int(time.time())),
                )
            connection.execute(
                "INSERT INTO oauth_accounts(provider, subject, user_id, email, email_verified) VALUES (?, ?, ?, ?, ?)",
                (provider, subject, user_id, email, int(email_verified)),
            )
        return user_id

    def _redirect(self, location, headers=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        for name, value in headers or []:
            self.send_header(name, value)
        self.end_headers()

    def _session_token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _current_user(self):
        token = self._session_token()
        if not token:
            return None
        token_hash = hashlib.sha256(token.encode("ascii", "ignore")).digest()
        with _connect_database() as connection:
            row = connection.execute(
                """
                SELECT users.id, COALESCE(
                    (SELECT email FROM oauth_accounts
                     WHERE oauth_accounts.user_id = users.id AND email IS NOT NULL
                     ORDER BY email_verified DESC LIMIT 1),
                    (SELECT provider || ' account' FROM oauth_accounts
                     WHERE oauth_accounts.user_id = users.id LIMIT 1),
                    users.email
                ) AS email, EXISTS(
                    SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id
                ) AS has_passkey, sessions.token_hash
                FROM sessions JOIN users ON users.id = sessions.user_id
                WHERE sessions.token_hash = ? AND sessions.expires_at > ?
                """,
                (token_hash, int(time.time())),
            ).fetchone()
        return row

    def _require_user(self):
        user = self._current_user()
        if not user:
            raise RequestError(401, "Please sign in to continue.")
        return user

    @staticmethod
    def _session_cookie(token, clear=False):
        secure = "; Secure" if RP_ORIGIN.startswith("https://") else ""
        if clear:
            return "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict%s" % (SESSION_COOKIE, secure)
        return "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict%s" % (
            SESSION_COOKIE,
            token,
            SESSION_SECONDS,
            secure,
        )

    def _create_session(self, user_id, redirect=False, headers=None):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).digest()
        expires_at = int(time.time()) + SESSION_SECONDS
        with _connect_database() as connection:
            connection.execute(
                "INSERT INTO sessions(token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (token_hash, user_id, expires_at),
            )
            connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))
        user = self._user_by_id(user_id)
        if redirect:
            redirect_headers = [("Set-Cookie", self._session_cookie(token))]
            redirect_headers.extend(headers or [])
            self._redirect(
                "/tutor",
                redirect_headers,
            )
            return
        self._send_json(
            200,
            {"ok": True, "user": self._public_user(user)},
            [("Set-Cookie", self._session_cookie(token))],
        )

    def _user_by_id(self, user_id):
        with _connect_database() as connection:
            user = connection.execute(
                """
                SELECT users.id, COALESCE(
                    (SELECT email FROM oauth_accounts
                     WHERE oauth_accounts.user_id = users.id AND email IS NOT NULL
                     ORDER BY email_verified DESC LIMIT 1),
                    (SELECT provider || ' account' FROM oauth_accounts
                     WHERE oauth_accounts.user_id = users.id LIMIT 1),
                    users.email
                ) AS email, EXISTS(
                    SELECT 1 FROM passkeys WHERE passkeys.user_id = users.id
                ) AS has_passkey
                FROM users WHERE users.id = ?
                """,
                (user_id,),
            ).fetchone()
        if not user:
            raise RequestError(401, "Your account could not be loaded. Please sign in again.")
        return user

    def _register(self):
        data = self._read_json()
        email = _normalize_email(data.get("email"))
        password = _password_bytes(data.get("password"), creating=True)
        salt = secrets.token_bytes(16)
        user_id = str(uuid.uuid4())
        try:
            with _connect_database() as connection:
                connection.execute(
                    """
                    INSERT INTO users(id, email, password_salt, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (user_id, email, salt, _password_hash(password, salt), int(time.time())),
                )
        except sqlite3.IntegrityError as error:
            raise RequestError(409, "An account with that email already exists.") from error
        self._create_session(user_id)

    def _login(self):
        data = self._read_json()
        email = _normalize_email(data.get("email"))
        password = _password_bytes(data.get("password"))
        with _connect_database() as connection:
            user = connection.execute(
                "SELECT id, password_salt, password_hash FROM users WHERE email = ?",
                (email,),
            ).fetchone()
        if user:
            expected_hash = _password_hash(password, user["password_salt"])
            valid = hmac.compare_digest(expected_hash, user["password_hash"])
        else:
            _password_hash(password, b"jod-cyber-dummy-salt")
            valid = False
        if not valid:
            raise RequestError(401, "Email or password is incorrect.")
        self._create_session(user["id"])

    def _delete_current_session(self):
        token = self._session_token()
        if token:
            token_hash = hashlib.sha256(token.encode("ascii", "ignore")).digest()
            with _connect_database() as connection:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def _store_challenge(self, purpose, user_id, session_hash, challenge):
        challenge_id = secrets.token_urlsafe(24)
        expires_at = int(time.time()) + CHALLENGE_SECONDS
        with _connect_database() as connection:
            connection.execute("DELETE FROM challenges WHERE expires_at <= ?", (int(time.time()),))
            connection.execute(
                """
                INSERT INTO challenges(id, purpose, user_id, session_hash, challenge, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (challenge_id, purpose, user_id, session_hash, challenge, expires_at),
            )
        return challenge_id

    def _consume_challenge(self, challenge_id, purpose, session_hash=None):
        if not isinstance(challenge_id, str) or not challenge_id or len(challenge_id) > 100:
            raise RequestError(400, "The passkey request expired. Please try again.")
        with _connect_database() as connection:
            challenge = connection.execute(
                """
                SELECT user_id, session_hash, challenge FROM challenges
                WHERE id = ? AND purpose = ? AND expires_at > ?
                """,
                (challenge_id, purpose, int(time.time())),
            ).fetchone()
            if (
                not challenge
                or (session_hash is not None and challenge["session_hash"] != session_hash)
                or (session_hash is None and challenge["session_hash"] is not None)
            ):
                raise RequestError(400, "The passkey request expired. Please try again.")
            connection.execute("DELETE FROM challenges WHERE id = ?", (challenge_id,))
        return challenge

    def _passkey_registration_options(self):
        user = self._require_user()
        with _connect_database() as connection:
            credentials = connection.execute(
                "SELECT credential_id FROM passkeys WHERE user_id = ?",
                (user["id"],),
            ).fetchall()
        options = generate_registration_options(
            rp_id=RP_ID,
            rp_name="JOD Cyber Tutor",
            user_id=uuid.UUID(user["id"]).bytes,
            user_name=user["email"],
            user_display_name=user["email"],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=credential["credential_id"])
                for credential in credentials
            ],
        )
        session_hash = user["token_hash"]
        challenge_id = self._store_challenge(
            "register", user["id"], session_hash, options.challenge
        )
        self._send_json(
            200,
            {"challenge_id": challenge_id, "options": json.loads(options_to_json(options))},
        )

    def _validate_credential(self, data, required_response_fields):
        credential = data.get("credential")
        if (
            not isinstance(credential, dict)
            or credential.get("type") != "public-key"
            or not isinstance(credential.get("id"), str)
            or not isinstance(credential.get("rawId"), str)
            or not isinstance(credential.get("response"), dict)
            or any(not isinstance(credential["response"].get(field), str) for field in required_response_fields)
        ):
            raise RequestError(400, "The passkey response is invalid. Please try again.")
        try:
            credential_id = base64url_to_bytes(credential["rawId"])
        except (ValueError, TypeError) as error:
            raise RequestError(400, "The passkey response is invalid. Please try again.") from error
        if not credential_id or len(credential_id) > 1024:
            raise RequestError(400, "The passkey response is invalid. Please try again.")
        return credential, credential_id

    def _verify_passkey_registration(self):
        user = self._require_user()
        data = self._read_json()
        credential, _ = self._validate_credential(
            data, ("attestationObject", "clientDataJSON")
        )
        challenge = self._consume_challenge(
            data.get("challenge_id"), "register", user["token_hash"]
        )
        try:
            verification = verify_registration_response(
                credential=credential,
                expected_challenge=challenge["challenge"],
                expected_origin=RP_ORIGIN,
                expected_rp_id=RP_ID,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, TypeError, KeyError) as error:
            raise RequestError(400, "Passkey verification failed. Please try again.") from error
        transports = credential["response"].get("transports", [])
        if not isinstance(transports, list) or any(not isinstance(item, str) for item in transports):
            transports = []
        try:
            with _connect_database() as connection:
                connection.execute(
                    """
                    INSERT INTO passkeys(credential_id, user_id, public_key, sign_count, transports)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        verification.credential_id,
                        user["id"],
                        verification.credential_public_key,
                        verification.sign_count,
                        json.dumps(transports),
                    ),
                )
        except sqlite3.IntegrityError as error:
            raise RequestError(409, "This passkey is already registered.") from error
        self._send_json(200, {"ok": True, "message": "Passkey added to your account."})

    def _passkey_authentication_options(self):
        data = self._read_json()
        email = _normalize_email(data.get("email"))
        with _connect_database() as connection:
            users = connection.execute(
                """
                SELECT id FROM users WHERE email = ?
                UNION
                SELECT user_id AS id FROM oauth_accounts WHERE email = ?
                """,
                (email, email),
            ).fetchall()
            user = users[0] if len(users) == 1 else None
            credentials = (
                connection.execute(
                    "SELECT credential_id FROM passkeys WHERE user_id = ?",
                    (user["id"],),
                ).fetchall()
                if user
                else []
            )
        if not user or not credentials:
            raise RequestError(400, "Could not start passkey sign-in for that account.")
        options = generate_authentication_options(
            rp_id=RP_ID,
            allow_credentials=[
                PublicKeyCredentialDescriptor(id=credential["credential_id"])
                for credential in credentials
            ],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        challenge_id = self._store_challenge(
            "authenticate", user["id"], None, options.challenge
        )
        self._send_json(
            200,
            {"challenge_id": challenge_id, "options": json.loads(options_to_json(options))},
        )

    def _verify_passkey_authentication(self):
        data = self._read_json()
        credential, credential_id = self._validate_credential(
            data, ("authenticatorData", "clientDataJSON", "signature")
        )
        challenge = self._consume_challenge(
            data.get("challenge_id"), "authenticate"
        )
        with _connect_database() as connection:
            stored = connection.execute(
                """
                SELECT user_id, public_key, sign_count FROM passkeys
                WHERE credential_id = ? AND user_id = ?
                """,
                (credential_id, challenge["user_id"]),
            ).fetchone()
        if not stored:
            raise RequestError(401, "Passkey sign-in could not be verified.")
        user_handle = credential["response"].get("userHandle")
        if user_handle:
            try:
                handle_bytes = base64url_to_bytes(user_handle)
            except (ValueError, TypeError) as error:
                raise RequestError(400, "The passkey response is invalid. Please try again.") from error
            if handle_bytes != uuid.UUID(stored["user_id"]).bytes:
                raise RequestError(401, "Passkey sign-in could not be verified.")
        try:
            verification = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge["challenge"],
                expected_origin=RP_ORIGIN,
                expected_rp_id=RP_ID,
                credential_public_key=stored["public_key"],
                credential_current_sign_count=stored["sign_count"],
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, TypeError, KeyError) as error:
            raise RequestError(401, "Passkey sign-in could not be verified.") from error
        with _connect_database() as connection:
            connection.execute(
                "UPDATE passkeys SET sign_count = ? WHERE credential_id = ?",
                (verification.new_sign_count, credential_id),
            )
        self._create_session(stored["user_id"])

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise RequestError(400, "Invalid request length.") from error
        if length <= 0 or length > MAX_REQUEST_BYTES:
            raise RequestError(413, "Request must be between 1 byte and 150 KB.")
        if self.headers.get_content_type() != "application/json":
            raise RequestError(415, "Send the request as JSON.")
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RequestError(400, "Request body must be valid JSON.") from error
        if not isinstance(data, dict):
            raise RequestError(400, "Request body must be a JSON object.")
        return data

    @staticmethod
    def _validate_chat(data):
        model = data.get("model", OLLAMA_MODEL)
        messages = data.get("messages")
        if model != OLLAMA_MODEL:
            raise RequestError(400, "Choose the configured Ollama model.")
        if not isinstance(messages, list) or not messages or len(messages) > MAX_MESSAGES:
            raise RequestError(400, "Send between 1 and 20 conversation messages.")
        clean_messages = []
        for message in messages:
            if (
                not isinstance(message, dict)
                or message.get("role") not in ("user", "assistant")
                or not isinstance(message.get("content"), str)
            ):
                raise RequestError(400, "Conversation history is invalid.")
            content = message["content"].strip()
            if not content or len(content) > MAX_MESSAGE_CHARS:
                raise RequestError(400, "Messages must contain 1 to 6,000 characters.")
            clean_messages.append({"role": message["role"], "content": content})
        if clean_messages[-1]["role"] != "user":
            raise RequestError(400, "The latest conversation message must be from the learner.")
        return model, clean_messages

    def _get_status(self):
        configuration_error = self._provider_configuration_error()
        if configuration_error:
            self._send_json(503, {"error": configuration_error})
            return
        self._send_json(
            200,
            {"connected": True, "models": [OLLAMA_MODEL], "default_model": OLLAMA_MODEL},
        )

    @staticmethod
    def _provider_configuration_error():
        if not OLLAMA_API_URL.startswith(("http://", "https://")):
            return "OLLAMA_API_URL must be an HTTP or HTTPS URL."
        return None

    def _chat(self, model, messages):
        configuration_error = self._provider_configuration_error()
        if configuration_error:
            raise RequestError(503, configuration_error)

        payload = json.dumps(
            {
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    *messages,
                ],
                "stream": True,
                "options": {"num_predict": 384},
            }
        ).encode("utf-8")
        events = _stream_ollama_events(payload)
        try:
            first_event = next(events)
        except StopIteration:
            raise RequestError(502, "Ollama returned an empty response.")
        except OllamaAPIError as error:
            status = 503 if error.status == 503 else 502
            raise RequestError(status, "Ollama error: " + error.message) from error

        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self._send_event(first_event)
            for event in events:
                self._send_event(event)
        except OllamaAPIError as error:
            self._send_event({"error": "Ollama error: " + error.message})
        except (BrokenPipeError, ConnectionResetError):
            return

    def _send_event(self, event):
        content = (json.dumps(event, ensure_ascii=False) + "\n").encode("utf-8")
        self.wfile.write(content)
        self.wfile.flush()

    def _send_json(self, status, data, headers=None):
        self._send(
            status,
            json.dumps(data).encode("utf-8"),
            "application/json; charset=utf-8",
            headers,
        )

    def _send(self, status, content, content_type, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' http://127.0.0.1:11434; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        for name, value in headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format, *args):
        message = format % args
        request_path = urlsplit(self.path).path if self.path else ""
        if self.path and urlsplit(self.path).query:
            message = message.replace(self.path, request_path)
        print("%s - %s" % (self.address_string(), message))


if __name__ == "__main__":
    initialize_database()
    address = (HOST, PORT)
    server = ThreadingHTTPServer(address, JODCyberHandler)
    print("JOD Cyber Tutor running at %s" % RP_ORIGIN)
    print("Ollama model: %s" % OLLAMA_MODEL)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()