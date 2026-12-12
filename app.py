import streamlit as st
import streamlit.components.v1 as components
import plotly.graph_objects as go
import numpy as np
import pandas as pd
import joblib
import re
from html import escape as esc
import json
import time
import requests
import urllib3
import os
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse
from contextlib import contextmanager

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Page config ───────────────────────────────────────────────────
st.set_page_config(
    page_title="Phishing URL Detection",
    page_icon="🛡️",
    layout="centered",
)

# ── Daily LLM usage limit ─────────────────────────────────────────
DAILY_LIMIT = 75
USAGE_FILE  = "llm_usage.json"

def _today_str():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")

def load_usage():
    data = {}
    if os.path.exists(USAGE_FILE):
        try:
            with open(USAGE_FILE, "r") as f:
                data = json.load(f)
        except Exception:
            data = {}
    if data.get("date") != _today_str():
        data = {"date": _today_str(), "count": 0}
        save_usage(data)
    return data

def save_usage(data):
    try:
        with open(USAGE_FILE, "w") as f:
            json.dump(data, f)
    except Exception:
        pass

def increment_usage():
    data = load_usage()
    data["count"] = data.get("count", 0) + 1
    save_usage(data)
    return data["count"]

def seconds_until_reset_utc():
    now = datetime.now(timezone.utc)
    tomorrow = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return int((tomorrow - now).total_seconds())

# ── Custom CSS ────────────────────────────────────────────────────
# ── Theme (light / dark) ──────────────────────────────────────────
THEMES = {
    "light": dict(
        bg="#f5f7fb", card="#ffffff", border="#e9ecf4", text="#0f172a", title="#0b1530",
        muted="#64748b", subtle="#94a3b8", accent="#4361ee", accent_soft="#eef2ff", hover="#f5f7ff",
        input_bg="#ffffff", input_border="#dfe3ee", option_border="#e3e7f1", track="#eef1f8",
        shadow="rgba(15,23,42,0.05)", focus="rgba(67,97,238,0.15)", btn="#4361ee", btn_hover="#3a56d4",
        btn_shadow="rgba(67,97,238,0.25)", eyebrow="#059669", icon_bg="#4361ee",
        ph_bg="#fff1f2", ph_border="#fecdd3", ph_text="#e11d48", ph_pill="#ffe4e6",
        lg_bg="#ecfdf5", lg_border="#a7f3d0", lg_text="#059669", lg_pill="#d1fae5",
        expl_bg="#f5f7ff", loader_bg="#eef2ff", loader_border="#dbe3ff",
        m1="#4361ee", m2="#0ea5b7", m3="#059669", m4="#7c3aed", tab_inactive="#475569",
    ),
    "dark": dict(
        bg="#0b1020", card="#141a2e", border="#242c47", text="#e6eaf7", title="#ffffff",
        muted="#9aa6c1", subtle="#69759a", accent="#6d8bff", accent_soft="rgba(109,139,255,0.14)", hover="rgba(109,139,255,0.08)",
        input_bg="#0f1527", input_border="#2a3454", option_border="#2a3454", track="#232b45",
        shadow="rgba(0,0,0,0.35)", focus="rgba(109,139,255,0.25)", btn="#4361ee", btn_hover="#5873f0",
        btn_shadow="rgba(67,97,238,0.35)", eyebrow="#34d399", icon_bg="#4361ee",
        ph_bg="rgba(244,63,94,0.12)", ph_border="rgba(244,63,94,0.35)", ph_text="#fb7185", ph_pill="rgba(244,63,94,0.18)",
        lg_bg="rgba(16,185,129,0.12)", lg_border="rgba(16,185,129,0.35)", lg_text="#34d399", lg_pill="rgba(16,185,129,0.18)",
        expl_bg="rgba(109,139,255,0.10)", loader_bg="rgba(109,139,255,0.12)", loader_border="rgba(109,139,255,0.3)",
        m1="#6d8bff", m2="#22d3ee", m3="#34d399", m4="#a78bfa", tab_inactive="#ffffff",
    ),
}
if "dark" not in st.session_state:
    st.session_state.dark = False
T = THEMES["dark" if st.session_state.dark else "light"]
ROOT_VARS = "".join(f"--{k.replace('_', '-')}:{v};" for k, v in T.items())
st.markdown(f"<style>:root {{ {ROOT_VARS} }}</style>", unsafe_allow_html=True)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600;700&display=swap');
html, body, .stApp { font-family: 'Outfit', sans-serif; }
.stApp { background: var(--bg); color: var(--text); }
#MainMenu, footer, header { visibility: hidden; }
.block-container { max-width: 780px !important; padding-top: 1.5rem !important; padding-bottom: 2rem !important; }

/* Theme toggle (top right) */
.stApp .st-key-theme_toggle { display:flex; justify-content:flex-end; width:100% !important; margin-bottom:-0.25rem; }
.stApp .st-key-theme_toggle [data-testid="stButton"] { width:auto !important; margin-left:auto; }
.stApp .st-key-theme_toggle button { width:44px !important; height:44px; min-height:44px; padding:0 !important; border-radius:50% !important; background:var(--card) !important; border:1px solid var(--border) !important; box-shadow:none !important; }
.stApp .st-key-theme_toggle button:hover { border-color:var(--accent) !important; background:var(--hover) !important; }
.stApp .st-key-theme_toggle button p { font-size:18px !important; color:var(--text) !important; }

/* Header (centered) */
.hero { text-align:center; padding:1.5rem 1rem 1.5rem; }
.hero-badge { display:inline-block; background:var(--accent-soft); color:var(--accent); border:1px solid var(--loader-border); border-radius:999px; font-size:12px; font-weight:500; padding:4px 14px; margin-bottom:16px; letter-spacing:0.05em; }
.hero h1 { font-size:26px !important; font-weight:700 !important; color:var(--title) !important; line-height:1.35 !important; margin:0 0 10px !important; padding:0 !important; }
.hero h1 .acc { color:var(--accent); }
.hero p { font-size:14px; color:var(--muted); max-width:480px; margin:0 auto; }

/* Input card */
.stApp .st-key-input_card { background:transparent !important; border:none !important; box-shadow:none !important; padding:0 !important; }
.card-title { font-size:12px; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:0.08em; margin-bottom:8px; }
.section-label { font-size:12px; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:0.08em; margin:16px 0 8px; }

[data-testid="stTextInputRootElement"], [data-baseweb="input"] { background:var(--input-bg) !important; border:1px solid var(--input-border) !important; border-radius:12px !important; outline:none !important; }
[data-baseweb="base-input"] { background:var(--input-bg) !important; border:none !important; }
.stTextInput > div > div > input { background:var(--input-bg) !important; border:none !important; box-shadow:none !important; border-radius:12px !important; color:var(--text) !important; caret-color:var(--accent) !important; font-family:'Courier New', monospace !important; font-size:14px !important; padding:12px 14px !important; }
[data-testid="stTextInputRootElement"]:focus-within, [data-baseweb="input"]:focus-within { border-color:var(--accent) !important; box-shadow:0 0 0 3px var(--focus) !important; }
.stTextInput > div > div > input::placeholder { color:var(--subtle) !important; }
.stTextInput [data-testid="InputInstructions"] { color:var(--subtle) !important; }

[data-testid="stElementContainer"]:has([data-testid="stRadio"]), [data-testid="stRadio"] { width:100% !important; }
[data-testid="stRadioGroup"] { gap:8px; width:100% !important; }
[data-testid="stRadioGroup"] > div { width:100%; }
[data-testid="stRadioOption"] { background:var(--card); border:1px solid var(--option-border); border-radius:12px; padding:10px 14px; width:100%; transition:all 0.15s; }
[data-testid="stRadioOption"]:hover { border-color:var(--accent); background:var(--hover); }
[data-testid="stRadioOption"][data-selected="true"] { border:2px solid var(--accent); background:var(--accent-soft); padding:9px 13px; }
[data-testid="stRadioOption"] p { color:var(--text) !important; font-size:14px !important; font-weight:500 !important; }

.stButton > button { width:100%; background:var(--btn) !important; border:none !important; border-radius:12px !important; font-weight:600 !important; font-size:15px !important; padding:12px !important; box-shadow:0 4px 12px var(--btn-shadow); }
.stButton > button:hover { background:var(--btn-hover) !important; }
.stButton > button, .stButton > button p { color:#fff !important; }
.stButton > button:disabled { background:var(--track) !important; box-shadow:none !important; cursor:not-allowed !important; }
.stButton > button:disabled p { color:var(--subtle) !important; }

/* Loader */
.loader-wrap { display:flex; align-items:center; gap:16px; background:var(--loader-bg); border:1px solid var(--loader-border); border-radius:16px; padding:1.1rem 1.4rem; margin-top:1rem; }
.loader-ring { width:28px; height:28px; border:3px solid var(--loader-border); border-top-color:var(--accent); border-radius:50%; animation:spin 0.8s linear infinite; flex-shrink:0; }
.loader-text { font-size:14px; font-weight:600; color:var(--text); }
.loader-sub { font-size:12px; color:var(--muted); margin-top:2px; }
@keyframes spin { to { transform:rotate(360deg); } }

/* Tabs (nav style) */
/* Fix (dark mode tab text invisible):
   Streamlit wraps each tab label inside its own
   [data-testid="stMarkdownContainer"] + <p>, and its built-in stylesheet
   sets the text color there with a rule that can beat a plain
   ".stApp [data-testid=...]" selector even with !important, because the
   specificity ends up tied or Streamlit's own rule loads later.
   Repeating ".stApp" several times does not change what it matches (the
   element either has that class or it doesn't) but it DOES legitimately
   add extra class-selector weight to our rule's specificity score, which
   is enough to win the cascade reliably. We also target
   [data-testid="stMarkdownContainer"] directly, since that's the actual
   wrapper Streamlit uses for the label text, plus a wildcard * underneath
   it to catch the <p> or any other element it renders the text in. */
.stApp [data-testid="stTabs"] [data-baseweb="tab-list"],
.stApp [data-testid="stTabs"] [role="tablist"] { gap:6px; justify-content:center; }
.stApp [data-testid="stTabs"] button[role="tab"],
.stApp [data-testid="stTabs"] button[data-baseweb="tab"] { background:transparent !important; padding:10px 18px; }

.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"],
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"] [data-testid="stMarkdownContainer"],
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"] [data-testid="stMarkdownContainer"] p,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"] [data-testid="stMarkdownContainer"] *,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"] p,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"] span,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"] div {
  color:var(--tab-inactive) !important;
  font-weight:600 !important;
  font-size:14px !important;
}
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"][aria-selected="true"],
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"][aria-selected="true"] [data-testid="stMarkdownContainer"],
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"][aria-selected="true"] [data-testid="stMarkdownContainer"] p,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"][aria-selected="true"] [data-testid="stMarkdownContainer"] *,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"][aria-selected="true"] p,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"][aria-selected="true"] span,
.stApp.stApp.stApp [data-testid="stTabs"] button[role="tab"][aria-selected="true"] div {
  color:var(--accent) !important;
}
.stApp [data-testid="stTabs"] [data-baseweb="tab-highlight"] { background-color:var(--accent) !important; }
.stApp [data-testid="stTabs"] [data-baseweb="tab-border"] { background-color:var(--border) !important; }

/* Visit-site button (shown only for safe results) */
.stApp [data-testid^="stBaseLinkButton"] { background:var(--lg-pill) !important; border:1px solid var(--lg-border) !important; border-radius:12px !important; padding:0.6rem 1rem !important; text-decoration:none !important; }
.stApp [data-testid^="stBaseLinkButton"], .stApp [data-testid^="stBaseLinkButton"] p { color:var(--lg-text) !important; font-weight:600 !important; }
.visit-note { font-size:12px; color:var(--subtle); text-align:center; margin-top:6px; line-height:1.5; }
.visit-note.danger { color:var(--ph-text); }

.footer { text-align:center; padding:2rem 0 1rem; font-size:12px; color:var(--subtle); line-height:1.6; }
@media (max-width: 640px) {
  .hero { padding:1rem 0.5rem; }
  .hero h1 { font-size:18px !important; }
  .hero p { font-size:13px; }
}
</style>
""", unsafe_allow_html=True)

# ── Card / panel / chart CSS ───────────────────────────────────────
# NOTE: these used to be injected *inside* separate components.html() iframes
# with a hard-coded pixel height passed from Python. A fixed iframe height
# can't follow the real content height, so long content got clipped (e.g.
# "Key Takeaways" in the Performance tab) and short content left a big empty
# gap below it (e.g. before "Visit this site"). Injecting this CSS once,
# globally, and rendering the cards with st.markdown() instead of iframes
# makes them normal page content, so their height always matches their
# content automatically — no more clipping and no more gaps.
st.markdown("""
<style>
.card { border-radius:20px; padding:1.4rem; }
.title { font-size:21px; font-weight:700; margin-bottom:4px; }
.sub { font-size:12.5px; color:var(--muted); margin-bottom:16px; line-height:1.5; }
.grid { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:14px; }
.m { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:12px 10px; text-align:center; box-shadow:0 1px 2px var(--shadow); }
.mv { font-size:20px; font-weight:700; }
.ml { font-size:10px; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; margin-top:2px; }
.bar { height:5px; background:var(--track); border-radius:99px; margin:8px 0 6px; overflow:hidden; }
.bar span { display:block; height:100%; border-radius:99px; }
.md { font-size:9.5px; color:var(--subtle); line-height:1.35; }
.box { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:14px 16px; margin-bottom:12px; }
.box:last-child { margin-bottom:0; }
.box h4 { font-size:11px; font-weight:600; color:var(--accent); text-transform:uppercase; letter-spacing:0.07em; margin-bottom:8px; }
.row { display:flex; align-items:center; justify-content:space-between; gap:8px; padding:8px 0; border-bottom:1px solid var(--track); font-size:13px; }
.row:last-of-type { border-bottom:none; }
.name { font-weight:600; color:var(--text); }
.r { display:flex; align-items:center; gap:10px; }
.pill { font-size:11px; font-weight:600; padding:3px 10px; border-radius:99px; white-space:nowrap; }
.pill.ph { background:var(--ph-pill); color:var(--ph-text); }
.pill.lg { background:var(--lg-pill); color:var(--lg-text); }
.conf { font-size:12px; color:var(--muted); white-space:nowrap; }
.expl { margin-top:10px; padding:10px 12px; background:var(--expl-bg); border-radius:10px; font-size:12px; color:var(--muted); line-height:1.6; }
.expl b { color:var(--accent); }
.ref { font-size:12px; color:var(--muted); margin:5px 0; line-height:1.5; }
.ref a { color:var(--accent); text-decoration:none; font-weight:500; }
.ref a:hover { text-decoration:underline; }

.panel { display:flex; flex-direction:column; gap:12px; margin-bottom:12px; }
.panel .box { margin-bottom:0; }
.sec-sub { font-size:12px; color:var(--muted); margin-bottom:10px; line-height:1.5; }
table.perf { width:100%; border-collapse:collapse; font-size:13px; }
table.perf th { text-align:center; font-size:10.5px; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; padding:8px; border-bottom:1px solid var(--border); }
table.perf th:first-child { text-align:left; }
table.perf td { padding:9px 8px; border-bottom:1px solid var(--track); text-align:center; font-variant-numeric:tabular-nums; color:var(--text); }
table.perf td:first-child { text-align:left; }
table.perf tr:last-child td { border-bottom:none; }
table.perf tr.grp td { background:var(--accent-soft); color:var(--accent); font-size:11px; font-weight:700; letter-spacing:0.07em; text-transform:uppercase; text-align:left; }
.sn { font-weight:600; }
.sd { display:block; font-size:11px; color:var(--subtle); font-weight:400; margin-top:1px; }
table.perf td.best { font-weight:700; color:var(--accent); }
.glossary { display:grid; grid-template-columns:repeat(2,1fr); gap:10px; }
.g { font-size:12px; color:var(--muted); line-height:1.55; }
.g b { display:block; color:var(--text); font-size:13px; margin-bottom:2px; }
.legend { display:flex; flex-wrap:wrap; gap:14px; font-size:12px; color:var(--muted); margin-bottom:6px; }
.legend i { display:inline-block; width:10px; height:10px; border-radius:3px; margin-right:6px; }
.brow { padding:10px 0; border-bottom:1px solid var(--track); }
.brow:last-child { border-bottom:none; }
.blabel { font-size:13px; font-weight:600; color:var(--text); margin-bottom:6px; }
.bl { display:flex; align-items:center; gap:8px; margin:3px 0; }
.bl .track { flex:1; height:8px; background:var(--track); border-radius:99px; overflow:hidden; }
.bl .track span { display:block; height:100%; border-radius:99px; }
.bl .val { width:48px; text-align:right; font-size:11.5px; color:var(--muted); font-variant-numeric:tabular-nums; }
.cmgrid { display:grid; grid-template-columns:repeat(2,1fr); gap:16px; }
.cm h5 { font-size:13px; font-weight:600; color:var(--text); margin-bottom:8px; }
.cmt { display:grid; grid-template-columns:auto 1fr 1fr; gap:6px; align-items:stretch; }
.cmh { font-size:10px; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; text-align:center; align-self:center; line-height:1.3; }
.cmc { border-radius:10px; padding:14px 6px; text-align:center; }
.cmc b { display:block; font-size:20px; }
.cmc span { font-size:10px; letter-spacing:0.05em; }
.cmc.ok { background:var(--lg-pill); color:var(--lg-text); }
.cmc.bad { background:var(--ph-pill); color:var(--ph-text); }

.bc-wrap { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-bottom:12px; }
.bc-card { background:var(--card); border:1px solid var(--border); border-radius:18px; padding:16px 16px 10px; box-shadow:0 1px 2px var(--shadow); }
.bc-card h4 { display:flex; align-items:center; gap:7px; font-size:14px; font-weight:700; color:var(--text); margin-bottom:14px; }
.bc-row { display:flex; gap:8px; }
.bc-yaxis { display:flex; flex-direction:column; justify-content:space-between; height:230px; padding-bottom:20px; }
.bc-yaxis span { font-size:9.5px; color:var(--subtle); line-height:1; text-align:right; }
.bc-area { flex:1; position:relative; height:230px; display:flex; align-items:flex-end; gap:6px;
  padding-bottom:20px; border-left:1px solid var(--border);
  background-image: repeating-linear-gradient(to top, var(--track) 0, var(--track) 1px, transparent 1px, transparent 21px);
  background-position: left bottom 20px; }
.bc-bar { flex:1; min-width:0; display:flex; flex-direction:column; align-items:center; justify-content:flex-end; height:100%; position:relative; }
.bc-bar .bc-val { font-size:9.5px; font-weight:700; color:var(--text); margin-bottom:4px; white-space:nowrap; }
.bc-bar .bc-fill { width:62%; border-radius:6px 6px 2px 2px; box-shadow:0 2px 6px var(--shadow); }
.bc-bar .bc-label { position:absolute; bottom:-20px; left:50%; transform:translateX(-50%) rotate(-18deg); transform-origin:top center; font-size:9px; color:var(--muted); white-space:nowrap; max-width:70px; overflow:hidden; text-overflow:ellipsis; }

@media (max-width:640px) {
  .grid { grid-template-columns:repeat(2,1fr); }
  .row { flex-wrap:wrap; }
  .glossary, .cmgrid { grid-template-columns:1fr; }
  .bc-wrap { grid-template-columns:1fr; }
}
</style>
""", unsafe_allow_html=True)

# ── Constants ─────────────────────────────────────────────────────
FEATURE_COLS = [
    'URLLength', 'DomainLength', 'CharContinuationRate',
    'TLDLegitimateProb', 'TLDLength', 'NoOfSubDomain',
    'LetterRatioInURL', 'NoOfDegitsInURL', 'NoOfEqualsInURL',
    'NoOfQMarkInURL', 'NoOfOtherSpecialCharsInURL', 'IsHTTPS',
    'LineOfCode', 'LargestLineLength', 'HasTitle',
    'DomainTitleMatchScore', 'HasFavicon', 'Robots',
    'IsResponsive', 'HasDescription', 'NoOfPopup', 'NoOfiFrame',
    'HasSocialNet', 'HasSubmitButton', 'HasHiddenFields',
    'HasPasswordField', 'Bank', 'Pay', 'HasCopyrightInfo',
    'NoOfImage', 'NoOfCSS', 'NoOfJS', 'NoOfSelfRef',
    'NoOfEmptyRef', 'NoOfExternalRef', 'NoOfAmpersandInURL'
]
LOG_COLS = [
    'NoOfCSS', 'NoOfEmptyRef', 'NoOfiFrame', 'NoOfEqualsInURL',
    'NoOfAmpersandInURL', 'NoOfPopup', 'NoOfDegitsInURL',
    'NoOfExternalRef', 'NoOfSelfRef', 'LineOfCode',
    'URLLength', 'NoOfOtherSpecialCharsInURL', 'LargestLineLength',
    'NoOfJS', 'NoOfImage', 'NoOfQMarkInURL'
]

PAPER_URL   = "https://ieeexplore.ieee.org"
DATASET_URL = "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset"

LLM_API_URL   = "https://api.groq.com/openai/v1/chat/completions"
LLAMA_MODEL   = "openai/gpt-oss-20b"  # Groq model id

PROMPTS = {
    "zero_shot": """You are an assistant that MUST reply in strict JSON (no extra text).
Task: Given a URL, decide whether it is "phishing" or "legit".
Return a JSON object exactly with these three fields:
{{
  "prediction": "phishing" OR "legit",
  "confidence": <floating number between 0.0 and 1.0>,
  "explanation": "<a short explanation (max ~60 words)>"
}}
Rules:
- "prediction" MUST be exactly "phishing" or "legit" (lowercase).
- "confidence" MUST be a float between 0 and 1 inclusive.
- Output valid JSON only.

Now evaluate the URL below.
URL: "{url}"
""",
    "one_shot": """You are an assistant that MUST reply in strict JSON (no extra text).
Task: Given a URL, decide whether it is "phishing" or "legit".
Return a JSON object exactly with these three fields:
{{
  "prediction": "phishing" OR "legit",
  "confidence": <floating number between 0.0 and 1.0>,
  "explanation": "<a short explanation (max ~60 words)>"
}}

Example 1:
URL: "http://secure-update-paypal.com/login"
Output:
{{"prediction": "phishing", "confidence": 0.98, "explanation": "The domain mimics PayPal but uses a suspicious hyphenated structure not belonging to the official paypal.com domain."}}

Now evaluate the URL below.
URL: "{url}"
""",
    "two_shot": """You are an assistant that MUST reply in strict JSON (no extra text).
Task: Given a URL, decide whether it is "phishing" or "legit".
Return a JSON object exactly with these three fields:
{{
  "prediction": "phishing" OR "legit",
  "confidence": <floating number between 0.0 and 1.0>,
  "explanation": "<a short explanation (max ~60 words)>"
}}

Example 1 (Phishing):
URL: "http://secure-update-paypal.com/login"
Output:
{{"prediction": "phishing", "confidence": 0.98, "explanation": "The domain mimics PayPal but uses a suspicious hyphenated structure not belonging to the official paypal.com domain."}}

Example 2 (Legitimate):
URL: "https://www.github.com/torvalds/linux"
Output:
{{"prediction": "legit", "confidence": 0.99, "explanation": "This is a well-known, official repository URL hosted on the legitimate GitHub domain using a secure HTTPS connection."}}

Now evaluate the URL below.
URL: "{url}"
"""
}

STRATEGY_META = {
    "🌲 Tree-Based Ensemble": {
        "acc": 98.90, "prec": 99.20, "rec": 98.60, "f1": 98.90, "type": "ml",
        "desc": "Decision Tree · Random Forest · XGBoost · Max-Confidence"
    },
    "💬 Prompt-Based Ensemble (LLaMA 3.3 70B)": {
        "acc": 86.70, "prec": 94.90, "rec": 77.60, "f1": 85.40, "type": "llm",
        "desc": "LLaMA 3.3 70B · zero-shot / one-shot / two-shot · Max-Confidence"
    },
}

# ── Load ML models ────────────────────────────────────────────────
@st.cache_resource
def load_models():
    rf  = joblib.load('models/rf_model.pkl')
    dt  = joblib.load('models/dt_model.pkl')
    xgb = joblib.load('models/xgb_model.pkl')
    return {'Random Forest': rf, 'Decision Tree': dt, 'XGBoost': xgb}

# ── Extract features ──────────────────────────────────────────────
def extract_features(url):
    parsed = urlparse(url)
    domain = parsed.netloc
    full   = url
    features = {}
    features['URLLength']                  = len(full)
    features['DomainLength']               = len(domain)
    features['CharContinuationRate']       = (
        max(len(m.group()) for m in re.finditer(r'(.)\1+', full))
        / len(full) if re.search(r'(.)\1+', full) else 1.0 / len(full)
    )
    features['TLDLegitimateProb']          = 0.5
    features['TLDLength']                  = len(parsed.netloc.split('.')[-1]) if '.' in domain else 0
    features['NoOfSubDomain']              = max(0, len(domain.split('.')) - 2)
    features['LetterRatioInURL']           = sum(c.isalpha() for c in full) / len(full) if full else 0
    features['NoOfDegitsInURL']            = sum(c.isdigit() for c in full)
    features['NoOfEqualsInURL']            = full.count('=')
    features['NoOfQMarkInURL']             = full.count('?')
    features['NoOfOtherSpecialCharsInURL'] = sum(c in r'@#$%^&*!~`|\\<>' for c in full)
    features['IsHTTPS']                    = 1 if parsed.scheme == 'https' else 0
    features['NoOfAmpersandInURL']         = full.count('&')
    content = {
        'LineOfCode': 0, 'LargestLineLength': 0, 'HasTitle': 0,
        'DomainTitleMatchScore': 0, 'HasFavicon': 0, 'Robots': 0,
        'IsResponsive': 0, 'HasDescription': 0, 'NoOfPopup': 0,
        'NoOfiFrame': 0, 'HasSocialNet': 0, 'HasSubmitButton': 0,
        'HasHiddenFields': 0, 'HasPasswordField': 0, 'Bank': 0,
        'Pay': 0, 'HasCopyrightInfo': 0, 'NoOfImage': 0,
        'NoOfCSS': 0, 'NoOfJS': 0, 'NoOfSelfRef': 0,
        'NoOfEmptyRef': 0, 'NoOfExternalRef': 0,
    }
    fetch_info = {"ok": False, "status": None, "html_len": 0, "error": None}
    try:
        resp = None
        for _attempt in range(2):
            try:
                resp = requests.get(url, timeout=10, headers={'User-Agent': 'Mozilla/5.0'}, verify=False)
                break
            except Exception as _e:
                fetch_info["error"] = f"{type(_e).__name__}: {str(_e)[:120]}"
        if resp is None:
            raise RuntimeError(fetch_info["error"] or "no response")
        html = resp.text
        fetch_info["status"]   = resp.status_code
        fetch_info["html_len"] = len(html)
        fetch_info["ok"]       = (resp.status_code == 200 and len(html) > 0)
        if not fetch_info["ok"]:
            raise RuntimeError(f"HTTP {resp.status_code}")
        fetch_info["error"] = None
        tags = re.split(r'(?<=>)(?=<)', html)
        content['LineOfCode']          = len(tags)
        content['LargestLineLength']   = max((len(t) for t in tags), default=0)
        content['HasTitle']            = 1 if re.search(r'<title', html, re.I) else 0
        content['HasFavicon']          = 1 if re.search(r'favicon', html, re.I) else 0
        content['IsResponsive']        = 1 if re.search(r'viewport', html, re.I) else 0
        content['HasDescription']      = 1 if re.search(r'<meta[^>]+description', html, re.I) else 0
        content['NoOfPopup']           = len(re.findall(r'window\.open', html, re.I))
        content['NoOfiFrame']          = len(re.findall(r'<iframe', html, re.I))
        content['HasSocialNet']        = 1 if re.search(r'facebook|twitter|instagram|linkedin|youtube', html, re.I) else 0
        content['HasSubmitButton']     = 1 if re.search(r'type=.?submit', html, re.I) else 0
        content['HasHiddenFields']     = 1 if re.search(r'type=.?hidden', html, re.I) else 0
        content['HasPasswordField']    = 1 if re.search(r'type=.?password', html, re.I) else 0
        content['Bank']                = 1 if re.search(r'\bbank\b', html, re.I) else 0
        content['Pay']                 = 1 if re.search(r'\bpay\b|\bpayment\b', html, re.I) else 0
        content['HasCopyrightInfo']    = 1 if re.search(r'©|copyright|\(c\)', html, re.I) else 0
        content['NoOfImage']           = len(re.findall(r'<img', html, re.I))
        content['NoOfCSS']             = len(re.findall(r'<link[^>]+stylesheet', html, re.I))
        content['NoOfJS']              = len(re.findall(r'<script', html, re.I))
        all_hrefs = re.findall(r'href=["\']([^"\']+)["\']', html, re.I)
        content['NoOfSelfRef']         = len([h for h in all_hrefs if domain in h or h.startswith('/')])
        content['NoOfEmptyRef']        = len([h for h in all_hrefs if h.strip() in ('#', '', 'javascript:void(0)')])
        content['NoOfExternalRef']     = len([h for h in all_hrefs if domain not in h and h.startswith('http')])
        title_match = re.search(r'<title[^>]*>(.*?)</title>', html, re.I | re.S)
        if title_match:
            title = title_match.group(1).lower()
            dom   = domain.replace('www.', '').split('.')[0].lower()
            content['DomainTitleMatchScore'] = 100.0 if dom in title else 0.0
    except Exception as e:
        fetch_info["ok"] = False
        fetch_info["error"] = fetch_info["error"] or f"{type(e).__name__}: {str(e)[:150]}"
    features.update(content)
    row    = {col: features.get(col, 0) for col in FEATURE_COLS}
    df_num = pd.DataFrame([row])
    for col in LOG_COLS:
        df_num[col] = np.log1p(df_num[col])
    fetch_info["content"] = content
    return df_num, fetch_info

# ── ML Ensemble predict ───────────────────────────────────────────
def ml_ensemble_predict(df_input, models):
    candidates = []
    per_model  = {}
    for mname, model in models.items():
        pred  = int(model.predict(df_input)[0])
        proba = model.predict_proba(df_input)[0]
        conf  = float(proba[pred])
        per_model[mname] = {'pred': pred, 'conf': conf}
        candidates.append((mname, pred, conf))
    best_model, winning_class, best_conf = max(candidates, key=lambda x: x[2])
    return {
        'is_phishing':   winning_class == 0,
        'confidence':    best_conf,
        'winning_model': best_model,
        'per_model':     per_model,
    }

# ── LLM: call OpenRouter API ────────────────────────────────────────────
def call_llm(url, prompt_type, api_key):
    prompt_text = PROMPTS[prompt_type].format(url=url)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }
    payload = {
        "model":       LLAMA_MODEL,
        "messages":    [{"role": "user", "content": prompt_text}],
        "temperature": 0.0,
        "max_tokens":  512,
    }
    try:
        r = requests.post(LLM_API_URL, headers=headers,
                          data=json.dumps(payload), timeout=30)
        if r.status_code == 200:
            text = r.json()["choices"][0]["message"]["content"]
            return text
        return None
    except:
        return None

# ── LLM: parse JSON response ──────────────────────────────────────
def parse_llm_response(text):
    if not text:
        return None
    text = re.sub(r'<think>.*?</think>', '', text, flags=re.DOTALL).strip()
    match = re.search(r'\{.*\}', text, flags=re.DOTALL)
    if match:
        try:
            obj = json.loads(match.group(0))
            pred = str(obj.get("prediction", "")).strip().lower()
            conf = float(obj.get("confidence", 0.5))
            expl = obj.get("explanation", "")
            if pred in ("phishing", "legit"):
                return {"prediction": pred, "confidence": conf, "explanation": expl}
        except:
            pass
    return None

# ── LLM Ensemble predict ──────────────────────────────────────────
def llm_ensemble_predict(url, api_key):
    candidates = []
    per_prompt  = {}
    for ptype in ["zero_shot", "one_shot", "two_shot"]:
        text   = call_llm(url, ptype, api_key)
        parsed = parse_llm_response(text)
        if parsed:
            pred = parsed["prediction"]
            conf = parsed["confidence"]
            expl = parsed["explanation"]
            per_prompt[ptype] = {"prediction": pred, "confidence": conf, "explanation": expl}
            candidates.append((ptype, pred, conf, expl))
        time.sleep(0.5)

    if not candidates:
        return None

    best = max(candidates, key=lambda x: x[2])
    best_type, best_pred, best_conf, best_expl = best

    return {
        "is_phishing":    best_pred == "phishing",
        "confidence":     best_conf,
        "winning_prompt": best_type.replace("_", "-"),
        "explanation":    best_expl,
        "per_prompt":     per_prompt,
    }

# ── Render result card (now plain markdown, not an iframe) ─────────
def render_result(label, is_phishing, strategy, sub_text, detail_title, detail_html, ref_html):
    if is_phishing:
        bg, border, tcolor = T["ph_bg"], T["ph_border"], T["ph_text"]
    else:
        bg, border, tcolor = T["lg_bg"], T["lg_border"], T["lg_text"]

    st.markdown(f"""
    <div class="card" style="background:{bg}; border:1px solid {border};">
        <div class="title" style="color:{tcolor};">{label}</div>
        <div class="sub">{sub_text}</div>
        <div class="box"><h4>{detail_title}</h4>{detail_html}</div>
        <div class="box"><h4 style="color:var(--muted);">📚 References</h4>{ref_html}</div>
    </div>
    """, unsafe_allow_html=True)

@contextmanager
def loading(text, sub="Please wait..."):
    ph = st.empty()
    ph.markdown(
        f'<div class="loader-wrap"><div class="loader-ring"></div>'
        f'<div><div class="loader-text">{text}</div><div class="loader-sub">{sub}</div></div></div>',
        unsafe_allow_html=True,
    )
    try:
        yield
    finally:
        ph.empty()

# ── Data for Performance & Graphs tabs (paper results, 1,000 held-out URLs) ──
PERF_ROWS = [
    ("LLM Ensemble — best strategy", [
        ("Prompt-Based · LLaMA 3.3 70B", "zero / one / two-shot · best-performing LLM strategy", 86.70, 94.90, 77.60, 85.40),
    ]),
    ("Tree-Based Ensemble", [
        ("Random Forest", "", 98.60, 98.80, 98.40, 98.60),
        ("Decision Tree", "", 97.90, 97.05, 98.80, 97.92),
        ("XGBoost", "", 99.10, 99.40, 98.80, 99.10),
        ("Ensemble (Max-Confidence)", "RF + DT + XGBoost", 98.90, 99.20, 98.60, 98.90),
    ]),
]
# Only the best-performing strategy from each family is shown in the Graphs
# tab, to keep the comparison focused (instead of every strategy tested in
# the paper).
GRAPH_ROWS = [
    ("Prompt-Based · LLaMA 3.3 70B", 86.70, 94.90, 77.60, 85.40),
    ("Tree-Based Ensemble", 98.90, 99.20, 98.60, 98.90),
]
CM_DATA = [
    ("Prompt-Based · LLaMA 3.3 70B", dict(tp=388, fn=112, fp=21, tn=479)),
    ("Tree-Based Ensemble", dict(tp=493, fn=7, fp=4, tn=496)),
]

def render_panel(body_html):
    st.markdown(f'<div class="panel">{body_html}</div>', unsafe_allow_html=True)

def perf_table_html():
    h = '<table class="perf"><thead><tr><th>Strategy</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1-Score</th></tr></thead><tbody>'
    for grp, rows in PERF_ROWS:
        h += f'<tr class="grp"><td colspan="5">{grp}</td></tr>'
        best = [max(r[i] for r in rows) for i in (2, 3, 4, 5)]
        show_best = len(rows) > 1
        for r in rows:
            sd = f'<span class="sd">{r[1]}</span>' if r[1] else ''
            h += f'<tr><td><span class="sn">{r[0]}</span>{sd}</td>'
            for k, i in enumerate((2, 3, 4, 5)):
                cls = ' class="best"' if show_best and r[i] == best[k] else ''
                h += f'<td{cls}>{r[i]:.2f}%</td>'
            h += '</tr>'
    return h + '</tbody></table>'

def bars_html():
    colors = [T["m1"], T["m2"], T["m3"], T["m4"]]
    names = ["Accuracy", "Precision", "Recall", "F1-Score"]
    out = '<div class="legend">' + ''.join(f'<span><i style="background:{c}"></i>{n}</span>' for c, n in zip(colors, names)) + '</div>'
    for r in GRAPH_ROWS:
        out += f'<div class="brow"><div class="blabel">{r[0]}</div>'
        for c, v in zip(colors, r[1:]):
            out += f'<div class="bl"><div class="track"><span style="width:{v}%; background:{c};"></span></div><div class="val">{v:.1f}%</div></div>'
        out += '</div>'
    return out

def cm_html():
    def cell(label, v, ok):
        op = (0.55 + 0.45 * v / 500) if ok else (0.35 + 0.65 * min(1, v / 120))
        return f'<div class="cmc {"ok" if ok else "bad"}" style="opacity:{op:.2f};"><b>{v}</b><span>{label}</span></div>'
    out = '<div class="cmgrid">'
    for title, d in CM_DATA:
        out += (f'<div class="cm"><h5>{title}</h5><div class="cmt">'
                '<div></div><div class="cmh">Predicted<br>Phishing</div><div class="cmh">Predicted<br>Legit</div>'
                '<div class="cmh">Actual<br>Phishing</div>' + cell("TP", d["tp"], True) + cell("FN", d["fn"], False)
                + '<div class="cmh">Actual<br>Legit</div>' + cell("FP", d["fp"], False) + cell("TN", d["tn"], True)
                + '</div></div>')
    return out + '</div>'


def _bc_card_html(icon, title, metric_idx, color):
    """Build one vertical bar-chart card (like the reference screenshot) for a single metric.
    metric_idx: 1=Accuracy, 2=Precision, 3=Recall, 4=F1-Score within GRAPH_ROWS tuples."""
    yaxis = "".join(f"<span>{v}%</span>" for v in range(100, -1, -10))
    bars = ""
    for row in GRAPH_ROWS:
        name, val = row[0], row[metric_idx]
        bars += (
            f'<div class="bc-bar">'
            f'<div class="bc-val">{val:.1f}%</div>'
            f'<div class="bc-fill" style="height:{val}%; background:{color};"></div>'
            f'<div class="bc-label">{name}</div>'
            f'</div>'
        )
    return (
        f'<div class="bc-card"><h4>{icon} {title}</h4>'
        f'<div class="bc-row"><div class="bc-yaxis">{yaxis}</div>'
        f'<div class="bc-area">{bars}</div></div></div>'
    )

def graphs_cards_html():
    acc_card  = _bc_card_html("📊", "Accuracy Comparison",  1, T["m1"])
    prec_card = _bc_card_html("🎯", "Precision Comparison", 2, T["m2"])
    rec_card  = _bc_card_html("📡", "Recall Comparison",    3, T["m3"])
    f1_card   = _bc_card_html("⭐", "F1-Score Comparison",  4, T["m4"])
    return f'<div class="bc-wrap">{acc_card}{prec_card}{rec_card}{f1_card}</div>'

def render_graphs_cards():
    st.markdown(graphs_cards_html(), unsafe_allow_html=True)

def visit_option(url, is_phishing):
    if is_phishing:
        st.markdown('<div class="visit-note danger">⚠️ This site was flagged as phishing, so the visit option is not offered.</div>', unsafe_allow_html=True)
        return
    st.link_button("🌐 Visit this site", url, use_container_width=True)
    st.markdown('<div class="visit-note">Opens in a new tab. No detector is 100% accurate — stay careful when entering personal data.</div>', unsafe_allow_html=True)

# ── CSS + renderer for the small LLM daily-quota card with live countdown ──
# This one stays as components.html() because it needs a running <script>
# (the live countdown); st.markdown() does not execute <script> tags. Its
# content is small and fixed, so it isn't exposed to the clipping/gap bug
# described above.
QUOTA_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600;700&display=swap');
* { box-sizing:border-box; }
body { margin:0; font-family:'Outfit', sans-serif; background:transparent; color:var(--text); }
.quota-card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:12px 16px; box-shadow:0 1px 2px var(--shadow); }
.quota-top { display:flex; justify-content:space-between; align-items:center; font-size:12.5px; font-weight:600; color:var(--text); margin-bottom:8px; }
.quota-count { color:var(--muted); font-weight:500; }
.quota-bar { height:6px; background:var(--track); border-radius:99px; overflow:hidden; margin-bottom:8px; }
.quota-bar span { display:block; height:100%; border-radius:99px; transition:width 0.3s; }
.quota-sub { font-size:11.5px; color:var(--muted); }
.quota-sub b { color:var(--accent); font-variant-numeric:tabular-nums; }
.quota-sub.limit { color:var(--ph-text); }
"""

def render_llm_quota(used, limit, seconds_left, height=110):
    remaining = max(0, limit - used)
    pct = min(100, int(used / limit * 100)) if limit else 0
    bar_color = T["ph_text"] if remaining == 0 else ("#f59e0b" if remaining <= limit * 0.2 else T["m1"])
    sub_class = "limit" if remaining == 0 else ""
    sub_text = (
        "🚫 Limit tercapai hari ini · reset dalam <b id='cd'>--:--:--</b> (UTC)"
        if remaining == 0 else
        f"{remaining} dari {limit} scan tersisa hari ini · reset dalam <b id='cd'>--:--:--</b> (UTC)"
    )
    components.html(f"""
    <style>{QUOTA_CSS} :root {{ {ROOT_VARS} }}</style>
    <div class="quota-card">
      <div class="quota-top"><span>📊 Kuota LLM harian</span><span class="quota-count">{used}/{limit} terpakai</span></div>
      <div class="quota-bar"><span style="width:{pct}%; background:{bar_color};"></span></div>
      <div class="quota-sub {sub_class}">{sub_text}</div>
    </div>
    <script>
      (function(){{
        let secs = {seconds_left};
        const el = document.getElementById('cd');
        function fmt(s){{
          s = Math.max(0, s);
          const h = String(Math.floor(s/3600)).padStart(2,'0');
          const m = String(Math.floor((s%3600)/60)).padStart(2,'0');
          const sec = String(s%60).padStart(2,'0');
          return h+':'+m+':'+sec;
        }}
        if (el) el.textContent = fmt(secs);
        setInterval(function(){{ secs = Math.max(0, secs-1); if (el) el.textContent = fmt(secs); }}, 1000);
      }})();
    </script>
    """, height=height, scrolling=False)

# ── Hero ──────────────────────────────────────────────────────────
def _toggle_theme():
    st.session_state.dark = not st.session_state.dark

st.button("☀️" if st.session_state.dark else "🌙", key="theme_toggle", on_click=_toggle_theme)

st.markdown("""
<div class="hero">
    <div class="hero-badge">🛡️ Research Demo · Binus University</div>
    <h1>Phishing URL Detection Using<br><span class="acc">LLM Ensemble</span> and Tree-Based Ensemble</h1>
    <p>Enter a URL and select a detection strategy to classify it as phishing or legitimate.</p>
</div>
""", unsafe_allow_html=True)

tab_scan, tab_perf, tab_graph = st.tabs(["🔍 Scanner", "📊 Performance", "📈 Graphs"])

# ── JS fallback: force-paint tab label colors ──────────────────────
# Belt-and-suspenders fix for dark mode. If Streamlit's own stylesheet still
# wins the CSS cascade for the tab label text (e.g. it sets an inline style,
# which no external !important rule can beat), this script reaches into the
# PARENT document (this widget itself lives in its own iframe) and sets
# element.style.color directly, which always wins. It re-applies on every
# DOM mutation, so it keeps working across tab switches and dark/light toggles.
components.html(f"""
<script>
(function() {{
  const activeColor   = "{T['accent']}";
  const inactiveColor = "{T['tab_inactive']}";
  function paintTabs() {{
    try {{
      const doc = window.parent.document;
      doc.querySelectorAll('[data-testid="stTabs"] button[role="tab"]').forEach(function(btn) {{
        const color = btn.getAttribute('aria-selected') === 'true' ? activeColor : inactiveColor;
        btn.style.setProperty('color', color, 'important');
        btn.querySelectorAll('p, span, div').forEach(function(el) {{
          el.style.setProperty('color', color, 'important');
        }});
      }});
    }} catch (e) {{ /* no-op */ }}
  }}
  paintTabs();
  try {{
    const obs = new MutationObserver(paintTabs);
    obs.observe(window.parent.document.body, {{ childList: true, subtree: true, attributes: true }});
  }} catch (e) {{ /* no-op */ }}
}})();
</script>
""", height=0)

# ── Footer (placed right after the tabs so it always renders) ─────
st.markdown("""
<div class="footer">
    Phishing URL Detection · Binus University · 2026<br>
    Leony Suhendryck Mao · Fernando Luis Gerrard · Samuel Aditya Jimmy Saputra · Ventje Jeremias Lewi Engel
</div>
""", unsafe_allow_html=True)

# ── Tab: Performance ──────────────────────────────────────────────
with tab_perf:
    render_panel(
        '<div class="box"><h4>📊 Results on the held-out set</h4>'
        '<div class="sec-sub">All strategies were evaluated on the same 1,000 unseen URLs (500 phishing + 500 legitimate) from the PhiUSIIL dataset. Highlighted values are the best within each group.</div>'
        + perf_table_html() + '</div>'
        '<div class="box"><h4>📖 How to read the metrics</h4><div class="glossary">'
        '<div class="g"><b>Accuracy</b>Share of all URLs that were classified correctly.</div>'
        '<div class="g"><b>Precision</b>Of the URLs flagged as phishing, how many really were phishing.</div>'
        '<div class="g"><b>Recall</b>Of all real phishing URLs, how many were caught.</div>'
        '<div class="g"><b>F1-Score</b>Balance between precision and recall (harmonic mean).</div></div></div>'
        '<div class="box"><h4>💡 Key takeaways</h4>'
        '<div class="g">• The tree-based ensemble scores highest, but the paper notes that its near-perfect results may come from data leakage or highly discriminative features in PhiUSIIL, so external validation is still needed.</div>'
        '<div class="g" style="margin-top:6px;">• The best LLM strategy is conservative: precision (94.90%) is much higher than recall (77.60%), so some phishing URLs are missed. In return, it explains each prediction in natural language.</div></div>'
    )

# ── Tab: Graphs ───────────────────────────────────────────────────
with tab_graph:
    st.markdown('<div class="section-label">📈 Best LLM vs. Best ML strategy</div>', unsafe_allow_html=True)
    st.caption("Accuracy, Precision, Recall and F1-score of the best-performing LLM strategy (LLaMA 3.3 70B) and the best-performing ML strategy (Tree-Based Ensemble) on the 1,000 held-out URLs.")

    render_graphs_cards()

    render_panel(
        '<div class="box"><h4>🧮 Confusion matrices</h4>'
        '<div class="sec-sub">Positive class = phishing. Rows are the actual class, columns the predicted class. Out of 500 phishing URLs, LLaMA 3.3 70B missed 112 (22.4%) while the tree-based ensemble missed 7 (1.4%).</div>'
        + cm_html() + '</div>'
    )

# ── Tab: Scanner ──────────────────────────────────────────────────
with tab_scan:
    with st.container(border=True, key="input_card"):
        # ── URL Input ─────────────────────────────────────────────
        st.markdown('<div class="card-title">🔗 Target URL</div>', unsafe_allow_html=True)
        url_input = st.text_input("url", placeholder="https://example.com", label_visibility="collapsed")

        # ── Strategy Selection ────────────────────────────────────
        st.markdown('<div class="section-label">Detection Strategy</div>', unsafe_allow_html=True)
        strategy_name = st.radio(
            "strategy",
            options=list(STRATEGY_META.keys()),
            label_visibility="collapsed"
        )
        strategy = STRATEGY_META[strategy_name]

        # ── LLM daily quota countdown (only shown when an LLM strategy is selected) ──
        usage        = load_usage()
        used_today   = usage.get("count", 0)
        remaining    = max(0, DAILY_LIMIT - used_today)
        secs_to_reset = seconds_until_reset_utc()

        if strategy["type"] == "llm":
            render_llm_quota(used_today, DAILY_LIMIT, secs_to_reset)

        # ── Predict Button ────────────────────────────────────────
        st.markdown("<br>", unsafe_allow_html=True)
        limit_reached = strategy["type"] == "llm" and remaining <= 0
        predict = st.button(
            "🔍 Detect URL",
            use_container_width=True,
            disabled=limit_reached,
        )
        if limit_reached:
            st.caption(f"🚫 Limit {DAILY_LIMIT} scan LLM/hari sudah tercapai. Coba lagi setelah reset 00:00 UTC.")

    # ── References HTML ───────────────────────────────────────────
    ref_html = f"""
<div class="ref">📄 <b>Research Paper:</b> <a href="{PAPER_URL}" target="_blank">Phishing URL Detection Using LLM Ensemble and Tree-Based Ensemble</a></div>
<div class="ref">🗄️ <b>Dataset:</b> <a href="{DATASET_URL}" target="_blank">PhiUSIIL Phishing URL Dataset — UCI ML Repository</a></div>
"""

    # ── Result ────────────────────────────────────────────────────
    if predict:
        if not url_input.strip():
            st.error("Please enter a URL.")
        else:
            url = url_input.strip()
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url

            if strategy["type"] == "ml":
                with loading("Analyzing URL with Tree-Based Ensemble..."):
                    try:
                        models   = load_models()
                        df_feat, fetch_info = extract_features(url)
                        result   = ml_ensemble_predict(df_feat, models)

                        is_phishing = result["is_phishing"]
                        confidence  = result["confidence"]
                        winning     = result["winning_model"]
                        per_model   = result["per_model"]

                        label    = "🚨 This URL appears to be unsafe" if is_phishing else "✅ Legitimate URL"
                        sub_text = f"{strategy['desc']} &nbsp;·&nbsp; Winning model: {winning} &nbsp;·&nbsp; Confidence: {confidence:.2%}"

                        per_model_html = ""
                        for m, v in per_model.items():
                            pill = '<span class="pill ph">🚨 Phishing</span>' if v['pred'] == 0 else '<span class="pill lg">✅ Legit</span>'
                            per_model_html += f"""<div class="row"><span class="name">{m}</span><span class="r">{pill}<span class="conf">Confidence: {v['conf']:.2%}</span></span></div>"""

                        render_result(label, is_phishing, strategy, sub_text,
                                      "📊 Per-Model Prediction", per_model_html, ref_html)

                        visit_option(url, is_phishing)
                    except Exception as e:
                        st.error(f"Model error: {e}")
                        if "positional argument" in str(e) or "unpickle" in str(e).lower() or "version" in str(e).lower():
                            try:
                                import sklearn
                                st.info(f"This looks like a library-version mismatch between where the models were trained and this server "
                                        f"(scikit-learn {sklearn.__version__} here). Pin the same versions in requirements.txt.")
                            except Exception:
                                pass

            else:
                # LLM Strategy
                api_key = None
                try:
                    api_key = st.secrets["GROQ_API_KEY"]
                except Exception:
                    pass

                if not api_key:
                    st.error("GROQ_API_KEY not found in Streamlit Secrets. Please add it in Settings → Secrets.")
                elif load_usage().get("count", 0) >= DAILY_LIMIT:
                    st.error(f"🚫 Limit {DAILY_LIMIT} scan LLM/hari sudah tercapai. Coba lagi setelah reset 00:00 UTC.")
                else:
                    increment_usage()
                    with loading("Analyzing URL with LLaMA 3.3 70B (zero/one/two-shot)... This may take ~15 seconds."):
                        result = llm_ensemble_predict(url, api_key)

                        if not result:
                            st.error("LLM prediction failed. Please try again.")
                        else:
                            is_phishing    = result["is_phishing"]
                            confidence     = result["confidence"]
                            winning_prompt = result["winning_prompt"]
                            explanation    = result["explanation"]
                            per_prompt     = result["per_prompt"]

                            label    = "🚨 This URL appears to be unsafe" if is_phishing else "✅ Legitimate URL"
                            sub_text = f"{strategy['desc']} &nbsp;·&nbsp; Winning prompt: {winning_prompt} &nbsp;·&nbsp; Confidence: {confidence:.2%}"

                            prompt_labels = {
                                "zero_shot": "Zero-Shot",
                                "one_shot":  "One-Shot",
                                "two_shot":  "Two-Shot"
                            }

                            per_prompt_html = ""
                            for ptype, v in per_prompt.items():
                                pill = '<span class="pill ph">🚨 Phishing</span>' if v['prediction'] == "phishing" else '<span class="pill lg">✅ Legit</span>'
                                per_prompt_html += f"""<div class="row"><span class="name">{prompt_labels.get(ptype, ptype)}</span><span class="r">{pill}<span class="conf">Confidence: {v['confidence']:.2%}</span></span></div>"""

                            per_prompt_html += f"""<div class="expl"><b>💡 Explanation (best prompt):</b><br>{esc(str(explanation))}</div>"""

                            render_result(label, is_phishing, strategy, sub_text,
                                          "📊 Per-Prompt Prediction", per_prompt_html, ref_html)
                            visit_option(url, is_phishing)
