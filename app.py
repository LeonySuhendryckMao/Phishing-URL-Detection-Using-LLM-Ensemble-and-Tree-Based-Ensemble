import streamlit as st
import streamlit.components.v1 as components
import numpy as np
import pandas as pd
import joblib
import re
from html import escape as esc
import json
import time
import requests
import urllib3
from urllib.parse import urlparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Page config ───────────────────────────────────────────────────
st.set_page_config(
    page_title="Phishing URL Detection",
    page_icon="🛡️",
    layout="centered",
)

# ── Custom CSS ────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600;700&display=swap');
html, body, .stApp { font-family: 'Outfit', sans-serif; }
.stApp { background: #f5f7fb; }
#MainMenu, footer, header { visibility: hidden; }
.block-container { max-width: 780px !important; padding-top: 2rem !important; padding-bottom: 2rem !important; }

/* Header card */
.hero { display:flex; align-items:center; gap:16px; background:#fff; border:1px solid #e9ecf4; border-radius:20px; padding:1.25rem 1.5rem; margin-bottom:1rem; box-shadow:0 1px 3px rgba(15,23,42,0.05); }
.hero-icon { width:56px; height:56px; flex-shrink:0; display:flex; align-items:center; justify-content:center; font-size:26px; background:#4361ee; border-radius:16px; }
.hero-eyebrow { font-size:11px; font-weight:600; color:#059669; text-transform:uppercase; letter-spacing:0.08em; margin-bottom:2px; }
.hero h1 { font-size:22px !important; font-weight:700 !important; color:#0b1530 !important; line-height:1.3 !important; margin:0 0 4px !important; padding:0 !important; }
.hero h1 span { color:#4361ee; }
.hero p { font-size:13.5px; color:#64748b; margin:0; }

/* Input card */
[data-testid="stVerticalBlockBorderWrapper"] { background:#fff; border:1px solid #e9ecf4 !important; border-radius:20px !important; box-shadow:0 1px 3px rgba(15,23,42,0.05); }
.card-title { font-size:12px; font-weight:600; color:#64748b; text-transform:uppercase; letter-spacing:0.08em; margin-bottom:8px; }
.section-label { font-size:12px; font-weight:600; color:#64748b; text-transform:uppercase; letter-spacing:0.08em; margin:16px 0 8px; }

[data-baseweb="input"], [data-baseweb="base-input"] { background:#fff !important; border-radius:12px !important; }
.stTextInput > div > div > input { background:#fff !important; border:1px solid #dfe3ee !important; border-radius:12px !important; color:#0f172a !important; caret-color:#4361ee !important; font-family:'Courier New', monospace !important; font-size:14px !important; padding:12px 14px !important; }
.stTextInput > div > div > input:focus { border-color:#4361ee !important; box-shadow:0 0 0 3px rgba(67,97,238,0.15) !important; }
.stTextInput > div > div > input::placeholder { color:#94a3b8 !important; }
.stTextInput [data-testid="InputInstructions"] { color:#94a3b8 !important; }

[data-testid="stRadio"] div[role="radiogroup"] { gap:8px; }
[data-testid="stRadio"] div[role="radiogroup"] > label { background:#fff; border:1px solid #e3e7f1; border-radius:12px; padding:10px 14px; width:100%; transition:all 0.15s; }
[data-testid="stRadio"] div[role="radiogroup"] > label:hover { border-color:#4361ee; background:#f5f7ff; }
[data-testid="stRadio"] div[role="radiogroup"] > label:has(input:checked) { border:2px solid #4361ee; background:#eef2ff; padding:9px 13px; }
[data-testid="stRadio"] label p { color:#0f172a !important; font-size:14px !important; font-weight:500 !important; }

.stButton > button { width:100%; background:#4361ee !important; border:none !important; border-radius:12px !important; font-weight:600 !important; font-size:15px !important; padding:12px !important; box-shadow:0 4px 12px rgba(67,97,238,0.25); }
.stButton > button:hover { background:#3a56d4 !important; }
.stButton > button, .stButton > button p { color:#fff !important; }

/* Loader */
.loader-wrap { display:flex; align-items:center; gap:16px; background:#eef2ff; border:1px solid #dbe3ff; border-radius:16px; padding:1.1rem 1.4rem; margin-top:1rem; }
.loader-ring { width:28px; height:28px; border:3px solid #dbe3ff; border-top-color:#4361ee; border-radius:50%; animation:spin 0.8s linear infinite; flex-shrink:0; }
.loader-text { font-size:14px; font-weight:600; color:#0f172a; }
.loader-sub { font-size:12px; color:#64748b; margin-top:2px; }
@keyframes spin { to { transform:rotate(360deg); } }

.footer { text-align:center; padding:2rem 0 1rem; font-size:12px; color:#94a3b8; line-height:1.6; }
@media (max-width: 640px) {
  .hero { padding:1rem; }
  .hero h1 { font-size:18px !important; }
  .hero-icon { width:46px; height:46px; font-size:22px; }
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

LLM_API_URL   = "https://openrouter.ai/api/v1/chat/completions"
LLAMA_MODEL   = "meta-llama/llama-3.3-70b-instruct"  # OpenRouter model id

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

# ── Render result card ────────────────────────────────────────────
RESULT_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600;700&display=swap');
* { box-sizing:border-box; margin:0; padding:0; }
body { font-family:'Outfit', sans-serif; background:transparent; color:#0f172a; }
.card { border-radius:20px; padding:1.4rem; }
.title { font-size:21px; font-weight:700; margin-bottom:4px; }
.sub { font-size:12.5px; color:#64748b; margin-bottom:16px; line-height:1.5; }
.grid { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:14px; }
.m { background:#fff; border:1px solid #e9ecf4; border-radius:14px; padding:12px 10px; text-align:center; box-shadow:0 1px 2px rgba(15,23,42,0.04); }
.mv { font-size:20px; font-weight:700; }
.ml { font-size:10px; font-weight:600; color:#64748b; text-transform:uppercase; letter-spacing:0.06em; margin-top:2px; }
.bar { height:5px; background:#eef1f8; border-radius:99px; margin:8px 0 6px; overflow:hidden; }
.bar span { display:block; height:100%; border-radius:99px; }
.md { font-size:9.5px; color:#94a3b8; line-height:1.35; }
.box { background:#fff; border:1px solid #e9ecf4; border-radius:14px; padding:14px 16px; margin-bottom:12px; }
.box:last-child { margin-bottom:0; }
.box h4 { font-size:11px; font-weight:600; color:#4361ee; text-transform:uppercase; letter-spacing:0.07em; margin-bottom:8px; }
.row { display:flex; align-items:center; justify-content:space-between; gap:8px; padding:8px 0; border-bottom:1px solid #eef1f8; font-size:13px; }
.row:last-of-type { border-bottom:none; }
.name { font-weight:600; color:#0f172a; }
.r { display:flex; align-items:center; gap:10px; }
.pill { font-size:11px; font-weight:600; padding:3px 10px; border-radius:99px; white-space:nowrap; }
.pill.ph { background:#ffe4e6; color:#e11d48; }
.pill.lg { background:#d1fae5; color:#059669; }
.conf { font-size:12px; color:#64748b; white-space:nowrap; }
.expl { margin-top:10px; padding:10px 12px; background:#f5f7ff; border-radius:10px; font-size:12px; color:#475569; line-height:1.6; }
.expl b { color:#4361ee; }
.ref { font-size:12px; color:#64748b; margin:5px 0; line-height:1.5; }
.ref a { color:#4361ee; text-decoration:none; font-weight:500; }
.ref a:hover { text-decoration:underline; }
@media (max-width:560px) { .grid { grid-template-columns:repeat(2,1fr); } .row { flex-wrap:wrap; } }
"""

def render_result(label, is_phishing, strategy, sub_text, detail_title, detail_html, ref_html, height=480):
    if is_phishing:
        bg, border, tcolor = "#fff1f2", "#fecdd3", "#e11d48"
    else:
        bg, border, tcolor = "#ecfdf5", "#a7f3d0", "#059669"

    def metric(value, name, desc, color):
        return (
            f'<div class="m"><div class="mv" style="color:{color};">{value}%</div>'
            f'<div class="ml">{name}</div>'
            f'<div class="bar"><span style="width:{value}%; background:{color};"></span></div>'
            f'<div class="md">{desc}</div></div>'
        )

    metrics = (
        metric(strategy['acc'],  "Accuracy",  "Overall correct predictions on 1,000 held-out URLs", "#4361ee")
        + metric(strategy['prec'], "Precision", "Of URLs flagged phishing, how many were truly phishing", "#0ea5b7")
        + metric(strategy['rec'],  "Recall",    "Of all actual phishing URLs, how many were correctly detected", "#059669")
        + metric(strategy['f1'],   "F1-Score",  "Harmonic mean of Precision and Recall", "#7c3aed")
    )

    components.html(f"""
    <style>{RESULT_CSS}</style>
    <div class="card" style="background:{bg}; border:1px solid {border};">
        <div class="title" style="color:{tcolor};">{label}</div>
        <div class="sub">{sub_text}</div>
        <div class="grid">{metrics}</div>
        <div class="box"><h4>{detail_title}</h4>{detail_html}</div>
        <div class="box"><h4 style="color:#64748b;">📚 References</h4>{ref_html}</div>
    </div>
    <script>
      function fit() {{ try {{ window.frameElement.style.height = (document.body.scrollHeight + 4) + 'px'; }} catch (e) {{}} }}
      window.addEventListener('load', fit);
      window.addEventListener('resize', fit);
      setTimeout(fit, 300);
      setTimeout(fit, 1200);
    </script>
    """, height=height, scrolling=False)

from contextlib import contextmanager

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

# ── Hero ──────────────────────────────────────────────────────────
st.markdown("""
<div class="hero">
    <div class="hero-icon">🛡️</div>
    <div>
        <div class="hero-eyebrow">Research Demo · Binus University</div>
        <h1>Phishing URL Detection Using <span>LLM Ensemble</span> and Tree-Based Ensemble</h1>
        <p>Enter a URL and select a detection strategy to classify it as phishing or legitimate.</p>
    </div>
</div>
""", unsafe_allow_html=True)

with st.container(border=True):
    # ── URL Input ─────────────────────────────────────────────────────
    st.markdown('<div class="card-title">🔗 Target URL</div>', unsafe_allow_html=True)
    url_input = st.text_input("url", placeholder="https://example.com", label_visibility="collapsed")

    # ── Strategy Selection ────────────────────────────────────────────
    st.markdown('<div class="section-label">Detection Strategy</div>', unsafe_allow_html=True)
    strategy_name = st.radio(
        "strategy",
        options=list(STRATEGY_META.keys()),
        label_visibility="collapsed"
    )
    strategy = STRATEGY_META[strategy_name]

    # ── Predict Button ────────────────────────────────────────────────
    st.markdown("<br>", unsafe_allow_html=True)
    predict = st.button("🔍 Detect URL", use_container_width=True)

# ── References HTML ───────────────────────────────────────────────
ref_html = f"""
<div class="ref">📄 <b>Research Paper:</b> <a href="{PAPER_URL}" target="_blank">Phishing URL Detection Using LLM Ensemble and Tree-Based Ensemble</a></div>
<div class="ref">🗄️ <b>Dataset:</b> <a href="{DATASET_URL}" target="_blank">PhiUSIIL Phishing URL Dataset — UCI ML Repository</a></div>
"""

# ── Result ────────────────────────────────────────────────────────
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

                    label    = "🚨 Phishing URL Detected" if is_phishing else "✅ Legitimate URL"
                    sub_text = f"{strategy['desc']} &nbsp;·&nbsp; Winning model: {winning} &nbsp;·&nbsp; Confidence: {confidence:.2%}"

                    per_model_html = ""
                    for m, v in per_model.items():
                        pill = '<span class="pill ph">🚨 Phishing</span>' if v['pred'] == 0 else '<span class="pill lg">✅ Legit</span>'
                        per_model_html += f"""<div class="row"><span class="name">{m}</span><span class="r">{pill}<span class="conf">Confidence: {v['conf']:.2%}</span></span></div>"""

                    render_result(label, is_phishing, strategy, sub_text,
                                  "📊 Per-Model Prediction", per_model_html, ref_html, height=760)

                    if not fetch_info["ok"]:
                        st.warning("The page content could not be fetched, so content-based features were set to 0. "
                                   "This prediction relies on the URL structure only and may be unreliable.")
                except Exception as e:
                    st.error(f"Model error: {e}")

        else:
            # LLM Strategy
            try:
                api_key = st.secrets["OPENROUTER_API_KEY"]
            except:
                st.error("OPENROUTER_API_KEY not found in Streamlit Secrets. Please add it in Settings → Secrets.")
                st.stop()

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

                    label    = "🚨 Phishing URL Detected" if is_phishing else "✅ Legitimate URL"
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
                                  "📊 Per-Prompt Prediction", per_prompt_html, ref_html, height=860)

# ── Footer ────────────────────────────────────────────────────────
st.markdown("""
<div class="footer">
    Phishing URL Detection · Binus University · 2026<br>
    Leony Suhendryck Mao · Fernando Luis Gerrard · Samuel Aditya Jimmy Saputra · Ventje Jeremias Lewi Engel
</div>
""", unsafe_allow_html=True)
