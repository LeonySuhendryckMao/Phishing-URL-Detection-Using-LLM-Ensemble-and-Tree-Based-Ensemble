import streamlit as st
import streamlit.components.v1 as components
import numpy as np
import pandas as pd
import joblib
import re
import json
import time
import datetime
import requests
import urllib3
from urllib.parse import urlparse
from pathlib import Path

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
groq_api_key = st.secrets["GROQ_API_KEY"]

# ── Page config ───────────────────────────────────────────────────
st.set_page_config(
    page_title="Phishing URL Detection",
    page_icon="🛡️",
    layout="centered",
)

# ── Custom CSS ────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
.stApp { background: linear-gradient(135deg, #0a0f1e 0%, #0d1b2a 50%, #0a1628 100%); min-height: 100vh; }
#MainMenu, footer, header { visibility: hidden; }
.hero { text-align: center; padding: 2.5rem 1rem 1.5rem; }
.hero-badge { display: inline-block; background: rgba(0,212,255,0.15); color: #00d4ff; border: 1px solid rgba(0,212,255,0.3); border-radius: 999px; font-size: 12px; font-weight: 500; padding: 4px 14px; margin-bottom: 16px; letter-spacing: 0.05em; }
.hero h1 { font-size: 26px; font-weight: 700; color: #fff; line-height: 1.35; margin-bottom: 10px; }
.hero h1 span { color: #00d4ff; }
.hero p { font-size: 14px; color: rgba(255,255,255,0.55); max-width: 480px; margin: 0 auto; }
.card-title { font-size: 12px; font-weight: 600; color: rgba(255,255,255,0.4); text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 12px; }
.stTextInput > div > div > input { background: #1a2235 !important; border: 1px solid rgba(255,255,255,0.15) !important; border-radius: 10px !important; color: #fff !important; caret-color: #fff !important; font-family: 'Courier New', monospace !important; font-size: 14px !important; padding: 12px 16px !important; }
.stTextInput > div > div > input:focus { border-color: #00d4ff !important; box-shadow: 0 0 0 3px rgba(0,212,255,0.15) !important; }
.stTextInput > div > div > input::placeholder { color: rgba(255,255,255,0.35) !important; }
.stTextInput > div > div > div, .stTextInput [data-testid="InputInstructions"] { color: rgba(255,255,255,0.45) !important; }
.section-label { font-size: 11px; font-weight: 600; color: rgba(255,255,255,0.35); text-transform: uppercase; letter-spacing: 0.08em; margin: 16px 0 8px; }
.stRadio > div { display: flex; flex-direction: column; gap: 8px; }
.stRadio > div > label { background: rgba(255,255,255,0.06) !important; border: 1px solid rgba(255,255,255,0.12) !important; border-radius: 10px !important; padding: 10px 14px !important; cursor: pointer; }
.stRadio > div > label p, .stRadio > div > label span, .stRadio > div > label div, .stRadio label { color: #fff !important; font-size: 14px !important; }
.stRadio > div > label:hover { background: rgba(0,212,255,0.08) !important; border-color: rgba(0,212,255,0.25) !important; }
.stButton > button { width: 100%; background: linear-gradient(135deg, #00d4ff, #0088cc) !important; color: #0a0f1e !important; border: none !important; border-radius: 10px !important; font-weight: 700 !important; font-size: 15px !important; padding: 14px !important; }
.result-box { border-radius: 14px; padding: 1.5rem; margin-top: 1rem; }
.result-phishing { background: rgba(220,38,38,0.12); border: 1px solid rgba(220,38,38,0.35); }
.result-legitimate { background: rgba(16,185,129,0.12); border: 1px solid rgba(16,185,129,0.35); }
.result-title-phishing { font-size: 20px; font-weight: 700; color: #f87171; margin-bottom: 4px; }
.result-title-legit { font-size: 20px; font-weight: 700; color: #34d399; margin-bottom: 4px; }
.result-sub { font-size: 12px; color: rgba(255,255,255,0.45); margin-bottom: 16px; }
.metrics-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-top: 12px; }
.metric-card { background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.08); border-radius: 10px; padding: 12px 8px; text-align: center; }
.metric-val { font-size: 17px; font-weight: 700; color: #00d4ff; }
.metric-label { font-size: 10px; color: rgba(255,255,255,0.4); margin-top: 3px; text-transform: uppercase; letter-spacing: 0.05em; }
.metric-desc { font-size: 9px; color: rgba(255,255,255,0.25); margin-top: 2px; line-height: 1.3; }
.detail-box { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.07); border-left: 3px solid #00d4ff; border-radius: 0 10px 10px 0; padding: 12px 16px; margin-top: 12px; }
.detail-title { font-size: 11px; font-weight: 600; color: #00d4ff; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 8px; }
.ref-box { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.07); border-radius: 10px; padding: 12px 16px; margin-top: 12px; }
.ref-title { font-size: 11px; font-weight: 600; color: rgba(255,255,255,0.4); text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 8px; }
.footer { text-align: center; padding: 2rem 0 1rem; font-size: 12px; color: rgba(255,255,255,0.2); }
.stMarkdown p { color: rgba(255,255,255,0.8) !important; font-size: 13px !important; }
.stMarkdown strong { color: #ffffff !important; }
@media (max-width: 768px) {
    .hero h1 { font-size: 18px; }
    .metrics-grid { grid-template-columns: repeat(2, 1fr); }
    .result-title-phishing, .result-title-legit { font-size: 16px; }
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

GROQ_BASE_URL = "https://api.groq.com/openai/v1/chat/completions"
LLAMA_MODEL   = "meta-llama/llama-3.3-70b-versatile"
PAPER_URL     = "https://ieeexplore.ieee.org"
DATASET_URL   = "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset"

# ── Daily usage counter (persisted via file) ──────────────────────
USAGE_FILE  = Path("llm_usage.json")
DAILY_LIMIT = 75

def _today() -> str:
    return datetime.datetime.utcnow().strftime("%Y-%m-%d")

def load_usage() -> dict:
    """Baca counter dari file; reset otomatis jika hari berbeda."""
    try:
        if USAGE_FILE.exists():
            data = json.loads(USAGE_FILE.read_text())
            if data.get("date") == _today():
                return data
    except Exception:
        pass
    return {"date": _today(), "count": 0}

def save_usage(data: dict):
    try:
        USAGE_FILE.write_text(json.dumps(data))
    except Exception:
        pass

def increment_usage() -> int:
    """Tambah 1 ke counter, return nilai baru."""
    data = load_usage()
    data["count"] += 1
    save_usage(data)
    return data["count"]

def get_usage() -> int:
    return load_usage()["count"]

# ── Prompt templates ──────────────────────────────────────────────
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

# ── Strategy metadata ─────────────────────────────────────────────
STRATEGY_META = {
    "🌲 Tree-Based Ensemble": {
        "acc": 98.90, "prec": 99.20, "rec": 98.60, "f1": 98.90, "type": "ml",
        "desc": "Decision Tree · Random Forest · XGBoost · Max-Confidence"
    },
    "💬 Prompt-Based Ensemble (LLaMA 3.3 70B)": {
        "acc": 86.70, "prec": 94.90, "rec": 77.60, "f1": 85.40, "type": "llm",
        "desc": "LLaMA 3.3 70B · zero-shot / one-shot / two-shot"
    },
}

# ── Load ML models ────────────────────────────────────────────────
@st.cache_resource
def load_models():
    rf  = joblib.load('models/rf_model.pkl')
    dt  = joblib.load('models/dt_model.pkl')
    xgb = joblib.load('models/xgb_model.pkl')
    return {'Random Forest': rf, 'Decision Tree': dt, 'XGBoost': xgb}

# ── ML feature extraction ─────────────────────────────────────────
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
    for col in FEATURE_COLS:
        if col not in features:
            features[col] = 0
    row    = {col: features.get(col, 0) for col in FEATURE_COLS}
    df_num = pd.DataFrame([row])
    for col in LOG_COLS:
        df_num[col] = np.log1p(df_num[col])
    return df_num

# ── ML ensemble predict ───────────────────────────────────────────
def ensemble_predict(df_input, models):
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

# ── Groq API call ─────────────────────────────────────────────────
def call_groq(prompt_text, api_key, max_retries=3, backoff=2.0):
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": LLAMA_MODEL, "messages": [{"role": "user", "content": prompt_text}],
        "temperature": 0.0, "max_tokens": 512
    }
    for attempt in range(1, max_retries + 1):
        try:
            r = requests.post(GROQ_BASE_URL, headers=headers,
                              data=json.dumps(payload), timeout=30)
        except Exception as e:
            return {"error": f"request_error: {e}"}
        if r.status_code == 200:
            try:
                resp = r.json()
                return {"text": resp["choices"][0]["message"]["content"]}
            except Exception as e:
                return {"error": f"parse_error: {e}"}
        if r.status_code in (429, 503) and attempt < max_retries:
            time.sleep(backoff ** attempt)
            continue
        return {"error": f"http_{r.status_code}: {r.text[:200]}"}
    return {"error": "max_retries_exceeded"}

# ── JSON parser ───────────────────────────────────────────────────
def parse_model_json(text):
    if not text:
        return {"parsed": False, "error": "empty_text"}
    for pattern in [r'\{[^{}]*\}', r'\{.*?\}']:
        matches = re.findall(pattern, text, re.DOTALL)
        for m in matches:
            try:
                obj  = json.loads(m)
                pred = str(obj.get("prediction", "")).strip().lower()
                conf = obj.get("confidence")
                if pred in ("phishing", "legit") and conf is not None:
                    return {"parsed": True, "prediction": pred,
                            "confidence": float(conf), "explanation": obj.get("explanation", "")}
            except:
                continue
    return {"parsed": False, "error": "no_valid_json", "raw": text[:200]}

# ── LLM ensemble (3 prompts, max-confidence) ──────────────────────
def llm_ensemble_predict(url, api_key):
    best_conf, best_parsed, best_prompt = -1.0, None, None
    per_prompt = {}
    for pname, template in PROMPTS.items():
        call   = call_groq(template.format(url=url), api_key)
        text   = call.get("text")
        parsed = parse_model_json(text) if text else {"parsed": False, "error": call.get("error")}
        per_prompt[pname] = parsed
        if parsed.get("parsed"):
            conf = float(parsed.get("confidence", 0.0))
            if conf > best_conf:
                best_conf, best_parsed, best_prompt = conf, parsed, pname
        time.sleep(0.5)
    if best_parsed:
        return {"success": True, "is_phishing": best_parsed["prediction"] == "phishing",
                "confidence": best_conf, "best_prompt": best_prompt,
                "explanation": best_parsed.get("explanation", ""), "per_prompt": per_prompt}
    return {"success": False, "error": str({k: v.get("error") for k, v in per_prompt.items()})}

# ── Helpers ───────────────────────────────────────────────────────
def _metric(name, val, desc):
    return f"""
    <div style="background:rgba(255,255,255,0.06); border:1px solid rgba(255,255,255,0.08); border-radius:10px; padding:12px 8px; text-align:center;">
        <div style="font-size:17px; font-weight:700; color:#00d4ff;">{val}%</div>
        <div style="font-size:10px; color:rgba(255,255,255,0.4); margin-top:3px; text-transform:uppercase;">{name}</div>
        <div style="font-size:9px; color:rgba(255,255,255,0.25); margin-top:2px; line-height:1.3;">{desc}</div>
    </div>"""

def render_result_card(label, is_phishing, strategy, subtitle, body_html, height=500):
    bg     = "rgba(220,38,38,0.12)"  if is_phishing else "rgba(16,185,129,0.12)"
    border = "rgba(220,38,38,0.35)"  if is_phishing else "rgba(16,185,129,0.35)"
    color  = "#f87171" if is_phishing else "#34d399"
    metrics = f"""
    <div style="display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:12px;">
        {_metric("Accuracy",  strategy['acc'], "Overall correct predictions on 1,000 held-out URLs")}
        {_metric("Precision", strategy['prec'], "Of URLs flagged phishing, how many were truly phishing")}
        {_metric("Recall",    strategy['rec'],  "Of all actual phishing URLs, how many were correctly detected")}
        {_metric("F1-Score",  strategy['f1'],   "Harmonic mean of Precision and Recall")}
    </div>"""
    refs = f"""
    <div style="background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.07); border-radius:10px; padding:12px 16px;">
        <div style="font-size:11px; font-weight:600; color:rgba(255,255,255,0.4); text-transform:uppercase; letter-spacing:0.06em; margin-bottom:8px;">📚 References</div>
        <div style="font-size:12px; color:rgba(255,255,255,0.5); margin:4px 0;">📄 <b>Research Paper:</b> <a href="{PAPER_URL}" target="_blank" style="color:#00d4ff; text-decoration:none;">Phishing URL Detection Using LLM Ensemble and Tree-Based Ensemble</a></div>
        <div style="font-size:12px; color:rgba(255,255,255,0.5); margin:4px 0;">🗄️ <b>Dataset:</b> <a href="{DATASET_URL}" target="_blank" style="color:#00d4ff; text-decoration:none;">PhiUSIIL Phishing URL Dataset — UCI ML Repository</a></div>
    </div>"""
    components.html(f"""
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <div style="font-family:'Inter',sans-serif; background:{bg}; border:1px solid {border}; border-radius:14px; padding:1.5rem;">
        <div style="font-size:20px; font-weight:700; color:{color}; margin-bottom:4px;">{label}</div>
        <div style="font-size:12px; color:rgba(255,255,255,0.45); margin-bottom:16px;">{subtitle}</div>
        {metrics}{body_html}{refs}
    </div>
    """, height=height, scrolling=False)

# ── Usage badge (ditampilkan saat strategy LLM dipilih) ───────────
def render_usage_badge(used: int, limit: int = DAILY_LIMIT):
    pct      = used / limit
    if pct < 0.6:
        bar_color = "#22c55e"   # hijau
        label_color = "#86efac"
        status = "Available"
    elif pct < 0.87:
        bar_color = "#f59e0b"   # kuning
        label_color = "#fcd34d"
        status = "Running low"
    else:
        bar_color = "#ef4444"   # merah
        label_color = "#fca5a5"
        status = "Almost exhausted" if used < limit else "Limit reached"

    bar_pct  = min(pct * 100, 100)
    remaining = max(limit - used, 0)

    components.html(f"""
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <div style="font-family:'Inter',sans-serif; background:rgba(255,255,255,0.04); border:1px solid rgba(255,255,255,0.1); border-radius:12px; padding:14px 16px; margin-bottom:4px;">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <div style="font-size:11px; font-weight:600; color:rgba(255,255,255,0.4); text-transform:uppercase; letter-spacing:0.07em;">
                ⚡ Daily API Usage — LLaMA 3.3 70B
            </div>
            <div style="font-size:11px; font-weight:700; color:{label_color};">{status}</div>
        </div>
        <div style="background:rgba(255,255,255,0.08); border-radius:999px; height:7px; overflow:hidden; margin-bottom:8px;">
            <div style="width:{bar_pct:.1f}%; height:100%; background:{bar_color}; border-radius:999px; transition:width 0.4s;"></div>
        </div>
        <div style="display:flex; justify-content:space-between; font-size:12px;">
            <div style="color:rgba(255,255,255,0.5);">
                <b style="color:#fff;">{used}</b> / {limit} URLs used today
            </div>
            <div style="color:rgba(255,255,255,0.4);">
                {remaining} remaining · resets at midnight UTC
            </div>
        </div>
    </div>
    """, height=90, scrolling=False)

# ── Hero ──────────────────────────────────────────────────────────
st.markdown("""
<div class="hero">
    <div class="hero-badge">🛡️ Research Demo · Binus University</div>
    <h1>Phishing URL Detection Using<br><span>LLM Ensemble</span> and Tree-Based Ensemble</h1>
    <p>Enter a URL and select a detection strategy to classify it as phishing or legitimate.</p>
</div>
""", unsafe_allow_html=True)

# ── URL Input ─────────────────────────────────────────────────────
st.markdown('<div class="card-title">🔗 Target URL</div>', unsafe_allow_html=True)
url_input = st.text_input(
    label="url", placeholder="https://example.com", label_visibility="collapsed"
)

# ── Strategy Selection ────────────────────────────────────────────
st.markdown('<div class="section-label">Detection Strategy</div>', unsafe_allow_html=True)
strategy_name = st.radio(
    label="strategy", options=list(STRATEGY_META.keys()), label_visibility="collapsed"
)
strategy = STRATEGY_META[strategy_name]

# ── Usage badge (hanya tampil saat LLM dipilih) ───────────────────
if strategy["type"] == "llm":
    render_usage_badge(get_usage())

# ── Predict Button ────────────────────────────────────────────────
st.markdown("<br>", unsafe_allow_html=True)
predict = st.button("🔍 Detect URL", use_container_width=True)

# ── Result ────────────────────────────────────────────────────────
if predict:
    if not url_input.strip():
        st.error("Please enter a URL.")
    else:
        url = url_input.strip()
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        # ── Tree-Based Ensemble ───────────────────────────────────
        if strategy["type"] == "ml":
            with st.spinner("Running Tree-Based Ensemble..."):
                try:
                    models      = load_models()
                    df_feat     = extract_features(url)
                    result      = ensemble_predict(df_feat, models)
                    is_phishing = result["is_phishing"]
                    confidence  = result["confidence"]
                    winning     = result["winning_model"]
                    per_model   = result["per_model"]

                    label    = "🚨 Phishing URL Detected" if is_phishing else "✅ Legitimate URL"
                    subtitle = f"{strategy['desc']} &nbsp;·&nbsp; Winning model: {winning} &nbsp;·&nbsp; Confidence: {confidence:.2%}"

                    per_model_rows = "".join([
                        f"""<div style="padding:6px 0; border-bottom:1px solid rgba(255,255,255,0.06); font-size:13px; color:rgba(255,255,255,0.8);">
                            <b style="color:#fff;">{m}</b> &nbsp;—&nbsp; {"🚨 Phishing" if v['pred']==0 else "✅ Legit"} &nbsp;·&nbsp; Confidence: {v['conf']:.2%}
                        </div>""" for m, v in per_model.items()
                    ])
                    body_html = f"""
                    <div style="background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.07); border-left:3px solid #00d4ff; border-radius:0 10px 10px 0; padding:12px 16px; margin-bottom:12px;">
                        <div style="font-size:11px; font-weight:600; color:#00d4ff; text-transform:uppercase; letter-spacing:0.06em; margin-bottom:8px;">📊 Per-Model Prediction</div>
                        {per_model_rows}
                    </div>"""
                    render_result_card(label, is_phishing, strategy, subtitle, body_html, height=520)
                except Exception as e:
                    st.error(f"Model error: {e}")

        # ── LLM Prompt-Based Ensemble ─────────────────────────────
        else:
            current_usage = get_usage()
            if current_usage >= DAILY_LIMIT:
                st.error(
                    f"🚫 Daily limit reached ({DAILY_LIMIT}/{DAILY_LIMIT} URLs). "
                    "The LLM API quota resets at midnight UTC. "
                    "Please try again tomorrow or switch to Tree-Based Ensemble."
                )
            else:
                with st.spinner("Running LLaMA 3.3 70B — zero-shot · one-shot · two-shot..."):
                    result      = llm_ensemble_predict(url, groq_api_key)
                    new_usage   = increment_usage()

                if not result["success"]:
                    st.error(f"LLM error: {result.get('error', 'Unknown error')}")
                else:
                    is_phishing = result["is_phishing"]
                    confidence  = result["confidence"]
                    best_prompt = result["best_prompt"]
                    explanation = result["explanation"]
                    per_prompt  = result["per_prompt"]

                    label    = "🚨 Phishing URL Detected" if is_phishing else "✅ Legitimate URL"
                    subtitle = f"{strategy['desc']} &nbsp;·&nbsp; Best prompt: {best_prompt.replace('_', '-')} &nbsp;·&nbsp; Confidence: {confidence:.2%}"

                    prompt_rows = ""
                    for pname, parsed in per_prompt.items():
                        star = " ⭐" if pname == best_prompt else ""
                        if parsed.get("parsed"):
                            verdict = "🚨 Phishing" if parsed["prediction"] == "phishing" else "✅ Legit"
                            prompt_rows += f"""
                            <div style="padding:6px 0; border-bottom:1px solid rgba(255,255,255,0.06); font-size:13px; color:rgba(255,255,255,0.8);">
                                <b style="color:#fff;">{pname.replace('_','-').title()}{star}</b>
                                &nbsp;—&nbsp; {verdict} &nbsp;·&nbsp; Confidence: {parsed['confidence']:.2%}
                            </div>"""
                        else:
                            prompt_rows += f"""
                            <div style="padding:6px 0; border-bottom:1px solid rgba(255,255,255,0.06); font-size:13px; color:rgba(255,255,255,0.4);">
                                <b style="color:rgba(255,255,255,0.5);">{pname.replace('_','-').title()}</b>
                                &nbsp;—&nbsp; ⚠️ Failed to parse
                            </div>"""

                    body_html = f"""
                    <div style="background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.07); border-left:3px solid #00d4ff; border-radius:0 10px 10px 0; padding:12px 16px; margin-bottom:12px;">
                        <div style="font-size:11px; font-weight:600; color:#00d4ff; text-transform:uppercase; letter-spacing:0.06em; margin-bottom:8px;">📊 Per-Prompt Prediction</div>
                        {prompt_rows}
                    </div>
                    <div style="background:rgba(255,255,255,0.03); border:1px solid rgba(255,255,255,0.07); border-left:3px solid rgba(0,212,255,0.4); border-radius:0 10px 10px 0; padding:12px 16px; margin-bottom:12px;">
                        <div style="font-size:11px; font-weight:600; color:#00d4ff; text-transform:uppercase; letter-spacing:0.06em; margin-bottom:6px;">💡 Natural Language Explanation</div>
                        <div style="font-size:13px; color:rgba(255,255,255,0.75); line-height:1.6;">{explanation}</div>
                    </div>"""

                    render_result_card(label, is_phishing, strategy, subtitle, body_html, height=620)

                    # Refresh badge setelah prediksi
                    st.markdown("<br>", unsafe_allow_html=True)
                    render_usage_badge(new_usage)

                    # Warning kalau hampir habis
                    if new_usage >= DAILY_LIMIT:
                        st.error(f"⚠️ Daily limit reached ({new_usage}/{DAILY_LIMIT}). LLM detection unavailable until midnight UTC.")
                    elif new_usage >= int(DAILY_LIMIT * 0.87):
                        st.warning(f"⚠️ Only {DAILY_LIMIT - new_usage} URL detections remaining today.")

# ── Footer ────────────────────────────────────────────────────────
st.markdown("""
<div class="footer">
    Phishing URL Detection · Binus University · 2026<br>
    Leony Suhendryck Mao · Fernando Luis Gerrard · Samuel Aditya Jimmy Saputra · Ventje Jeremias Lewi Engel
</div>
""", unsafe_allow_html=True)
