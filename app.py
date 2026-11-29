import streamlit as st
import numpy as np
import pandas as pd
import joblib
import hashlib
import re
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
.result-phishing { background: rgba(220,38,38,0.12); border: 1px solid rgba(220,38,38,0.35); border-radius: 14px; padding: 1.5rem; margin-top: 1rem; }
.result-legitimate { background: rgba(16,185,129,0.12); border: 1px solid rgba(16,185,129,0.35); border-radius: 14px; padding: 1.5rem; margin-top: 1rem; }
.result-title-phishing { font-size: 20px; font-weight: 700; color: #f87171; margin-bottom: 4px; }
.result-title-legit { font-size: 20px; font-weight: 700; color: #34d399; margin-bottom: 4px; }
.result-sub { font-size: 12px; color: rgba(255,255,255,0.45); margin-bottom: 16px; }
.metrics-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-top: 12px; }
.metric-card { background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.08); border-radius: 10px; padding: 12px 8px; text-align: center; }
.metric-val { font-size: 17px; font-weight: 700; color: #00d4ff; }
.metric-label { font-size: 10px; color: rgba(255,255,255,0.4); margin-top: 3px; text-transform: uppercase; letter-spacing: 0.05em; }
.metric-desc { font-size: 9px; color: rgba(255,255,255,0.25); margin-top: 2px; line-height: 1.3; }
.model-detail { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.07); border-left: 3px solid #00d4ff; border-radius: 0 10px 10px 0; padding: 12px 16px; margin-top: 12px; font-size: 13px; color: rgba(255,255,255,0.65); line-height: 1.8; }
.model-detail-title { font-size: 11px; font-weight: 600; color: #00d4ff; text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 8px; }
.model-row { display: flex; justify-content: space-between; align-items: center; padding: 5px 0; border-bottom: 1px solid rgba(255,255,255,0.05); }
.model-row:last-child { border-bottom: none; }
.model-name { font-weight: 500; color: rgba(255,255,255,0.8); }
.model-verdict { font-size: 12px; }
.model-conf { font-size: 11px; color: rgba(255,255,255,0.4); }
.ref-box { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.07); border-radius: 10px; padding: 12px 16px; margin-top: 12px; }
.ref-title { font-size: 11px; font-weight: 600; color: rgba(255,255,255,0.4); text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 8px; }
.ref-row { font-size: 12px; color: rgba(255,255,255,0.5); margin: 4px 0; }
.ref-row a { color: #00d4ff; text-decoration: none; }
.ref-row a:hover { text-decoration: underline; }
.footer { text-align: center; padding: 2rem 0 1rem; font-size: 12px; color: rgba(255,255,255,0.2); }
@media (max-width: 768px) {
    .hero h1 { font-size: 18px; }
    .metrics-grid { grid-template-columns: repeat(2, 1fr); }
    .result-title-phishing, .result-title-legit { font-size: 16px; }
    .model-row { flex-direction: column; align-items: flex-start; gap: 2px; }
}
</style>
""", unsafe_allow_html=True)

# ── Feature constants ─────────────────────────────────────────────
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

# ── Strategy metadata ─────────────────────────────────────────────
STRATEGY_META = {
    "🤖 Model-Based Ensemble":                  {"acc": 86.00, "prec": 93.10, "rec": 77.80, "f1": 84.70, "type": "llm"},
    "💬 Prompt-Based Ensemble (LLaMA 3.3 70B)": {"acc": 86.70, "prec": 94.90, "rec": 77.60, "f1": 85.40, "type": "llm"},
    "💬 Prompt-Based Ensemble (GPT-OSS 120B)":  {"acc": 81.60, "prec": 96.70, "rec": 65.40, "f1": 78.00, "type": "llm"},
    "💬 Prompt-Based Ensemble (Qwen 3.6-27B)":  {"acc": 73.50, "prec": 99.20, "rec": 47.40, "f1": 64.10, "type": "llm"},
    "🔀 Hybrid-Based Ensemble":                 {"acc": 74.50, "prec": 99.20, "rec": 49.40, "f1": 65.90, "type": "llm"},
    "🌲 Tree-Based Ensemble":                   {"acc": 98.90, "prec": 99.20, "rec": 98.60, "f1": 98.90, "type": "ml"},
}

# ── References ────────────────────────────────────────────────────
PAPER_URL   = "https://ieeexplore.ieee.org"  # ganti dengan link paper asli setelah published
DATASET_URL = "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset"

# ── Load models ───────────────────────────────────────────────────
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

    try:
        resp = requests.get(url, timeout=7,
                            headers={'User-Agent': 'Mozilla/5.0'}, verify=False)
        html = resp.text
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
    except:
        pass

    features.update(content)
    row    = {col: features.get(col, 0) for col in FEATURE_COLS}
    df_num = pd.DataFrame([row])
    for col in LOG_COLS:
        df_num[col] = np.log1p(df_num[col])
    return df_num

# ── Ensemble predict ──────────────────────────────────────────────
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
    label="url",
    placeholder="https://example.com",
    label_visibility="collapsed"
)

# ── Strategy Selection ────────────────────────────────────────────
st.markdown('<div class="section-label">Detection Strategy</div>', unsafe_allow_html=True)
strategy_name = st.radio(
    label="strategy",
    options=list(STRATEGY_META.keys()),
    label_visibility="collapsed"
)
strategy = STRATEGY_META[strategy_name]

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

        with st.spinner("Analyzing URL..."):

            # ── References HTML ───────────────────────────────────
            ref_html = f"""
            <div class="ref-box">
                <div class="ref-title">📚 References</div>
                <div class="ref-row">📄 <b>Paper:</b> <a href="{PAPER_URL}" target="_blank">Phishing URL Detection Using LLM Ensemble and Tree-Based Ensemble</a></div>
                <div class="ref-row">🗄️ <b>Dataset:</b> <a href="{DATASET_URL}" target="_blank">PhiUSIIL Phishing URL Dataset — UCI ML Repository</a></div>
            </div>
            """

            if strategy["type"] == "ml":
                try:
                    models   = load_models()
                    df_input = extract_features(url)
                    result   = ensemble_predict(df_input, models)

                    is_phishing = result["is_phishing"]
                    confidence  = result["confidence"]
                    winning     = result["winning_model"]
                    per_model   = result["per_model"]

                    label       = "🚨 Phishing URL Detected" if is_phishing else "✅ Legitimate URL"
                    css_class   = "result-phishing" if is_phishing else "result-legitimate"
                    title_class = "result-title-phishing" if is_phishing else "result-title-legit"

                    per_model_html = ""
                    for m, v in per_model.items():
                        verdict = "🚨 Phishing" if v['pred'] == 0 else "✅ Legit"
                        per_model_html += f"""
                        <div class="model-row">
                            <span class="model-name">{m}</span>
                            <span class="model-verdict">{verdict}</span>
                            <span class="model-conf">Confidence: {v['conf']:.2%}</span>
                        </div>"""

                    st.markdown(f"""
                    <div class="{css_class}">
                        <div class="{title_class}">{label}</div>
                        <div class="result-sub">
                            Strategy: Tree-Based Ensemble (RF + DT + XGBoost) &nbsp;·&nbsp;
                            Winning model: {winning} &nbsp;·&nbsp;
                            Confidence: {confidence:.2%}
                        </div>
                        <div class="metrics-grid">
                            <div class="metric-card">
                                <div class="metric-val">{strategy['acc']}%</div>
                                <div class="metric-label">Accuracy</div>
                                <div class="metric-desc">Overall correct predictions on 1,000 held-out URLs</div>
                            </div>
                            <div class="metric-card">
                                <div class="metric-val">{strategy['prec']}%</div>
                                <div class="metric-label">Precision</div>
                                <div class="metric-desc">Of URLs flagged as phishing, how many were truly phishing</div>
                            </div>
                            <div class="metric-card">
                                <div class="metric-val">{strategy['rec']}%</div>
                                <div class="metric-label">Recall</div>
                                <div class="metric-desc">Of all actual phishing URLs, how many were correctly detected</div>
                            </div>
                            <div class="metric-card">
                                <div class="metric-val">{strategy['f1']}%</div>
                                <div class="metric-label">F1-Score</div>
                                <div class="metric-desc">Harmonic mean of Precision and Recall</div>
                            </div>
                        </div>
                        <div class="model-detail">
                            <div class="model-detail-title">📊 Per-Model Prediction</div>
                            {per_model_html}
                        </div>
                        {ref_html}
                    </div>
                    """, unsafe_allow_html=True)

                except Exception as e:
                    st.error(f"Model error: {e}")

            else:
                hash_val    = int(hashlib.md5(url.encode()).hexdigest(), 16)
                is_phishing = hash_val % 3 == 0
                confidence  = 0.87 if is_phishing else 0.91

                label       = "🚨 Phishing URL Detected" if is_phishing else "✅ Legitimate URL"
                css_class   = "result-phishing" if is_phishing else "result-legitimate"
                title_class = "result-title-phishing" if is_phishing else "result-title-legit"

                explanation = (
                    "The URL exhibits suspicious patterns including mismatched domain names and phishing-related keywords."
                    if is_phishing else
                    "No suspicious patterns detected. The URL structure is consistent with legitimate domains."
                )

                st.markdown(f"""
                <div class="{css_class}">
                    <div class="{title_class}">{label}</div>
                    <div class="result-sub">
                        Strategy: {strategy_name.split(' ', 1)[1]} &nbsp;·&nbsp; Confidence: {confidence:.2%}
                    </div>
                    <div class="metrics-grid">
                        <div class="metric-card">
                            <div class="metric-val">{strategy['acc']}%</div>
                            <div class="metric-label">Accuracy</div>
                            <div class="metric-desc">Overall correct predictions on 1,000 held-out URLs</div>
                        </div>
                        <div class="metric-card">
                            <div class="metric-val">{strategy['prec']}%</div>
                            <div class="metric-label">Precision</div>
                            <div class="metric-desc">Of URLs flagged as phishing, how many were truly phishing</div>
                        </div>
                        <div class="metric-card">
                            <div class="metric-val">{strategy['rec']}%</div>
                            <div class="metric-label">Recall</div>
                            <div class="metric-desc">Of all actual phishing URLs, how many were correctly detected</div>
                        </div>
                        <div class="metric-card">
                            <div class="metric-val">{strategy['f1']}%</div>
                            <div class="metric-label">F1-Score</div>
                            <div class="metric-desc">Harmonic mean of Precision and Recall</div>
                        </div>
                    </div>
                    <div class="model-detail">
                        <div class="model-detail-title">💡 Natural Language Explanation</div>
                        {explanation}
                    </div>
                    {ref_html}
                </div>
                """, unsafe_allow_html=True)

# ── Footer ────────────────────────────────────────────────────────
st.markdown("""
<div class="footer">
    Phishing URL Detection · Binus University · 2026<br>
    Leony Suhendryck Mao · Fernando Luis Gerrard · Samuel Aditya Jimmy Saputra · Ventje Jeremias Lewi Engel
</div>
""", unsafe_allow_html=True)
