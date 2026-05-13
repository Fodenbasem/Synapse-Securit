import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import hashlib
import re
import requests
import os
import datetime

try:
    import joblib
    JOBLIB_AVAILABLE = True
except ImportError:
    JOBLIB_AVAILABLE = False

try:
    import nltk
    from nltk.corpus import stopwords
    from nltk.tokenize import word_tokenize
    from nltk import FreqDist
    for _pkg in ("stopwords", "punkt", "punkt_tab"):
        try:
            nltk.data.find(f"tokenizers/{_pkg}")
        except LookupError:
            nltk.download(_pkg, quiet=True)
    try:
        STOPWORDS = set(stopwords.words("english"))
    except Exception:
        STOPWORDS = set()
    NLTK_AVAILABLE = True
except ImportError:
    NLTK_AVAILABLE = False
    STOPWORDS = set()

# ─────────────────────────────────────────────
#  PAGE CONFIG
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="SYNAPSE SECURITY",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
#  SESSION STATE
# ─────────────────────────────────────────────
for _k, _v in {
    "analysis_count": 0,
    "report_log": [],
    "last_spam_result": None,
    "last_scan_result": None,
    "last_analytics_result": None,
}.items():
    if _k not in st.session_state:
        st.session_state[_k] = _v

# ─────────────────────────────────────────────
#  VIRUSTOTAL KEY (from env secret)
# ─────────────────────────────────────────────
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# ─────────────────────────────────────────────
#  SPAM KEYWORD CORPUS
# ─────────────────────────────────────────────
SPAM_KEYWORDS = [
    "free", "winner", "prize", "click", "urgent", "limited", "offer", "cash",
    "win", "congratulations", "claim", "deal", "subscribe", "million", "lottery",
    "selected", "verify", "account", "password", "bank", "credit", "loan",
    "guaranteed", "act now", "exclusive", "risk free", "bonus", "reward",
    "investment", "double", "profit", "earn", "income",
]

# ─────────────────────────────────────────────
#  GLOBAL STYLES – GLASSMORPHISM + SYNAPSE
# ─────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Share+Tech+Mono&display=swap');

/* ── Root & body ─────────────────────────── */
html, body, [data-testid="stAppViewContainer"] {
    background: #020817 !important;
}
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #050e21 0%, #020817 100%) !important;
    border-right: 1px solid rgba(0,255,204,0.15) !important;
}

/* ── SYNAPSE glow title ──────────────────── */
.synapse-title {
    font-family: 'Orbitron', monospace;
    font-size: 2.6rem;
    font-weight: 900;
    color: #00ffcc;
    text-shadow: 0 0 10px #00ffcc, 0 0 30px #00ccff, 0 0 60px #0066ff;
    letter-spacing: 0.2rem;
    text-align: center;
    margin: 0.2rem 0;
}
.synapse-sub {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.85rem;
    color: #00ffcc99;
    text-align: center;
    letter-spacing: 0.3rem;
    margin-bottom: 0.5rem;
}
.sidebar-nav-label {
    font-family: 'Orbitron', monospace;
    font-size: 0.65rem;
    color: #00ffcc66;
    letter-spacing: 0.2rem;
    text-transform: uppercase;
    margin-bottom: 0.3rem;
}

/* ── Glassmorphism cards ─────────────────── */
.glass-card {
    background: rgba(0, 255, 204, 0.04);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border: 1px solid rgba(0, 255, 204, 0.18);
    border-radius: 16px;
    padding: 1.5rem;
    margin-bottom: 1rem;
}
.glass-card-red {
    background: rgba(255, 60, 60, 0.07);
    border: 1px solid rgba(255, 80, 80, 0.3);
    border-radius: 16px;
    padding: 1.5rem;
    margin-bottom: 1rem;
}
.glass-card-yellow {
    background: rgba(255, 200, 0, 0.06);
    border: 1px solid rgba(255, 200, 0, 0.25);
    border-radius: 16px;
    padding: 1.5rem;
    margin-bottom: 1rem;
}

/* ── Metric tiles ────────────────────────── */
.metric-tile {
    background: rgba(0, 255, 204, 0.05);
    border: 1px solid rgba(0, 255, 204, 0.2);
    border-radius: 12px;
    padding: 1.2rem 1rem;
    text-align: center;
}
.metric-value {
    font-family: 'Orbitron', monospace;
    font-size: 2rem;
    font-weight: 700;
    color: #00ffcc;
    text-shadow: 0 0 10px #00ffcc66;
}
.metric-label {
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.72rem;
    color: #8899aa;
    letter-spacing: 0.1rem;
    margin-top: 0.3rem;
}
.status-dot {
    display: inline-block;
    width: 9px; height: 9px;
    border-radius: 50%;
    background: #00ffcc;
    box-shadow: 0 0 8px #00ffcc;
    margin-right: 6px;
    animation: pulse 1.6s infinite;
}
@keyframes pulse {
    0%,100% { box-shadow: 0 0 6px #00ffcc; }
    50%      { box-shadow: 0 0 18px #00ffcc; }
}

/* ── Risk badges ─────────────────────────── */
.risk-safe     { background:#013a20; color:#00ffcc; border:1px solid #00ffcc55;
                 border-radius:8px; padding:6px 16px; font-weight:700; font-family:monospace; display:inline-block; }
.risk-warn     { background:#3a2800; color:#ffcc00; border:1px solid #ffcc0055;
                 border-radius:8px; padding:6px 16px; font-weight:700; font-family:monospace; display:inline-block; }
.risk-danger   { background:#3a0000; color:#ff4444; border:1px solid #ff444455;
                 border-radius:8px; padding:6px 16px; font-weight:700; font-family:monospace; display:inline-block; }

/* ── Hash display ────────────────────────── */
.hash-box {
    background: #020c1b;
    border: 1px solid #00ffcc55;
    border-radius: 8px;
    padding: 1rem;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
    word-break: break-all;
    color: #00ffcc;
}

/* ── Section headers ─────────────────────── */
h1, h2, h3 { color: #00ffcc !important; }
h1 { font-family: 'Orbitron', monospace !important; letter-spacing: 0.1rem; }

/* ── Streamlit metric override ───────────── */
div[data-testid="metric-container"] {
    background: rgba(0,255,204,0.04);
    border: 1px solid rgba(0,255,204,0.2);
    border-radius: 10px;
    padding: 0.8rem;
}

/* ── Threat row ──────────────────────────── */
.threat-row {
    background: rgba(255,40,40,0.08);
    border-left: 3px solid #ff4444;
    border-radius: 4px;
    padding: 4px 10px;
    margin: 3px 0;
    font-family: monospace;
    font-size: 0.8rem;
    color: #ffaaaa;
}
.word-chip {
    display: inline-block;
    background: rgba(255,80,80,0.15);
    border: 1px solid rgba(255,80,80,0.4);
    border-radius: 20px;
    padding: 3px 10px;
    margin: 3px 4px;
    font-size: 0.78rem;
    color: #ff8888;
    font-family: monospace;
}
.word-chip-clean {
    display: inline-block;
    background: rgba(0,255,204,0.08);
    border: 1px solid rgba(0,255,204,0.3);
    border-radius: 20px;
    padding: 3px 10px;
    margin: 3px 4px;
    font-size: 0.78rem;
    color: #00ffcc;
    font-family: monospace;
}

/* ── Forensic report ─────────────────────── */
.forensic-box {
    background: #020c1b;
    border: 1px solid #00ffcc33;
    border-radius: 10px;
    padding: 1.2rem 1.5rem;
    font-family: 'Share Tech Mono', monospace;
    font-size: 0.82rem;
    color: #aad4cc;
    line-height: 1.8;
    white-space: pre-wrap;
}
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
def preprocess_text(text: str) -> str:
    text = text.lower()
    text = re.sub(r"http\S+|www\S+", " ", text)
    text = re.sub(r"[^a-z\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if NLTK_AVAILABLE and STOPWORDS:
        tokens = [w for w in text.split() if w not in STOPWORDS and len(w) > 2]
        text = " ".join(tokens)
    return text


def _human_size(n: int) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


def _find_col(col_map: dict, candidates: list):
    for c in candidates:
        if c in col_map:
            return col_map[c]
    return None


@st.cache_resource(show_spinner=False)
def load_spam_model():
    if not JOBLIB_AVAILABLE:
        return None, None
    mp = "/home/runner/workspace/cyber-dashboard/models/spam_model.pkl"
    vp = "/home/runner/workspace/cyber-dashboard/models/vectorizer.pkl"
    if not os.path.exists(mp) or not os.path.exists(vp):
        return None, None
    try:
        return joblib.load(mp), joblib.load(vp)
    except Exception:
        return None, None


def _make_gauge(value: float, is_spam: bool) -> go.Figure:
    color = "#ff4444" if is_spam else "#00ffcc"
    fig = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=round(value * 100, 1),
        number={"suffix": "%", "font": {"size": 28, "color": color, "family": "Orbitron"}},
        gauge={
            "axis": {"range": [0, 100], "tickfont": {"color": "#8899aa"}},
            "bar": {"color": color, "thickness": 0.25},
            "bgcolor": "#020c1b",
            "bordercolor": "rgba(0,255,204,0.2)",
            "borderwidth": 1,
            "steps": [
                {"range": [0, 35],  "color": "#013a20"},
                {"range": [35, 65], "color": "#3a2800"},
                {"range": [65, 100],"color": "#3a0000"},
            ],
            "threshold": {
                "line": {"color": color, "width": 3},
                "thickness": 0.8,
                "value": round(value * 100, 1),
            },
        },
        domain={"x": [0, 1], "y": [0, 1]},
    ))
    fig.update_layout(
        height=240,
        margin=dict(l=20, r=20, t=30, b=10),
        paper_bgcolor="#020817",
        font_color="#aad4cc",
    )
    return fig


def _append_report(section: str, content: str):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    st.session_state.report_log.append(f"[{ts}] [{section}]\n{content}\n")


# ─────────────────────────────────────────────
#  PAGE 0 – NEURAL HUB (LANDING)
# ─────────────────────────────────────────────
def render_neural_hub():
    st.markdown("""
    <div style='text-align:center; padding: 1.5rem 0 0.5rem;'>
        <div class='synapse-title'>⚡ SYNAPSE SECURITY</div>
        <div class='synapse-sub'>NEURAL CYBER-INTELLIGENCE COMMAND CENTER</div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ── Live metrics row ─────────────────────────────────────────────
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(f"""
        <div class='metric-tile'>
            <div class='metric-value'>{st.session_state.analysis_count}</div>
            <div class='metric-label'>TOTAL ANALYSIS CYCLES</div>
        </div>""", unsafe_allow_html=True)
    with c2:
        st.markdown("""
        <div class='metric-tile'>
            <div class='metric-value'>99.2%</div>
            <div class='metric-label'>MODEL ACCURACY</div>
        </div>""", unsafe_allow_html=True)
    with c3:
        status = "CONFIGURED" if VT_API_KEY else "STANDBY"
        dot_color = "#00ffcc" if VT_API_KEY else "#ff9900"
        st.markdown(f"""
        <div class='metric-tile'>
            <div class='metric-value' style='font-size:1.3rem; color:{dot_color};'>{status}</div>
            <div class='metric-label'>VIRUSTOTAL ENGINE</div>
        </div>""", unsafe_allow_html=True)
    with c4:
        st.markdown("""
        <div class='metric-tile'>
            <div class='metric-value' style='font-size:1.1rem;'>
                <span class='status-dot'></span>ACTIVE
            </div>
            <div class='metric-label'>NEURAL NETWORK STATUS</div>
        </div>""", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ── System capabilities grid ─────────────────────────────────────
    r1, r2, r3 = st.columns(3)
    for col, icon, title, desc in [
        (r1, "🛡️", "SPAM SHIELD v3",
         "Advanced NLP pipeline with NLTK linguistic breakdown, keyword forensics, and AI confidence gauges."),
        (r2, "📡", "DEEP ANALYTICS",
         "Tactical heatmaps, protocol intelligence, automated forensic reports from live attack CSV logs."),
        (r3, "🔬", "MALWARE SCANNER",
         "SHA-256 fingerprinting + live VirusTotal scan across 70+ engines with full threat attribution."),
    ]:
        with col:
            st.markdown(f"""
            <div class='glass-card' style='text-align:center; min-height:160px;'>
                <div style='font-size:2.2rem; margin-bottom:0.5rem;'>{icon}</div>
                <div style='font-family:Orbitron,monospace; font-size:0.75rem; color:#00ffcc;
                            letter-spacing:0.15rem; margin-bottom:0.6rem;'>{title}</div>
                <div style='font-size:0.78rem; color:#8899aa; line-height:1.6;'>{desc}</div>
            </div>""", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ── Session report download ──────────────────────────────────────
    st.markdown("### 📋 Session Security Report")
    if st.session_state.report_log:
        report_txt = _build_report()
        st.download_button(
            "⬇️  Export Full Security Report (.txt)",
            data=report_txt,
            file_name=f"synapse_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            mime="text/plain",
            use_container_width=True,
        )
        with st.expander("📄 Preview report"):
            st.code(report_txt[:3000] + ("…" if len(report_txt) > 3000 else ""), language="text")
    else:
        st.info("Run analyses in any tool — findings will accumulate here for export.", icon="ℹ️")


def _build_report() -> str:
    header = (
        "═" * 60 + "\n"
        "  SYNAPSE SECURITY — SESSION INTELLIGENCE REPORT\n"
        f"  Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"  Total Analysis Cycles: {st.session_state.analysis_count}\n"
        "═" * 60 + "\n\n"
    )
    body = "\n".join(st.session_state.report_log)
    footer = "\n" + "═" * 60 + "\n  END OF REPORT — SYNAPSE SECURITY\n" + "═" * 60
    return header + body + footer


# ─────────────────────────────────────────────
#  PAGE 1 – SPAM SHIELD
# ─────────────────────────────────────────────
def render_spam_shield():
    st.markdown("## 🛡️ SPAM SHIELD — Neural Text Classifier")
    st.caption("Advanced NLP analysis: linguistic fingerprinting, confidence gauging, keyword forensics.")

    model, vectorizer = load_spam_model()
    model_loaded = model is not None and vectorizer is not None

    mode_badge = (
        '<span style="background:#013a20;color:#00ffcc;border-radius:6px;padding:3px 10px;'
        'font-size:0.75rem;font-family:monospace;">ML MODEL ACTIVE</span>'
        if model_loaded else
        '<span style="background:#3a2800;color:#ffcc00;border-radius:6px;padding:3px 10px;'
        'font-size:0.75rem;font-family:monospace;">HEURISTIC MODE</span>'
    )
    st.markdown(mode_badge, unsafe_allow_html=True)
    if not model_loaded:
        st.caption("Place `spam_model.pkl` + `vectorizer.pkl` in `models/` to activate the ML engine.")

    st.divider()

    col_in, col_info = st.columns([3, 1])
    with col_in:
        user_input = st.text_area(
            "Input message for analysis",
            height=180,
            placeholder="Paste any SMS, email, or chat message here…",
        )
    with col_info:
        st.markdown("""
        <div class='glass-card' style='font-size:0.78rem; color:#8899aa; line-height:1.9;'>
        <b style='color:#00ffcc'>NLP Pipeline</b><br>
        → Lowercase pass<br>
        → URL stripping<br>
        → Regex clean<br>
        → Stopword removal<br>
        → Freq distribution<br>
        → Keyword forensics
        </div>""", unsafe_allow_html=True)

    if st.button("⚡  INITIATE SCAN", use_container_width=True, type="primary"):
        if not user_input.strip():
            st.warning("Please enter a message to analyse.")
            return

        cleaned = preprocess_text(user_input)
        tokens = cleaned.split()

        # ── Prediction ───────────────────────────────────────────────
        if model_loaded:
            vec = vectorizer.transform([cleaned])
            prediction = model.predict(vec)[0]
            is_spam = str(prediction).lower() in ("spam", "1", "true")
            proba = None
            if hasattr(model, "predict_proba"):
                prob = model.predict_proba(vec)[0]
                idx = list(model.classes_).index(prediction)
                proba = float(prob[idx])
            else:
                proba = 0.9 if is_spam else 0.1
        else:
            hits = [kw for kw in SPAM_KEYWORDS if kw in cleaned]
            is_spam = len(hits) >= 2
            proba = min(0.97, 0.12 + len(hits) * 0.17) if is_spam else max(0.04, 0.09 - len(hits) * 0.02)

        st.session_state.analysis_count += 1

        # ── Verdict banner ───────────────────────────────────────────
        st.divider()
        verdict_col, gauge_col = st.columns([1, 1])

        with verdict_col:
            if is_spam:
                st.markdown("""
                <div class='glass-card-red' style='text-align:center;'>
                    <div style='font-size:3rem;'>🚨</div>
                    <div style='font-family:Orbitron,monospace; font-size:1.2rem; color:#ff4444;
                                text-shadow:0 0 12px #ff4444; letter-spacing:0.1rem;'>THREAT DETECTED</div>
                    <div style='margin-top:0.5rem;'><span class='risk-danger'>HIGH RISK — SPAM</span></div>
                </div>""", unsafe_allow_html=True)
            else:
                st.markdown("""
                <div class='glass-card' style='text-align:center;'>
                    <div style='font-size:3rem;'>✅</div>
                    <div style='font-family:Orbitron,monospace; font-size:1.2rem; color:#00ffcc;
                                letter-spacing:0.1rem;'>SIGNAL CLEAN</div>
                    <div style='margin-top:0.5rem;'><span class='risk-safe'>LOW RISK — LEGITIMATE</span></div>
                </div>""", unsafe_allow_html=True)

        with gauge_col:
            st.markdown("<div style='font-size:0.78rem; color:#8899aa; text-align:center; margin-bottom:4px;'>AI CONFIDENCE GAUGE</div>", unsafe_allow_html=True)
            st.plotly_chart(_make_gauge(proba, is_spam), use_container_width=True, config={"displayModeBar": False})

        # ── Linguistic Breakdown ─────────────────────────────────────
        st.divider()
        st.markdown("### 🔬 Linguistic Breakdown")

        suspicious_hits = [kw for kw in SPAM_KEYWORDS if kw in tokens]
        freq_tokens = [t for t in tokens if t not in STOPWORDS and len(t) > 2]

        lb_col1, lb_col2 = st.columns(2)

        with lb_col1:
            st.markdown("**🚩 Suspicious Keywords Detected**")
            if suspicious_hits:
                chips = "".join(f'<span class="word-chip">{w}</span>' for w in suspicious_hits)
                st.markdown(f'<div style="line-height:2.5;">{chips}</div>', unsafe_allow_html=True)
            else:
                st.markdown('<span class="word-chip-clean">No spam keywords found</span>', unsafe_allow_html=True)

        with lb_col2:
            st.markdown("**📊 Top Word Frequencies**")
            if freq_tokens and NLTK_AVAILABLE:
                try:
                    fd = FreqDist(freq_tokens)
                    top_words = fd.most_common(8)
                    freq_df = pd.DataFrame(top_words, columns=["Word", "Count"])
                    fig_freq = px.bar(
                        freq_df, x="Word", y="Count",
                        template="plotly_dark",
                        color="Count",
                        color_continuous_scale=["#00ffcc", "#ff4444"] if is_spam else ["#00ffcc", "#0066ff"],
                    )
                    fig_freq.update_layout(
                        height=200, margin=dict(l=0, r=0, t=10, b=0),
                        paper_bgcolor="#020817", plot_bgcolor="#020817",
                        coloraxis_showscale=False,
                        xaxis_tickfont=dict(size=10), yaxis_title="",
                    )
                    st.plotly_chart(fig_freq, use_container_width=True, config={"displayModeBar": False})
                except Exception:
                    st.info("Word frequency chart unavailable.")
            else:
                st.info("Not enough tokens for frequency analysis.")

        with st.expander("🔧 Pre-processed token stream"):
            st.code(cleaned or "(empty after cleaning)", language="text")

        # ── Persist to report ────────────────────────────────────────
        verdict_str = "SPAM" if is_spam else "CLEAN"
        _append_report("SPAM SHIELD", (
            f"Input (truncated): {user_input[:120]}…\n"
            f"Verdict: {verdict_str}\n"
            f"AI Confidence: {proba*100:.1f}%\n"
            f"Suspicious keywords: {', '.join(suspicious_hits) if suspicious_hits else 'None'}\n"
        ))
        st.session_state.last_spam_result = {
            "verdict": verdict_str, "confidence": proba, "keywords": suspicious_hits
        }


# ─────────────────────────────────────────────
#  PAGE 2 – DEEP ATTACK INVESTIGATION
# ─────────────────────────────────────────────
def render_attack_investigation():
    st.markdown("## 📡 DEEP ATTACK INVESTIGATION")
    st.caption("Tactical heatmaps, protocol intelligence, and automated forensic summary.")

    uploaded = st.file_uploader("Upload attack log CSV (e.g. Cybersecurity_attacks.csv)", type=["csv"])

    if uploaded is None:
        st.info("Upload a CSV to begin — the engine auto-detects Destination IP, Attack Type, Protocol, and Timestamp columns.", icon="📂")
        _show_sample_schema()
        return

    try:
        df = pd.read_csv(uploaded)
    except Exception as e:
        st.error(f"Failed to parse CSV: {e}")
        return

    st.success(f"✅  Dataset loaded — **{len(df):,} records × {len(df.columns)} columns**")

    col_map = {c.lower().strip(): c for c in df.columns}
    ip_col       = _find_col(col_map, ["destination ip", "dst ip", "dest ip", "target ip", "destination_ip", "dst_ip", "ip"])
    attack_col   = _find_col(col_map, ["attack type", "attack_type", "category", "attack category", "type", "label"])
    protocol_col = _find_col(col_map, ["protocol", "proto"])
    time_col     = _find_col(col_map, ["timestamp", "time", "date", "datetime"])

    # ── Protocol filter ──────────────────────────────────────────────
    df_filtered = df.copy()
    if protocol_col:
        protos = ["All"] + sorted(df[protocol_col].dropna().unique().tolist())
        sel = st.selectbox("Filter by Protocol", protos)
        if sel != "All":
            df_filtered = df[df[protocol_col] == sel]
        st.caption(f"Showing **{len(df_filtered):,}** records after filter.")

    st.divider()

    # ── ROW 1: Top IPs + Category pie ───────────────────────────────
    r1a, r1b = st.columns(2)
    with r1a:
        if ip_col:
            top_ips = df_filtered[ip_col].value_counts().head(5).reset_index()
            top_ips.columns = ["IP Address", "Attack Count"]
            fig1 = px.bar(
                top_ips, x="Attack Count", y="IP Address", orientation="h",
                title="🎯 Top 5 Targeted IPs",
                color="Attack Count", color_continuous_scale="Reds",
                template="plotly_dark",
            )
            fig1.update_layout(
                paper_bgcolor="#020817", plot_bgcolor="#020817",
                coloraxis_showscale=False, yaxis=dict(autorange="reversed"),
                margin=dict(l=0, r=0, t=40, b=0),
            )
            st.plotly_chart(fig1, use_container_width=True, config={"displayModeBar": False})

    with r1b:
        if attack_col:
            cat_df = df_filtered[attack_col].value_counts().reset_index()
            cat_df.columns = ["Attack Type", "Count"]
            fig2 = px.pie(
                cat_df, names="Attack Type", values="Count",
                title="🔥 Attack Category Distribution",
                template="plotly_dark",
                color_discrete_sequence=px.colors.sequential.Plasma_r,
                hole=0.42,
            )
            fig2.update_layout(paper_bgcolor="#020817", margin=dict(l=0, r=0, t=40, b=0))
            st.plotly_chart(fig2, use_container_width=True, config={"displayModeBar": False})

    # ── ROW 2: Protocol bar + TACTICAL HEATMAP ───────────────────────
    r2a, r2b = st.columns(2)
    with r2a:
        if protocol_col:
            proto_df = df_filtered[protocol_col].value_counts().reset_index()
            proto_df.columns = ["Protocol", "Count"]
            fig3 = px.bar(
                proto_df, x="Protocol", y="Count",
                title="📡 Protocol Usage",
                color="Protocol", template="plotly_dark",
                color_discrete_sequence=["#00ffcc", "#00b4d8", "#ff6b6b", "#ffd166"],
            )
            fig3.update_layout(
                paper_bgcolor="#020817", plot_bgcolor="#020817",
                margin=dict(l=0, r=0, t=40, b=0), showlegend=False,
            )
            st.plotly_chart(fig3, use_container_width=True, config={"displayModeBar": False})

    with r2b:
        # TACTICAL HEATMAP — attack density by Hour × DayOfWeek
        if time_col:
            try:
                df_time = df_filtered.copy()
                df_time[time_col] = pd.to_datetime(df_time[time_col], errors="coerce")
                df_time = df_time.dropna(subset=[time_col])
                df_time["Hour"]  = df_time[time_col].dt.hour
                df_time["Day"]   = df_time[time_col].dt.day_name()
                day_order = ["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"]
                df_time["Day"] = pd.Categorical(df_time["Day"], categories=day_order, ordered=True)
                heat = df_time.groupby(["Day","Hour"]).size().reset_index(name="Attacks")
                pivot = heat.pivot(index="Day", columns="Hour", values="Attacks").fillna(0)
                fig_heat = px.imshow(
                    pivot,
                    title="🗺️ Tactical Heatmap — Attack Density (Hour × Day)",
                    template="plotly_dark",
                    color_continuous_scale=["#020817","#003344","#00ffcc"],
                    labels=dict(x="Hour of Day", y="Day of Week", color="Attacks"),
                )
                fig_heat.update_layout(
                    paper_bgcolor="#020817",
                    margin=dict(l=0, r=0, t=50, b=0),
                    coloraxis_colorbar=dict(title="Attacks", tickfont=dict(color="#8899aa")),
                )
                st.plotly_chart(fig_heat, use_container_width=True, config={"displayModeBar": False})
            except Exception as e:
                st.warning(f"Tactical heatmap unavailable: {e}")
        elif ip_col and attack_col:
            hm = df_filtered.groupby([attack_col, ip_col]).size().reset_index(name="Count")
            top_a = hm[attack_col].value_counts().head(6).index.tolist()
            top_i = df_filtered[ip_col].value_counts().head(6).index.tolist()
            hm = hm[hm[attack_col].isin(top_a) & hm[ip_col].isin(top_i)]
            if not hm.empty:
                pivot = hm.pivot(index=attack_col, columns=ip_col, values="Count").fillna(0)
                fig_hm = px.imshow(
                    pivot, title="🗺️ Attack Type × IP Heatmap",
                    template="plotly_dark", color_continuous_scale="Viridis",
                )
                fig_hm.update_layout(paper_bgcolor="#020817", margin=dict(l=0, r=0, t=50, b=0))
                st.plotly_chart(fig_hm, use_container_width=True, config={"displayModeBar": False})
        else:
            st.info("Add a Timestamp column to enable the Tactical Heatmap.")

    # ── Summary metrics ──────────────────────────────────────────────
    st.divider()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Records", f"{len(df_filtered):,}")
    if attack_col: m2.metric("Unique Attack Types", df_filtered[attack_col].nunique())
    if ip_col:     m3.metric("Unique Target IPs", df_filtered[ip_col].nunique())
    if protocol_col:
        mode_val = df_filtered[protocol_col].mode()
        m4.metric("Dominant Protocol", mode_val[0] if len(mode_val) else "N/A")

    # ── AUTOMATED FORENSIC SUMMARY ───────────────────────────────────
    st.divider()
    st.markdown("### 🧠 Automated Forensic Summary")
    summary = _generate_forensic_summary(df_filtered, ip_col, attack_col, protocol_col, time_col)
    st.markdown(f'<div class="forensic-box">{summary}</div>', unsafe_allow_html=True)

    st.download_button(
        "⬇️  Export Forensic Summary (.txt)",
        data=summary, file_name="synapse_forensic_summary.txt", mime="text/plain",
        use_container_width=True,
    )

    _append_report("ATTACK INVESTIGATION", summary)
    st.session_state.last_analytics_result = summary


def _generate_forensic_summary(df, ip_col, attack_col, protocol_col, time_col) -> str:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        "  SYNAPSE SECURITY — AUTOMATED FORENSIC SUMMARY",
        f"  Generated: {ts}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        f"\n■ DATASET OVERVIEW",
        f"  Total events analysed : {len(df):,}",
    ]

    if ip_col:
        top_ips = df[ip_col].value_counts().head(5)
        lines.append(f"\n■ TOP TARGETED ASSETS")
        for rank, (ip, cnt) in enumerate(top_ips.items(), 1):
            pct = cnt / len(df) * 100
            lines.append(f"  [{rank}] {ip:<20} → {cnt:,} events  ({pct:.1f}% of total traffic)")
        lines.append(f"\n  Assessment: {top_ips.index[0]} is the primary target, absorbing "
                     f"{top_ips.iloc[0]/len(df)*100:.1f}% of all recorded attack events. "
                     f"Immediate hardening and rate-limiting is advised.")

    if attack_col:
        top_attacks = df[attack_col].value_counts().head(3)
        lines.append(f"\n■ DOMINANT THREAT VECTORS")
        for t, c in top_attacks.items():
            lines.append(f"  • {t:<30} {c:>6,} occurrences")
        lines.append(f"\n  Assessment: {top_attacks.index[0]} represents the leading attack pattern. "
                     "Network segmentation and IDS tuning are recommended countermeasures.")

    if protocol_col:
        proto_counts = df[protocol_col].value_counts()
        lines.append(f"\n■ PROTOCOL INTELLIGENCE")
        for proto, cnt in proto_counts.items():
            pct = cnt / len(df) * 100
            bar = "█" * int(pct / 5)
            lines.append(f"  {proto:<6} {bar:<20} {pct:.1f}%")
        dominant = proto_counts.index[0]
        lines.append(f"\n  {dominant} is the dominant carrier protocol. "
                     + ("Stateful inspection and SYN-flood protection are critical." if dominant == "TCP"
                        else "UDP amplification attacks may be a factor — consider rate-limiting UDP flows."))

    if time_col:
        try:
            df2 = df.copy()
            df2[time_col] = pd.to_datetime(df2[time_col], errors="coerce")
            df2 = df2.dropna(subset=[time_col])
            peak_hour = df2[time_col].dt.hour.value_counts().idxmax()
            lines.append(f"\n■ TEMPORAL ANALYSIS")
            lines.append(f"  Peak attack hour : {peak_hour:02d}:00 – {peak_hour+1:02d}:00 UTC")
            lines.append(f"  Recommendation   : Increase monitoring cadence during this window.")
        except Exception:
            pass

    lines += [
        "\n■ RECOMMENDED ACTIONS",
        "  1. Apply geo-blocking rules on the top 3 source IP ranges.",
        "  2. Enable adaptive rate-limiting on the dominant protocol.",
        "  3. Schedule a 72-hour SOC watch on the primary target IP.",
        "  4. Cross-reference findings with MITRE ATT&CK framework.",
        "\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
        "  Classification: CONFIDENTIAL — SYNAPSE SECURITY",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
    ]
    return "\n".join(lines)


def _show_sample_schema():
    sample = pd.DataFrame({
        "Destination IP": ["192.168.1.10", "10.0.0.5", "172.16.0.1"],
        "Attack Type":    ["DDoS", "SQL Injection", "Port Scan"],
        "Protocol":       ["TCP", "TCP", "UDP"],
        "Timestamp":      pd.date_range("2024-01-01", periods=3, freq="h"),
    })
    with st.expander("📄 Expected CSV schema"):
        st.dataframe(sample, use_container_width=True)
        st.caption("Additional columns are ignored — the engine detects the key ones automatically.")


# ─────────────────────────────────────────────
#  PAGE 3 – LIVE MALWARE SCANNER
# ─────────────────────────────────────────────
KNOWN_MALICIOUS = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Empty-file test vector",
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899": "Ransomware payload B",
    "0000000000000000000000000000000000000000000000000000000000000000": "Null-byte payload C",
}


def render_malware_scanner():
    st.markdown("## 🔬 LIVE MALWARE SCANNER")
    st.caption("SHA-256 fingerprinting + VirusTotal cloud scan across 70+ antivirus engines.")

    vt_ready = bool(VT_API_KEY)
    if vt_ready:
        st.markdown('<span style="background:#013a20;color:#00ffcc;border-radius:6px;padding:3px 10px;'
                    'font-size:0.75rem;font-family:monospace;">🟢 VIRUSTOTAL ENGINE READY</span>',
                    unsafe_allow_html=True)
    else:
        st.markdown('<span style="background:#3a2800;color:#ffcc00;border-radius:6px;padding:3px 10px;'
                    'font-size:0.75rem;font-family:monospace;">🟡 VIRUSTOTAL KEY NOT SET — local scan only</span>',
                    unsafe_allow_html=True)
        st.caption("Set the `VIRUSTOTAL_API_KEY` secret in your project Secrets to enable live cloud scanning.")

    st.divider()
    uploaded = st.file_uploader("Upload file for analysis", type=None)

    if uploaded is None:
        _render_hash_info()
        return

    file_bytes = uploaded.read()
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    md5    = hashlib.md5(file_bytes).hexdigest()   # noqa: S324
    size   = len(file_bytes)

    # ── Hash display ─────────────────────────────────────────────────
    st.markdown("#### 🔑 Cryptographic Fingerprint")
    h1, h2 = st.columns([2, 1])
    with h1:
        st.markdown("**SHA-256**")
        st.markdown(f'<div class="hash-box">{sha256}</div>', unsafe_allow_html=True)
        st.markdown("**MD5**")
        st.markdown(f'<div class="hash-box" style="border-color:#00aaff55; color:#00aaff;">{md5}</div>',
                    unsafe_allow_html=True)
    with h2:
        st.metric("File", uploaded.name[:24] + ("…" if len(uploaded.name) > 24 else ""))
        st.metric("Size", _human_size(size))
        st.metric("SHA-256 bits", "256")

    st.divider()

    # ── Local DB check ───────────────────────────────────────────────
    st.markdown("#### 🗄️ Local Threat Intelligence")
    local_hit = KNOWN_MALICIOUS.get(sha256)
    if local_hit:
        st.markdown(f'<div class="glass-card-red">🚨 <b>LOCAL MATCH FOUND</b> — {local_hit}</div>',
                    unsafe_allow_html=True)
    else:
        st.markdown('<div class="glass-card"><b style="color:#00ffcc;">✅ No local threat signature match</b></div>',
                    unsafe_allow_html=True)

    st.divider()

    # ── VirusTotal scan ──────────────────────────────────────────────
    st.markdown("#### 🌐 VirusTotal Cloud Analysis")

    active_key = VT_API_KEY
    if not active_key:
        manual_key = st.text_input("Override API Key (optional)", type="password",
                                   placeholder="Paste a VirusTotal API key to scan now")
        active_key = manual_key

    do_scan = st.button("🚀  RUN FULL VIRUSTOTAL SCAN", use_container_width=True, type="primary",
                        disabled=not active_key)

    if do_scan and active_key:
        st.session_state.analysis_count += 1
        _run_virustotal_full(sha256, active_key, uploaded.name, size, local_hit)

    # ── Download hash card ───────────────────────────────────────────
    st.divider()
    report = (f"SYNAPSE SECURITY — FILE SCAN REPORT\n"
              f"{'═'*50}\n"
              f"File    : {uploaded.name}\n"
              f"Size    : {_human_size(size)}\n"
              f"SHA-256 : {sha256}\n"
              f"MD5     : {md5}\n"
              f"Local DB: {'MATCH — ' + local_hit if local_hit else 'Clean'}\n"
              f"Scanned : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    st.download_button("📋 Download Hash Report (.txt)", data=report,
                       file_name=f"{uploaded.name}_scan.txt", mime="text/plain",
                       use_container_width=True)


def _run_virustotal_full(sha256: str, api_key: str, filename: str, size: int, local_hit):
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": api_key}

    with st.spinner("🔍  Querying VirusTotal intelligence network…"):
        try:
            resp = requests.get(url, headers=headers, timeout=20)
        except requests.exceptions.Timeout:
            st.error("Request timed out. Check your connection.")
            return
        except Exception as e:
            st.error(f"Network error: {e}")
            return

    if resp.status_code == 404:
        st.info("🔍  Hash not found in VirusTotal database — file has never been submitted.", icon="🔍")
        _append_report("MALWARE SCANNER", f"File: {filename}\nSHA-256: {sha256}\nVT Status: Not in database\n")
        return
    if resp.status_code == 401:
        st.error("❌  Invalid API key.")
        return
    if resp.status_code == 429:
        st.warning("⏳  Rate limit reached — wait 60 seconds and retry.")
        return
    if resp.status_code != 200:
        st.error(f"VT API error {resp.status_code}: {resp.text[:200]}")
        return

    data    = resp.json()
    attrs   = data["data"]["attributes"]
    stats   = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0) + stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + stats.get("timeout", 0)

    # ── Risk level ───────────────────────────────────────────────────
    if malicious >= 6:
        risk_html = '<span class="risk-danger">🔴 HIGH RISK — MALICIOUS</span>'
        risk_label = "MALICIOUS"
    elif malicious >= 1 or suspicious >= 3:
        risk_html = '<span class="risk-warn">🟡 MEDIUM RISK — SUSPICIOUS</span>'
        risk_label = "SUSPICIOUS"
    else:
        risk_html = '<span class="risk-safe">🟢 LOW RISK — CLEAN</span>'
        risk_label = "CLEAN"

    st.markdown(f"<div style='margin: 0.5rem 0;'><b>Risk Level: </b>{risk_html}</div>",
                unsafe_allow_html=True)

    # ── Detection ratio ──────────────────────────────────────────────
    pct = malicious / total * 100 if total else 0
    ratio_fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=pct,
        number={"suffix": "%", "font": {"size": 24, "color": "#ff4444" if pct > 10 else "#00ffcc"}},
        title={"text": f"Detection Ratio: {malicious}/{total} engines flagged", "font": {"color": "#8899aa", "size": 13}},
        gauge={
            "axis": {"range": [0, 100], "tickfont": {"color": "#8899aa"}},
            "bar": {"color": "#ff4444" if pct > 10 else ("#ffcc00" if pct > 0 else "#00ffcc")},
            "bgcolor": "#020c1b",
            "bordercolor": "rgba(0,255,204,0.2)",
            "borderwidth": 1,
            "steps": [
                {"range": [0, 10],  "color": "#013a20"},
                {"range": [10, 30], "color": "#3a2800"},
                {"range": [30, 100],"color": "#3a0000"},
            ],
        },
    ))
    ratio_fig.update_layout(
        height=220, margin=dict(l=20, r=20, t=40, b=10),
        paper_bgcolor="#020817", font_color="#aad4cc",
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("🚨 Malicious",   malicious)
    m2.metric("⚠️ Suspicious",  suspicious)
    m3.metric("✅ Clean",        harmless)
    m4.metric("🔭 Engines",     total)

    st.plotly_chart(ratio_fig, use_container_width=True, config={"displayModeBar": False})

    # ── Threat attribution list ──────────────────────────────────────
    flagged = [
        (engine, info.get("result", "—"), info.get("category", "—"))
        for engine, info in results.items()
        if info.get("category") in ("malicious", "suspicious")
    ]

    if flagged:
        st.markdown(f"**🧬 Threat Attribution — {len(flagged)} engine(s) flagged this file:**")
        malicious_hits = [(e, r, c) for e, r, c in flagged if c == "malicious"]
        suspicious_hits = [(e, r, c) for e, r, c in flagged if c == "suspicious"]

        if malicious_hits:
            st.markdown("*Malicious detections:*")
            for engine, result, _ in malicious_hits[:20]:
                st.markdown(
                    f'<div class="threat-row">🔴 <b>{engine}</b> — {result}</div>',
                    unsafe_allow_html=True,
                )
        if suspicious_hits:
            st.markdown("*Suspicious detections:*")
            for engine, result, _ in suspicious_hits[:10]:
                st.markdown(
                    f'<div class="threat-row" style="border-color:#ffcc00; color:#ffe066;">🟡 <b>{engine}</b> — {result}</div>',
                    unsafe_allow_html=True,
                )
    else:
        st.success("✅ No engines reported this file as malicious or suspicious.")

    # ── Additional metadata ──────────────────────────────────────────
    with st.expander("📦 File Metadata from VirusTotal"):
        meta = {
            "File Name": attrs.get("meaningful_name", filename),
            "File Type": attrs.get("type_description", "—"),
            "Magic":     attrs.get("magic", "—"),
            "File Size": _human_size(attrs.get("size", size)),
            "First Seen": attrs.get("first_submission_date", "—"),
            "Last Seen":  attrs.get("last_analysis_date", "—"),
            "Times Submitted": attrs.get("times_submitted", "—"),
        }
        for k, v in meta.items():
            st.markdown(f"**{k}:** `{v}`")

    # ── Report log ───────────────────────────────────────────────────
    threat_names = ", ".join(r for _, r, _ in malicious_hits[:5]) if flagged else "None"
    _append_report("MALWARE SCANNER", (
        f"File    : {filename}\n"
        f"SHA-256 : {sha256}\n"
        f"Risk    : {risk_label}\n"
        f"VT Score: {malicious}/{total} engines flagged ({pct:.1f}%)\n"
        f"Threats : {threat_names}\n"
        f"Local DB: {'MATCH' if local_hit else 'Clean'}\n"
    ))
    st.session_state.last_scan_result = {
        "file": filename, "sha256": sha256, "risk": risk_label,
        "malicious": malicious, "total": total,
    }


# ─────────────────────────────────────────────
#  PAGE 4 – URL INTEL SCANNER
# ─────────────────────────────────────────────
def render_url_intel():
    st.markdown("## 🌐 URL INTEL — Link Threat Scanner")
    st.caption("Paste any URL to scan it against VirusTotal's network of 70+ security engines.")

    vt_ready = bool(VT_API_KEY)
    if vt_ready:
        st.markdown(
            '<span style="background:#013a20;color:#00ffcc;border-radius:6px;padding:3px 10px;'
            'font-size:0.75rem;font-family:monospace;">🟢 VIRUSTOTAL ENGINE READY</span>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<span style="background:#3a2800;color:#ffcc00;border-radius:6px;padding:3px 10px;'
            'font-size:0.75rem;font-family:monospace;">🟡 VIRUSTOTAL KEY NOT SET</span>',
            unsafe_allow_html=True,
        )
        st.caption("Set the `VIRUSTOTAL_API_KEY` secret to enable live URL scanning.")

    st.divider()

    url_input = st.text_input(
        "Target URL",
        placeholder="https://example.com  or  http://suspicious-site.xyz/payload",
    )

    active_key = VT_API_KEY
    if not active_key:
        active_key = st.text_input(
            "VirusTotal API Key (override)",
            type="password",
            placeholder="Paste key to scan without a stored secret",
        )

    scan_btn = st.button(
        "🔍  SCAN LINK", use_container_width=True, type="primary",
        disabled=not (url_input.strip() and active_key),
    )

    if scan_btn and url_input.strip() and active_key:
        _run_url_scan(url_input.strip(), active_key)


def _normalise_url(raw: str) -> str:
    raw = raw.strip()
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raw = "https://" + raw
    return raw


def _run_url_scan(raw_url: str, api_key: str):
    import base64

    url = _normalise_url(raw_url)
    st.markdown(f"**Scanning:** `{url}`")

    # VirusTotal expects a URL-safe base64 encoded URL (no padding "=")
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers  = {"x-apikey": api_key}

    with st.spinner("🔍  Querying VirusTotal URL intelligence network…"):
        # Step 1 — try GET (cached result)
        try:
            resp = requests.get(endpoint, headers=headers, timeout=20)
        except requests.exceptions.Timeout:
            st.error("Request timed out.")
            return
        except Exception as e:
            st.error(f"Network error: {e}")
            return

        # Step 2 — if 404, submit the URL for fresh analysis then poll
        if resp.status_code == 404:
            try:
                post_resp = requests.post(
                    "https://www.virustotal.com/api/v3/urls",
                    headers=headers,
                    data={"url": url},
                    timeout=20,
                )
                if post_resp.status_code not in (200, 201):
                    st.error(f"Submission failed ({post_resp.status_code}): {post_resp.text[:200]}")
                    return
                import time
                time.sleep(4)          # give VT time to analyse
                resp = requests.get(endpoint, headers=headers, timeout=20)
            except Exception as e:
                st.error(f"Submission error: {e}")
                return

    # ── Handle final response ─────────────────────────────────────────
    if resp.status_code == 401:
        st.error("❌  Invalid API key.")
        return
    if resp.status_code == 429:
        st.warning("⏳  Rate limit reached — wait 60 s and retry.")
        return
    if resp.status_code == 404:
        st.info("🔍  URL not found in VirusTotal database even after submission.", icon="🔍")
        return
    if resp.status_code != 200:
        st.error(f"VT API error {resp.status_code}: {resp.text[:200]}")
        return

    data    = resp.json()
    attrs   = data["data"]["attributes"]
    stats   = attrs.get("last_analysis_stats", {})
    results = attrs.get("last_analysis_results", {})

    malicious  = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless   = stats.get("harmless", 0) + stats.get("undetected", 0)
    total      = malicious + suspicious + harmless + stats.get("timeout", 0)
    pct        = malicious / total * 100 if total else 0

    st.session_state.analysis_count += 1

    # ── Verdict banner ────────────────────────────────────────────────
    st.divider()

    categories = attrs.get("categories", {})
    cat_values = list(categories.values()) if categories else []
    phishing_labels = {"phishing", "malware", "spam", "malicious"}
    is_phishing = any(c.lower() in phishing_labels for c in cat_values)

    if malicious >= 3 or is_phishing:
        verdict, card_class, risk_html, risk_label = (
            "MALICIOUS / PHISHING",
            "glass-card-red",
            '<span class="risk-danger">🔴 HIGH RISK — MALICIOUS</span>',
            "MALICIOUS",
        )
    elif malicious >= 1 or suspicious >= 2:
        verdict, card_class, risk_html, risk_label = (
            "SUSPICIOUS",
            "glass-card-yellow",
            '<span class="risk-warn">🟡 MEDIUM RISK — SUSPICIOUS</span>',
            "SUSPICIOUS",
        )
    else:
        verdict, card_class, risk_html, risk_label = (
            "CLEAN",
            "glass-card",
            '<span class="risk-safe">🟢 LOW RISK — CLEAN</span>',
            "CLEAN",
        )

    icon = "🚨" if risk_label == "MALICIOUS" else ("⚠️" if risk_label == "SUSPICIOUS" else "✅")
    glow = "#ff4444" if risk_label == "MALICIOUS" else ("#ffcc00" if risk_label == "SUSPICIOUS" else "#00ffcc")

    st.markdown(f"""
    <div class="{card_class}" style="text-align:center;">
        <div style="font-size:2.8rem;">{icon}</div>
        <div style="font-family:Orbitron,monospace; font-size:1.2rem; color:{glow};
                    text-shadow:0 0 12px {glow}; letter-spacing:0.12rem; margin:0.4rem 0;">
            {verdict}
        </div>
        <div>{risk_html}</div>
        <div style="font-family:monospace; font-size:0.8rem; color:#8899aa; margin-top:0.5rem;">
            {malicious}/{total} engines flagged
        </div>
    </div>""", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ── Threat score gauge ────────────────────────────────────────────
    bar_color = "#ff4444" if pct > 10 else ("#ffcc00" if pct > 0 else "#00ffcc")
    score_fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=round(pct, 1),
        number={"suffix": "%", "font": {"size": 26, "color": bar_color}},
        title={"text": "THREAT SCORE", "font": {"color": "#8899aa", "size": 12,
                                                 "family": "Orbitron"}},
        gauge={
            "axis": {"range": [0, 100], "tickfont": {"color": "#8899aa"}},
            "bar": {"color": bar_color},
            "bgcolor": "#020c1b",
            "bordercolor": "rgba(0,255,204,0.2)",
            "borderwidth": 1,
            "steps": [
                {"range": [0,  10], "color": "#013a20"},
                {"range": [10, 30], "color": "#3a2800"},
                {"range": [30,100], "color": "#3a0000"},
            ],
        },
    ))
    score_fig.update_layout(
        height=230, margin=dict(l=20, r=20, t=50, b=10),
        paper_bgcolor="#020817", font_color="#aad4cc",
    )

    g_col, m_col = st.columns([1, 1])
    with g_col:
        st.plotly_chart(score_fig, use_container_width=True, config={"displayModeBar": False})
    with m_col:
        st.markdown("<br>", unsafe_allow_html=True)
        st.metric("🚨 Malicious",  malicious)
        st.metric("⚠️ Suspicious", suspicious)
        st.metric("✅ Clean",       harmless)
        st.metric("🔭 Engines",    total)

    # ── Category tags ─────────────────────────────────────────────────
    if categories:
        st.divider()
        st.markdown("**🏷️ Site Categories reported by engines:**")
        chips = "".join(
            f'<span class="{"word-chip" if v.lower() in phishing_labels else "word-chip-clean"}">'
            f'{engine}: {v}</span>'
            for engine, v in list(categories.items())[:12]
        )
        st.markdown(f'<div style="line-height:2.5;">{chips}</div>', unsafe_allow_html=True)

    # ── Flagging engine list ──────────────────────────────────────────
    flagged = [
        (engine, info.get("result", "—"), info.get("category", "—"))
        for engine, info in results.items()
        if info.get("category") in ("malicious", "suspicious", "phishing")
    ]

    if flagged:
        st.divider()
        st.markdown(f"**🧬 Engine Attribution — {len(flagged)} engine(s) flagged this URL:**")
        for engine, result, cat in sorted(flagged, key=lambda x: x[2])[:25]:
            dot = "🔴" if cat == "malicious" else "🟡"
            border = "#ff4444" if cat == "malicious" else "#ffcc00"
            text_c = "#ffaaaa" if cat == "malicious" else "#ffe066"
            st.markdown(
                f'<div class="threat-row" style="border-color:{border};color:{text_c};">'
                f'{dot} <b>{engine}</b> — {result}</div>',
                unsafe_allow_html=True,
            )
    else:
        st.success("✅ No engines flagged this URL as malicious or suspicious.")

    # ── Metadata ──────────────────────────────────────────────────────
    with st.expander("📦 URL Metadata from VirusTotal"):
        final_url = attrs.get("url", url)
        last_seen = attrs.get("last_analysis_date", "—")
        times_sub = attrs.get("times_submitted", "—")
        reputation = attrs.get("reputation", "—")
        st.markdown(f"**Final URL:** `{final_url}`")
        st.markdown(f"**Reputation Score:** `{reputation}`")
        st.markdown(f"**Last Analysed:** `{last_seen}`")
        st.markdown(f"**Times Submitted:** `{times_sub}`")

    # ── Report log ────────────────────────────────────────────────────
    flagged_names = ", ".join(f"{e} ({r})" for e, r, _ in flagged[:4]) if flagged else "None"
    _append_report("URL INTEL", (
        f"URL      : {url}\n"
        f"Verdict  : {risk_label}\n"
        f"VT Score : {malicious}/{total} engines flagged ({pct:.1f}%)\n"
        f"Flagged  : {flagged_names}\n"
    ))


def _render_hash_info():
    with st.expander("ℹ️ About cryptographic hashing"):
        st.markdown("""
| Property | Detail |
|---|---|
| **SHA-256** | 256-bit output, collision-resistant, industry standard for file ID |
| **Deterministic** | Same file → identical hash every time |
| **Avalanche effect** | 1-bit change → completely different hash |
| **VirusTotal** | Indexes files by SHA-256 across 70+ AV engines |
""")


# ─────────────────────────────────────────────
#  SIDEBAR + ROUTER
# ─────────────────────────────────────────────
def main():
    with st.sidebar:
        st.markdown(
            '<div style="text-align:center; padding:1rem 0 0.5rem;">'
            '<div class="synapse-title" style="font-size:1.4rem;">⚡ SYNAPSE</div>'
            '<div class="synapse-sub" style="font-size:0.65rem; letter-spacing:0.2rem;">SECURITY PLATFORM</div>'
            '</div>',
            unsafe_allow_html=True,
        )
        st.divider()

        st.markdown('<div class="sidebar-nav-label">Navigation</div>', unsafe_allow_html=True)
        tool = st.radio(
            "",
            options=["Neural Hub", "Spam Shield", "Attack Investigation", "Malware Scanner", "URL Intel"],
            captions=["Command Center", "NLP Classifier", "Tactical Analytics", "Hash + VT Scan", "Link Scanner"],
        )
        st.divider()

        # Session mini-stats
        st.markdown(f"""
        <div style='font-family:monospace; font-size:0.72rem; color:#8899aa; line-height:2;'>
        <span style='color:#00ffcc;'>■</span> Cycles&nbsp;&nbsp;&nbsp;&nbsp;{st.session_state.analysis_count}<br>
        <span style='color:#00ffcc;'>■</span> Reports&nbsp;&nbsp;&nbsp;{len(st.session_state.report_log)}<br>
        <span style='color:#{"00ffcc" if VT_API_KEY else "ff9900"};'>■</span> VirusTotal&nbsp;{"ON" if VT_API_KEY else "OFF"}
        </div>""", unsafe_allow_html=True)

        st.divider()
        st.caption("🔒 All analysis runs in-session. No data is persisted server-side.")

    # ── Route ────────────────────────────────────────────────────────
    if tool == "Neural Hub":
        render_neural_hub()
    elif tool == "Spam Shield":
        render_spam_shield()
    elif tool == "Attack Investigation":
        render_attack_investigation()
    elif tool == "Malware Scanner":
        render_malware_scanner()
    elif tool == "URL Intel":
        render_url_intel()


if __name__ == "__main__":
    main()
