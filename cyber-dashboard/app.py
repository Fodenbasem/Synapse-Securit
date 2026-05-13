import streamlit as st
import pandas as pd
import plotly.express as px
import hashlib
import re
import requests
import os

try:
    import joblib
    JOBLIB_AVAILABLE = True
except ImportError:
    JOBLIB_AVAILABLE = False

try:
    import nltk
    from nltk.corpus import stopwords
    try:
        STOPWORDS = set(stopwords.words("english"))
    except LookupError:
        nltk.download("stopwords", quiet=True)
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
    page_title="SilentN0va Cyber-Intelligence Hub",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
#  GLOBAL STYLES
# ─────────────────────────────────────────────
st.markdown(
    """
    <style>
    /* Sidebar header */
    .sidebar-title {
        font-size: 1.3rem;
        font-weight: 700;
        color: #00ff88;
        letter-spacing: 0.05rem;
        margin-bottom: 0.2rem;
    }
    .sidebar-sub {
        font-size: 0.75rem;
        color: #6b7280;
        margin-bottom: 1.5rem;
    }
    /* Status badges */
    .badge-safe   { background:#064e3b; color:#6ee7b7; border-radius:6px; padding:4px 12px; font-weight:700; }
    .badge-danger { background:#7f1d1d; color:#fca5a5; border-radius:6px; padding:4px 12px; font-weight:700; }
    .badge-warn   { background:#78350f; color:#fcd34d; border-radius:6px; padding:4px 12px; font-weight:700; }
    /* Hash box */
    .hash-box {
        background:#0f1629;
        border:1px solid #00ff88;
        border-radius:8px;
        padding:1rem;
        font-family:monospace;
        font-size:0.85rem;
        word-break:break-all;
        color:#00ff88;
    }
    /* Section headers */
    h2, h3 { color: #00ff88 !important; }
    /* Metric cards accent */
    div[data-testid="metric-container"] { border-left: 3px solid #00ff88; padding-left:0.5rem; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ─────────────────────────────────────────────
#  MOCK MALICIOUS HASH LIST
# ─────────────────────────────────────────────
KNOWN_MALICIOUS_HASHES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "Empty file – known test hash",
    "d8e8fca2dc0f896fd7cb4cb0031ba249": "Simulated malware sample A",
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899": "Simulated ransomware payload B",
    "0000000000000000000000000000000000000000000000000000000000000000": "Null-byte payload C",
}

# ─────────────────────────────────────────────
#  HELPER: TEXT PRE-PROCESSING
# ─────────────────────────────────────────────
def preprocess_text(text: str) -> str:
    text = text.lower()
    text = re.sub(r"http\S+|www\S+", " ", text)
    text = re.sub(r"[^a-z\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if NLTK_AVAILABLE and STOPWORDS:
        tokens = [w for w in text.split() if w not in STOPWORDS]
        text = " ".join(tokens)
    return text

# ─────────────────────────────────────────────
#  HELPER: LOAD SPAM MODEL
# ─────────────────────────────────────────────
@st.cache_resource(show_spinner=False)
def load_spam_model():
    if not JOBLIB_AVAILABLE:
        return None, None
    model_path = "models/spam_model.pkl"
    vectorizer_path = "models/vectorizer.pkl"
    if not os.path.exists(model_path) or not os.path.exists(vectorizer_path):
        return None, None
    try:
        model = joblib.load(model_path)
        vectorizer = joblib.load(vectorizer_path)
        return model, vectorizer
    except Exception as e:
        st.warning(f"Model load error: {e}")
        return None, None

# ─────────────────────────────────────────────
#  TOOL 1 – SPAM GUARD
# ─────────────────────────────────────────────
def render_spam_guard():
    st.markdown("## 🛡️ Spam Guard — Text Classification")
    st.caption("Paste any message below to run it through the spam detection engine.")

    model, vectorizer = load_spam_model()
    model_loaded = model is not None and vectorizer is not None

    if model_loaded:
        st.success("✅ Trained model loaded successfully from `models/`", icon="✅")
    else:
        st.info(
            "ℹ️  No trained model found at `models/spam_model.pkl` and `models/vectorizer.pkl`. "
            "Running in **demo mode** with keyword heuristics. "
            "Place your joblib model files in the `models/` directory to enable full ML classification.",
            icon="ℹ️",
        )

    st.divider()
    col1, col2 = st.columns([3, 1])
    with col1:
        user_input = st.text_area(
            "Message to analyse",
            height=160,
            placeholder="Paste any SMS, email body, or chat message here…",
        )
    with col2:
        st.markdown("**Pre-processing steps**")
        st.markdown(
            "- Lowercase normalisation\n"
            "- URL removal\n"
            "- Special-char stripping\n"
            "- NLTK stopword removal"
        )

    if st.button("🔍  Analyse Message", use_container_width=True):
        if not user_input.strip():
            st.warning("Please enter a message to analyse.")
            return

        cleaned = preprocess_text(user_input)

        with st.expander("🔬 Pre-processed text"):
            st.code(cleaned, language="text")

        if model_loaded:
            vec = vectorizer.transform([cleaned])
            prediction = model.predict(vec)[0]
            is_spam = str(prediction).lower() in ("spam", "1", "true")
            proba = None
            if hasattr(model, "predict_proba"):
                prob = model.predict_proba(vec)[0]
                is_spam_idx = list(model.classes_).index(prediction)
                proba = prob[is_spam_idx]
        else:
            spam_keywords = [
                "free", "winner", "prize", "click", "urgent", "limited",
                "offer", "cash", "win", "congratulations", "claim", "deal",
                "subscribe", "million", "lottery", "selected", "verify account",
            ]
            hits = [kw for kw in spam_keywords if kw in cleaned]
            is_spam = len(hits) >= 2
            proba = min(0.95, len(hits) * 0.18) if is_spam else max(0.05, 0.1 - len(hits) * 0.02)

        st.divider()
        c1, c2 = st.columns(2)
        if is_spam:
            c1.error("🚨  SPAM DETECTED", icon="🚨")
            c1.markdown('<span class="badge-danger">HIGH RISK</span>', unsafe_allow_html=True)
        else:
            c1.success("✅  CLEAN — Not Spam", icon="✅")
            c1.markdown('<span class="badge-safe">LOW RISK</span>', unsafe_allow_html=True)

        if proba is not None:
            c2.metric("Confidence Score", f"{proba * 100:.1f}%")

        if not model_loaded and is_spam:
            st.caption(f"⚠️ Demo mode — detected keywords: {', '.join(hits)}")

# ─────────────────────────────────────────────
#  TOOL 2 – CYBER ANALYTICS
# ─────────────────────────────────────────────
def render_cyber_analytics():
    st.markdown("## 📊 Cyber Analytics — Attack Log Visualizer")
    st.caption("Upload a cybersecurity attack log CSV to explore interactive threat intelligence charts.")

    uploaded = st.file_uploader("Upload CSV (e.g. Cybersecurity_attacks.csv)", type=["csv"])

    if uploaded is None:
        st.info("👆  Upload a CSV to begin. Expected columns: `Destination IP`, `Attack Type`, `Protocol`.")
        _render_sample_data_preview()
        return

    try:
        df = pd.read_csv(uploaded)
    except Exception as e:
        st.error(f"Failed to read CSV: {e}")
        return

    st.success(f"✅  Loaded **{len(df):,}** rows × **{len(df.columns)}** columns")

    with st.expander("📋  Raw data preview"):
        st.dataframe(df.head(50), use_container_width=True)

    # ── Column detection ──────────────────────────────────────────
    col_map = {c.lower().strip(): c for c in df.columns}
    ip_col       = _find_col(col_map, ["destination ip", "dst ip", "dest ip", "target ip", "destination_ip", "dst_ip"])
    attack_col   = _find_col(col_map, ["attack type", "attack_type", "category", "attack category", "type"])
    protocol_col = _find_col(col_map, ["protocol", "proto"])

    # ── Protocol filter ──────────────────────────────────────────
    if protocol_col:
        protocols = ["All"] + sorted(df[protocol_col].dropna().unique().tolist())
        selected_proto = st.selectbox("Filter by Protocol", protocols)
        if selected_proto != "All":
            df = df[df[protocol_col] == selected_proto]
        st.caption(f"Showing **{len(df):,}** records after filter.")
    else:
        st.warning("No 'Protocol' column detected — filter disabled.")

    st.divider()

    # ── Layout ─────────────────────────────────────────────────────
    row1_left, row1_right = st.columns(2)
    row2_left, row2_right = st.columns(2)

    # Chart 1 – Top 5 Targeted IPs
    with row1_left:
        if ip_col:
            top_ips = (
                df[ip_col].value_counts().head(5).reset_index()
            )
            top_ips.columns = ["IP Address", "Attack Count"]
            fig = px.bar(
                top_ips, x="Attack Count", y="IP Address", orientation="h",
                title="🎯  Top 5 Targeted IPs",
                color="Attack Count",
                color_continuous_scale="Reds",
                template="plotly_dark",
            )
            fig.update_layout(coloraxis_showscale=False, yaxis=dict(autorange="reversed"))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.warning("Could not detect a Destination IP column.")

    # Chart 2 – Attack Categories
    with row1_right:
        if attack_col:
            cat_counts = df[attack_col].value_counts().reset_index()
            cat_counts.columns = ["Attack Type", "Count"]
            fig2 = px.pie(
                cat_counts, names="Attack Type", values="Count",
                title="🔥  Distribution of Attack Categories",
                template="plotly_dark",
                color_discrete_sequence=px.colors.sequential.Plasma_r,
                hole=0.4,
            )
            st.plotly_chart(fig2, use_container_width=True)
        else:
            st.warning("Could not detect an Attack Type / Category column.")

    # Chart 3 – Protocol Usage
    with row2_left:
        if protocol_col:
            proto_counts = df[protocol_col].value_counts().reset_index()
            proto_counts.columns = ["Protocol", "Count"]
            fig3 = px.bar(
                proto_counts, x="Protocol", y="Count",
                title="📡  Protocol Usage (TCP / UDP / ICMP)",
                color="Protocol",
                template="plotly_dark",
                color_discrete_sequence=["#00ff88", "#00b4d8", "#ff6b6b", "#ffd166"],
            )
            st.plotly_chart(fig3, use_container_width=True)
        else:
            st.warning("No 'Protocol' column detected.")

    # Chart 4 – Attacks Over Time (bonus)
    with row2_right:
        time_col = _find_col(col_map, ["timestamp", "time", "date", "datetime"])
        if time_col:
            try:
                df[time_col] = pd.to_datetime(df[time_col], errors="coerce")
                time_df = df.dropna(subset=[time_col]).copy()
                time_df["Hour"] = time_df[time_col].dt.floor("h")
                hourly = time_df.groupby("Hour").size().reset_index(name="Count")
                fig4 = px.line(
                    hourly, x="Hour", y="Count",
                    title="⏱️  Attack Volume Over Time",
                    template="plotly_dark",
                    color_discrete_sequence=["#00ff88"],
                )
                fig4.update_traces(line_width=2)
                st.plotly_chart(fig4, use_container_width=True)
            except Exception:
                st.info("Could not parse timestamp column for time-series chart.")
        elif ip_col and attack_col:
            heatmap_df = df.groupby([attack_col, ip_col]).size().reset_index(name="Count")
            top_attacks = heatmap_df[attack_col].value_counts().head(6).index.tolist()
            heatmap_df = heatmap_df[heatmap_df[attack_col].isin(top_attacks)]
            top_ips_list = df[ip_col].value_counts().head(6).index.tolist()
            heatmap_df = heatmap_df[heatmap_df[ip_col].isin(top_ips_list)]
            if not heatmap_df.empty:
                pivot = heatmap_df.pivot(index=attack_col, columns=ip_col, values="Count").fillna(0)
                fig4 = px.imshow(
                    pivot,
                    title="🗺️  Attack × IP Heatmap",
                    template="plotly_dark",
                    color_continuous_scale="Viridis",
                )
                st.plotly_chart(fig4, use_container_width=True)
        else:
            st.info("No timestamp or additional columns found for a 4th chart.")

    # ── Summary metrics ────────────────────────────────────────────
    st.divider()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Records", f"{len(df):,}")
    if attack_col:
        m2.metric("Unique Attack Types", df[attack_col].nunique())
    if ip_col:
        m3.metric("Unique Target IPs", df[ip_col].nunique())
    if protocol_col:
        most_used = df[protocol_col].mode()[0] if not df[protocol_col].isna().all() else "N/A"
        m4.metric("Most-used Protocol", most_used)


def _find_col(col_map: dict, candidates: list):
    for c in candidates:
        if c in col_map:
            return col_map[c]
    return None


def _render_sample_data_preview():
    sample = pd.DataFrame({
        "Destination IP":  ["192.168.1.10", "10.0.0.5", "172.16.0.1", "192.168.1.10", "10.0.0.5"],
        "Attack Type":     ["DDoS", "SQL Injection", "Port Scan", "DDoS", "XSS"],
        "Protocol":        ["TCP", "TCP", "UDP", "ICMP", "TCP"],
        "Timestamp":       pd.date_range("2024-01-01", periods=5, freq="h"),
    })
    with st.expander("📄  Sample CSV schema"):
        st.dataframe(sample, use_container_width=True)
        st.caption("Your file can have additional columns — the app auto-detects the key ones.")

# ─────────────────────────────────────────────
#  TOOL 3 – MALWARE SCANNER
# ─────────────────────────────────────────────
def render_malware_scanner():
    st.markdown("## 🔬 Malware Scanner — File Hash Checker")
    st.caption(
        "Upload any file to compute its SHA-256 fingerprint, then check it against "
        "the local threat database or VirusTotal."
    )

    uploaded = st.file_uploader("Upload a file for analysis", type=None)

    if uploaded is None:
        st.info("👆  Upload any file to begin scanning.")
        _render_hash_info()
        return

    file_bytes = uploaded.read()
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
    md5_hash    = hashlib.md5(file_bytes).hexdigest()   # noqa: S324
    file_size   = len(file_bytes)

    st.divider()
    col_left, col_right = st.columns([3, 1])

    with col_left:
        st.markdown("**🔑 SHA-256 Hash**")
        st.markdown(f'<div class="hash-box">{sha256_hash}</div>', unsafe_allow_html=True)
        st.markdown("**MD5 Hash**")
        st.code(md5_hash, language="text")

    with col_right:
        st.metric("File Name", uploaded.name)
        st.metric("File Size", _human_size(file_size))
        st.metric("SHA-256 Length", f"{len(sha256_hash)} chars")

    st.divider()

    # ── Local threat DB check ────────────────────────────────────
    st.markdown("### 🗄️  Local Threat Database")
    if sha256_hash in KNOWN_MALICIOUS_HASHES:
        threat_name = KNOWN_MALICIOUS_HASHES[sha256_hash]
        st.error(f"🚨  MATCH FOUND — {threat_name}", icon="🚨")
        st.markdown('<span class="badge-danger">MALICIOUS</span>', unsafe_allow_html=True)
    else:
        st.success("✅  No match in local threat database.", icon="✅")
        st.markdown('<span class="badge-safe">CLEAN (local DB)</span>', unsafe_allow_html=True)

    st.divider()

    # ── VirusTotal integration ───────────────────────────────────
    st.markdown("### 🌐  VirusTotal API Check")

    vt_key = st.text_input(
        "VirusTotal API Key (optional)",
        type="password",
        placeholder="Paste your VirusTotal API key to enable live cloud scanning",
    )

    if vt_key:
        if st.button("🔎  Check on VirusTotal", use_container_width=True):
            _virustotal_lookup(sha256_hash, vt_key)
    else:
        st.info(
            "Enter a [VirusTotal API key](https://www.virustotal.com/gui/my-apikey) above to "
            "scan against 70+ antivirus engines in real time. "
            "A free account provides 4 lookups / minute.",
            icon="🔑",
        )

    # ── Copy helper ──────────────────────────────────────────────
    st.divider()
    st.download_button(
        "📋  Download hash report (.txt)",
        data=f"File: {uploaded.name}\nSize: {_human_size(file_size)}\nSHA-256: {sha256_hash}\nMD5: {md5_hash}\n",
        file_name=f"{uploaded.name}_hash_report.txt",
        mime="text/plain",
        use_container_width=True,
    )


def _virustotal_lookup(sha256: str, api_key: str):
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": api_key}
    with st.spinner("Querying VirusTotal…"):
        try:
            resp = requests.get(url, headers=headers, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                stats = data["data"]["attributes"]["last_analysis_stats"]
                malicious   = stats.get("malicious", 0)
                suspicious  = stats.get("suspicious", 0)
                undetected  = stats.get("undetected", 0)
                total       = malicious + suspicious + undetected + stats.get("harmless", 0)

                c1, c2, c3, c4 = st.columns(4)
                c1.metric("🚨 Malicious",  malicious)
                c2.metric("⚠️  Suspicious", suspicious)
                c3.metric("✅ Clean",       undetected + stats.get("harmless", 0))
                c4.metric("🔭 Total Engines", total)

                if malicious > 0:
                    st.error(f"🚨  Detected as malicious by {malicious} engine(s).", icon="🚨")
                elif suspicious > 0:
                    st.warning(f"⚠️  Flagged as suspicious by {suspicious} engine(s).")
                else:
                    st.success("✅  No engines flagged this file.")

            elif resp.status_code == 404:
                st.warning(
                    "🔍  This hash is not in VirusTotal's database. "
                    "The file may never have been submitted before.",
                    icon="🔍",
                )
            elif resp.status_code == 401:
                st.error("❌  Invalid API key. Please check and try again.")
            elif resp.status_code == 429:
                st.warning("⏳  Rate limit reached. Wait a minute and try again.")
            else:
                st.error(f"API error {resp.status_code}: {resp.text[:200]}")
        except requests.exceptions.Timeout:
            st.error("Request timed out. Check your connection and try again.")
        except Exception as e:
            st.error(f"Unexpected error: {e}")


def _render_hash_info():
    with st.expander("ℹ️  What is a file hash?"):
        st.markdown(
            """
A **cryptographic hash** (SHA-256) is a unique 64-character fingerprint of a file's contents.

| Property | Description |
|---|---|
| **Deterministic** | Same file → same hash, always |
| **Avalanche effect** | 1 bit change → completely different hash |
| **One-way** | Cannot reverse-engineer the file from its hash |
| **Usage** | Malware databases index files by SHA-256 for fast lookups |
"""
        )


def _human_size(n_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n_bytes < 1024:
            return f"{n_bytes:.1f} {unit}"
        n_bytes /= 1024
    return f"{n_bytes:.1f} TB"

# ─────────────────────────────────────────────
#  SIDEBAR + ROUTER
# ─────────────────────────────────────────────
def main():
    with st.sidebar:
        st.markdown(
            '<div class="sidebar-title">⚡ SilentN0va</div>'
            '<div class="sidebar-sub">Cyber-Intelligence Hub</div>',
            unsafe_allow_html=True,
        )
        st.divider()
        tool = st.radio(
            "Select Tool",
            options=["Spam Guard", "Cyber Analytics", "Malware Scanner"],
            captions=[
                "Text Classification",
                "Attack Log Visualizer",
                "File Hash Checker",
            ],
        )
        st.divider()
        st.caption("🔒 All analysis runs locally in your browser session. No data is stored.")

    st.title("🛡️ SilentN0va Cyber-Intelligence Hub")
    st.caption("Professional threat detection & analytics platform")
    st.divider()

    if tool == "Spam Guard":
        render_spam_guard()
    elif tool == "Cyber Analytics":
        render_cyber_analytics()
    elif tool == "Malware Scanner":
        render_malware_scanner()


if __name__ == "__main__":
    main()
