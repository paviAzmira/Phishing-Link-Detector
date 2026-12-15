
import html
import csv
import io
import json
import streamlit as st

from detector import analyze_url
from threat_intel import check_all_threat_intel
from history import initialize_database, save_scan, get_scan_history


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="PhishGuard | Security Scanner",
    page_icon="🛡️",
    layout="wide"
)

initialize_database()


# --------------------------------------------------
# CUSTOM DESIGN
# --------------------------------------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

.stApp {
    background: linear-gradient(135deg, #07111f 0%, #0b1728 55%, #101e32 100%);
    color: #e6edf7;
    font-family: 'Inter', sans-serif;
}

header[data-testid="stHeader"] {
    background: transparent;
}

.block-container {
    max-width: 1200px;
    padding-top: 2rem;
    padding-bottom: 3rem;
}

h1, h2, h3, p, label {
    color: #e6edf7 !important;
}

.hero {
    background: linear-gradient(120deg, #10243b, #142d47);
    border: 1px solid #24415e;
    padding: 28px;
    border-radius: 18px;
    margin-bottom: 25px;
}

.hero-title {
    font-size: 32px;
    font-weight: 800;
    color: #f0f7ff;
    margin-bottom: 8px;
}

.hero-subtitle {
    color: #9db4ca;
    font-size: 14px;
}

.section-title {
    font-size: 21px;
    font-weight: 700;
    color: #e6edf7;
    margin: 25px 0 15px 0;
}

.panel {
    background: #122238;
    border: 1px solid #263d58;
    border-radius: 16px;
    padding: 22px;
    min-height: 145px;
}

.panel-label {
    color: #91a9c1;
    font-size: 13px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.panel-value {
    color: #f2f7ff;
    font-size: 38px;
    font-weight: 800;
    margin-top: 12px;
}

.panel-description {
    color: #a9bdd1;
    font-size: 13px;
    margin-top: 7px;
}

.intel-card {
    background: #122238;
    border: 1px solid #263d58;
    border-radius: 15px;
    padding: 19px;
    min-height: 155px;
    margin-bottom: 10px;
}

.intel-name {
    color: #f0f6ff;
    font-size: 16px;
    font-weight: 700;
    margin-bottom: 13px;
}

.intel-status {
    font-size: 13px;
    font-weight: 700;
    margin-bottom: 10px;
}

.intel-message {
    color: #a9bdd1;
    font-size: 13px;
    line-height: 1.5;
}

.intel-stats {
    color: #9db4ca;
    font-size: 12px;
    line-height: 1.8;
    margin-top: 10px;
}

.assessment {
    background: #122238;
    border: 1px solid #263d58;
    border-radius: 16px;
    padding: 24px;
    margin-top: 10px;
}

.footer {
    text-align: center;
    color: #728ba5;
    font-size: 12px;
    padding: 25px 0 5px 0;
}

.stTextInput input {
    background: #0c1a2c !important;
    color: #ffffff !important;
    border: 1px solid #35516d !important;
    border-radius: 10px !important;
}

.stButton button {
    background: linear-gradient(90deg, #087eae, #08a6c9);
    color: white;
    border: none;
    border-radius: 10px;
    font-weight: 700;
    min-height: 45px;
    width: 100%;
}

.stButton button:hover {
    border: 1px solid #5bdcff;
    color: white;
}

div[data-testid="stProgressBar"] > div > div {
    background: linear-gradient(90deg, #08a6c9, #38d6e8);
}

div[data-testid="stAlert"] {
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.markdown("""
<div class="hero">
    <div class="hero-title">🛡️ PhishGuard</div>
    <div class="hero-subtitle">
        ADVANCED PHISHING URL DETECTION SYSTEM
        <br><br>
        Analyze suspicious URLs using heuristic detection
        and multiple external threat intelligence sources.
    </div>
</div>
""", unsafe_allow_html=True)


# --------------------------------------------------
# URL INPUT
# --------------------------------------------------

st.markdown(
    '<div class="section-title">🔎 URL Scanner</div>',
    unsafe_allow_html=True
)

url = st.text_input(
    "Enter website URL",
    placeholder="https://example.com",
    label_visibility="collapsed"
)

scan_button = st.button("🔍 SCAN URL", type="primary")


# --------------------------------------------------
# SCAN PROCESS
# --------------------------------------------------

if scan_button:

    if not url.strip():
        st.warning("Please enter a URL.")

    else:
        try:
            with st.spinner(
                "Analyzing URL and checking threat databases..."
            ):
                result = analyze_url(url.strip())
                intel_results = check_all_threat_intel(url.strip())

            score = result["score"]
            risk_result = result["result"]

            # --------------------------------------------------
            # SECURITY ANALYSIS
            # --------------------------------------------------

            st.markdown(
                '<div class="section-title">📊 Security Analysis</div>',
                unsafe_allow_html=True
            )

            score_col, status_col = st.columns([1, 2])

            with score_col:
                st.markdown(f"""
                <div class="panel">
                    <div class="panel-label">Risk Score</div>
                    <div class="panel-value">
                        {score}<span style="font-size:18px;color:#91a9c1"> / 100</span>
                    </div>
                    <div class="panel-description">
                        Heuristic analysis score
                    </div>
                </div>
                """, unsafe_allow_html=True)

            with status_col:
                st.markdown(f"""
                <div class="panel">
                    <div class="panel-label">Heuristic Status</div>
                    <div class="panel-value" style="font-size:27px">
                        {html.escape(str(risk_result))}
                    </div>
                    <div class="panel-description">
                        Based on suspicious URL characteristics
                    </div>
                </div>
                """, unsafe_allow_html=True)

            st.write("**Risk level visualization**")
            st.progress(score)

            # --------------------------------------------------
            # DETECTION DETAILS
            # --------------------------------------------------

            st.markdown(
                '<div class="section-title">⚙️ Detection Details</div>',
                unsafe_allow_html=True
            )

            with st.container(border=True):
                if result["reasons"]:
                    for reason in result["reasons"]:
                        st.write("•", reason)
                else:
                    st.write("No configured suspicious indicators found.")

            # --------------------------------------------------
            # THREAT INTELLIGENCE
            # --------------------------------------------------

            st.markdown(
                '<div class="section-title">🌐 Threat Intelligence Network</div>',
                unsafe_allow_html=True
            )

            found_sources = []
            unavailable_sources = []
            unverified_sources = []
            not_found_sources = []

            # Four source cards
            columns = st.columns(4)

            for index, item in enumerate(intel_results):

                source_name = str(item.get("source", "Unknown"))
                source = html.escape(source_name)
                status = str(item.get("status", "UNAVAILABLE")).upper()
                message = html.escape(
                    str(item.get("message", "No details available."))
                )

                if status == "FOUND":
                    color = "#ff647c"
                    icon = "🚨"
                    found_sources.append(source_name)

                elif status == "UNVERIFIED":
                    color = "#f4bd50"
                    icon = "⚠️"
                    unverified_sources.append(source_name)

                elif status == "NOT_FOUND":
                    color = "#40d6a0"
                    icon = "✓"
                    not_found_sources.append(source_name)

                else:
                    color = "#f4bd50"
                    icon = "⚠️"
                    unavailable_sources.append(source_name)

                with columns[index % 4]:

                    st.markdown(f"""
                    <div class="intel-card">
                        <div class="intel-name">
                            {icon} {source}
                        </div>
                        <div class="intel-status" style="color:{color}">
                            {html.escape(status)}
                        </div>
                        <div class="intel-message">
                            {message}
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                    # VirusTotal detection statistics
                    if source_name == "VirusTotal":

                        stats = [
                            ("Malicious", item.get("malicious")),
                            ("Suspicious", item.get("suspicious")),
                            ("Harmless", item.get("harmless")),
                            ("Undetected", item.get("undetected"))
                        ]

                        if any(value is not None for _, value in stats):

                            stats_html = ""

                            for label, value in stats:
                                if value is not None:
                                    stats_html += (
                                        f"<div>{label}: "
                                        f"<strong>{value}</strong></div>"
                                    )

                            st.markdown(
                                f'<div class="intel-stats">{stats_html}</div>',
                                unsafe_allow_html=True
                            )

            # --------------------------------------------------
            # OVERALL ASSESSMENT
            # --------------------------------------------------

            st.markdown(
                '<div class="section-title">🎯 Overall Assessment</div>',
                unsafe_allow_html=True
            )

            if found_sources:

                overall_status = "CONFIRMED THREAT MATCH"

                st.error(
                    "🚨 CONFIRMED THREAT MATCH — "
                    "Detected by: " + ", ".join(found_sources)
                )

            elif risk_result == "HIGH RISK":

                overall_status = "HIGH RISK"

                st.error(
                    "🚨 HIGH RISK — Multiple suspicious URL "
                    "indicators detected."
                )

            elif risk_result == "SUSPICIOUS":

                overall_status = "SUSPICIOUS"

                st.warning(
                    "⚠️ SUSPICIOUS — URL requires further investigation."
                )

            elif unverified_sources or unavailable_sources:

                overall_status = "UNVERIFIED"

                st.warning(
                    "🔎 UNVERIFIED — Some threat intelligence "
                    "results are uncertain or unavailable."
                )

            else:

                overall_status = "UNVERIFIED"

                st.info(
                    "🔎 UNVERIFIED — No threat matches found. "
                    "This URL has not been proven safe."
                )

            # --------------------------------------------------
            # SAVE SCAN TO SQLITE DATABASE
            # --------------------------------------------------

            confirmed_sources = [
                item["source"]
                for item in intel_results
                if str(item.get("status", "")).upper() == "FOUND"
            ]

            save_scan(
                url.strip(),
                score,
                risk_result,
                overall_status,
                confirmed_sources
            )

            st.success("✅ Scan successfully saved to database!")

            # --------------------------------------------------
            # SECURITY NOTICE
            # --------------------------------------------------

            st.markdown("""
            <div class="assessment">
                <div style="color:#e6edf7;font-weight:700">
                    🛡️ Security Notice
                </div>
                <div style="color:#9db4ca;font-size:13px;margin-top:8px">
                    A low heuristic score or NOT_FOUND result does not
                    guarantee that a URL is safe. Threat intelligence
                    coverage is incomplete and detection may produce
                    false positives and false negatives.
                </div>
            </div>
            """, unsafe_allow_html=True)

        except ValueError as error:
            st.error(str(error))

        except Exception as error:
            st.error(
                "An unexpected scanning error occurred: "
                + str(error)
            )


# --------------------------------------------------
# SCAN HISTORY
# --------------------------------------------------

st.markdown("---")

st.markdown(
    '<div class="section-title">📜 Scan History</div>',
    unsafe_allow_html=True
)

try:
    history = get_scan_history()

    if history:

        st.write(f"Total scans recorded: **{len(history)}**")

        history_display = []

        for row in history:

            try:
                threat_sources = json.loads(row[5] or "[]")
            except (TypeError, json.JSONDecodeError):
                threat_sources = []

            history_display.append({
                "ID": row[0],
                "Scanned URL": row[1],
                "Risk Score": f"{row[2]}/100",
                "Heuristic Status": row[3],
                "Overall Assessment": row[4],
                "Threat Sources": ", ".join(threat_sources),
                "Scan Time": row[6]
            })

        st.dataframe(
            history_display,
            width="stretch",
            hide_index=True
        )

        # --------------------------------------------------
        # CSV EXPORT
        # --------------------------------------------------

        csv_buffer = io.StringIO()

        csv_writer = csv.writer(csv_buffer)

        csv_writer.writerow([
            "ID",
            "Scanned URL",
            "Risk Score",
            "Heuristic Status",
            "Overall Assessment",
            "Threat Sources",
            "Scan Time"
        ])

        for row in history:

            try:
                threat_sources = json.loads(row[5] or "[]")
            except (TypeError, json.JSONDecodeError):
                threat_sources = []

            csv_writer.writerow([
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                ", ".join(threat_sources),
                row[6]
            ])

        st.download_button(
            label="📥 DOWNLOAD SCAN HISTORY (CSV)",
            data=csv_buffer.getvalue(),
            file_name="phishguard_scan_history.csv",
            mime="text/csv",
            width="stretch"
        )

    else:

        st.info(
            "No scan history available yet. "
            "Scan your first URL to create a record."
        )

except Exception as error:
    st.error("Could not load scan history: " + str(error))


# --------------------------------------------------
# FOOTER
# --------------------------------------------------

st.markdown("""
<div class="footer">
    PHISHGUARD • CYBERSECURITY PROJECT
    <br>
    Educational security tool | Results are not a guarantee of safety.
</div>
""", unsafe_allow_html=True)
