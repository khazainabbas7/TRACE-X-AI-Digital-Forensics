import streamlit as st
import hashlib
from analysis import analyze_logs


# =====================================
# PAGE CONFIGURATION
# =====================================

st.set_page_config(
    page_title="TRACE-X",
    page_icon="🔍",
    layout="wide"
)


# =====================================
# APPLICATION HEADER
# =====================================

st.title("🔍 TRACE-X")

st.subheader(
    "AI-Powered Digital Forensic Investigation Agent"
)

st.write(
    "An intelligent digital forensic platform combining "
    "rule-based detection and machine learning to identify "
    "unusual digital activities."
)


# =====================================
# SIDEBAR NAVIGATION
# =====================================

st.sidebar.title("Investigation Panel")

menu = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Evidence Analysis",
        "Incident Timeline",
        "Forensic Report",
        "Evidence Integrity"
    ]
)


# =====================================
# EVIDENCE UPLOAD
# =====================================

uploaded_file = st.sidebar.file_uploader(
    "Upload Forensic Evidence (CSV)",
    type=["csv"]
)


# =====================================
# LOAD AND ANALYZE DATA
# =====================================

try:

    if uploaded_file is not None:

        evidence = uploaded_file.getvalue()

        evidence_hash = hashlib.sha256(
            evidence
        ).hexdigest()

        uploaded_file.seek(0)

        df = analyze_logs(uploaded_file)

    else:

        with open(
            "dataset/sample_logs.csv",
            "rb"
        ) as file:

            evidence = file.read()

        evidence_hash = hashlib.sha256(
            evidence
        ).hexdigest()

        df = analyze_logs("dataset/sample_logs.csv")

except Exception as error:

    st.error(f"Investigation Error: {error}")

    st.stop()


# =====================================
# PREPARE INVESTIGATION RESULTS
# =====================================

ml_anomalies = df[df["ml_anomaly"]]

normal_activities = df[~df["ml_anomaly"]]

suspicious_activities = df[
    df["status"] != "Normal"
]

high_risk_activities = df[
    df["status"] == "High Risk"
]


# =====================================
# MODULE 1: DASHBOARD
# =====================================

if menu == "Dashboard":

    st.header("Investigation Dashboard")

    # Statistics

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Activities",
        len(df)
    )

    col2.metric(
        "Suspicious Activities",
        len(suspicious_activities)
    )

    col3.metric(
        "High Risk Activities",
        len(high_risk_activities)
    )

    # Risk Distribution

    st.subheader("Risk Distribution")

    st.bar_chart(
        df["status"].value_counts()
    )

    # Machine Learning Results

    st.subheader("Machine Learning Analysis")

    st.write(
        "Isolation Forest performs unsupervised anomaly detection "
        "to identify unusual patterns in digital activity records."
    )

    col1, col2 = st.columns(2)

    col1.metric(
        "ML Detected Anomalies",
        len(ml_anomalies)
    )

    col2.metric(
        "Normal Activities",
        len(normal_activities)
    )

    st.subheader("Detected Anomalies")

    if not ml_anomalies.empty:

        st.dataframe(
            ml_anomalies,
            width="stretch"
        )

    else:

        st.info("No machine learning anomalies detected.")

    # Recent Evidence

    st.subheader("Recent Evidence")

    st.dataframe(
        df,
        width="stretch"
    )


# =====================================
# MODULE 2: EVIDENCE ANALYSIS
# =====================================

elif menu == "Evidence Analysis":

    st.header("Digital Evidence Analysis")

    st.subheader("Complete Evidence Records")

    st.dataframe(
        df,
        width="stretch"
    )

    st.subheader("Rule-Based and ML Findings")

    st.dataframe(
        suspicious_activities,
        width="stretch"
    )

    st.subheader("Machine Learning Anomalies")

    if not ml_anomalies.empty:

        st.dataframe(
            ml_anomalies[
                [
                    "timestamp",
                    "user",
                    "activity",
                    "file_name",
                    "location",
                    "ml_anomaly_score",
                    "risk_score",
                    "reason",
                    "status"
                ]
            ],
            width="stretch"
        )

    else:

        st.info("No ML anomalies detected.")


# =====================================
# MODULE 3: INCIDENT TIMELINE
# =====================================

elif menu == "Incident Timeline":

    st.header("Incident Timeline")

    st.write(
        "Chronological view of recorded digital activities."
    )

    timeline = df.sort_values(
        "timestamp"
    )

    st.dataframe(
        timeline,
        width="stretch"
    )

    st.subheader("Suspicious Incident Timeline")

    st.dataframe(
        timeline[timeline["status"] != "Normal"],
        width="stretch"
    )


# =====================================
# MODULE 4: FORENSIC REPORT
# =====================================

elif menu == "Forensic Report":

    st.header("Digital Forensic Investigation Report")

    st.subheader("Investigation Summary")

    col1, col2 = st.columns(2)

    col1.metric(
        "Total Records",
        len(df)
    )

    col2.metric(
        "Suspicious Records",
        len(suspicious_activities)
    )

    col1.metric(
        "High Risk Records",
        len(high_risk_activities)
    )

    col2.metric(
        "ML Anomalies",
        len(ml_anomalies)
    )

    st.subheader("Investigation Findings")

    st.dataframe(
        suspicious_activities,
        width="stretch"
    )

    # Download CSV Report

    report = df.to_csv(
        index=False
    )

    st.download_button(
        label="Download Investigation Report",
        data=report,
        file_name="TRACE_X_Forensic_Report.csv",
        mime="text/csv"
    )


# =====================================
# MODULE 5: EVIDENCE INTEGRITY
# =====================================

elif menu == "Evidence Integrity":

    st.header("Evidence Integrity Verification")

    st.write(
        "TRACE-X uses SHA-256 hashing to generate a digital "
        "fingerprint of the uploaded evidence file."
    )

    st.success(
        "SHA-256 hash generated successfully."
    )

    st.subheader("Evidence Fingerprint")

    st.code(
        evidence_hash
    )

    st.info(
        "If the evidence file changes, its SHA-256 fingerprint "
        "will also change."
    )


# =====================================
# SIDEBAR FOOTER
# =====================================

st.sidebar.markdown("---")

st.sidebar.caption(
    "TRACE-X | AI Digital Forensic Investigation Agent"
)

st.sidebar.caption(
    "Hybrid Detection: Rule-Based + Isolation Forest"
)
