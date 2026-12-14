import streamlit as st
import pandas as pd
import hashlib

from analysis import analyze_logs

st.set_page_config(
    page_title="TRACE-X",
    page_icon="🔍",
    layout="wide"
)

st.title("🔍 TRACE-X")
st.subheader("AI-Powered Digital Forensic Investigation Agent")

st.write(
    "An intelligent investigation platform for analyzing "
    "digital evidence and identifying suspicious activities."
)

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

uploaded_file = st.sidebar.file_uploader(
    "Upload Forensic Evidence (CSV)",
    type=["csv"]
)

if uploaded_file is not None:
    evidence = uploaded_file.getvalue()
    evidence_hash = hashlib.sha256(evidence).hexdigest()

    uploaded_file.seek(0)
    df = analyze_logs(uploaded_file)

else:
    df = pd.read_csv("dataset/sample_logs.csv")
    df = analyze_logs("dataset/sample_logs.csv")
    evidence_hash = None

if menu == "Dashboard":

    st.header("Investigation Dashboard")

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Activities", len(df))

    col2.metric(
        "Suspicious Activities",
        len(df[df["status"] != "Normal"])
    )

    col3.metric(
        "High Risk Activities",
        len(df[df["status"] == "High Risk"])
    )

    st.subheader("Risk Distribution")

    st.bar_chart(df["status"].value_counts())

    st.subheader("Recent Evidence")

    st.dataframe(df, use_container_width=True)

elif menu == "Evidence Analysis":

    st.header("Digital Evidence Analysis")

    st.dataframe(df, use_container_width=True)

    st.subheader("Suspicious Activities")

    st.dataframe(
        df[df["status"] != "Normal"],
        use_container_width=True
    )

elif menu == "Incident Timeline":

    st.header("Incident Timeline")

    st.dataframe(
        df.sort_values("timestamp"),
        use_container_width=True
    )

elif menu == "Forensic Report":

    st.header("Investigation Report")

    st.write("Total records analyzed:", len(df))

    st.write(
        "Suspicious records:",
        len(df[df["status"] != "Normal"])
    )

    st.write("Investigation Findings:")

    st.dataframe(
        df[df["status"] != "Normal"],
        use_container_width=True
    )

    report = df.to_csv(index=False)

    st.download_button(
        "Download Investigation Report",
        report,
        file_name="TRACE_X_Report.csv",
        mime="text/csv"
    )

elif menu == "Evidence Integrity":

    st.header("Evidence Integrity Verification")

    if evidence_hash:

        st.success("SHA-256 hash generated")

        st.code(evidence_hash)

    else:

        st.info("Upload a CSV evidence file to generate its SHA-256 hash.")
        