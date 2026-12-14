# TRACE-X
### AI-Powered Digital Forensic Investigation Agent

TRACE-X is a Python-based digital forensic investigation prototype designed to analyze digital activity logs, identify potentially suspicious activities, assign risk scores, and organize investigation findings.

## Project Overview

Digital systems generate large amounts of activity data, including login attempts, file access records, and file transfers. Manually investigating these records can be time-consuming.

TRACE-X provides a simple investigation interface that processes CSV activity logs and highlights potentially suspicious behaviour using predefined detection rules.

## Main Features

### 1. Investigation Dashboard
- Displays total activities.
- Shows suspicious activities.
- Displays high-risk activities.
- Visualizes risk distribution.

### 2. Evidence Analysis
- Analyzes uploaded CSV activity logs.
- Identifies unusual activity patterns.
- Assigns risk scores.
- Displays reasons for suspicious classifications.

### 3. Incident Timeline
- Organizes digital activities chronologically.
- Helps investigators review activity records.

### 4. Forensic Report
- Summarizes investigation findings.
- Displays suspicious records.
- Allows users to download investigation reports in CSV format.

### 5. Evidence Integrity
- Generates SHA-256 hashes for uploaded evidence files.
- Provides a digital fingerprint that can help identify changes to evidence.

## Suspicious Activity Detection

TRACE-X currently uses rule-based risk scoring.

The detection rules include:

- Unusual activity hours (10 PM to 5 AM).
- Unknown user locations.
- Unusual file transfers.
- Access to confidential files.

Activities receive risk scores based on these indicators.

| Risk Score | Classification |
|---|---|
| 0–29 | Normal |
| 30–69 | Medium Risk |
| 70–100 | High Risk |

These classifications are investigation indicators and do not independently prove malicious activity.

## Technologies Used

- Python
- Streamlit
- Pandas
- NumPy
- Scikit-learn (listed as a project dependency)
- Matplotlib (listed as a project dependency)
- Plotly (listed as a project dependency)
- Hashlib
- Git and GitHub

## Project Structure

```text
TRACE-X/
│
├── app.py
├── analysis.py
├── requirements.txt
├── README.md
│
└── dataset/
    └── sample_logs.csv
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/khazainabbas7/TRACE-X-AI-Digital-Forensics.git
```

### 2. Open the Project Folder

```bash
cd TRACE-X-AI-Digital-Forensics
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Application

```bash
streamlit run app.py
```

The application will open in your web browser.

## Sample Dataset

The project includes a sample CSV dataset containing:

- Timestamps