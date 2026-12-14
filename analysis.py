import pandas as pd
from datetime import datetime


def analyze_logs(file):

    df = pd.read_csv(file)

    df["timestamp"] = pd.to_datetime(df["timestamp"])

    df["hour"] = df["timestamp"].dt.hour

    df["risk_score"] = 0

    df["reason"] = ""

    for index, row in df.iterrows():

        score = 0
        reasons = []

        if row["hour"] >= 22 or row["hour"] <= 5:
            score += 40
            reasons.append("Unusual login/activity time")

        if row["location"] == "unknown":
            score += 30
            reasons.append("Unknown location")

        if row["activity"] == "file_transfer":
            score += 40
            reasons.append("Unusual file transfer")

        if "confidential" in str(row["file_name"]).lower():
            score += 20
            reasons.append("Sensitive file access")

        df.at[index, "risk_score"] = min(score, 100)

        df.at[index, "reason"] = (
            ", ".join(reasons) if reasons else "Normal activity"
        )

    df["status"] = df["risk_score"].apply(
        lambda x: "High Risk" if x >= 70
        else "Medium Risk" if x >= 30
        else "Normal"
    )

    return df