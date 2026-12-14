import pandas as pd
from sklearn.ensemble import IsolationForest


def analyze_logs(file):

    # Read forensic evidence
    df = pd.read_csv(file)

    # Validate required columns
    required_columns = [
        "timestamp",
        "user",
        "activity",
        "file_name",
        "location"
    ]

    missing = [
        col for col in required_columns
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required CSV columns: {', '.join(missing)}"
        )

    if df.empty:
        raise ValueError("The uploaded CSV file is empty.")

    # Prepare timestamps
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce"
    )

    if df["timestamp"].isna().any():
        raise ValueError("Some timestamps are invalid.")

    df["hour"] = df["timestamp"].dt.hour

    # =================================
    # RULE-BASED DETECTION
    # =================================

    df["risk_score"] = 0
    df["reason"] = ""

    for index, row in df.iterrows():

        score = 0
        reasons = []

        # Unusual activity hours
        if row["hour"] >= 22 or row["hour"] <= 5:
            score += 40
            reasons.append("Unusual activity time")

        # Unknown location
        if str(row["location"]).lower() == "unknown":
            score += 30
            reasons.append("Unknown location")

        # Unusual file transfer
        if str(row["activity"]).lower() == "file_transfer":
            score += 40
            reasons.append("Unusual file transfer")

        # Confidential file access
        if "confidential" in str(row["file_name"]).lower():
            score += 20
            reasons.append("Sensitive file access")

        df.at[index, "risk_score"] = min(score, 100)

        df.at[index, "reason"] = (
            ", ".join(reasons)
            if reasons
            else "Normal activity"
        )

    # =================================
    # MACHINE LEARNING: ISOLATION FOREST
    # =================================

    features = pd.DataFrame(index=df.index)

    # Numerical features
    features["hour"] = df["hour"]

    features["unknown_location"] = (
        df["location"]
        .astype(str)
        .str.lower()
        .eq("unknown")
        .astype(int)
    )

    features["file_transfer"] = (
        df["activity"]
        .astype(str)
        .str.lower()
        .eq("file_transfer")
        .astype(int)
    )

    features["confidential_file"] = (
        df["file_name"]
        .astype(str)
        .str.lower()
        .str.contains("confidential")
        .astype(int)
    )

    # Encode activity categories
    activity_features = pd.get_dummies(
        df["activity"].astype(str),
        prefix="activity",
        dtype=int
    )

    features = pd.concat(
        [features, activity_features],
        axis=1
    )

    # Default values for very small datasets
    df["ml_anomaly"] = False
    df["ml_anomaly_score"] = 0.0

    # Isolation Forest requires enough records
    if len(df) >= 5:

        model = IsolationForest(
            n_estimators=100,
            contamination=0.2,
            random_state=42
        )

        predictions = model.fit_predict(features)

        # -1 = anomaly, 1 = normal
        df["ml_anomaly"] = predictions == -1

        # Higher score indicates greater unusualness
        df["ml_anomaly_score"] = (
            -model.decision_function(features)
        ).round(4)

    # =================================
    # COMBINE RULES AND ML RESULTS
    # =================================

    for index, row in df.iterrows():

        if row["ml_anomaly"]:

            df.at[index, "risk_score"] = min(
                int(df.at[index, "risk_score"]) + 20,
                100
            )

            existing_reason = df.at[index, "reason"]

            if existing_reason == "Normal activity":
                df.at[index, "reason"] = "ML-detected anomaly"
            else:
                df.at[index, "reason"] = (
                    existing_reason + ", ML-detected anomaly"
                )

    # =================================
    # FINAL RISK CLASSIFICATION
    # =================================

    df["status"] = df["risk_score"].apply(
        lambda score:
            "High Risk" if score >= 70
            else "Medium Risk" if score >= 30
            else "Normal"
    )

    return df
