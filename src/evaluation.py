import pandas as pd
import numpy as np
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)
import glob
import time
import os
import json
import gc


def randomForestEvaluation(path):
    model = joblib.load(path)

    if model:
        print("Model loaded")

    model.n_jobs = 2
    #temporara data frame
    dft = []
    gl = glob.glob("data/MachineLearningCVE/*.csv")
    for file in gl:
        f = pd.read_csv(file)
        dft.append(f)

    df = pd.concat(dft, ignore_index=True)
    df.columns = df.columns.str.strip()

    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    df.drop_duplicates(inplace=True)
    df.dropna(inplace=True)

    df.drop(
    df[df["Label"].isin([
        "Heartbleed",
        "Web Attack � Sql Injection",
        "Infiltration"
    ])].index,
    inplace=True
    )

    x = df.drop("Label", axis=1)
    y = df["Label"]
    x = x[model.feature_names_in_]

    print(x.shape)
    print(y.shape)

    y = y.map({
        "BENIGN":0, "DoS Hulk":1, "DDoS":2, "PortScan":3, "DoS GoldenEye":4,
        "FTP-Patator":5,"DoS slowloris":6, "DoS Slowhttptest":7, "SSH-Patator":8,
        "Bot":9, "Web Attack � Brute Force":10,"Web Attack � XSS":11
    })

    if y.isna().any():
        print("Labels not mapped")
        print(df.loc[y.isna(), "Label"].value_counts())
        raise ValueError("Some labels were not mapped correctly")
    
    x_train, x_test, y_train, y_test = train_test_split(
        x,
        y,
        random_state=42,
        stratify=y,
        test_size=0.2
    )

    begining = time.perf_counter()
    predictions = model.predict(x_test)
    ending = time.perf_counter()

    total_latency = (ending - begining) * 1000
    average_latency = (total_latency / len(x_test)) * 1000



    accuracy = accuracy_score(y_test, predictions)
    precision = precision_score(
                        y_test,
                        predictions,
                        average="weighted",
                        zero_division=0
                        )

    recall = recall_score(
        y_test,
        predictions,
        average="weighted",
        zero_division=0
    )
    clasification = classification_report(y_test, predictions)
    f1 = f1_score(
        y_test,
        predictions,
        average="weighted"
        )
    
    #false positive rate
    cm = confusion_matrix(y_test, predictions)
    tn = cm[0,0]
    fp = cm[0,1:].sum()
    fpr = fp / (fp + tn) if (tn + fp) > 0 else 0



    results = {
            "accuracy": round(accuracy * 100, 4),
            "precision": round(precision * 100, 4),
            "f1": round(f1 * 100, 4),
            "recall": round(recall * 100, 4),
            "fpr": round(fpr * 100, 4),
            "total_latency(ms)": round(total_latency, 2),
            "average_latency(us)": round(average_latency,2)
        }
    folder_eval = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
    file_eval = os.path.join(folder_eval, "randomForestEvaluation.json")

    print(classification_report(
        y_test,
        predictions,
        labels = list(range(12)),
        zero_division=0
    ))

    print(confusion_matrix(
        y_test,
        predictions,
        labels=list(range(12))
    ))
    with open(file_eval, "w", encoding="UTF-8") as f:
        json.dump(results, f)

    return results

def isolationForestEvaluation(path):
    isolationForestModel = joblib.load(path)

    if isolationForestModel:
        print("Loaded model")

    isolationForestModel.n_jobs =2

    dataFrame = []
    gl = glob.glob("data/MachineLearningCVE/*.csv")
    for file in gl:
        f = pd.read_csv(file)
        dataFrame.append(f)
    dataFrame = pd.concat(dataFrame, ignore_index=True)
    dataFrame.columns = dataFrame.columns.str.strip()

    dataFrame.replace([np.inf, -np.inf], np.nan, inplace=True)
    dataFrame.drop_duplicates(inplace=True)
    dataFrame.dropna(inplace=True)

    dataFrame.drop(
        dataFrame[dataFrame["Label"].isin([
            "Heartbleed",
            "Web Attack � Sql Injection",
            "Infiltration"
        ])].index,
        inplace=True
    )

    x = dataFrame.drop("Label", axis=1)
    y  = (dataFrame["Label"] != "BENIGN").astype(int)

    x_train, x_test, y_train, y_test =train_test_split(
    x,
    y,
    test_size=0.2,
    random_state=55,
    stratify=y
)

    
    begin = time.perf_counter()
    y_pred_test = isolationForestModel.predict(x_test)
    end = time.perf_counter()

    totalLatency = (end - begin) * 1000
    averageLatency = (totalLatency / len(x_test)) * 1000

    y_pred = np.where(y_pred_test == -1, 1, 0)
    accuracy = accuracy_score(y_test, y_pred)
    f1Score = f1_score(y_test, y_pred, average="weighted")
    precision  = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred, average="weighted", zero_division=0)

    #false positive rate
    cm = confusion_matrix(y_test, y_pred)
    tn = cm[0,0]
    fp = cm[0,1:].sum()
    fpr = fp / (fp + tn) if (tn + fp) > 0 else 0

    results = {
        "accuracy": round(accuracy * 100, 4),
        "precision": round(precision * 100, 4),
        "f1": round(f1Score * 100, 4),
        "recall": round(recall * 100, 4),
        "fpr": round(fpr *100, 4),
        "total_latency(ms)": round(totalLatency,2),
        "average_latency(us)": round(averageLatency, 2)
    }

    folder_eval = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
    file_eval = os.path.join(folder_eval, "isolationForestEvaluation.json")

    with open(file_eval, "w", encoding="UTF-8") as f:
        json.dump(results,f)
    return results

if __name__ == "__main__":
    randomForestEvaluation("models/random_forest.pkl")
    isolationForestEvaluation("models\isolation_forest.pkl")