import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, f1_score, confusion_matrix, classification_report
import glob
import joblib
import gc
import matplotlib.pyplot as plt

#variabile that will store data from training files
dataFrames = []

#making a list of training data files
files = glob.glob('data/MachineLearningCVE/*.csv')

#adding data from files in dataFrames
for file in files:
    temporarDf = pd.read_csv(file)
    temporarDf.columns = temporarDf.columns.str.strip()
    dataFrames.append(temporarDf)

df = pd.concat(dataFrames, ignore_index=True)

del dataFrames

print(df["Label"].value_counts())
#initial data cleaning
df.drop_duplicates(inplace=True)
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)


df.drop(
    df[df["Label"].isin([
    "Heartbleed",
    "Web Attack � Sql Injection",
    "Infiltration"
])].index, inplace=True)

print(df["Label"].value_counts())
#separating labels of data from metadata
benignDf = df[df["Label"] == "BENIGN"]

x = df.drop("Label", axis=1)
y = (df["Label"] != "BENIGN").astype(int)

print(x.shape)
print(y.shape)

x_train, x_test, y_train, y_test =train_test_split(
    x,
    y,
    test_size=0.2,
    random_state=55,
    stratify=y
)

#keeping only benign traffic for training
x_train_benign = x_train[y_train==0]
isolationForestModel = IsolationForest(n_estimators=200, n_jobs=-1, random_state=55)

isolationForestModel.fit(x_train_benign)

joblib.dump(isolationForestModel, "models/isolation_forest.pkl")
print("Training done! \n Model saved in models folder")

#making predictions for future testing

y_pred_train_raw = isolationForestModel.predict(x_train_benign)
y_pred_test_raw = isolationForestModel.predict(x_test)
y_pred_test = np.where(y_pred_test_raw == -1, 1, 0)
print("Accuracy", accuracy_score(y_test, y_pred_test))
print("F1-score", f1_score(y_test, y_pred_test, average="weighted"))
print(classification_report(y_test, y_pred_test, target_names=["BENIGN", "ATTACK"]))

def create_scatter_plots(X1, y1, title1, X2, y2, title2):
    X1 = X1.to_numpy()
    X2 = X2.to_numpy()
    fig, axes = plt.subplots(1, 2, figsize=(12, 6))

    axes[0].scatter(X1[y1 == 1, 0], X1[y1 == 1, 1], color='green', label='Normal', alpha=0.5)
    axes[0].scatter(X1[y1 == -1, 0], X1[y1 == -1, 1], color='red', label='Anomaly', alpha=0.5)
    axes[0].set_title(title1)
    axes[0].legend()

    axes[1].scatter(X2[y2 == 1, 0], X2[y2 == 1, 1], color='green', label='Normal', alpha=0.5)
    axes[1].scatter(X2[y2 == -1, 0], X2[y2 == -1, 1], color='red', label='Anomaly', alpha=0.5)
    axes[1].set_title(title2)
    axes[1].legend()

    plt.tight_layout()
    plt.show()
# scatter plots
create_scatter_plots(x_train_benign, y_pred_train_raw, 'Training Data (BENIGN)', x_test, y_pred_test_raw, 'Test Data')