import pandas as pd, numpy as np, joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

selected_features = [
    'Destination Port','Flow Duration','Total Fwd Packets','Total Backward Packets',
    'Total Length of Fwd Packets','Total Length of Bwd Packets','Fwd Packet Length Max',
    'Fwd Packet Length Min','Fwd Packet Length Mean','Bwd Packet Length Max',
    'Bwd Packet Length Min','Bwd Packet Length Mean','Flow Bytes/s','Flow Packets/s',
    'Min Packet Length','Max Packet Length','Packet Length Mean','Packet Length Std',
    'Packet Length Variance','Average Packet Size','Init_Win_bytes_forward',
    'Init_Win_bytes_backward','Down/Up Ratio',
]

df = pd.read_csv("cleaned_dataset.csv", usecols=selected_features + ['Binary_Label'])
X = df[selected_features].astype(np.float32)
y = df['Binary_Label'].astype(np.int8)
del df

# stratified subsample: 25% train, 5% test (RAM limit)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, train_size=0.25, test_size=0.05, random_state=42, stratify=y)
del X, y
print("train:", X_train.shape, "test:", X_test.shape)

model = RandomForestClassifier(
    n_estimators=60, max_depth=20, min_samples_leaf=3,
    random_state=42, n_jobs=2, class_weight='balanced')
model.fit(X_train, y_train)

y_pred = model.predict(X_test)
print(classification_report(y_test, y_pred, target_names=['BENIGN','ATTACK']))
print(confusion_matrix(y_test, y_pred))

joblib.dump({'model': model, 'features': selected_features}, "selected_features_model.pkl", compress=3)
print("Saved selected_features_model.pkl")
