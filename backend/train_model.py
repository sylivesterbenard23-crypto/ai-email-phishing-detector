import pandas as pd
import pickle

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

# Expanded training dataset
data = {
    "text": [
        "Urgent! Your account has been suspended. Click here to verify.",
        "Congratulations, you won a prize! Claim now.",
        "Reset your password immediately.",
        "Security alert! Confirm your identity now.",
        "Meeting scheduled for tomorrow at 10am.",
        "Please review the attached invoice.",
        "Project update and status report attached.",
        "Lunch tomorrow?",
        "Bank notice: verify your account information.",
        "Click here to unlock your account."
    ],
    "label": [
        "PHISHING",
        "PHISHING",
        "PHISHING",
        "PHISHING",
        "LEGIT",
        "LEGIT",
        "LEGIT",
        "LEGIT",
        "PHISHING",
        "PHISHING"
    ]
}

df = pd.DataFrame(data)

X = df["text"]
y = df["label"]

vectorizer = TfidfVectorizer(max_features=50)
X_vec = vectorizer.fit_transform(X)

model = LogisticRegression(max_iter=1000)
model.fit(X_vec, y)

with open("model.pkl", "wb") as f:
    pickle.dump(model, f)

with open("vectorizer.pkl", "wb") as f:
    pickle.dump(vectorizer, f)

print("Model trained and saved successfully!")
