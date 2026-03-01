import os
import pickle
import base64
import re
import sqlite3
from datetime import datetime
from urllib.parse import urlparse

from flask import Flask, render_template, request, redirect, url_for, session
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

from database import init_db, save_log, get_logs


app = Flask(__name__)
app.secret_key = "supersecretkey123"

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']

init_db()


# =============================
# LOAD ML MODEL
# =============================
with open("model.pkl", "rb") as f:
    model = pickle.load(f)

with open("vectorizer.pkl", "rb") as f:
    vectorizer = pickle.load(f)


trusted_domains = ["gmail.com", "google.com", "outlook.com", "microsoft.com"]
malicious_domains = ["secure-login-update.com", "verify-now-alert.net"]


# =============================
# AI ANALYSIS ENGINE
# =============================
def analyze_email_content(text, sender):
    reasons = []
    threat_score = 0

    suspicious_keywords = [
        "urgent", "verify", "password", "account",
        "bank", "click", "login", "confirm",
        "security alert", "suspended", "limited",
        "update", "reset", "immediately"
    ]

    for word in suspicious_keywords:
        if word in text.lower():
            reasons.append(f"Suspicious keyword: {word}")
            threat_score += 5

    if "@" in sender:
        sender_domain = sender.split("@")[-1].lower()

        if sender_domain in malicious_domains:
            reasons.append("Malicious domain detected")
            threat_score += 40
        elif sender_domain not in trusted_domains:
            reasons.append("Unknown domain")
            threat_score += 10

    urls = re.findall(r'(https?://\S+)', text)
    for url in urls:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        if re.match(r"\d+\.\d+\.\d+\.\d+", domain):
            reasons.append("IP-based URL detected")
            threat_score += 20

    suspicious_extensions = [".exe", ".bat", ".js", ".zip", ".rar"]
    for ext in suspicious_extensions:
        if ext in text.lower():
            reasons.append(f"Suspicious attachment: {ext}")
            threat_score += 25

    return reasons, threat_score


# =============================
# LOGIN
# =============================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if username == "admin" and password == "admin123":
            session["user"] = username
            return redirect(url_for("home"))
        else:
            return render_template("login.html", error="Invalid credentials")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


# =============================
# HOME
# =============================
@app.route("/", methods=["GET", "POST"])
def home():
    if "user" not in session:
        return redirect(url_for("login"))

    result = None
    confidence = None
    reasons = None
    threat_score = None

    if request.method == "POST":
        email_text = request.form.get("email_text")
        sender = "manual@unknown.com"

        vec = vectorizer.transform([email_text])
        prediction = model.predict(vec)[0].upper()
        confidence = float(model.predict_proba(vec).max() * 100)

        reasons, threat_score = analyze_email_content(email_text, sender)
        result = prediction

    return render_template(
        "index.html",
        result=result,
        confidence=confidence,
        reasons=reasons,
        threat_score=threat_score
    )


# =============================
# GMAIL SERVICE
# =============================
def get_gmail_service():
    creds = None

    if os.path.exists("token.json"):
        with open("token.json", "rb") as token:
            creds = pickle.load(token)

    if not creds or not creds.valid:
        flow = InstalledAppFlow.from_client_secrets_file(
            "credentials.json", SCOPES
        )
        creds = flow.run_local_server(port=0)

        with open("token.json", "wb") as token:
            pickle.dump(creds, token)

    return build("gmail", "v1", credentials=creds)


def fetch_recent_emails(service):
    results = service.users().messages().list(userId="me", maxResults=5).execute()
    messages = results.get("messages", [])

    email_list = []

    for msg in messages:
        msg_data = service.users().messages().get(userId="me", id=msg["id"]).execute()

        headers = msg_data["payload"].get("headers", [])
        subject = "No Subject"
        sender = "Unknown Sender"

        for header in headers:
            if header["name"] == "Subject":
                subject = header["value"]
            if header["name"] == "From":
                sender = header["value"]

        body = ""
        parts = msg_data["payload"].get("parts", [])

        if parts:
            for part in parts:
                if part["mimeType"] == "text/plain":
                    data = part["body"].get("data")
                    if data:
                        body = base64.urlsafe_b64decode(data).decode()
        else:
            data = msg_data["payload"]["body"].get("data")
            if data:
                body = base64.urlsafe_b64decode(data).decode()

        email_list.append({
            "subject": subject,
            "sender": sender,
            "text": body
        })

    return email_list


# =============================
# SCAN GMAIL
# =============================
@app.route("/scan-gmail")
def scan_gmail():
    if "user" not in session:
        return redirect(url_for("login"))

    service = get_gmail_service()
    emails = fetch_recent_emails(service)

    results = []

    for email in emails:
        text = email["text"]
        subject = email["subject"]
        sender = email["sender"]

        vec = vectorizer.transform([text])
        prediction = model.predict(vec)[0].upper()
        confidence = float(model.predict_proba(vec).max() * 100)

        reasons, threat_score = analyze_email_content(text, sender)

        risk = "HIGH" if confidence >= 80 else "MEDIUM" if confidence >= 60 else "LOW"

        save_log(
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            sender,
            subject,
            prediction,
            confidence,
            threat_score,
            risk
        )

        results.append({
            "subject": subject,
            "sender": sender,
            "prediction": prediction,
            "confidence": round(confidence, 2),
            "risk": risk,
            "reasons": reasons,
            "threat_score": threat_score
        })

    phishing_count = sum(1 for r in results if r["prediction"] == "PHISHING")
    legit_count = sum(1 for r in results if r["prediction"] == "LEGIT")

    threat_level = "CRITICAL" if phishing_count >= 3 else "WARNING" if phishing_count >= 1 else "SAFE"

    return render_template(
        "gmail.html",
        results=results,
        phishing_count=phishing_count,
        legit_count=legit_count,
        threat_level=threat_level
    )


# =============================
# VIEW LOGS
# =============================
@app.route("/logs")
def view_logs():
    if "user" not in session:
        return redirect(url_for("login"))

    logs = get_logs()
    return render_template("logs.html", logs=logs)


if __name__ == "__main__":
    app.run(debug=True)
