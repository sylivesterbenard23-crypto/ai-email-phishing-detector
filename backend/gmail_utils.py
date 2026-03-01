from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
import base64

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']

def get_gmail_service():
    flow = InstalledAppFlow.from_client_secrets_file(
        'credentials.json', SCOPES
    )
    creds = flow.run_local_server(port=8080)
    return build('gmail', 'v1', credentials=creds)

def fetch_recent_emails(service, max_results=5):
    results = service.users().messages().list(
        userId='me', maxResults=max_results
    ).execute()

    messages = results.get('messages', [])
    emails = []

    for msg in messages:
        m = service.users().messages().get(
            userId='me', id=msg['id'], format='full'
        ).execute()

        body = m['payload'].get('body', {}).get('data')
        if body:
            text = base64.urlsafe_b64decode(body).decode('utf-8', errors='ignore')
            emails.append(text)
    return emails
