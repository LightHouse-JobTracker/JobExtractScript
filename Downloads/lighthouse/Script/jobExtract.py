"""
Job Application Email Tracker — Gmail API edition
--------------------------------------------------
Uses the official Gmail API (OAuth) to find job-application emails
and report the latest status per company.

Setup:
  1. Create a Google Cloud project, enable the Gmail API.
  2. Create OAuth Client ID (Desktop app), download as `credentials.json`.
  3. pip install google-api-python-client google-auth-httplib2 google-auth-oauthlib
  4. python job_email_tracker_gmail.py
     (first run opens a browser to authorize; saves token.json afterwards)
"""

from __future__ import annotations

import base64
import os
import re
from collections import defaultdict
from email.utils import parseaddr

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

# ---------- CONFIG ----------
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
CREDENTIALS_FILE = "credentials.json"
TOKEN_FILE       = "token.json"

DAYS_BACK   = 60
MAX_EMAILS  = 300
DEBUG       = True   # set False to silence per-email logging

# Gmail search query — kept on one line per clause to avoid stray whitespace
# inside parens that can confuse Gmail's parser.
GMAIL_QUERY_TEMPLATE = (
    "newer_than:{days}d "
    # ---- noise exclusions (newsletters, alerts, 2FA codes) ----
    "-from:(glassdoor.com OR indeed.com OR gradireland.com OR jobs.ie OR "
    "interviewbit.com OR slack.com OR redbull.com OR reddit.com OR "
    "substack.com OR beehiiv.com OR mailchimp.com OR convertkit.com OR "
    "constantcontact.com OR mailerlite.com OR ghost.io OR medium.com) "
    "-subject:(\"jobs for you\" OR \"recommended for you\" OR \"new jobs\" OR "
    "\"authentication code\" OR \"verification code\" OR \"unread messages\") "
    # ---- positive match: at least one of these must hit ----
    "("
    "subject:(application OR position OR role OR interview OR offer OR opportunity) "
    "OR from:(greenhouse.io OR lever.co OR ashbyhq.com OR workday.com OR "
    "smartrecruiters.com OR icims.com OR jobvite.com OR myworkday.com OR "
    "taleo.net OR wellfound.com OR jobs-noreply@linkedin.com OR "
    "jobs-listings@linkedin.com) "
    "OR \"thank you for applying\" "
    "OR \"your application\""
    ")"
)

# ---------- STATUS KEYWORDS (ordered by priority — first match wins) ----------
STATUS_RULES = [
    ("offer", [
        "pleased to offer", "offer of employment", "extend an offer",
        "welcome to the team", "we are thrilled to offer",
    ]),
    ("rejected", [
        "unfortunately", "we regret to inform", "not moving forward",
        "decided to move forward with other candidates",
        "won’t be moving forward", "won't be moving forward",
        "we will not be proceeding", "other applicants",
        "not been selected", "not to progress",
        "will not be moving forward with your application",
        "not moving forward with your application",
        "not shortlisted",
    ]),
    ("interview", [
        "schedule an interview", "phone screen", "technical interview",
        "video interview", "interview confirmation",
        "confirm your interview", "interview invitation",
        "next steps in the process", "meet with the team",
        "would love to chat", "set up a call", "invite you to interview",
    ]),
    ("assessment", [
        "coding challenge", "online assessment", "take-home",
        "hackerrank", "codility", "complete the assignment",
    ]),
    ("under_review", [
        "under review", "reviewing your application",
        "being considered", "in our pipeline",
    ]),
    ("applied", [
        "application received", "thank you for applying",
        "thank you for your application",
        "we have received your application",
        "thanks for your interest", "thank you for your interest",
        "complete the application", "complete your application",
        "finish your application", "don't forget about your application",
    ]),
    ("contacted", [
        "thank you for your email", "thanks for reaching out",
        "received your email", "got your message",
    ]),
    ("suspicious", [
        "application access", "verify your identity to continue",
        "claim your position",
        r"ref[:#]?\s*[a-z0-9]{6,}",   # regex — auto-detected by classifier
    ]),
]

# Senders that send transactional job mail via bulk infrastructure
# (have List-Unsubscribe header but are NOT newsletters)
TRANSACTIONAL_SENDERS = [
    "jobs-noreply@linkedin.com",
    "jobs-listings@linkedin.com",
    "greenhouse.io", "lever.co", "ashbyhq.com",
    "myworkday.com", "workday.com",
    "smartrecruiters.com", "icims.com", "jobvite.com",
]

ATS_DOMAINS = [
    "greenhouse.io", "lever.co", "workday", "smartrecruiters.com", "ashbyhq.com",
    "myworkday.com", "icims.com", "taleo.net", "successfactors.com", "bamboohr.com",
    "jobvite.com", "wellfound.com", "linkedin.com",
]

# Regex metachars — if a phrase contains any, classify_status uses re.search
_REGEX_CHARS = set(r".*+?[]\^$|()")


# ---------- AUTH ----------
def get_gmail_service():
    creds = None
    if os.path.exists(TOKEN_FILE):
        creds = Credentials.from_authorized_user_file(TOKEN_FILE, SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not os.path.exists(CREDENTIALS_FILE):
                raise FileNotFoundError(
                    f"Missing {CREDENTIALS_FILE}. Download OAuth client JSON from "
                    "Google Cloud Console -> APIs & Services -> Credentials."
                )
            flow = InstalledAppFlow.from_client_secrets_file(CREDENTIALS_FILE, SCOPES)
            creds = flow.run_local_server(port=0)
        with open(TOKEN_FILE, "w") as f:
            f.write(creds.to_json())
    return build("gmail", "v1", credentials=creds)


# ---------- FILTERS ----------
def is_bulk_mail(headers) -> bool:
    """Newsletters/marketing have List-Unsubscribe; 1:1 recruiter mail usually doesn't."""
    for h in headers or []:
        if h.get("name", "").lower() in ("list-unsubscribe", "list-id",
                                         "precedence", "feedback-id"):
            return True
    return False


def is_transactional_sender(sender: str) -> bool:
    """Override for big platforms that use bulk infra for real status emails."""
    addr = parseaddr(sender)[1].lower()
    return any(s in addr for s in TRANSACTIONAL_SENDERS)


# ---------- EMAIL PARSING ----------
def extract_body(payload) -> str:
    if not payload:
        return ""
    if "data" in payload.get("body", {}):
        raw = payload["body"]["data"]
        text = base64.urlsafe_b64decode(raw).decode("utf-8", errors="ignore")
        if payload.get("mimeType") == "text/html":
            text = re.sub(r"<[^>]+>", " ", text)
        return text
    plain, html = "", ""
    for part in payload.get("parts", []) or []:
        mt = part.get("mimeType", "")
        if mt == "text/plain" and part.get("body", {}).get("data"):
            plain += base64.urlsafe_b64decode(part["body"]["data"]).decode(
                "utf-8", errors="ignore")
        elif mt == "text/html" and part.get("body", {}).get("data"):
            html += base64.urlsafe_b64decode(part["body"]["data"]).decode(
                "utf-8", errors="ignore")
        elif mt.startswith("multipart/"):
            plain += extract_body(part)
    if plain.strip():
        return plain
    return re.sub(r"<[^>]+>", " ", html)


def get_header(headers, name) -> str:
    for h in headers or []:
        if h.get("name", "").lower() == name.lower():
            return h.get("value", "")
    return ""


# ---------- CLASSIFICATION ----------
def classify_status(text: str) -> str:
    t = text.lower()
    for status, phrases in STATUS_RULES:
        for p in phrases:
            if any(c in p for c in _REGEX_CHARS):
                if re.search(p, t):
                    return status
            else:
                if p in t:
                    return status
    return "unknown"


def extract_company(sender: str, subject: str, body: str) -> str:
    name, addr = parseaddr(sender)
    domain = addr.split("@")[-1].lower() if "@" in addr else ""

    # LinkedIn forwarded jobs — pull company from subject "... at <Company>"
    if "linkedin.com" in domain:
        m = re.search(r"\bat\s+([A-Z][\w&.\- ]{2,40})", subject)
        if m:
            return m.group(1).strip()

    # Try the display name first
    if name:
        cleaned = re.sub(r"\b(careers?|recruiting|talent|hr|team|noreply|no-reply)\b",
                         "", name, flags=re.I).strip(" -|,")
        if cleaned and len(cleaned) > 1:
            return cleaned

    # ATS domain isn't the company — try to pull from subject/body
    if any(ats in domain for ats in ATS_DOMAINS):
        m = re.search(r"\b(at|with|join)\s+([A-Z][\w&.\- ]{2,30})",
                      subject + " " + body[:400])
        if m:
            return m.group(2).strip()

    if domain:
        return domain.split(".")[-2].capitalize() if "." in domain else domain
    return "Unknown"


# ---------- MAIN PIPELINE ----------
def fetch_job_emails(service):
    query = GMAIL_QUERY_TEMPLATE.format(days=DAYS_BACK)
    if DEBUG:
        print("=" * 72)
        print("Gmail query:")
        print(query)
        print("=" * 72)

    msg_ids, page_token = [], None
    while True:
        resp = service.users().messages().list(
            userId="me", q=query, pageToken=page_token, maxResults=100
        ).execute()
        msg_ids.extend(resp.get("messages", []))
        page_token = resp.get("nextPageToken")
        if not page_token or len(msg_ids) >= MAX_EMAILS:
            break
    msg_ids = msg_ids[:MAX_EMAILS]
    print(f"\nFetching {len(msg_ids)} matching emails...\n")

    results, skipped_bulk = [], 0
    for i, m in enumerate(msg_ids, 1):
        try:
            msg = service.users().messages().get(
                userId="me", id=m["id"], format="full"
            ).execute()
        except HttpError as e:
            print(f"  skip {m['id']}: {e}")
            continue

        headers = msg.get("payload", {}).get("headers", [])
        sender  = get_header(headers, "From")
        subject = get_header(headers, "Subject")

        if is_bulk_mail(headers) and not is_transactional_sender(sender):
            skipped_bulk += 1
            if DEBUG:
                print(f"  bulk-skip: {subject[:70]}  ({sender})")
            continue

        date = get_header(headers, "Date")
        body = extract_body(msg.get("payload"))
        status = classify_status(subject + " " + body)

        if DEBUG and "linkedin.com" in sender.lower():
            print(f"  LINKEDIN [{status}]: {subject[:70]}")

        results.append({
            "company": extract_company(sender, subject, body),
            "subject": subject,
            "from":    sender,
            "date":    date,
            "status":  status,
            "snippet": msg.get("snippet", ""),
        })
        if i % 25 == 0:
            print(f"  ...{i}/{len(msg_ids)}")

    if DEBUG:
        print(f"\nSkipped {skipped_bulk} bulk-mail messages "
              f"(no transactional override matched)")
    return results


def summarize(results):
    if not results:
        print("No job-related emails found.")
        return

    by_company = defaultdict(list)
    for r in results:
        by_company[r["company"]].append(r)

    priority = {s: i for i, (s, _) in enumerate(STATUS_RULES)}
    priority["unknown"] = len(STATUS_RULES)

    print(f"\n{'=' * 72}")
    print(f"JOB APPLICATION TRACKER  —  {len(results)} emails across "
          f"{len(by_company)} companies")
    print("=" * 72)

    def best_status_idx(company):
        return min(priority.get(r["status"], 99) for r in by_company[company])

    emoji_map = {
        "offer": "🎉", "interview": "📞", "assessment": "📝",
        "under_review": "👀", "applied": "📨",
        "contacted": "💬", "suspicious": "⚠️",
        "rejected": "❌", "unknown": "❓",
    }

    for company in sorted(by_company, key=best_status_idx):
        emails_list = by_company[company]
        best = min(emails_list, key=lambda r: priority.get(r["status"], 99))
        emoji = emoji_map.get(best["status"], "•")
        print(f"\n{emoji} {company}   [{len(emails_list)} email(s)]")
        print(f"    Status:  {best['status'].upper()}")
        print(f"    Subject: {best['subject'][:75]}")
        print(f"    Date:    {best['date']}")


if __name__ == "__main__":
    service = get_gmail_service()
    summarize(fetch_job_emails(service))