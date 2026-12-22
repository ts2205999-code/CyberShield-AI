
import re
import hashlib
import socket
from datetime import datetime
from urllib.parse import urlparse

# ==========================================
# CYBERSHIELD AI - EMAIL INTELLIGENCE ENGINE
# ==========================================

VERSION = "5.0"

# Known disposable email providers
TEMP_DOMAINS = {
    "tempmail.com", "temp-mail.org", "temp-mail.io",
    "10minutemail.com", "10minutemail.net",
    "guerrillamail.com", "guerrillamail.net",
    "mailinator.com", "yopmail.com", "getnada.com",
    "throwawaymail.com", "fakeinbox.com",
    "dispostable.com", "maildrop.cc", "mohmal.com",
    "emailondeck.com", "minuteinbox.com",
    "trashmail.com", "discard.email",
    "burnermail.io", "tempr.email",
    "tempail.com", "mailnesia.com",
    "mintemail.com", "mailsac.com",
    "harakirimail.com", "mytemp.email",
    "tempmailo.com", "tempmail.plus",
    "inboxkitten.com", "getairmail.com",
    "sharklasers.com", "spamgourmet.com",
    "anonbox.net", "crazymailing.com",
    "33mail.com", "meltmail.com",
    "fake-mail.net", "temporary-mail.net",
    "tmpmail.org", "tmpmail.net",
    "mailcatch.com", "mailnull.com",
    "spam4.me", "mailforspam.com",
    "tempmailaddress.com", "tempmailgen.com",
    "tempmailbox.net", "tempmailbox.org",
    "emailfake.com", "fakemailgenerator.com",
    "generator.email", "emailtemporario.com.br",
    "jetable.org", "incognitomail.org",
    "wegwerfmail.de", "wegwerfmail.net",
    "wegwerfmail.org", "trash-mail.com",
    "mailslurp.com", "tempmail.ninja", "daastore.com",
}

# Public email providers (not automatically suspicious)
PUBLIC_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com",
    "hotmail.com", "live.com", "yahoo.com",
    "yahoo.co.in", "icloud.com", "proton.me",
    "protonmail.com", "aol.com", "zoho.com",
    "gmx.com", "gmx.net", "mail.com",
    "yandex.com", "yandex.ru", "rediffmail.com"
}

URGENT_WORDS = {
    "urgent", "immediately", "verify now", "suspended",
    "account locked", "act now", "limited time",
    "password expires", "security alert", "final warning",
    "payment failed", "unusual activity"
}

CREDENTIAL_WORDS = {
    "password", "login", "credentials", "otp",
    "verification code", "bank details",
    "credit card", "account information",
    "confirm your identity", "reset password"
}

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".js",
    ".vbs", ".ps1", ".msi", ".hta", ".jar",
    ".com", ".pif", ".dll", ".iso"
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "ow.ly", "rebrand.ly"
}


def add_finding(findings, category, description, weight):
    findings.append({
        "category": category,
        "description": description,
        "weight": weight
    })


def extract_domain(sender):
    sender = str(sender).strip().lower()

    match = re.search(
        r"@([a-z0-9.-]+\.[a-z]{2,})",
        sender
    )

    return match.group(1).rstrip(".") if match else ""


def is_disposable(domain):
    if not domain:
        return False

    domain = domain.lower().strip(".")

    if domain in TEMP_DOMAINS:
        return True

    # Exact subdomain match for known providers
    for known in TEMP_DOMAINS:
        if domain.endswith("." + known):
            return True

    return False


def extract_urls(text):
    return re.findall(
        r'https?://[^\s<>"\']+',
        str(text),
        flags=re.IGNORECASE
    )


def analyze_email(sender="", subject="", body="", raw_email=""):
    sender = str(sender or "").strip()
    subject = str(subject or "").strip()
    body = str(body or "").strip()

    findings = []
    recommendations = []

    domain = extract_domain(sender)

    content = (subject + " " + body).lower()

    # ======================================
    # 1. SENDER VALIDATION
    # ======================================

    if not sender:
        add_finding(
            findings,
            "Sender Validation",
            "Sender address is missing.",
            20
        )
    elif not domain:
        add_finding(
            findings,
            "Sender Validation",
            "Sender email format is invalid or unsupported.",
            25
        )

    # ======================================
    # 2. DIRECT TEMP MAIL DETECTION
    # ======================================

    if is_disposable(domain):
        add_finding(
            findings,
            "TEMP MAIL DETECTED",
            "Known disposable email provider: " + domain,
            45
        )
        recommendations.append(
            "Verify sender identity using an independent channel."
        )

    # ======================================
    # 3. PUBLIC EMAIL PROVIDER
    # ======================================

    elif domain in PUBLIC_DOMAINS:
        add_finding(
            findings,
            "Public Email Provider",
            "Sender uses a public email service.",
            0
        )

    # ======================================
    # 4. DOMAIN CHARACTER CHECKS
    # ======================================

    if domain:
        if len(domain) > 45:
            add_finding(
                findings,
                "Domain Analysis",
                "Unusually long sender domain.",
                10
            )

        if re.search(r"\d{5,}", domain):
            add_finding(
                findings,
                "Domain Analysis",
                "Domain contains an unusual long numeric sequence.",
                10
            )

        if domain.count("-") >= 3:
            add_finding(
                findings,
                "Domain Analysis",
                "Domain contains multiple hyphens.",
                10
            )

        if domain.count(".") >= 5:
            add_finding(
                findings,
                "Domain Analysis",
                "Domain contains an unusually deep subdomain structure.",
                10
            )

        if domain.startswith("xn--"):
            add_finding(
                findings,
                "Domain Analysis",
                "Internationalized domain requires additional review.",
                10
            )

    # ======================================
    # 5. URGENCY ANALYSIS
    # ======================================

    for word in URGENT_WORDS:
        if word in content:
            add_finding(
                findings,
                "Urgency Detection",
                "Urgency-related language detected: " + word,
                10
            )

    # ======================================
    # 6. CREDENTIAL HARVESTING INDICATORS
    # ======================================

    for word in CREDENTIAL_WORDS:
        if word in content:
            add_finding(
                findings,
                "Credential Security",
                "Sensitive account-related language: " + word,
                12
            )

    # ======================================
    # 7. URL ANALYSIS
    # ======================================

    urls = extract_urls(body)

    for url in urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()

        if parsed.scheme != "https":
            add_finding(
                findings,
                "URL Security",
                "Non-HTTPS link detected.",
                12
            )

        if host in SHORTENERS:
            add_finding(
                findings,
                "URL Security",
                "Shortened URL detected: " + host,
                15
            )

        if "@" in parsed.netloc:
            add_finding(
                findings,
                "URL Security",
                "URL contains an unusual authority component.",
                20
            )

        if len(host) > 45:
            add_finding(
                findings,
                "URL Security",
                "Unusually long hostname detected.",
                10
            )

    # ======================================
    # 8. ATTACHMENT INDICATORS
    # ======================================

    attachment_matches = re.findall(
        r'[\w.-]+\.[a-z0-9]{2,8}',
        body,
        flags=re.IGNORECASE
    )

    risky_attachments = []

    for filename in attachment_matches:
        if any(filename.lower().endswith(ext)
               for ext in RISKY_EXTENSIONS):
            risky_attachments.append(filename)

    for filename in risky_attachments:
        add_finding(
            findings,
            "Attachment Security",
            "Potentially risky attachment filename: " + filename,
            20
        )

    # ======================================
    # 9. SCORE CALCULATION
    # ======================================

    category_weights = {}

    for finding in findings:
        category = finding["category"]

        category_weights[category] = max(
            category_weights.get(category, 0),
            finding["weight"]
        )

    score = min(100, sum(category_weights.values()))

    if score >= 50:
        risk = "HIGH"
    elif score >= 20:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    # ======================================
    # 10. RECOMMENDATIONS
    # ======================================

    if urls:
        recommendations.append(
            "Inspect links independently before visiting them."
        )

    if risky_attachments:
        recommendations.append(
            "Do not open suspicious attachments."
        )

    if not recommendations:
        recommendations.append(
            "Continue following normal email security practices."
        )

    # ======================================
    # 11. FINAL REPORT
    # ======================================

    fingerprint = hashlib.sha256(
        (sender + subject + body).encode(
            "utf-8", errors="replace"
        )
    ).hexdigest()

    return {
        "project": "CYBERSHIELD AI",
        "version": VERSION,
        "analysis_type": "Email Intelligence & Phishing Heuristic Engine",
        "sender": sender,
        "sender_domain": domain,
        "risk": risk,
        "score": score,
        "links_found": len(urls),
        "attachments_found": len(risky_attachments),
        "findings": findings,
        "recommendations": recommendations,
        "fingerprint": fingerprint,
        "timestamp": datetime.now().isoformat(),
        "limitations": [
            "Static heuristic analysis only.",
            "No live domain reputation or threat intelligence lookup.",
            "Sender identity and email authentication are not independently verified.",
            "Attachment content is not opened or scanned.",
            "Unknown disposable providers may not be recognized.",
            "A low risk score does not guarantee that an email is safe."
        ]
    }


def analyze_eml_bytes(file_bytes):
    from email import policy
    from email.parser import BytesParser

    if not file_bytes:
        raise ValueError("Empty email file.")

    if len(file_bytes) > 2 * 1024 * 1024:
        raise ValueError("Email file exceeds 2 MB limit.")

    message = BytesParser(
        policy=policy.default
    ).parsebytes(file_bytes)

    sender = message.get("From", "")
    subject = message.get("Subject", "")

    body_parts = []

    for part in message.walk():
        if part.get_content_maintype() == "multipart":
            continue

        if part.get_content_type() == "text/plain":
            try:
                body_parts.append(part.get_content())
            except Exception:
                pass

    body = "\n".join(
        str(part) for part in body_parts
    )

    result = analyze_email(
        sender=sender,
        subject=subject,
        body=body
    )

    result["email_format"] = "EML"
    result["authentication_results"] = (
        message.get("Authentication-Results", "Not supplied")
    )

    return result
