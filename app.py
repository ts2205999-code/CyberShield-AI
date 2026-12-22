
import os
import json
import uuid
import logging
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask,
    render_template,
    jsonify,
    request
)

from modules.url_analyzer import analyze_url
from modules.email_analyzer import analyze_email, analyze_eml_bytes
from modules.ip_analyzer import analyze_ip


# =====================================================
# APPLICATION CONFIGURATION
# =====================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
LOG_FILE = os.path.join(REPORT_DIR, "security_events.log")

os.makedirs(REPORT_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
app.config["JSON_SORT_KEYS"] = False


# =====================================================
# SECURITY LOGGING
# =====================================================

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8"
)

logger = logging.getLogger("CYBERSHIELD")


def log_event(event, details=None):
    logger.info(
        "%s | %s",
        event,
        json.dumps(details or {}, default=str)
    )


# =====================================================
# REQUEST TRACKING
# =====================================================

@app.before_request
def before_request():
    request.request_id = str(uuid.uuid4())[:12]


@app.after_request
def after_request(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    response.headers["X-Request-ID"] = getattr(
        request, "request_id", "unknown"
    )

    return response


# =====================================================
# API RESPONSE HELPER
# =====================================================

def api_response(data, status=200):
    if isinstance(data, dict):
        data["request_id"] = getattr(
            request, "request_id", "unknown"
        )
        data["server_time"] = datetime.now(
            timezone.utc
        ).isoformat()

    return jsonify(data), status


def handle_api_errors(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        try:
            return function(*args, **kwargs)

        except Exception as error:

            logger.exception(
                "API ERROR | %s",
                function.__name__
            )

            return api_response({
                "success": False,
                "error": "Internal server error.",
                "details": str(error)
            }, 500)

    return wrapper


# =====================================================
# HOME DASHBOARD
# =====================================================

@app.route("/")
def home():

    return render_template("index.html")


# =====================================================
# SYSTEM STATUS
# =====================================================

@app.route("/api/status")
def status():

    return api_response({
        "success": True,
        "application": "CYBERSHIELD AI",
        "version": "6.0",
        "status": "ONLINE",

        "engines": {
            "url_detection": "ACTIVE",
            "email_security": "ACTIVE",
            "eml_parser": "ACTIVE",
            "ip_reputation": "ACTIVE",
            "security_logging": "ACTIVE"
        },

        "modules": [
            "URL Detection",
            "Email Security",
            "IP Reputation",
            "Malware Analysis - Planned",
            "AI Assistant - Planned",
            "Security Reports"
        ]
    })


# =====================================================
# HEALTH CHECK
# =====================================================

@app.route("/api/health")
def health():

    return api_response({
        "success": True,
        "health": "HEALTHY",
        "application": "CYBERSHIELD AI",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    })


# =====================================================
# URL ANALYSIS
# =====================================================

@app.route("/api/analyze-url", methods=["POST"])
@handle_api_errors
def url_analysis():

    data = request.get_json(silent=True) or {}

    url = str(data.get("url", "")).strip()

    if not url:
        return api_response({
            "success": False,
            "error": "Please enter a URL."
        }, 400)

    result = analyze_url(url)

    log_event("URL_ANALYSIS", {
        "request_id": request.request_id,
        "url": url,
        "result": result
    })

    return api_response(result)


# =====================================================
# EMAIL SECURITY ANALYSIS
# =====================================================

@app.route("/api/analyze-email", methods=["POST"])
@handle_api_errors
def email_analysis():

    data = request.get_json(silent=True) or {}

    sender = str(data.get("sender", "")).strip()
    subject = str(data.get("subject", "")).strip()
    body = str(data.get("body", "")).strip()

    if not sender or not subject or not body:

        return api_response({
            "success": False,
            "error": "Please enter sender, subject and email body."
        }, 400)

    result = analyze_email(
        sender=sender,
        subject=subject,
        body=body
    )

    log_event("EMAIL_ANALYSIS", {
        "request_id": request.request_id,
        "sender": sender,
        "result": result
    })

    return api_response(result)


# =====================================================
# EML FILE ANALYSIS
# =====================================================

@app.route("/api/analyze-eml", methods=["POST"])
@handle_api_errors
def eml_analysis():

    if "file" not in request.files:

        return api_response({
            "success": False,
            "error": "Please upload an EML file."
        }, 400)

    uploaded_file = request.files["file"]

    if not uploaded_file.filename.lower().endswith(".eml"):

        return api_response({
            "success": False,
            "error": "Only .eml files are supported."
        }, 400)

    file_bytes = uploaded_file.read()

    if not file_bytes:

        return api_response({
            "success": False,
            "error": "The uploaded file is empty."
        }, 400)

    if len(file_bytes) > 2 * 1024 * 1024:

        return api_response({
            "success": False,
            "error": "File size exceeds 2 MB."
        }, 413)

    result = analyze_eml_bytes(file_bytes)

    log_event("EML_ANALYSIS", {
        "request_id": request.request_id,
        "filename": uploaded_file.filename
    })

    return api_response(result)


# =====================================================
# IP REPUTATION ANALYSIS
# =====================================================

@app.route("/api/analyze-ip", methods=["POST"])
@handle_api_errors
def ip_analysis():

    data = request.get_json(silent=True) or {}

    ip_address = str(data.get("ip", "")).strip()

    if not ip_address:

        return api_response({
            "success": False,
            "error": "Please enter an IP address."
        }, 400)

    result = analyze_ip(ip_address)

    log_event("IP_ANALYSIS", {
        "request_id": request.request_id,
        "ip": ip_address,
        "result": result
    })

    if not result.get("success"):

        return api_response(result, 400)

    return api_response(result)


# =====================================================
# SYSTEM INFORMATION
# =====================================================

@app.route("/api/system/info")
def system_info():

    return api_response({
        "success": True,
        "application": "CYBERSHIELD AI",
        "version": "6.0",
        "python_version": os.sys.version.split()[0],
        "platform": os.name,
        "modules": {
            "url": "ACTIVE",
            "email": "ACTIVE",
            "eml": "ACTIVE",
            "ip": "ACTIVE"
        },
        "log_file": "reports/security_events.log"
    })


# =====================================================
# SECURITY EVENT HISTORY
# =====================================================

@app.route("/api/logs")
def security_logs():

    if not os.path.exists(LOG_FILE):

        return api_response({
            "success": True,
            "total": 0,
            "events": []
        })

    with open(LOG_FILE, "r", encoding="utf-8") as file:
        lines = file.readlines()

    recent_events = [
        line.strip()
        for line in lines[-50:]
    ]

    return api_response({
        "success": True,
        "total": len(recent_events),
        "events": recent_events
    })


# =====================================================
# ERROR HANDLERS
# =====================================================

@app.errorhandler(404)
def not_found(error):

    if request.path.startswith("/api/"):

        return api_response({
            "success": False,
            "error": "API endpoint not found."
        }, 404)

    return "Page not found", 404


@app.errorhandler(413)
def file_too_large(error):

    return api_response({
        "success": False,
        "error": "Request or uploaded file exceeds 2 MB."
    }, 413)


@app.errorhandler(500)
def internal_error(error):

    logger.exception("APPLICATION ERROR")

    return api_response({
        "success": False,
        "error": "Internal server error."
    }, 500)


# =====================================================
# APPLICATION START
# =====================================================

if __name__ == "__main__":

    print("=" * 55)
    print("          CYBERSHIELD AI SECURITY CENTER")
    print("=" * 55)

    print("Version          : 6.0")
    print("URL Engine       : ACTIVE")
    print("Email Engine     : ACTIVE")
    print("EML Parser       : ACTIVE")
    print("IP Reputation    : ACTIVE")
    print("Security Logs    : ACTIVE")

    print("=" * 55)
    print("Dashboard: http://127.0.0.1:5000")
    print("=" * 55)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True,
        use_reloader=False
    )
