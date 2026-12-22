
import ipaddress
import socket
import hashlib
from datetime import datetime, timezone

ENGINE_VERSION = "1.0"

# Known documentation and reserved ranges are classified
# separately. No external scanning is performed.

SUSPICIOUS_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    3389: "Remote Desktop",
    5900: "VNC"
}

def analyze_ip(ip_input):
    findings = []
    score = 0

    ip_input = str(ip_input).strip()

    try:
        ip = ipaddress.ip_address(ip_input)
    except ValueError:
        return {
            "success": False,
            "error": "Invalid IPv4 or IPv6 address."
        }

    def add_finding(title, description, weight):
        nonlocal score
        score += weight
        findings.append({
            "title": title,
            "description": description,
            "weight": weight
        })

    if ip.is_private:
        add_finding(
            "Private IP Address",
            "This address belongs to a private network.",
            0
        )

    elif ip.is_loopback:
        add_finding(
            "Loopback Address",
            "This address refers to the local device.",
            0
        )

    elif ip.is_reserved or ip.is_unspecified:
        add_finding(
            "Reserved IP",
            "This address is reserved or unspecified.",
            0
        )

    elif ip.is_global:
        add_finding(
            "Public IP Address",
            "This address is globally routable.",
            0
        )

    if ip.version == 4:
        octets = ip.exploded.split(".")

        if octets[0] == "0":
            add_finding(
                "Special Address Range",
                "Address belongs to a special-use range.",
                0
            )

    score = min(score, 100)

    if score >= 70:
        risk = "HIGH"
    elif score >= 30:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    result = {
        "success": True,
        "engine": "CYBERSHIELD IP INTELLIGENCE",
        "version": ENGINE_VERSION,
        "ip_address": str(ip),
        "ip_version": ip.version,
        "address_type": (
            "Private" if ip.is_private
            else "Public" if ip.is_global
            else "Special"
        ),
        "is_global": ip.is_global,
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback,
        "risk_score": score,
        "risk_level": risk,
        "findings": findings,
        "finding_count": len(findings),
        "analysis_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "ip_fingerprint": hashlib.sha256(
            str(ip).encode()
        ).hexdigest()[:16],
        "limitations": [
            "No live threat-intelligence database connected.",
            "No external IP reputation lookup performed.",
            "Risk score is based on local address classification only."
        ]
    }

    return result
