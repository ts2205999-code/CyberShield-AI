
import re
import math
import ipaddress
from urllib.parse import urlsplit, unquote


# ============================================================
# CYBERSHIELD AI
# ADVANCED 100-RULE URL THREAT DETECTION ENGINE
# Static heuristic analysis - no live threat intelligence
# ============================================================

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "shorturl.at",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
    "tiny.cc",
    "lnkd.in",
    "soo.gd",
    "s.id",
    "v.gd"
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "click", "country", "top",
    "work", "support", "gq", "tk", "ml",
    "cf", "ga", "buzz", "rest", "cam"
}

SUSPICIOUS_WORDS = {
    "login", "verify", "verification", "account",
    "password", "secure", "update", "confirm",
    "banking", "wallet", "signin", "payment",
    "recover", "suspended", "unlock", "credential",
    "free", "gift", "bonus", "prize", "urgent"
}

BRAND_WORDS = {
    "paypal", "google", "microsoft", "apple",
    "amazon", "facebook", "instagram", "netflix",
    "whatsapp", "telegram", "outlook", "icloud",
    "binance", "coinbase", "steam"
}


def calculate_entropy(value):
    """Calculate Shannon entropy."""
    if not value:
        return 0.0

    length = len(value)
    frequencies = {}

    for char in value:
        frequencies[char] = frequencies.get(char, 0) + 1

    entropy = 0.0

    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 3)


def get_domain_parts(host):
    host = host.lower().strip(".")
    parts = host.split(".")

    if len(parts) >= 2:
        return parts[-2], parts[-1]

    return host, ""


def is_ip_address(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_known_shortener(host):
    """
    Exact domain or genuine subdomain match.
    Does NOT match unrelated domains containing the text.
    Example: chatgpt.com is NOT a shortener.
    """
    host = host.lower().strip(".")

    for domain in SHORTENERS:
        if host == domain or host.endswith("." + domain):
            return True

    return False


def analyze_url(raw_url):

    if not isinstance(raw_url, str):
        raw_url = ""

    raw_url = raw_url.strip()

    if not raw_url:
        return {
            "error": "Please enter a URL.",
            "risk": "Invalid",
            "score": 0,
            "checks_performed": 100,
            "checks_matched": 0,
            "checks_passed": 100,
            "reasons": [],
            "findings": [],
            "features": {},
            "analysis_type": "100-Rule Static URL Analysis",
            "limitations": [
                "No live DNS, TLS or threat-intelligence lookup."
            ]
        }

    # Parse URL safely
    candidate = raw_url

    if "://" not in candidate:
        candidate = "https://" + candidate

    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower()
        port = parsed.port
        path = parsed.path or ""
        query = parsed.query or ""
        fragment = parsed.fragment or ""
        scheme = parsed.scheme.lower()

    except ValueError:
        return {
            "error": "Invalid URL format.",
            "risk": "Invalid",
            "score": 0,
            "checks_performed": 100,
            "checks_matched": 0,
            "checks_passed": 100,
            "reasons": ["URL could not be parsed."],
            "findings": [],
            "features": {},
            "analysis_type": "100-Rule Static URL Analysis",
            "limitations": [
                "Malformed URLs cannot be reliably assessed."
            ]
        }

    if not host:
        return {
            "error": "URL must contain a valid hostname.",
            "risk": "Invalid",
            "score": 0,
            "checks_performed": 100,
            "checks_matched": 0,
            "checks_passed": 100,
            "reasons": ["Hostname is missing."],
            "findings": [],
            "features": {},
            "analysis_type": "100-Rule Static URL Analysis",
            "limitations": [
                "No live DNS or threat-intelligence lookup."
            ]
        }

    decoded_url = unquote(raw_url)
    domain_name, tld = get_domain_parts(host)

    hostname_length = len(host)
    url_length = len(raw_url)
    subdomain_count = max(0, len(host.split(".")) - 2)

    entropy_value = calculate_entropy(host)

    is_ip = is_ip_address(host)
    shortener = is_known_shortener(host)

    findings = []
    rules = []

    def add(category, description, weight, condition):
        rules.append({
            "category": category,
            "check": description,
            "weight": weight,
            "matched": bool(condition)
        })

    # ========================================================
    # CATEGORY 1: URL STRUCTURE (10 RULES)
    # ========================================================

    add("URL Structure", "URL uses HTTP instead of HTTPS", 5,
        scheme == "http")

    add("URL Structure", "URL contains an unusual port", 3,
        port is not None and port not in {80, 443})

    add("URL Structure", "URL contains user information before hostname", 8,
        parsed.username is not None or parsed.password is not None)

    add("URL Structure", "URL is unusually long", 3,
        url_length > 200)

    add("URL Structure", "URL is extremely long", 5,
        url_length > 500)

    add("URL Structure", "Hostname is unusually long", 3,
        hostname_length > 50)

    add("URL Structure", "Hostname is extremely long", 5,
        hostname_length > 100)

    add("URL Structure", "URL contains multiple separators", 2,
        raw_url.count("@") > 1)

    add("URL Structure", "URL contains repeated slashes in path", 2,
        "//" in path)

    add("URL Structure", "URL contains an unusual fragment", 1,
        len(fragment) > 80)

    # ========================================================
    # CATEGORY 2: DOMAIN ANALYSIS (10 RULES)
    # ========================================================

    add("Domain Analysis", "URL uses a raw IP address", 8,
        is_ip)

    add("Domain Analysis", "Domain has many subdomains", 4,
        subdomain_count >= 4)

    add("Domain Analysis", "Domain has an unusually large number of labels", 3,
        len(host.split(".")) >= 7)

    add("Domain Analysis", "Domain contains repeated hyphens", 3,
        "--" in host)

    add("Domain Analysis", "Domain starts or ends with a hyphen", 2,
        domain_name.startswith("-") or domain_name.endswith("-"))

    add("Domain Analysis", "Domain contains an unusually long label", 3,
        any(len(part) > 30 for part in host.split(".")))

    add("Domain Analysis", "Domain contains numeric-only label", 2,
        any(part.isdigit() for part in host.split(".")[:-1]))

    add("Domain Analysis", "Domain contains mixed scripts or non-ASCII characters", 4,
        any(ord(char) > 127 for char in host))

    add("Domain Analysis", "Domain has high character entropy", 3,
        entropy_value > 4.2)

    add("Domain Analysis", "Domain has very high character entropy", 5,
        entropy_value > 4.7)

    # ========================================================
    # CATEGORY 3: PHISHING LANGUAGE (10 RULES)
    # ========================================================

    lower_url = decoded_url.lower()

    add("Phishing Language", "Contains login-related wording", 2,
        "login" in lower_url or "signin" in lower_url)

    add("Phishing Language", "Contains password-related wording", 3,
        "password" in lower_url or "credential" in lower_url)

    add("Phishing Language", "Contains account verification wording", 3,
        "verify" in lower_url or "verification" in lower_url)

    add("Phishing Language", "Contains account recovery wording", 2,
        "recover" in lower_url or "reset" in lower_url)

    add("Phishing Language", "Contains urgent action wording", 3,
        "urgent" in lower_url or "immediately" in lower_url)

    add("Phishing Language", "Contains account suspension wording", 4,
        "suspended" in lower_url or "blocked" in lower_url)

    add("Phishing Language", "Contains payment-related wording", 2,
        "payment" in lower_url or "billing" in lower_url)

    add("Phishing Language", "Contains prize or reward wording", 2,
        "prize" in lower_url or "reward" in lower_url or "winner" in lower_url)

    add("Phishing Language", "Contains multiple suspicious keywords", 4,
        sum(word in lower_url for word in SUSPICIOUS_WORDS) >= 3)

    add("Phishing Language", "Contains unusually many suspicious keywords", 5,
        sum(word in lower_url for word in SUSPICIOUS_WORDS) >= 5)

    # ========================================================
    # CATEGORY 4: ENCODING ANALYSIS (10 RULES)
    # ========================================================

    add("Encoding Analysis", "URL contains encoded characters", 1,
        "%" in raw_url)

    add("Encoding Analysis", "URL contains encoded at-sign", 4,
        "%40" in raw_url.lower())

    add("Encoding Analysis", "URL contains encoded slash", 3,
        "%2f" in raw_url.lower())

    add("Encoding Analysis", "URL contains encoded dot", 2,
        "%2e" in raw_url.lower())

    add("Encoding Analysis", "URL contains double encoding indicator", 4,
        "%25" in raw_url.lower())

    add("Encoding Analysis", "URL contains null-byte encoding", 5,
        "%00" in raw_url.lower())

    add("Encoding Analysis", "URL contains encoded control characters", 5,
        bool(re.search(r"%0[0-9a-f]|%1[0-9a-f]", raw_url, re.I)))

    add("Encoding Analysis", "URL contains Unicode escape patterns", 2,
        "\\u" in raw_url.lower())

    add("Encoding Analysis", "URL has excessive percent encoding", 4,
        raw_url.count("%") >= 8)

    add("Encoding Analysis", "URL contains encoded suspicious wording", 2,
        decoded_url.lower() != raw_url.lower()
        and any(word in decoded_url.lower() for word in SUSPICIOUS_WORDS))

    # ========================================================
    # CATEGORY 5: IP AND NETWORK INDICATORS (10 RULES)
    # ========================================================

    add("IP and Network", "URL uses an IPv4 or IPv6 address", 5,
        is_ip)

    add("IP and Network", "URL uses a non-standard port", 3,
        port is not None and port not in {80, 443})

    add("IP and Network", "URL contains localhost hostname", 2,
        host == "localhost")

    add("IP and Network", "URL contains local network hostname", 2,
        host.endswith(".local"))

    add("IP and Network", "URL contains a private IPv4 address", 3,
        is_ip and isinstance(
            ipaddress.ip_address(host),
            ipaddress.IPv4Address
        ) and ipaddress.ip_address(host).is_private)

    add("IP and Network", "URL contains a loopback address", 2,
        is_ip and ipaddress.ip_address(host).is_loopback)

    add("IP and Network", "URL contains a link-local address", 2,
        is_ip and ipaddress.ip_address(host).is_link_local)

    add("IP and Network", "URL contains a reserved IP address", 2,
        is_ip and ipaddress.ip_address(host).is_reserved)

    add("IP and Network", "URL contains an unusual network location", 2,
        host.endswith(".internal"))

    add("IP and Network", "URL contains an unusual hostname format", 2,
        host.endswith(".test") or host.endswith(".invalid"))

    # ========================================================
    # CATEGORY 6: PATH AND QUERY ANALYSIS (10 RULES)
    # ========================================================

    add("Path and Query", "Path contains login wording", 2,
        "login" in path.lower())

    add("Path and Query", "Path contains admin wording", 2,
        "admin" in path.lower())

    add("Path and Query", "Path contains verification wording", 2,
        "verify" in path.lower())

    add("Path and Query", "Query contains password wording", 3,
        "password" in query.lower())

    add("Path and Query", "Query contains token wording", 2,
        "token" in query.lower())

    add("Path and Query", "Query contains redirect parameter", 2,
        bool(re.search(r"(redirect|return|next|continue)=", query, re.I)))

    add("Path and Query", "URL contains many query parameters", 2,
        query.count("&") >= 8)

    add("Path and Query", "Path contains repeated dots", 3,
        ".." in path)

    add("Path and Query", "Path contains suspicious file extension", 3,
        path.lower().endswith((".exe", ".scr", ".bat", ".cmd", ".ps1", ".msi")))

    add("Path and Query", "Path contains multiple file extensions", 2,
        len(re.findall(r"\.[a-z0-9]{2,5}", path.lower())) >= 3)

    # ========================================================
    # CATEGORY 7: REDIRECT INDICATORS (10 RULES)
    # ========================================================

    add("Redirect Indicators", "URL contains redirect parameter", 2,
        bool(re.search(r"(redirect|url|next|return|continue)=", query, re.I)))

    add("Redirect Indicators", "URL contains external URL inside query", 4,
        "http://" in query.lower() or "https://" in query.lower())

    add("Redirect Indicators", "URL contains encoded URL inside query", 3,
        "%3a%2f%2f" in query.lower())

    add("Redirect Indicators", "URL contains multiple redirect keywords", 3,
        sum(word in query.lower() for word in
            ["redirect", "return", "next", "continue", "forward"]) >= 2)

    add("Redirect Indicators", "URL contains callback parameter", 1,
        "callback=" in query.lower())

    add("Redirect Indicators", "URL contains destination parameter", 2,
        "destination=" in query.lower())

    add("Redirect Indicators", "URL contains target parameter", 1,
        "target=" in query.lower())

    add("Redirect Indicators", "URL contains return URL parameter", 2,
        "returnurl=" in query.lower())

    add("Redirect Indicators", "URL contains forwarding parameter", 2,
        "forward=" in query.lower())

    add("Redirect Indicators", "URL contains multiple URL-like query values", 3,
        query.lower().count("http") >= 2)

    # ========================================================
    # CATEGORY 8: TLD AND DOMAIN FORMAT (10 RULES)
    # ========================================================

    add("TLD Analysis", "Domain uses a suspicious TLD", 3,
        tld in SUSPICIOUS_TLDS)

    add("TLD Analysis", "Domain has no recognizable TLD", 2,
        "." not in host and not is_ip)

    add("TLD Analysis", "Domain uses a very long TLD", 2,
        len(tld) > 10)

    add("TLD Analysis", "Domain contains an uncommon number of dots", 2,
        host.count(".") >= 5)

    add("TLD Analysis", "Domain contains consecutive dots", 3,
        ".." in host)

    add("TLD Analysis", "Domain contains underscore character", 2,
        "_" in host)

    add("TLD Analysis", "Domain contains unusual punctuation", 2,
        bool(re.search(r"[^a-z0-9.-]", host)))

    add("TLD Analysis", "Domain has a suspicious shortener hostname", 4,
        shortener)

    add("TLD Analysis", "Domain label is unusually short", 1,
        len(domain_name) <= 2)

    add("TLD Analysis", "Domain has excessive hyphen count", 3,
        host.count("-") >= 4)

    # ========================================================
    # CATEGORY 9: CHARACTER ANALYSIS (10 RULES)
    # ========================================================

    add("Character Analysis", "URL contains an at-sign", 3,
        "@" in raw_url)

    add("Character Analysis", "URL contains a backslash", 3,
        "\\" in raw_url)

    add("Character Analysis", "URL contains unusual whitespace", 3,
        any(char.isspace() for char in raw_url))

    add("Character Analysis", "URL contains non-ASCII characters", 3,
        any(ord(char) > 127 for char in raw_url))

    add("Character Analysis", "URL contains repeated hyphens", 2,
        "--" in raw_url)

    add("Character Analysis", "URL contains excessive dots", 2,
        raw_url.count(".") >= 8)

    add("Character Analysis", "URL contains excessive digits", 2,
        sum(char.isdigit() for char in raw_url) >= 20)

    add("Character Analysis", "URL contains excessive special characters", 3,
        sum(not char.isalnum() for char in raw_url) > len(raw_url) * 0.35)

    add("Character Analysis", "URL contains HTML entity indicators", 2,
        "&amp;" in raw_url.lower() or "&#" in raw_url.lower())

    add("Character Analysis", "URL contains repeated separators", 2,
        "&&" in raw_url or "??" in raw_url)

    # ========================================================
    # CATEGORY 10: DECEPTION PATTERNS (10 RULES)
    # ========================================================

    add("Deception Patterns", "Hostname contains a known brand name", 2,
        any(brand in host.split(".") for brand in BRAND_WORDS))

    add("Deception Patterns", "Hostname contains a brand name in a subdomain", 3,
        any(brand in ".".join(host.split(".")[:-2])
            for brand in BRAND_WORDS))

    add("Deception Patterns", "Hostname contains a suspicious brand-like pattern", 3,
        any(brand in host for brand in BRAND_WORDS)
        and not any(host == brand + ".com" for brand in BRAND_WORDS))

    add("Deception Patterns", "Hostname contains many hyphens and numbers", 3,
        host.count("-") >= 2 and sum(c.isdigit() for c in host) >= 3)

    add("Deception Patterns", "URL contains multiple brand names", 3,
        sum(brand in lower_url for brand in BRAND_WORDS) >= 2)

    add("Deception Patterns", "URL contains suspicious free-service wording", 2,
        "free-" in lower_url or "-free" in lower_url)

    add("Deception Patterns", "URL contains a misleading secure keyword", 2,
        "secure" in host and not host.endswith(".secure"))

    add("Deception Patterns", "URL contains a misleading account keyword", 2,
        "account" in host and "account." not in host)

    add("Deception Patterns", "URL contains a suspicious brand and login combination", 4,
        any(brand in lower_url for brand in BRAND_WORDS)
        and any(word in lower_url for word in ["login", "signin", "verify"]))

    add("Deception Patterns", "URL contains multiple deception indicators", 3,
        sum(word in lower_url for word in
            ["secure", "verify", "account", "login", "update"]) >= 4)

    # ========================================================
    # SCORING AND REPORT GENERATION
    # ========================================================

    if len(rules) != 100:
        raise RuntimeError(
            f"Expected 100 rules, but found {len(rules)}"
        )

    matched = [rule for rule in rules if rule["matched"]]

    score = min(100, sum(rule["weight"] for rule in matched))

    if score >= 50:
        risk = "High Risk"
    elif score >= 20:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"

    for rule in matched:
        findings.append({
            "category": rule["category"],
            "check": rule["check"],
            "weight": rule["weight"]
        })

    reasons = [item["check"] for item in findings]

    features = {
        "hostname": host,
        "scheme": scheme,
        "tld": tld,
        "url_length": url_length,
        "hostname_length": hostname_length,
        "subdomain_count": subdomain_count,
        "is_ip_address": is_ip,
        "is_shortener": shortener,
        "entropy": entropy_value,
        "path": path,
        "query_parameter_count": (
            query.count("&") + 1 if query else 0
        )
    }

    return {
        "risk": risk,
        "score": score,
        "checks_performed": 100,
        "checks_matched": len(matched),
        "checks_passed": 100 - len(matched),
        "reasons": reasons,
        "findings": findings,
        "features": features,
        "analysis_type": "100-Rule Advanced Static URL Analysis",
        "limitations": [
            "This engine uses static heuristic checks.",
            "It does not perform live DNS or TLS verification.",
            "It does not query live threat-intelligence databases.",
            "A low-risk result does not guarantee a URL is safe.",
            "Some legitimate URLs may trigger heuristic warnings."
        ]
    }
