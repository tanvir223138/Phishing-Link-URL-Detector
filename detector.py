import re
import socket
import validators
import tldextract
from urllib.parse import urlparse
from security_checks import check_typosquatting, check_crt_sh
from cache_utils import ttl_cache

@ttl_cache(ttl=300)
def _hostname_resolves(hostname):
    try:
        socket.gethostbyname(hostname)
        return True
    except Exception:
        return False

trusted_domains = [
    "google.com",
    "youtube.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "openai.com",
    "chatgpt.com",
    "facebook.com",
    "amazon.com"
]

def is_trusted(domain):
    for site in trusted_domains:
        if domain == site or domain.endswith("." + site):
            return True
    return False

def analyze_url(url):
    score = 0
    reasons = []

    if not validators.url(url):
        return {
            "risk": "Invalid URL",
            "score": 100,
            "reasons": ["Invalid URL format."],
            "typosquat": None,
            "cert_info": None
        }

    url_lower = url.lower()
    parsed = urlparse(url)
    hostname = parsed.hostname
    ext = tldextract.extract(url)
    domain = ext.domain
    suffix = ext.suffix
    full_domain = domain + "." + suffix

    if is_trusted(full_domain):
        score -= 15

    matched_brand, dist = check_typosquatting(domain)
    typosquat_info = None
    if matched_brand:
        score += 30
        typosquat_info = {"matched_brand": matched_brand, "distance": dist, "domain": full_domain}
        reasons.append(f"Domain '{full_domain}' is a typosquat of '{matched_brand}' (distance {dist}).")

    cert_info = check_crt_sh(domain)
    if cert_info and cert_info.get("is_recent", False):
        score += 20
        reasons.append(f"SSL certificate was first issued recently ({cert_info.get('age_days')} days ago).")

    if len(url) > 120:
        score += 10
        reasons.append("URL is very long.")

    if parsed.scheme == "http":
        score += 20
        reasons.append("Uses HTTP instead of HTTPS.")

    if "@" in url:
        score += 20
        reasons.append("@ symbol found.")

    if re.search(r"\d+\.\d+\.\d+\.\d+", hostname or ""):
        score += 25
        reasons.append("Uses IP address instead of domain.")

    if "-" in domain:
        score += 12
        reasons.append("Hyphen found in domain.")

    if ext.subdomain.count(".") >= 2:
        score += 15
        reasons.append("Too many subdomains.")

    shorteners = [
        "bit.ly", "tinyurl.com", "goo.gl", "t.co",
        "is.gd", "ow.ly", "buff.ly", "rebrand.ly"
    ]
    if hostname:
        for short in shorteners:
            if hostname == short:
                score += 20
                reasons.append("Uses URL shortener.")
                break

    bad_tlds = ["xyz", "top", "click", "zip", "icu", "gq", "tk", "cf"]
    if suffix in bad_tlds:
        score += 22
        reasons.append(f"Suspicious extension .{suffix}")

    if "%" in url:
        score += 10
        reasons.append("Encoded characters detected.")

    if url.count("//") > 1:
        score += 10
        reasons.append("Multiple // detected.")

    keywords = ["verify", "password", "wallet", "bonus", "reward", "free", "signin"]
    for word in keywords:
        if word in url_lower:
            score += 8
            reasons.append(f"Suspicious keyword: {word}")

    if not _hostname_resolves(hostname or ""):
        score += 28
        reasons.append("Domain cannot be resolved (dead/fake domain).")
    if len(reasons) >= 4:
        score += 15
        reasons.append("Multiple independent phishing indicators found — combined risk elevated.")
    elif len(reasons) == 3:
        score += 8
        reasons.append("Several suspicious indicators combined — risk elevated.")

    if score < 0:
        score = 0
    if score > 100:
        score = 100

    if score < 20:
        risk = "Safe"
    elif score < 50:
        risk = "Suspicious"
    else:
        risk = "Phishing"

    return {
        "risk": risk,
        "score": score,
        "reasons": reasons,
        "typosquat": typosquat_info,
        "cert_info": cert_info
    }