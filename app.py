import os
import json
import socket
import tldextract
from flask import Flask, render_template, request, jsonify, send_file
from dotenv import load_dotenv
from urllib.parse import urlparse

from detector import analyze_url, is_trusted
from ai import get_ai_analysis
from report import save_report
from history import save_history, load_history, clear_history
from security_checks import (
    get_ssl_info,
    get_domain_age,
    check_redirects,
    check_external_forms,
    get_dns_records,
    get_http_security_headers,
    get_page_metadata,
    visual_comparison,
    get_resource_graph,
    check_anchor_mismatch
)

load_dotenv()
app = Flask(__name__)

last_analysis = {"url": "", "result": None}

@app.route('/')
def index():
    return render_template('index.html')

# ------------------- Basic Analysis -------------------
@app.route('/analyze', methods=['POST'])
def analyze():
    global last_analysis
    data = request.get_json()
    url = data.get('url', '').strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    result = analyze_url(url)
    last_analysis["url"] = url
    last_analysis["result"] = result

    try:
        ext = tldextract.extract(url)
        domain = ext.domain + "." + ext.suffix
        ip = socket.gethostbyname(domain)
    except:
        domain = "Unknown"
        ip = "Unknown"

    ssl_info = {"valid": False, "expiry": "N/A", "issuer": "N/A", "days_left": 0}
    domain_age = None
    redirect_info = {"final_url": url, "chain": [], "redirect_count": 0}
    form_info = {"has_forms": False, "external_actions": [], "is_suspicious": False}

    try:
        if domain != "Unknown":
            ssl_info = get_ssl_info(domain)
    except:
        pass
    try:
        if domain != "Unknown":
            domain_age = get_domain_age(domain)
    except:
        pass
    try:
        redirect_info = check_redirects(url)
    except:
        pass
    try:
        form_info = check_external_forms(url)
    except:
        pass

    if domain_age and domain_age.get("is_recent", False):
        result["score"] = min(100, result["score"] + 15)
        result["reasons"].append("Domain registered recently (< 30 days).")
    if form_info["is_suspicious"]:
        result["score"] = min(100, result["score"] + 20)
        result["reasons"].append("Form submits data to external domain.")

    # Trusted-domain override: deep_analyze already short-circuits trusted
    # domains straight to "Safe". Quick /analyze previously only gave a small
    # -15 score nudge, so the same trusted link (e.g. one with "verify" or
    # "signin" in the path) could come back "Suspicious" here but "Safe" in
    # deep scan. Apply the same override here for a consistent verdict.
    if is_trusted(domain) if domain != "Unknown" else False:
        result["risk"] = "Safe"
        result["score"] = 0
        result["reasons"] = ["Trusted domain - no security concerns."]
    elif result["score"] < 20:
        result["risk"] = "Safe"
    elif result["score"] < 50:
        result["risk"] = "Suspicious"
    else:
        result["risk"] = "Phishing"

    save_history(url, risk=result["risk"], score=result["score"], scan_type="quick")

    return jsonify({
        "risk": result["risk"],
        "score": result["score"],
        "reasons": result["reasons"],
        "domain": domain,
        "ip": ip,
        "ssl": ssl_info,
        "domain_age": domain_age,
        "redirects": redirect_info,
        "forms": form_info,
        "typosquat": result.get("typosquat"),
        "cert_info": result.get("cert_info")
    })

# ------------------- Deep Analysis -------------------
@app.route('/deep_analyze', methods=['POST'])
def deep_analyze():
    global last_analysis
    data = request.get_json()
    url = data.get('url', '').strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    result = analyze_url(url)
    last_analysis["url"] = url
    last_analysis["result"] = result

    try:
        ext = tldextract.extract(url)
        domain = ext.domain + "." + ext.suffix
        ip = socket.gethostbyname(domain)
    except:
        domain = "Unknown"
        ip = "Unknown"

    ssl_info = get_ssl_info(domain) if domain != "Unknown" else {"valid": False}
    domain_age = get_domain_age(domain) if domain != "Unknown" else None
    redirect_info = check_redirects(url)
    form_info = check_external_forms(url)
    dns_info = get_dns_records(domain) if domain != "Unknown" else {"mx": [], "txt": [], "ns": [], "security_score": 0}
    headers_info = get_http_security_headers(url)
    meta_info = get_page_metadata(url)

    full_domain = domain if domain != "Unknown" else ""
    is_trusted_domain = is_trusted(full_domain) if full_domain else False

    deep_score = result["score"]
    if not is_trusted_domain:
        dns_security_score = dns_info.get("security_score", 0)   # max 25
        headers_security_score = headers_info.get("score", 0)     # max 20
        deep_score += (25 - dns_security_score)
        deep_score += (20 - headers_security_score)
        if domain_age and domain_age.get("is_recent", False):
            deep_score += 15
        if meta_info.get("is_mismatch", False):
            deep_score += 10
        if form_info.get("is_suspicious", False):
            deep_score += 20

    deep_score = min(100, deep_score)

    if is_trusted_domain:
        risk = "Safe"
        deep_score = 0
        reasons = ["Trusted domain - no security concerns."]
    else:
        if deep_score < 20:
            risk = "Safe"
        elif deep_score < 50:
            risk = "Suspicious"
        else:
            risk = "Phishing"
        reasons = result["reasons"]
        if dns_info.get("security_score", 0) < 10:
            reasons.append("Missing MX or SPF DNS records (common in phishing).")
        if headers_info.get("present_count", 0) < 2:
            reasons.append("Missing critical HTTP security headers (HSTS/CSP).")
        if meta_info.get("is_mismatch", False):
            reasons.append(f"Page has suspicious words: {', '.join(meta_info['suspicious_words'])}")

    save_history(url, risk=risk, score=deep_score, scan_type="deep")

    return jsonify({
        "risk": risk,
        "score": deep_score,
        "reasons": reasons,
        "domain": domain,
        "ip": ip,
        "ssl": ssl_info,
        "domain_age": domain_age,
        "redirects": redirect_info,
        "forms": form_info,
        "dns": dns_info,
        "headers": headers_info,
        "meta": meta_info,
        "is_trusted": is_trusted_domain,
        "typosquat": result.get("typosquat"),
        "cert_info": result.get("cert_info")
    })

# ------------------- AI Analysis -------------------
@app.route('/ai_analysis', methods=['POST'])
def ai_analysis():
    global last_analysis
    if not last_analysis["url"] or not last_analysis["result"]:
        return jsonify({"error": "No analysis available. Scan a URL first."}), 400
    ai_text = get_ai_analysis(last_analysis["url"], last_analysis["result"])
    return jsonify({"ai_report": ai_text})

# ------------------- Visual Comparison -------------------
@app.route('/visual_compare', methods=['POST'])
def visual_compare():
    data = request.get_json()
    url = data.get('url')
    target = data.get('target_url', 'https://www.paypal.com')  # Defult
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    result = visual_comparison(url, target)
    return jsonify(result)

# ------------------- Resourch Graph -------------------
@app.route('/resource_graph', methods=['POST'])
def resource_graph():
    data = request.get_json()
    url = data.get('url')
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    parsed = urlparse(url)
    base_domain = parsed.netloc
    result = get_resource_graph(url, base_domain)
    return jsonify(result)

# ------------------- Anchor Mismatch -------------------
@app.route('/anchor_mismatch', methods=['POST'])
def anchor_mismatch():
    data = request.get_json()
    url = data.get('url')
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    parsed = urlparse(url)
    base_domain = parsed.netloc
    result = check_anchor_mismatch(url, base_domain)
    return jsonify(result)

# ------------------- History -------------------
@app.route('/history', methods=['GET'])
def history():
    entries = load_history()
    return jsonify(entries[-20:])

@app.route('/clear_history', methods=['POST'])
def clear_history_route():
    clear_history()
    return jsonify({"status": "ok"})

# ------------------- Report Download -------------------
@app.route('/download_report', methods=['POST'])
def download_report():
    data = request.get_json()
    report_text = data.get('report', '')
    if not report_text:
        return jsonify({"error": "No report content"}), 400
    filepath = save_report(report_text)
    return send_file(filepath, as_attachment=True)

if __name__ == '__main__':
    import webbrowser
    debug_mode = os.environ.get('FLASK_DEBUG', 'False').lower() == 'true'
    if not os.environ.get('WERKZEUG_RUN_MAIN'):
        webbrowser.open('http://127.0.0.1:5000')
    app.run(debug=debug_mode, host='0.0.0.0', port=5000, use_reloader=False)