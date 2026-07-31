import ssl
import socket
import whois
import requests
import dns.resolver
from urllib.parse import urlparse, urljoin
from datetime import datetime
from bs4 import BeautifulSoup
from Levenshtein import distance as lev_dist
import time
import io
from PIL import Image
import imagehash
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from webdriver_manager.chrome import ChromeDriverManager
import tldextract
from cache_utils import ttl_cache

# ---------- SSL ----------
@ttl_cache(ttl=300)
def get_ssl_info(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                issuer = dict(x[0] for x in cert['issuer'])
                return {
                    "valid": True,
                    "expiry": expiry_date.strftime('%Y-%m-%d'),
                    "issuer": issuer.get('organizationName', 'Unknown'),
                    "days_left": (expiry_date - datetime.now()).days
                }
    except Exception as e:
        return {"valid": False, "expiry": "N/A", "issuer": "N/A", "days_left": 0, "error": str(e)}

# ---------- Domain Age ----------
@ttl_cache(ttl=1800)
def get_domain_age(domain):
    try:
        domain_info = whois.whois(domain)
        if domain_info.creation_date:
            creation = domain_info.creation_date[0] if isinstance(domain_info.creation_date, list) else domain_info.creation_date
            age_days = (datetime.now() - creation).days
            registrar = domain_info.registrar if isinstance(domain_info.registrar, str) else (domain_info.registrar[0] if domain_info.registrar else None)
            country = domain_info.country if isinstance(domain_info.country, str) else (domain_info.country[0] if domain_info.country else None)
            return {
                "registered": creation.strftime('%Y-%m-%d'),
                "age_days": age_days,
                "is_recent": age_days < 30,
                "registrar": registrar or "Unknown",
                "country": country or "Unknown"
            }
    except:
        pass
    return None

# ---------- Redirects ----------
@ttl_cache(ttl=180)
def check_redirects(url):
    last_error = None
    for attempt in range(2):  # one retry so a single transient timeout doesn't flip the result
        try:
            response = requests.get(url, timeout=5, allow_redirects=True)
            chain = []
            for resp in response.history:
                chain.append({"url": resp.url, "status": resp.status_code})
            chain.append({"url": response.url, "status": response.status_code})
            return {"final_url": response.url, "chain": chain, "redirect_count": len(response.history)}
        except Exception as e:
            last_error = e
    return {"final_url": url, "chain": [], "redirect_count": 0}

# ---------- External Forms ----------
@ttl_cache(ttl=180)
def check_external_forms(url):
    for attempt in range(2):  # one retry so a slow/timing-out server doesn't randomly toggle the +20 penalty
        try:
            response = requests.get(url, timeout=7)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            base_domain = urlparse(url).netloc
            external = []
            for form in forms:
                action = form.get('action', '')
                if action.startswith('http'):
                    form_domain = urlparse(action).netloc
                    if form_domain and form_domain != base_domain:
                        external.append(action)
            return {"has_forms": len(forms) > 0, "external_actions": external, "is_suspicious": len(external) > 0}
        except Exception:
            continue
    return {"has_forms": False, "external_actions": [], "is_suspicious": False}

# ---------- DNS Records ----------
@ttl_cache(ttl=600)
def get_dns_records(domain):
    records = {}
    try:
        mx_records = dns.resolver.resolve(domain, 'MX')
        records['mx'] = [str(r.exchange).rstrip('.') for r in mx_records]
    except:
        records['mx'] = []
    try:
        txt_records = dns.resolver.resolve(domain, 'TXT')
        records['txt'] = [str(r).strip('"') for r in txt_records]
    except:
        records['txt'] = []
    try:
        ns_records = dns.resolver.resolve(domain, 'NS')
        records['ns'] = [str(r).rstrip('.') for r in ns_records]
    except:
        records['ns'] = []
    score = 0
    if records['mx']:
        score += 10
    if records['txt']:
        has_spf = any('spf' in txt.lower() for txt in records['txt'])
        if has_spf:
            score += 15
    records['security_score'] = min(25, score)
    return records

# ---------- HTTP Security Headers ----------
@ttl_cache(ttl=180)
def get_http_security_headers(url):
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers
        analysis = {
            "hsts": headers.get('Strict-Transport-Security'),
            "csp": headers.get('Content-Security-Policy'),
            "x_frame": headers.get('X-Frame-Options'),
            "x_content": headers.get('X-Content-Type-Options'),
            "referrer": headers.get('Referrer-Policy')
        }
        present = sum(1 for v in analysis.values() if v)
        analysis["present_count"] = present
        analysis["score"] = min(20, present * 5)
        return analysis
    except:
        return {"hsts": None, "csp": None, "x_frame": None, "x_content": None, "referrer": None, "present_count": 0, "score": 0}

# ---------- Page Metadata ----------
@ttl_cache(ttl=180)
def get_page_metadata(url):
    try:
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.text, 'html.parser')
        title = soup.title.string.strip() if soup.title and soup.title.string else "No Title"
        meta_desc = soup.find('meta', attrs={'name': 'description'})
        description = meta_desc.get('content', '').strip() if meta_desc else "No Description"
        suspicious = ['login', 'verify', 'update', 'paypal', 'bank', 'secure']
        found = [w for w in suspicious if w in title.lower() or w in description.lower()]
        return {"title": title[:100], "description": description[:200], "suspicious_words": found, "is_mismatch": len(found) > 0}
    except:
        return {"title": "Could not fetch", "description": "N/A", "suspicious_words": [], "is_mismatch": False}

# ------------------------
# TYPOSQUATTING + CRT.SH
# ------------------------
POPULAR_BRANDS = ['google', 'facebook', 'amazon', 'microsoft', 'apple', 'paypal', 'chase', 'bankofamerica', 
                  'wellsfargo', 'openai', 'github', 'youtube', 'twitter', 'instagram', 'linkedin', 'dropbox']

def check_typosquatting(domain):
    for brand in POPULAR_BRANDS:
        distance = lev_dist(domain.lower(), brand)
        if distance <= 2 and domain.lower() != brand:
            return brand, distance
    return None, None

@ttl_cache(ttl=900)
def check_crt_sh(domain):
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        response = requests.get(url, timeout=10, headers={"User-Agent": "Mozilla/5.0"})
        if response.status_code != 200:
            return None
        data = response.json()
        dates = []
        for entry in data:
            if 'entry_date' in entry:
                try:
                    dates.append(datetime.strptime(entry['entry_date'][:10], '%Y-%m-%d'))
                except:
                    pass
        if not dates:
            return None
        oldest = min(dates)
        age_days = (datetime.now() - oldest).days
        return {"oldest_cert_date": oldest.strftime('%Y-%m-%d'), "age_days": age_days, "is_recent": age_days < 30}
    except Exception as e:
        return {"error": str(e), "is_recent": False}

# ------------------------
# RESOURCE GRAPH (ERROR HANDLED)
# ------------------------
def get_resource_graph(url, base_domain):
    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')
        external_domains = set()
        resources = {"scripts": [], "images": [], "links": [], "forms": []}
        
        for tag in soup.find_all('script', src=True):
            src = tag['src']
            if src.startswith('http'):
                domain = urlparse(src).netloc
                if domain and domain != base_domain:
                    external_domains.add(domain)
                    resources["scripts"].append(domain)
        
        for tag in soup.find_all('img', src=True):
            src = tag['src']
            if src.startswith('http'):
                domain = urlparse(src).netloc
                if domain and domain != base_domain:
                    external_domains.add(domain)
                    resources["images"].append(domain)
        
        for tag in soup.find_all('link', href=True):
            href = tag['href']
            if href.startswith('http'):
                domain = urlparse(href).netloc
                if domain and domain != base_domain:
                    external_domains.add(domain)
                    resources["links"].append(domain)
        
        for tag in soup.find_all('form', action=True):
            action = tag['action']
            if action.startswith('http'):
                domain = urlparse(action).netloc
                if domain and domain != base_domain:
                    external_domains.add(domain)
                    resources["forms"].append(domain)
        
        return {
            "external_domains": list(external_domains),
            "total_external": len(external_domains),
            "details": resources,
            "is_suspicious": len(external_domains) > 5
        }
    except Exception as e:
        error_msg = str(e)
        if "NameResolutionError" in error_msg or "Failed to resolve" in error_msg:
            user_msg = "The website could not be reached. Please check the URL and try again."
        elif "ConnectionError" in error_msg:
            user_msg = "Connection error. The website might be down or blocking access."
        else:
            user_msg = f"An error occurred: {error_msg[:100]}..."
        return {
            "external_domains": [],
            "total_external": 0,
            "details": {},
            "is_suspicious": False,
            "error": user_msg
        }

# ------------------------
# ANCHOR MISMATCH (FIXED )
# ------------------------
def check_anchor_mismatch(url, base_domain):
   
    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')
        mismatches = []
        
        base_domain_clean = base_domain.replace('www.', '')
        base_ext = tldextract.extract(base_domain_clean)
        base_main_domain = base_ext.domain + "." + base_ext.suffix
        
        for tag in soup.find_all('a', href=True):
            text = tag.get_text(strip=True).lower()
            href = tag['href']
            if href.startswith('http'):
                href_domain = urlparse(href).netloc
                href_domain_clean = href_domain.replace('www.', '')
                href_ext = tldextract.extract(href_domain_clean)
                href_main_domain = href_ext.domain + "." + href_ext.suffix
                
                suspicious_words = ['login', 'signin', 'verify', 'update', 'paypal', 'bank', 'secure', 'password']
                if any(word in text for word in suspicious_words):
                    if href_main_domain and href_main_domain != base_main_domain:
                        mismatches.append({
                            "text": text[:50],
                            "href": href,
                            "target_domain": href_domain
                        })
        
        return {
            "mismatches": mismatches,
            "count": len(mismatches),
            "is_suspicious": len(mismatches) > 0
        }
        
    except Exception as e:
        error_msg = str(e)
        if "NameResolutionError" in error_msg or "Failed to resolve" in error_msg:
            user_msg = "The website could not be reached. Please check the URL and try again."
        else:
            user_msg = f"An error occurred: {error_msg[:100]}..."
        
        return {
            "mismatches": [],
            "count": 0,
            "is_suspicious": False,
            "error": user_msg
        }

# ------------------------
# VISUAL COMPARISON (ERROR HANDLED)
# ------------------------
def visual_comparison(url1, url2):
    """
    Compare two URLs visually using screenshot and pHash.
    Returns similarity percentage and error message if any.
    """
    driver = None
    try:
       
        import socket
        for test_url in [url1, url2]:
            try:
                domain = urlparse(test_url).netloc
                socket.gethostbyname(domain)
            except Exception as e:
                return {
                    "similarity_percent": 0,
                    "is_visual_phishing": False,
                    "error": f"The website '{test_url}' could not be reached. Please check the URL and try again.",
                    "message": "Visual comparison failed."
                }

        # Selenium Setup
        options = Options()
        options.add_argument('--headless')
        options.add_argument('--no-sandbox')
        options.add_argument('--disable-dev-shm-usage')
        options.add_argument('--window-size=1280,720')
        options.add_argument('--disable-gpu')
        options.add_argument('--disable-software-rasterizer')
        service = Service(ChromeDriverManager().install())
        driver = webdriver.Chrome(service=service, options=options)
        
        # Screenshot 1
        driver.get(url1)
        time.sleep(2)
        png1 = driver.get_screenshot_as_png()
        img1 = Image.open(io.BytesIO(png1)).convert('RGB').resize((256, 256))
        
        # Screenshot 2
        driver.get(url2)
        time.sleep(2)
        png2 = driver.get_screenshot_as_png()
        img2 = Image.open(io.BytesIO(png2)).convert('RGB').resize((256, 256))
        
        driver.quit()
        
        # pHash comparison
        hash1 = imagehash.phash(img1)
        hash2 = imagehash.phash(img2)
        diff = hash1 - hash2
        max_diff = len(hash1.hash) ** 2
        similarity = max(0, (1 - (diff / max_diff)) * 100)
        
        return {
            "similarity_percent": round(similarity, 2),
            "is_visual_phishing": similarity > 85,
            "message": f"Pages are {round(similarity, 2)}% visually similar." if similarity > 85 else f"Pages are {round(similarity, 2)}% similar - likely different."
        }
    except Exception as e:
        error_msg = str(e)
        if "ERR_NAME_NOT_RESOLVED" in error_msg or "Failed to resolve" in error_msg:
            user_msg = "⚠️ The website could not be reached or the URL is invalid. Please check the link and try again."
        elif "ERR_CONNECTION_REFUSED" in error_msg:
            user_msg = "⚠️ The connection was refused. The website might be down or blocking access."
        elif "ERR_SSL" in error_msg:
            user_msg = "⚠️ SSL certificate error. The website might have an invalid or expired certificate."
        else:
            user_msg = f"⚠️ An error occurred: {error_msg[:100]}..."
        
        if driver:
            driver.quit()
        return {
            "similarity_percent": 0,
            "is_visual_phishing": False,
            "error": user_msg,
            "message": "Visual comparison failed."
        }