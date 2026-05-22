from flask import Flask, request, jsonify, render_template
import re
import urllib.parse
import requests
import time

app = Flask(__name__)

CHECKPHISH_API_KEY      = "019df40b-5b3c-77dc-9818-814f41b8f90e"
GOOGLE_SAFEBROWSING_KEY = "AIzaSyCsvUohVhr8Do-TFN8GRMFsWq1pqFRlS6Y"

# ─── WHITELIST ───────────────────────────────────────────────
COMMON_WHITELIST = {
    'google.com','youtube.com','gmail.com','googlemail.com',
    'facebook.com','instagram.com','whatsapp.com','threads.net',
    'microsoft.com','outlook.com','live.com','office.com','azure.com',
    'apple.com','icloud.com','amazon.com','aws.amazon.com',
    'github.com','gitlab.com','twitter.com','x.com','linkedin.com',
    'fiverr.com','upwork.com','freelancer.com','paypal.com','stripe.com',
    'netflix.com','spotify.com','wikipedia.org','wikimedia.org',
    'stackoverflow.com','reddit.com','dropbox.com','zoom.us',
    'slack.com','discord.com','shopify.com','ebay.com',
    'cloudflare.com','godaddy.com','anthropic.com','claude.ai',
    'openai.com','chat.openai.com','yahoo.com','bing.com',
    'adobe.com','canva.com','notion.so','trello.com','atlassian.com',
    'salesforce.com','hubspot.com','wordpress.com','medium.com',
    'twitch.tv','pinterest.com','tumblr.com','quora.com','figma.com',
    'huggingface.co','vercel.app','netlify.app','railway.app',
    'tiktok.com','snapchat.com','telegram.org','signal.org',
    'proton.me','protonmail.com','brave.com','duckduckgo.com',
    'nfc.edu.pk','iet.edu.pk','hec.gov.pk','gov.pk',
}

def get_root_domain(domain):
    two_part_tlds = {
        'co.uk','co.in','co.nz','co.za','co.jp',
        'com.pk','com.au','com.br','com.mx','com.ar',
        'net.au','org.uk','gov.uk','ac.uk','edu.au',
    }
    parts = domain.lower().split('.')
    if len(parts) >= 3:
        possible = '.'.join(parts[-2:])
        if possible in two_part_tlds:
            return '.'.join(parts[-3:])
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    return domain

def extract_domain(url):
    if not url.startswith(('http://','https://')):
        url = 'http://' + url
    try:
        netloc = urllib.parse.urlparse(url).netloc.lower()
        netloc = re.sub(r'^www\.', '', netloc)
        netloc = netloc.split(':')[0]
        return netloc
    except:
        return url.lower()

def is_trusted_domain(domain):
    d    = domain.lower()
    root = get_root_domain(d)
    if root in COMMON_WHITELIST or d in COMMON_WHITELIST:
        return True
    for w in COMMON_WHITELIST:
        if d.endswith('.' + w):
            return True
    return False

# ─── STRONG HEURISTIC ENGINE ─────────────────────────────────
def heuristic_scan(url, domain):
    root      = get_root_domain(domain)
    flags     = []
    score     = 0

    # 1. IP address as domain — very strong indicator
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
        flags.append("IP address used instead of domain name")
        score += 50

    # 2. Brand name in URL but NOT in root domain — spoofing
    brands = [
        'paypal','google','amazon','facebook','apple','microsoft',
        'netflix','instagram','linkedin','twitter','ebay','bank',
        'yahoo','dropbox','spotify','discord','whatsapp','tiktok',
        'snapchat','telegram','outlook','office365','icloud',
    ]
    url_lower = url.lower()
    for b in brands:
        if b in url_lower and b not in root:
            flags.append(f"Brand '{b}' spoofed — not the real {b}.com")
            score += 50
            break

    # 3. Lookalike characters and Typosquatting
    lookalike_map = {
        'paypa1': 'paypal', 'micosoft': 'microsoft', 'rnicrosoit': 'microsoft',
        'arnazon': 'amazon', 'arnaz0n': 'amazon', 'g00gle': 'google',
        'goggle': 'google', 'faceb00k': 'facebook', 'facebok': 'facebook',
        'linkedln': 'linkedin', 'paypai': 'paypal', 'pay-pal': 'paypal',
    }
    for fake, real in lookalike_map.items():
        if fake in domain:
            flags.append(f"Lookalike domain — '{fake}' impersonates {real}.com")
            score += 55
            break

    import difflib
    root_name = root.rsplit('.', 1)[0] if '.' in root else root
    for b in brands:
        if b == 'bank' or len(b) < 4:
            continue
        if root_name == b:
            flags.append(f"Brand '{b}' used with untrusted domain suffix")
            score += 50
            break
        elif len(root_name) >= 4:
            sim = difflib.SequenceMatcher(None, b, root_name).ratio()
            # If similarity is >= 0.75 (e.g. netflix vs netliixxx is 0.75)
            if sim >= 0.75:
                flags.append(f"Typosquatting detected — '{root_name}' is suspiciously similar to '{b}'")
                score += 50
                break

    # 4. Digit substitution (0→o, 1→l, 3→e, etc.)
    digit_sub = re.sub(r'[0-9]', '', domain)
    original  = re.sub(r'[^a-z.]', '', domain)
    if len(original) > 0 and (len(original) - len(digit_sub)) / len(original) > 0.2:
        flags.append("Digit substitution in domain (e.g., 0 for o, 1 for l)")
        score += 30

    # 5. Suspicious keywords in path
    phishing_keywords = [
        'verify','confirm','suspend','suspended','update-account',
        'login-secure','secure-login','account-alert','unusual-activity',
        'password-reset','signin','sign-in','webscr','cmd=_login',
        'banking','secure-account','account-verify','validate',
        'free-gift','you-won','claim-prize','limited-offer',
    ]
    for kw in phishing_keywords:
        if kw in url_lower:
            flags.append(f"Phishing keyword '{kw}' found in URL")
            score += 20
            break

    # 6. Hyphen tricks — brand-keyword.com
    if '-' in domain:
        parts_before_tld = domain.rsplit('.', 1)[0]
        for b in brands:
            if b in parts_before_tld and '-' in parts_before_tld:
                flags.append(f"Hyphenated brand domain ('{domain}') — common phishing pattern")
                score += 40
                break

    # 7. Excessive subdomains
    dot_count = domain.count('.')
    if dot_count >= 3:
        flags.append(f"Excessive subdomains ({dot_count} dots) — possible domain spoofing")
        score += 25

    # 8. No HTTPS
    if not url.startswith('https://'):
        flags.append("No HTTPS — connection is not encrypted")
        score += 15

    # 9. Very long URL
    if len(url) > 100:
        flags.append(f"Unusually long URL ({len(url)} characters)")
        score += 15

    # 10. URL encoding obfuscation
    encoded_count = url.count('%')
    if encoded_count > 3:
        flags.append(f"Heavy URL encoding ({encoded_count} encoded chars) — possible obfuscation")
        score += 20

    # 11. @ symbol — redirects to different domain
    if '@' in url:
        flags.append("@ symbol in URL redirects to a different destination")
        score += 40

    # 12. URL shorteners
    shorteners = ['bit.ly','tinyurl.com','t.co','goo.gl','ow.ly',
                  'short.link','cutt.ly','rb.gy','is.gd','buff.ly']
    for s in shorteners:
        if s in domain:
            flags.append(f"URL shortener ({s}) hides the real destination")
            score += 25
            break

    # 13. Suspicious TLD combinations
    suspicious_tlds = ['.tk','.ml','.ga','.cf','.gq','.pw','.cc',
                       '.xyz','.top','.work','.click','.loan','.win',
                       '.download','.stream','.gdn','.racing']
    for tld in suspicious_tlds:
        if domain.endswith(tld):
            flags.append(f"High-risk TLD '{tld}' — commonly used in phishing campaigns")
            score += 25
            break

    # 14. Double slash tricks
    if url.count('//') > 1:
        flags.append("Multiple '//' in URL — possible redirect obfuscation")
        score += 20

    # 15. Free hosting on known phishing platforms
    free_hosts = ['000webhostapp.com','weebly.com','wixsite.com',
                  'blogspot.com','firebaseapp.com','web.app',
                  'netlify.app','vercel.app','glitch.me','repl.co']
    for fh in free_hosts:
        # Only flag if it has suspicious keywords too
        if fh in domain and score > 10:
            flags.append(f"Free hosting platform ('{fh}') combined with suspicious content")
            score += 15
            break

    score = min(score, 100)

    # Determine verdict
    if score >= 50:
        verdict = 'PHISHING'
        prob    = score / 100
    elif score >= 25:
        verdict = 'SUSPICIOUS'
        prob    = score / 100
    else:
        verdict = 'SAFE'
        prob    = score / 100

    return verdict, prob, flags, score


# ─── CHECKPHISH API ──────────────────────────────────────────
def checkphish_scan(url):
    try:
        resp = requests.post(
            "https://developers.bolster.ai/api/neo/scan",
            json={"apiKey": CHECKPHISH_API_KEY,
                  "urlInfo": {"url": url},
                  "scanType": "quick"},
            timeout=6
        )
        if resp.status_code != 200:
            return None
        data        = resp.json()
        disposition = data.get("disposition","").lower()
        brand       = data.get("brand","")
        if disposition == "clean":
            return ("SAFE", 0.0, brand)
        elif disposition in ("phish","suspicious"):
            return ("PHISHING", 1.0, brand)
        return None
    except:
        return None


# ─── GOOGLE SAFE BROWSING ────────────────────────────────────
def google_safebrowsing_scan(url):
    try:
        resp = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFEBROWSING_KEY}",
            json={
                "client": {"clientId":"phishing-guard","clientVersion":"1.0"},
                "threatInfo": {
                    "threatTypes":      ["MALWARE","SOCIAL_ENGINEERING",
                                         "UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes":    ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries":    [{"url": url}]
                }
            },
            timeout=5
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        if data.get("matches"):
            threat = data["matches"][0].get("threatType","THREAT")
            return ("PHISHING", 1.0, threat)
        return ("SAFE", 0.0, "")
    except:
        return None


# ─── ROUTES ──────────────────────────────────────────────────
@app.route('/')
def home():
    return render_template('index.html')


@app.route('/api/scan', methods=['POST'])
def scan():
    start_time = time.time()
    data = request.get_json()
    url  = (data.get('url','') or '').strip()

    if not url:
        return jsonify({'error': 'Please enter a URL.'}), 400

    if not url.startswith(('http://','https://')):
        url = 'https://' + url

    try:
        domain  = extract_domain(url)
        root    = get_root_domain(domain)
        verdict = ""
        prob    = 0.0
        source  = ""
        brand   = ""
        flags   = []

        # ── Layer 1: Whitelist ──
        if is_trusted_domain(domain):
            verdict = 'SAFE'
            prob    = 0.0
            source  = 'Trusted Domain Whitelist'
            flags   = []

        else:
            # Always run heuristic first to get flags
            h_verdict, h_prob, h_flags, h_score = heuristic_scan(url, domain)
            flags = h_flags

            # ── Layer 2: CheckPhish API ──
            cp = checkphish_scan(url)
            if cp:
                verdict = cp[0]
                prob    = cp[1]
                brand   = cp[2]
                source  = 'CheckPhish AI (Bolster)'
                # If CheckPhish says SAFE but heuristics found serious flags, trust heuristics
                if verdict == 'SAFE' and h_score >= 25:
                    verdict = h_verdict
                    prob    = h_prob
                    source  = 'Heuristic Engine (overrode API)'

            else:
                # ── Layer 3: Google Safe Browsing ──
                gsb = google_safebrowsing_scan(url)
                if gsb and gsb[0] == 'PHISHING':
                    verdict = gsb[0]
                    prob    = gsb[1]
                    brand   = gsb[2]
                    source  = 'Google Safe Browsing'
                else:
                    # ── Layer 4: Heuristic Engine (primary fallback) ──
                    verdict = h_verdict
                    prob    = h_prob
                    source  = 'Heuristic Analysis Engine'

        # Risk level
        if verdict == 'PHISHING':
            risk = 'HIGH'
        elif verdict == 'SUSPICIOUS':
            risk = 'MEDIUM'
        else:
            risk = 'LOW'

        elapsed = round((time.time() - start_time) * 1000)

        return jsonify({
            'url':          url,
            'domain':       domain,
            'root_domain':  root,
            'verdict':      verdict,
            'probability':  round(prob, 4),
            'risk_level':   risk,
            'source':       source,
            'brand':        brand,
            'flags':        flags,
            'scan_time_ms': elapsed,
        }), 200

    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    print("\n  PhishGuard AI — Starting server...")
    print("  Open: http://localhost:5000\n")
    app.run(debug=True, port=5000)
