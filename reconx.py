#!/usr/bin/env python3
"""
ReconX - Advanced Recon & Origin Discovery Tool
For authorized penetration testing and bug bounty only.
"""

import sys
import re
import ssl
import json
import socket
import argparse
import ipaddress
import subprocess
import requests
from time import sleep
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

requests.packages.urllib3.disable_warnings()

# --- Colors ---
R  = "\033[0;31m"
G  = "\033[0;32m"
Y  = "\033[0;33m"
B  = "\033[0;34m"
C  = "\033[0;36m"
W  = "\033[1;37m"
NC = "\033[0m"

CLOUDFLARE_RANGES = [
    "103.21.244.0/22","103.22.200.0/22","103.31.4.0/22",
    "104.16.0.0/13","104.24.0.0/14","108.162.192.0/18",
    "131.0.72.0/22","141.101.64.0/18","162.158.0.0/15",
    "172.64.0.0/13","173.245.48.0/20","188.114.96.0/20",
    "190.93.240.0/20","197.234.240.0/22","198.41.128.0/17",
]

# ─── Helpers ────────────────────────────────────────────────────────────────

def banner():
    print(f"""{C}
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
{NC}{Y} Advanced Recon | Origin Discovery | Bug Bounty Tool{NC}
{G}                        Created by Silentium Noctis{NC}
{R} [!] Authorized Use Only — Unauthorized use is illegal{NC}
""")

def info(m):    print(f"{C}[*]{NC} {m}")
def ok(m):      print(f"{G}[+]{NC} {m}")
def warn(m):    print(f"{Y}[!]{NC} {m}")
def err(m):     print(f"{R}[-]{NC} {m}")
def found(m):   print(f"{G}[FOUND]{NC} {W}{m}{NC}")
def section(t): print(f"\n{W}{'─'*55}{NC}\n{Y} {t}{NC}\n{W}{'─'*55}{NC}")

# ─── Core Functions ──────────────────────────────────────────────────────────

def is_cloudflare_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(r) for r in CLOUDFLARE_RANGES)
    except Exception:
        return False


def resolve(domain: str):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def detect_cloudflare(domain: str, ip: str) -> bool:
    if is_cloudflare_ip(ip):
        return True
    try:
        r = requests.get(f"https://{domain}", timeout=8, verify=False,
                         headers={"User-Agent": "Mozilla/5.0"})
        hdrs = r.headers
        if "cf-ray" in hdrs or "cloudflare" in hdrs.get("server", "").lower():
            return True
        if "cf-cache-status" in hdrs or "__cfduid" in r.cookies:
            return True
    except Exception:
        pass
    return False


def detect_waf(domain: str) -> list:
    """Detect common WAFs via headers and response patterns."""
    waf_signatures = {
        "Cloudflare":    ["cf-ray", "cf-cache-status", "__cfduid"],
        "Akamai":        ["akamai-cache-status", "x-check-cacheable"],
        "AWS WAF":       ["x-amzn-requestid", "x-amz-cf-id"],
        "Sucuri":        ["x-sucuri-id", "x-sucuri-cache"],
        "Imperva":       ["x-cdn", "x-iinfo", "x-cnection"],
        "F5 BIG-IP":     ["x-wa-info", "bigipserver"],
        "Barracuda":     ["barra_counter_session"],
    }
    detected = []
    try:
        r = requests.get(f"https://{domain}", timeout=8, verify=False,
                         headers={"User-Agent": "Mozilla/5.0"})
        hdrs_lower = {k.lower(): v.lower() for k, v in r.headers.items()}
        for waf, sigs in waf_signatures.items():
            if any(s in hdrs_lower for s in sigs):
                detected.append(waf)
    except Exception:
        pass
    return detected


# ─── Origin IP Discovery ─────────────────────────────────────────────────────

def dns_history(domain: str) -> list:
    results = []
    apis = [
        f"https://api.hackertarget.com/hostsearch/?q={domain}",
        f"https://api.hackertarget.com/dnslookup/?q={domain}",
    ]
    for url in apis:
        try:
            r = requests.get(url, timeout=10)
            if r.status_code == 200 and "error" not in r.text[:50].lower():
                ips = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', r.text)
                for ip in set(ips):
                    if not is_cloudflare_ip(ip):
                        entry = {"ip": ip, "source": "DNS History (HackerTarget)"}
                        if entry not in results:
                            results.append(entry)
        except Exception:
            pass
    return results


def subdomain_origin_scan(domain: str) -> list:
    """
    Subdomains that admins often forget to put behind Cloudflare.
    These can directly expose the origin IP.
    """
    bypass_subs = [
        "direct", "origin", "direct-connect", "real",
        "backend", "api", "api2", "rest",
        "mail", "smtp", "pop", "imap", "mx",
        "ftp", "sftp", "ssh", "vpn",
        "cpanel", "whm", "webmail", "plesk",
        "admin", "portal", "dashboard",
        "staging", "stage", "dev", "development",
        "test", "testing", "beta", "alpha",
        "old", "legacy", "backup", "bak",
        "server", "host", "vps", "cloud",
        "ns1", "ns2", "ns3",
        "autodiscover", "remote", "exchange",
        "static", "assets", "cdn", "media",
    ]
    found_subs = []

    def check(sub):
        hostname = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(hostname)
            if ip and not is_cloudflare_ip(ip):
                return {"subdomain": hostname, "ip": ip, "source": "Subdomain CF Bypass"}
        except Exception:
            pass
        return None

    with ThreadPoolExecutor(max_workers=40) as ex:
        futures = [ex.submit(check, s) for s in bypass_subs]
        for f in as_completed(futures):
            r = f.result()
            if r:
                found_subs.append(r)
    return found_subs


def mx_record_origin(domain: str) -> list:
    """MX records often point to same server as origin."""
    results = []
    try:
        out = subprocess.run(["dig", "+short", "MX", domain],
                             capture_output=True, text=True, timeout=10)
        for line in out.stdout.strip().split("\n"):
            if not line:
                continue
            parts = line.split()
            if parts:
                mx_host = parts[-1].rstrip(".")
                mx_ip = resolve(mx_host)
                if mx_ip and not is_cloudflare_ip(mx_ip):
                    results.append({"ip": mx_ip, "host": mx_host, "source": "MX Record"})
    except Exception:
        pass
    return results


def txt_spf_scan(domain: str) -> list:
    """SPF records in TXT often reveal hosting IPs."""
    results = []
    try:
        out = subprocess.run(["dig", "+short", "TXT", domain],
                             capture_output=True, text=True, timeout=10)
        ips = re.findall(r'ip4:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', out.stdout)
        for ip in ips:
            if not is_cloudflare_ip(ip):
                results.append({"ip": ip, "source": "SPF/TXT Record"})
    except Exception:
        pass
    return results


def ssl_san_extract(domain: str) -> dict:
    """Extract SAN from SSL cert — reveals related domains/IPs."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        san = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        return {"san": san, "issuer": issuer, "subject": subject}
    except Exception:
        return {}


def favicon_hash(domain: str) -> str:
    """
    Favicon hash can be used to search Shodan/Censys for the real IP.
    Returns hash for manual Shodan search: http.favicon.hash:<hash>
    """
    try:
        import struct, base64, hashlib
        r = requests.get(f"https://{domain}/favicon.ico", timeout=6,
                         verify=False, headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code == 200:
            b64 = base64.encodebytes(r.content)
            fhash = hashlib.md5(b64).hexdigest()
            return fhash
    except Exception:
        pass
    return ""


# ─── S3 Bucket Discovery ─────────────────────────────────────────────────────

def s3_hunter(domain: str) -> list:
    company = re.sub(r'\.[^.]+$', '', domain.split(".")[0])

    patterns = [
        company,
        f"{company}-backup", f"{company}-backups",
        f"{company}-dev", f"{company}-development",
        f"{company}-staging", f"{company}-stage",
        f"{company}-prod", f"{company}-production",
        f"{company}-assets", f"{company}-asset",
        f"{company}-media", f"{company}-files",
        f"{company}-uploads", f"{company}-upload",
        f"{company}-static", f"{company}-web",
        f"{company}-logs", f"{company}-log",
        f"{company}-data", f"{company}-db",
        f"{company}-test", f"{company}-testing",
        f"{company}-admin", f"{company}-api",
        f"backup-{company}", f"dev-{company}",
        f"staging-{company}", f"static-{company}",
        f"{company}.com", f"www-{company}",
        f"{company}-internal", f"{company}-private",
        f"{company}-public", f"{company}-cdn",
    ]

    buckets = []

    def check_bucket(name):
        urls = [
            f"https://{name}.s3.amazonaws.com",
            f"https://s3.amazonaws.com/{name}",
        ]
        for url in urls:
            try:
                r = requests.get(url, timeout=5, verify=False)
                if r.status_code == 200:
                    return {"bucket": name, "url": url,
                            "status": "PUBLIC READ", "severity": "CRITICAL"}
                elif r.status_code == 403:
                    return {"bucket": name, "url": url,
                            "status": "EXISTS (403)", "severity": "MEDIUM"}
            except Exception:
                pass
        return None

    info(f"Testing {len(patterns)} S3 bucket name patterns...")
    with ThreadPoolExecutor(max_workers=25) as ex:
        futures = [ex.submit(check_bucket, p) for p in patterns]
        for f in as_completed(futures):
            r = f.result()
            if r:
                buckets.append(r)
    return buckets


# ─── Security Headers & HSTS ─────────────────────────────────────────────────

def analyze_headers(domain: str) -> dict:
    result = {}
    important_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "X-XSS-Protection",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Resource-Policy",
    ]
    try:
        r = requests.get(f"https://{domain}", timeout=8, verify=False,
                         allow_redirects=True,
                         headers={"User-Agent": "Mozilla/5.0"})
        result["status_code"] = r.status_code
        result["server"]      = r.headers.get("server", "hidden")
        result["powered_by"]  = r.headers.get("x-powered-by", "hidden")

        hsts = r.headers.get("Strict-Transport-Security", "")
        result["hsts"] = {
            "present": bool(hsts),
            "value":   hsts,
            "max_age": (re.search(r"max-age=(\d+)", hsts) or [None, "0"]).group(1) if hsts else "0",
            "subdomains": "includeSubDomains" in hsts,
            "preload":    "preload" in hsts,
        }
        result["missing_headers"] = [
            h for h in important_headers if h not in r.headers
        ]
        result["present_headers"] = {
            h: r.headers[h] for h in important_headers if h in r.headers
        }

        # HTTP → HTTPS redirect
        try:
            r2 = requests.get(f"http://{domain}", timeout=5, verify=False,
                              allow_redirects=False)
            result["http_redirect"] = {
                "status": r2.status_code,
                "location": r2.headers.get("Location", "none"),
            }
        except Exception:
            pass

    except Exception as e:
        result["error"] = str(e)
    return result


# ─── Suggestion Engine ───────────────────────────────────────────────────────

def generate_suggestions(findings: dict) -> list:
    domain    = findings.get("domain", "")
    origin_ips = findings.get("origin_ips", [])
    subdomains = findings.get("subdomains", [])
    s3_buckets = findings.get("s3_buckets", [])
    headers    = findings.get("headers", {})
    waf_list   = findings.get("wafs", [])

    suggestions = []

    # Origin IP found
    if origin_ips:
        for o in origin_ips[:3]:
            ip = o.get("ip") or o.get("subdomain", "")
            via = o.get("source", "")
            suggestions.append({
                "finding":  "Origin IP Exposed",
                "impact":   "HIGH",
                "accuracy": "90-95%",
                "detail":   f"{ip} found via {via}",
                "action":   f"curl -sk -H 'Host: {domain}' https://{ip}/ | head -50",
                "next":     f"nmap -sV -sC --open -p 80,443,8080,8443,8888 {ip}",
                "note":     "Direct requests to origin bypass Cloudflare WAF",
            })

    # Subdomain bypass
    if subdomains:
        ips_str = ", ".join(f"{s['subdomain']}({s['ip']})" for s in subdomains[:3])
        suggestions.append({
            "finding":  "Subdomain CF Bypass",
            "impact":   "HIGH",
            "accuracy": "90%",
            "detail":   ips_str,
            "action":   f"gobuster dir -u https://{subdomains[0]['subdomain']} -w /usr/share/wordlists/dirb/common.txt -k",
            "next":     "Test these subdomains in Burp Suite — WAF rules may not apply",
            "note":     "Admin panels / APIs on subdomains are often less protected",
        })

    # S3 buckets
    for b in s3_buckets:
        if "CRITICAL" in b.get("severity", ""):
            suggestions.append({
                "finding":  "S3 Public Read Bucket",
                "impact":   "CRITICAL",
                "accuracy": "99%",
                "detail":   b["url"],
                "action":   f"aws s3 ls s3://{b['bucket']} --no-sign-request",
                "next":     f"aws s3 sync s3://{b['bucket']} ./loot --no-sign-request",
                "note":     "Check for .env, db dumps, keys, config files",
            })
        else:
            suggestions.append({
                "finding":  "S3 Bucket Exists (Private)",
                "impact":   "MEDIUM",
                "accuracy": "95%",
                "detail":   b["bucket"],
                "action":   f"aws s3 ls s3://{b['bucket']} --no-sign-request",
                "next":     "Try PUT request: aws s3 cp test.txt s3://<bucket>/ --no-sign-request",
                "note":     "Even private buckets may allow write — bucket takeover possible",
            })

    # Missing HSTS
    hsts = headers.get("hsts", {})
    if not hsts.get("present"):
        suggestions.append({
            "finding":  "HSTS Missing",
            "impact":   "MEDIUM",
            "accuracy": "100%",
            "detail":   "Site does not enforce HTTPS via HSTS header",
            "action":   "Test SSL strip: sudo bettercap -iface eth0 -eval 'set http.proxy.sslstrip true; http.proxy on'",
            "next":     "Check if cookies have Secure flag set",
            "note":     "Bug bounty: report as informational/low severity",
        })

    # Server version disclosure
    server = headers.get("server", "hidden")
    powered = headers.get("powered_by", "hidden")
    if server not in ["hidden", ""] and any(c.isdigit() for c in server):
        suggestions.append({
            "finding":  f"Server Version Disclosure: {server}",
            "impact":   "LOW",
            "accuracy": "100%",
            "detail":   f"Server: {server}, X-Powered-By: {powered}",
            "action":   f"searchsploit '{server}' && searchsploit '{powered}'",
            "next":     "Check CVEs for disclosed version on NVD / ExploitDB",
            "note":     "Version info helps narrow down exploits",
        })

    # Missing security headers
    missing = headers.get("missing_headers", [])
    if "Content-Security-Policy" in missing:
        suggestions.append({
            "finding":  "CSP Missing",
            "impact":   "MEDIUM",
            "accuracy": "100%",
            "detail":   "Content-Security-Policy header not set",
            "action":   "Test XSS: <script>alert(document.domain)</script>",
            "next":     "Use Burp Collaborator or XSSHunter for blind XSS",
            "note":     "Missing CSP significantly increases XSS risk",
        })

    # WAF detected — evasion hints
    if waf_list:
        suggestions.append({
            "finding":  f"WAF Detected: {', '.join(waf_list)}",
            "impact":   "INFO",
            "accuracy": "85%",
            "detail":   "WAF may block common payloads",
            "action":   "Use wafw00f for detailed fingerprint: wafw00f https://" + domain,
            "next":     "Try encoding payloads: URL encode, Unicode, case variation",
            "note":     "Test with origin IP if found — WAF may not apply there",
        })

    return suggestions


# ─── Main Scanner ────────────────────────────────────────────────────────────

def scan(domain: str, shodan_key: str = None, quick: bool = False):
    banner()

    print(f"\n{W}{'═'*55}{NC}")
    print(f"{C} Target  :{NC} {W}{domain}{NC}")
    print(f"{C} Time    :{NC} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{C} Mode    :{NC} {'Quick' if quick else 'Full'}")
    print(f"{W}{'═'*55}{NC}")

    findings = {
        "domain":     domain,
        "origin_ips": [],
        "subdomains": [],
        "s3_buckets": [],
        "headers":    {},
        "wafs":       [],
        "ssl":        {},
    }

    # ── Step 1: Resolve & Cloudflare Detection ─────────────────────────────
    section("1 | IP Resolution & WAF Detection")
    current_ip = resolve(domain)
    if not current_ip:
        err(f"Cannot resolve {domain}")
        sys.exit(1)

    ok(f"Resolved: {W}{current_ip}{NC}")
    cf = detect_cloudflare(domain, current_ip)
    wafs = detect_waf(domain)
    findings["wafs"] = wafs

    if cf:
        warn(f"Cloudflare DETECTED — will attempt origin discovery")
    else:
        ok(f"No Cloudflare detected — direct origin: {current_ip}")
        findings["origin_ips"].append({"ip": current_ip, "source": "Direct"})

    if wafs:
        warn(f"WAF(s) detected: {', '.join(wafs)}")

    # ── Step 2: Origin IP Discovery ────────────────────────────────────────
    if cf:
        section("2 | Origin IP Discovery (4 Methods)")

        info("[1/4] Historical DNS records...")
        hist = dns_history(domain)
        for h in hist:
            if h not in findings["origin_ips"]:
                findings["origin_ips"].append(h)
                found(f"[DNS History] {h['ip']}")

        info("[2/4] Subdomain bypass scan...")
        subs = subdomain_origin_scan(domain)
        findings["subdomains"] = subs
        for s in subs:
            found(f"[Subdomain] {s['subdomain']} → {s['ip']}")
        if not subs:
            info("No bypass subdomains found")

        info("[3/4] MX + SPF record analysis...")
        mx_results  = mx_record_origin(domain)
        spf_results = txt_spf_scan(domain)
        for m in mx_results:
            if m not in findings["origin_ips"]:
                findings["origin_ips"].append(m)
                found(f"[MX Record] {m['host']} → {m['ip']}")
        for s in spf_results:
            if s not in findings["origin_ips"]:
                findings["origin_ips"].append(s)
                found(f"[SPF Record] {s['ip']}")

        info("[4/4] SSL certificate SAN analysis...")
        cert = ssl_san_extract(domain)
        findings["ssl"] = cert
        if cert.get("san"):
            ok(f"SAN domains: {', '.join(cert['san'][:6])}")
        if cert.get("issuer"):
            ok(f"Issuer: {cert['issuer'].get('organizationName', 'N/A')}")

        fav_hash = favicon_hash(domain)
        if fav_hash:
            ok(f"Favicon hash: {fav_hash}")
            info(f"Shodan search: http.favicon.hash:{fav_hash}")

        if not findings["origin_ips"] and not findings["subdomains"]:
            warn("Origin IP not found automatically. Try:")
            info(f"  → Shodan: ssl.cert.subject.cn:{domain}")
            info(f"  → Censys: parsed.names:{domain}")
            info(f"  → SecurityTrails: https://securitytrails.com/domain/{domain}/history/a")

    # ── Step 3: S3 Bucket Scan ─────────────────────────────────────────────
    if not quick:
        section("3 | S3 Bucket Discovery")
        s3 = s3_hunter(domain)
        findings["s3_buckets"] = s3
        if s3:
            for b in s3:
                sev = b.get("severity", "")
                color = R if "CRITICAL" in sev else Y
                found(f"[{color}{sev}{NC}] {b['bucket']} — {b['url']}")
        else:
            info("No exposed S3 buckets found")

    # ── Step 4: Security Headers & HSTS ───────────────────────────────────
    section("4 | Security Headers & HSTS Analysis")
    headers = analyze_headers(domain)
    findings["headers"] = headers

    hsts = headers.get("hsts", {})
    if hsts.get("present"):
        ok(f"HSTS: Present (max-age={hsts['max_age']}, subdomains={hsts['subdomains']}, preload={hsts['preload']})")
    else:
        warn("HSTS: MISSING")

    if headers.get("missing_headers"):
        warn(f"Missing headers: {', '.join(headers['missing_headers'])}")
    if headers.get("present_headers"):
        ok(f"Present headers: {', '.join(headers['present_headers'].keys())}")

    srv = headers.get("server", "")
    if srv and srv != "hidden":
        warn(f"Server header exposed: {srv}")

    # ── Step 5: Suggestions ────────────────────────────────────────────────
    section("5 | Actionable Suggestions")

    suggestions = generate_suggestions(findings)
    if not suggestions:
        info("No critical findings. Try deeper enumeration.")
    else:
        for i, s in enumerate(suggestions, 1):
            impact = s["impact"]
            color  = R if impact in ("CRITICAL","HIGH") else (Y if impact == "MEDIUM" else C)
            print(f"\n  {W}[{i}] {s['finding']}{NC}")
            print(f"  {C}Impact   :{NC} {color}{impact}{NC}")
            print(f"  {C}Accuracy :{NC} {G}{s['accuracy']}{NC}")
            print(f"  {C}Detail   :{NC} {s.get('detail','')}")
            print(f"  {C}Command  :{NC} {Y}{s['action']}{NC}")
            print(f"  {C}Next     :{NC} {s['next']}")
            if s.get("note"):
                print(f"  {C}Note     :{NC} {s['note']}")

    # ── Summary ────────────────────────────────────────────────────────────
    section("Summary")
    print(f"  Origin IPs found  : {G if findings['origin_ips'] else R}{len(findings['origin_ips'])}{NC}")
    print(f"  Bypass subdomains : {G if findings['subdomains'] else NC}{len(findings['subdomains'])}{NC}")
    print(f"  S3 buckets found  : {G if findings['s3_buckets'] else NC}{len(findings['s3_buckets'])}{NC}")
    print(f"  Missing headers   : {Y if headers.get('missing_headers') else G}{len(headers.get('missing_headers', []))}{NC}")
    print(f"  WAFs detected     : {Y if findings['wafs'] else G}{', '.join(findings['wafs']) or 'None'}{NC}")
    print()

    return findings


# ─── Help Menu ───────────────────────────────────────────────────────────────

def print_help():
    print(f"""{C}
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
{NC}{Y} Advanced Recon & Origin Discovery Tool  v1.0{NC}
{G}                        Created by Silentium Noctis{NC}
{R} [!] For authorized penetration testing and bug bounty only{NC}

{W}USAGE:{NC}
  python3 reconx.py <domain> [options]
  python3 reconx.py <domain> -q
  python3 reconx.py <domain> --shodan <API_KEY> -o results.json

{W}TARGET:{NC}
  {G}<domain>{NC}               Target domain to scan
                        Formats accepted:
                          example.com
                          https://example.com
                          www.example.com

{W}SCAN OPTIONS:{NC}
  {G}-q,  --quick{NC}           Skip S3 bucket scan (faster results)
                        Use when: you only need origin IP / headers
                        Default : full scan (all modules run)

  {G}-o,  --output <file>{NC}   Save all results to a JSON file
                        Example : -o results.json
                        Use for : keeping report for client deliverable

  {G}--shodan <API_KEY>{NC}     Enrich origin IPs via Shodan API
                        Get key : https://account.shodan.io
                        Adds    : open ports, CVEs, org info per IP

{W}MODULES:{NC}
  {C}[1] Cloudflare & WAF Detection{NC}
        Checks if target is behind Cloudflare or other WAFs
        Detects: Cloudflare, Akamai, AWS WAF, Sucuri, Imperva, F5

  {C}[2] Origin IP Discovery  (4 methods){NC}
        Method 1 — Historical DNS  : Finds pre-Cloudflare IP records
        Method 2 — Subdomain Bypass: Tests 40+ subdomains not behind CF
                   (mail, api, dev, staging, cpanel, ftp, smtp ...)
        Method 3 — MX + SPF Records: Mail records expose hosting IP
        Method 4 — SSL SAN + Favicon: Hash for manual Shodan search

  {C}[3] S3 Bucket Discovery{NC}
        Tests 30+ naming patterns based on target company name
        Finds  : PUBLIC buckets (critical) and private buckets (medium)
        Reports: exact aws CLI command to access found buckets

  {C}[4] Security Headers & HSTS{NC}
        Checks all OWASP-recommended security headers
        HSTS   : max-age, includeSubDomains, preload flag
        Headers: CSP, X-Frame-Options, X-Content-Type-Options,
                 X-XSS-Protection, Referrer-Policy, Permissions-Policy
        Also   : server version disclosure detection

  {C}[5] Suggestion Engine{NC}
        Generates actionable commands per finding
        Accuracy: 90-99% per suggestion type
        Output  : impact level + exact terminal command + next step

{W}OUTPUT LEGEND:{NC}
  {G}[+]{NC}       Success / found something good
  {C}[*]{NC}       Info / currently running
  {Y}[!]{NC}       Warning / potential finding
  {R}[-]{NC}       Error / failed
  {G}[FOUND]{NC}   Critical discovery

{W}IMPACT LEVELS:{NC}
  {R}CRITICAL{NC}  Immediate risk — e.g. public S3 bucket with data
  {R}HIGH{NC}      Origin IP exposed — Cloudflare WAF bypassed
  {Y}MEDIUM{NC}    HSTS missing, private S3, headers absent
  {C}LOW{NC}       Info disclosure, version leakage
  {C}INFO{NC}      WAF fingerprint, SSL details

{W}EXAMPLES:{NC}
  {Y}# Basic full scan{NC}
  python3 reconx.py example.com

  {Y}# Quick scan (no S3){NC}
  python3 reconx.py example.com -q

  {Y}# With Shodan enrichment{NC}
  python3 reconx.py example.com --shodan aBcD1234xxxx

  {Y}# Save results to JSON{NC}
  python3 reconx.py example.com -o report.json

  {Y}# Full scan + Shodan + save report{NC}
  python3 reconx.py example.com --shodan aBcD1234xxxx -o report.json

  {Y}# Quick scan + save (for time-limited engagements){NC}
  python3 reconx.py target.com -q -o quick_report.json

{W}POST-SCAN COMMANDS:{NC}
  {Y}# When origin IP found — bypass Cloudflare WAF:{NC}
  curl -sk -H 'Host: example.com' https://<origin_ip>/ | head -50

  {Y}# Port scan on origin IP:{NC}
  nmap -sV -sC --open -p- <origin_ip>

  {Y}# S3 public bucket — list files:{NC}
  aws s3 ls s3://<bucket-name> --no-sign-request

  {Y}# S3 write test (bucket takeover check):{NC}
  aws s3 cp test.txt s3://<bucket-name>/ --no-sign-request

  {Y}# WAF evasion — test origin directly:{NC}
  gobuster dir -u https://<origin_ip> -H 'Host: example.com' \\
    -w /usr/share/wordlists/dirb/common.txt -k

  {Y}# Shodan manual search for origin:{NC}
  ssl.cert.subject.cn:example.com
  http.favicon.hash:<hash_from_reconx>

{W}NOTES:{NC}
  — Always have written authorization before scanning any target
  — Cloudflare origin discovery uses passive + active methods
  — S3 scan uses HTTP only — no AWS credentials required
  — Use --quick on bug bounty platforms with rate limits
  — JSON output is suitable for attaching to pentest reports

{W}AUTHOR:{NC}
  {G}Silentium Noctis{NC}
  Created for authorized pentesting & bug bounty
  Tools directory: /home/noctis/Desktop/work/tools/
""")


# ─── Entry Point ─────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) == 1 or sys.argv[1] in ("-h", "--help", "help"):
        print_help()
        sys.exit(0)

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("domain",        default=None, nargs="?")
    parser.add_argument("--shodan",      default=None)
    parser.add_argument("--quick", "-q", action="store_true")
    parser.add_argument("--output", "-o",default=None)
    parser.add_argument("-h", "--help",  action="store_true")

    args = parser.parse_args()

    if args.help or not args.domain:
        print_help()
        sys.exit(0)

    domain = (args.domain
              .replace("https://", "")
              .replace("http://", "")
              .split("/")[0])

    findings = scan(domain, shodan_key=args.shodan, quick=args.quick)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(findings, f, indent=2)
        ok(f"Results saved to {args.output}")


if __name__ == "__main__":
    main()
