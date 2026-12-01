#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
openred.py — Open Redirect automation toolkit
=====================================================
Method 1 : Full methodology pipeline
           crawl (gau + waybackurls + katana) -> dedupe -> ffuf endpoints
           -> ffuf params -> paramspider -> merge -> gf redirect -> uro
           -> payload engine (520 categorized payloads, L1/L2/L3)
           -> verification (301/302/307 + Location analysis, chain follow)
           -> report (txt / json / html)
Method 2 : Fast Oralyzer-style scan, but with ALL crawlers
           crawl (gau + waybackurls + katana) -> gf redirect -> qsreplace -a
           -> oralyzer.py (if present) or built-in quick tester

Only standard library is required. Optional tools (gau, waybackurls, katana,
ffuf, paramspider, gf, uro, qsreplace, oralyzer) are used when present and
replaced by built-in fallbacks otherwise.

Use ONLY on targets you are authorized to test (bug bounty scope / pentest).
"""
import argparse
import json
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

VERSION = "1.0"
UA = "Mozilla/5.0 (compatible; openred/%s; OpenRedirect-Scanner)" % VERSION

# homoglyph/unicode version of "localdomain.pw" used in the payload list
UNI_TOKEN = ("\u24c1\U0001d428\U0001d5f0\ufffd\u2146\U0001d4f8\u24dc"
             "\u2090\u2139\u24c3\uff61\uff30\u24e6")
TOKEN_EVIL = "evil.com"
TOKEN_GOOGLE = "google.com"
TOKEN_WL = "whitelisted.com"
TOKEN_TRUSTED = "trusted.com"

SSRF_HOSTS = {
    "169.254.169.254", "metadata.google.internal", "100.100.100.200",
    "metadata", "instance-data", "localhost",
}
LEVEL_DESC = {
    "L1": "Open Redirect",
    "L2": "Open Redirect + CRLF/Cache Poisoning",
    "L3": "Open Redirect + XSS/SSRF (critical combo)",
}
CATEGORY_FA = {
    "BASIC": "پایلود مستقیم",
    "SLASH": "اسلش/protocol-relative",
    "WHITELIST": "دور زدن وایت‌لیست",
    "PORT_FRAGMENT": "پورت/فرگمنت",
    "AT_USERINFO": "userinfo (@) bypass",
    "ENCODING": "انکودینگ",
    "NULLBYTE_CTRL": "null-byte/کاراکتر کنترلی",
    "TAB_LF": "tab/CR/LF",
    "BACKSLASH": "بک‌اسلش",
    "IP_FORMAT": "فرمت‌های IP",
    "DOT_SEGMENT": "dot-segment",
    "UNICODE_HOMOGLYPH": "یونیکد/homoglyph",
    "XSS_COMBO": "ترکیب با XSS",
    "CRLF_COMBO": "ترکیب با CRLF/Header Injection",
    "SSRF_COMBO": "ترکیب با SSRF",
    "CACHE_COMBO": "ترکیب با Cache Poisoning",
}


class C:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    GREY = "\033[90m"


USE_COLOR = sys.stdout.isatty()


def _p(msg, color=""):
    if USE_COLOR and color:
        print(color + msg + C.RESET, flush=True)
    else:
        print(msg, flush=True)


def info(m): _p("[*] " + m, C.CYAN)
def ok(m): _p("[+] " + m, C.GREEN)
def warn(m): _p("[!] " + m, C.YELLOW)
def err(m): _p("[x] " + m, C.RED)
def step(n, total, title): _p("\n======== STEP %d/%d — %s ========" % (n, total, title), C.MAGENTA)
def vuln_line(m): _p("  [VULN] " + m, C.RED)


def banner():
    b = r"""
   ___              _____                 _ _
  / _ \ _ __ __ _  |  ___|__  _ __   __ _| | | ___ _ __
 | | | | '__/ _` | | |_ / _ \| '_ \ / _` | | |/ _ \ '__|
 | |_| | | | (_| | |  _| (_) | | | | (_| | | |  __/ |
  \___/|_|  \__,_| |_|  \___/|_| |_|\__,_|_|_|\___|_|
        Open Redirect Automation  v%s  (Method 1: Full Methodology | Method 2: Fast)""" % VERSION
    _p(b, C.CYAN)
    _p("  [!] فقط روی تارگت‌هایی که مجاز به تست هستید استفاده کنید (bug bounty scope)", C.YELLOW)


TOOLS = {}


def detect_tools():
    for name in ("gau", "waybackurls", "katana", "ffuf", "gf", "uro",
                 "paramspider", "httpx-toolkit"):
        TOOLS[name] = shutil.which(name)
    TOOLS["qsreplace"] = shutil.which("qsreplace")
    if not TOOLS["qsreplace"]:
        try:
            import qsreplace  # noqa
            TOOLS["qsreplace"] = "python:qsreplace"
        except Exception:
            TOOLS["qsreplace"] = None


def tools_matrix():
    _p("\n--- ابزارها ---", C.GREY)
    for name, path in TOOLS.items():
        if path:
            ok("%-14s %s" % (name, path))
        else:
            warn("%-14s نصب نیست -> fallback داخلی" % name)


class Target(object):
    def __init__(self, raw):
        self.raw = raw.strip().rstrip("/")
        self.scheme = "https"
        p = urllib.parse.urlparse(self.raw if "://" in self.raw else "https://" + self.raw)
        if p.scheme in ("http", "https"):
            self.scheme = p.scheme
        self.netloc = p.netloc if p.netloc else p.path.split("/")[0]
        self.host = extract_host(self.netloc) or self.netloc
        self.base_url = "%s://%s" % (self.scheme, self.netloc)
        self.registrable = self.registrable_domain(self.host)
        self.internal_hosts = {self.host, self.registrable,
                               "www." + self.registrable}

    @staticmethod
    def registrable_domain(host):
        host = host.lower()
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) or ":" in host:
            return host  # IP address
        labels = host.split(".")
        two_level = {"co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au",
                     "co.ir", "id.ir", "com.ir", "org.ir", "co.jp", "com.br",
                     "com.tr", "co.kr", "com.cn"}
        if len(labels) >= 3 and ".".join(labels[-2:]) in two_level:
            return ".".join(labels[-3:])
        if len(labels) >= 2:
            return ".".join(labels[-2:])
        return host


def extract_host(netloc):
    """userinfo@host:port / [ipv6]:port -> host (lowercase)."""
    if not netloc:
        return None
    h = netloc.strip()
    if "@" in h:
        h = h.rsplit("@", 1)[-1]
    if h.startswith("["):
        m = re.match(r"^\[(.*?)\]", h)
        return m.group(1).lower() if m else h.strip("[]").lower()
    h = h.split(":", 1)[0]
    return h.strip().rstrip(".").lower() if h else None


def is_internal(host, target):
    if not host:
        return True
    if host in target.internal_hosts:
        return True
    reg = target.registrable
    return host == reg or host.endswith("." + reg)


# ---------------------------------------------------------------- HTTP
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect(),
                                      urllib.request.HTTPSHandler(context=_CTX))


def http_get(url, timeout=8):
    """GET without following redirects -> (status, dict(headers), body_str)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            body = r.read(200000)
            return r.getcode(), dict(r.headers), body.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(200000)
        except Exception:
            body = b""
        hdrs = dict(e.headers) if e.headers else {}
        return e.code, hdrs, body.decode("utf-8", "replace")
    except Exception:
        return 0, {}, ""


def run_cmd(cmd, timeout=120, stdin_data=None):
    """Run a command, return list of non-empty stdout lines."""
    try:
        p = subprocess.run(cmd, input=stdin_data, capture_output=True,
                           text=True, timeout=timeout, errors="replace")
        return [l.strip() for l in p.stdout.splitlines() if l.strip()]
    except FileNotFoundError:
        return None  # tool missing
    except subprocess.TimeoutExpired:
        return None
    except Exception:
        return None


def save_lines(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


def read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return [l.strip() for l in f if l.strip()]


# ---------------------------------------------------------------- crawl
def wayback_cdx_fallback(domain, limit=2000):
    """Pure-python wayback CDX query (fallback when waybackurls/gau missing)."""
    url = ("https://web.archive.org/cdx/search/cdx?url=*." + domain +
           "&output=text&fl=original&collapse=urlkey&limit=%d" % limit)
    code, _, body = http_get(url, timeout=30)
    if code != 200 or not body:
        return []
    return [l.strip() for l in body.splitlines()
            if l.strip().startswith(("http://", "https://"))]


def builtin_spider(target, depth=2, max_pages=40):
    """Tiny crawler fallback: index + robots.txt + sitemap.xml + <a href> BFS."""
    base = target.base_url
    seen, queue, found = set(), [base], []
    extra = [base + "/robots.txt", base + "/sitemap.xml", base + "/login",
             base + "/redirect", base + "/go", base + "/out", base + "/link"]
    queue = extra + queue
    while queue and len(seen) < max_pages:
        url = queue.pop(0)
        if url in seen or not url.startswith(base):
            continue
        seen.add(url)
        code, _, body = http_get(url, timeout=8)
        if not code:
            continue
        found.append(url)
        if depth <= 0:
            continue
        for m in re.finditer(r'(?:href|src)\s*=\s*["\']([^"\'#\s]+)', body or ""):
            link = urllib.parse.urljoin(url, m.group(1))
            link = link.split("#")[0]
            if link.startswith(base) and link not in seen:
                queue.append(link)
        for m in re.finditer(r"(?:sitemap|Sitemap)\s*[:=]\s*(\S+)", body or ""):
            link = urllib.parse.urljoin(base, m.group(1))
            if link.startswith(base):
                queue.append(link)
    return sorted(set(found))


def crawl_target(target, outdir, timeout=90):
    """STEP 1 — gau + waybackurls + katana (with fallbacks)."""
    files = {}
    domain = target.registrable

    srcs = [("gau", ["gau", "--subs", domain]),
            ("waybackurls", ["waybackurls", domain]),
            ("katana", ["katana", "-u", target.base_url, "-silent",
                        "-no-color", "-d", "2", "-jc", "-o", "/dev/stdout"])]
    any_real = False
    idx = 1
    for name, cmd in srcs:
        path = os.path.join(outdir, "%02d_urls_%s.txt" % (idx, name))
        idx += 1
        lines = None
        if TOOLS.get(name):
            info("%s روی %s ..." % (name, domain))
            lines = run_cmd(cmd, timeout=timeout)
            if lines is not None:
                any_real = True
        if lines is None:
            lines = []
        if not lines:  # fallback
            if name in ("gau", "waybackurls"):
                warn("%s خروجی نداد -> fallback: wayback CDX API" % name)
                lines = wayback_cdx_fallback(domain)
            else:
                warn("katana در دسترس نیست -> fallback: built-in spider")
                lines = builtin_spider(target)
        save_lines(path, sorted(set(lines)))
        files[name] = path
        ok("%s: %d URL" % (name, len(set(lines))))
    return files, any_real


# ---------------------------------------------------------------- ffuf steps
def ffuf_endpoints(target, outdir, paths_wordlist, timeout=300):
    path = os.path.join(outdir, "04_ffuf_endpoints.txt")
    if TOOLS.get("ffuf"):
        info("ffuf — endpoint discovery (فاز مسیرها)")
        cmd = ["ffuf", "-w", paths_wordlist,
               "-u", target.base_url + "/FUZZ",
               "-mc", "200,301,302,303,307,308", "-s", "-of", "json",
               "-o", path + ".json"]
        run_cmd(cmd, timeout=timeout)
        urls = []
        try:
            with open(path + ".json") as f:
                data = json.load(f)
            urls = sorted({r.get("url", "") for r in data.get("results", []) if r.get("url")})
        except Exception:
            pass
        if urls:
            save_lines(path, urls)
            ok("ffuf endpoints: %d URL" % len(urls))
            return path
        warn("ffuf خروجی نداد -> fallback داخلی")
    warn("ffuf نصب نیست -> fallback: بررسی داخلی مسیرها")
    results = []
    for p in read_lines(paths_wordlist):
        url = target.base_url + "/" + p.lstrip("/")
        code, _, _ = http_get(url, timeout=8)
        if code and code not in (404, 400, 0):
            results.append("%s [%d]" % (url, code))
    save_lines(path, results)
    ok("builtin endpoint check: %d مسیر" % len(results))
    return path


def ffuf_params(target, outdir, params_wordlist, evil_url, timeout=300):
    """Discover redirect-capable parameter names on the target root."""
    path = os.path.join(outdir, "05_ffuf_params.txt")
    params = []
    if TOOLS.get("ffuf"):
        info("ffuf — parameter fuzzing (?FUZZ=%s)" % evil_url)
        cmd = ["ffuf", "-w", params_wordlist,
               "-u", target.base_url + "/?FUZZ=" + evil_url,
               "-mc", "301,302,303,307,308", "-s", "-of", "json",
               "-o", path + ".json"]
        run_cmd(cmd, timeout=timeout)
        try:
            with open(path + ".json") as f:
                data = json.load(f)
            for r in data.get("results", []):
                u = r.get("url", "")
                q = urllib.parse.urlparse(u).query
                if q:
                    params.append(q.split("=")[0])
        except Exception:
            pass
        params = sorted(set(params))
    else:
        warn("ffuf نصب نیست -> fallback: پارامتر-فاز داخلی")
        for p in read_lines(params_wordlist):
            url = target.base_url + "/?" + p + "=" + evil_url
            code, hdrs, _ = http_get(url, timeout=6)
            if code in (301, 302, 303, 307, 308):
                loc = hdrs.get("Location", "")
                if loc and evil_url.split("//")[-1] in loc.lower():
                    params.append(p)
        params = sorted(set(params))
    save_lines(path, ["?%s=<PAYLOAD>" % p for p in params])
    ok("پارامترهای ریدایرکت-کاپابل: %s" % (", ".join(params) if params else "هیچ"))
    return path, params


def run_paramspider(target, outdir):
    path = os.path.join(outdir, "06_paramspider.txt")
    if not TOOLS.get("paramspider"):
        warn("paramspider نصب نیست -> این مرحله رد شد")
        save_lines(path, [])
        return path
    info("paramspider — استخراج پارامترها از آرشیو")
    domain = target.registrable
    cmd = ["paramspider", "-d", domain, "-e", "woff,css,js,png,jpg",
           "--quiet", "-o", path]
    run_cmd(cmd, timeout=180)
    if not os.path.exists(path) or not read_lines(path):
        legacy = os.path.join("output", domain + ".txt")
        if os.path.exists(legacy):
            shutil.copy(legacy, path)
    n = len(read_lines(path))
    ok("paramspider: %d URL" % n)
    return path
# ---------------------------------------------------------------- merge/dedupe
def merge_urls(files, outdir):
    """STEP 4 — merge all sources + dedupe -> all_urls.txt"""
    merged = []
    for f in files:
        merged.extend(read_lines(f))
    seen, unique = set(), []
    for u in merged:
        if u not in seen:
            seen.add(u)
            unique.append(u)
    path = os.path.join(outdir, "all_urls.txt")
    save_lines(path, unique)
    ok("ادغام همه منابع -> all_urls.txt : %d URL یکتا" % len(unique))
    return path


PARAM_WORDLIST = set()


def load_param_names(params_wordlist):
    PARAM_WORDLIST.clear()
    PARAM_WORDLIST.update(p.strip().lower() for p in read_lines(params_wordlist))


def looks_like_redirect_param(name):
    n = name.lower()
    if n in PARAM_WORDLIST:
        return True
    return bool(re.search(
        r"(redirect|redir|return|next|nxt|goto|go$|^go|dest|target|callback|"
        r"continue|cont|forward|url|uri|out|link|jump|follow|relay|returnurl)", n))


def filter_candidates(all_urls_path, outdir):
    """STEP 5a — gf redirect (or built-in regex fallback)."""
    urls = read_lines(all_urls_path)
    out = []
    if TOOLS.get("gf"):
        info("gf redirect — فیلتر پارامترهای ریدایرکت")
        p = subprocess.run(["gf", "redirect"], stdin=open(all_urls_path),
                           capture_output=True, text=True, errors="replace")
        out = [l.strip() for l in p.stdout.splitlines() if l.strip()]
        if out:
            ok("gf: %d کاندیدا" % len(out))
    if not out:
        warn("gf در دسترس نیست/خالی -> fallback: regex داخلی (الگوی Gf-Patterns)")
        for u in urls:
            q = urllib.parse.urlparse(u).query
            if not q:
                continue
            try:
                pairs = urllib.parse.parse_qsl(q, keep_blank_values=True)
            except Exception:
                continue
            if any(looks_like_redirect_param(k) for k, _ in pairs):
                out.append(u)
            elif "=" in q and re.search(r"(?i)(https?://|//|%2f%2f|%3a%2f%2f)", q):
                out.append(u)
        ok("regex: %d کاندیدا" % len(out))
    path = os.path.join(outdir, "redirect_candidates.txt")
    save_lines(path, out)
    return path


def uro_dedupe(cand_path, outdir):
    """STEP 5b — uro (or built-in uro-lite)."""
    urls = read_lines(cand_path)
    if TOOLS.get("uro"):
        info("uro — حذف URLهای مشابه")
        p = subprocess.run(["uro"], stdin=open(cand_path), capture_output=True,
                           text=True, errors="replace")
        uniq = [l.strip() for l in p.stdout.splitlines() if l.strip()]
        if uniq:
            ok("uro: %d -> %d" % (len(urls), len(uniq)))
        else:
            uniq = None
    if not TOOLS.get("uro") or uniq is None:
        warn("uro در دسترس نیست -> fallback: uro-lite داخلی")
        uniq, seen = [], set()
        for u in urls:
            p = urllib.parse.urlparse(u)
            try:
                names = tuple(sorted(k.lower() for k, _ in
                                     urllib.parse.parse_qsl(p.query, keep_blank_values=True)))
            except Exception:
                names = ()
            key = (p.netloc.lower(), re.sub(r"/+$", "", p.path) or "/", names, len(names))
            if key not in seen:
                seen.add(key)
                uniq.append(u)
        ok("uro-lite: %d -> %d" % (len(urls), len(uniq)))
    path = os.path.join(outdir, "unique_candidates.txt")
    save_lines(path, uniq)
    return path


# ---------------------------------------------------------------- payloads
def load_payloads(payload_file):
    """Parse #[CATEGORY|LEVEL] blocks -> ordered list of (category, level, payload)."""
    items = []
    cat, lvl = "BASIC", "L1"
    with open(payload_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n").rstrip()
            if not line:
                continue
            m = re.match(r"^#\[(\w+)\|(L\d)\]\s*$", line)
            if m:
                cat, lvl = m.group(1), m.group(2)
                continue
            if line.startswith("#"):
                continue
            items.append((cat, lvl, line))
    return items


def substitute(payload, target, evil, wl, google, ld):
    """Replace tokens with real values (whitelisted.com defaults to target)."""
    s = payload
    if ld and UNI_TOKEN in s:
        s = s.replace(UNI_TOKEN, ld)
    if wl and TOKEN_WL in s:
        s = s.replace(TOKEN_WL, wl)
    if TOKEN_TRUSTED in s:
        s = s.replace(TOKEN_TRUSTED, wl)
    if google and TOKEN_GOOGLE in s:
        s = s.replace(TOKEN_GOOGLE, google)
    if evil and TOKEN_EVIL in s:
        s = s.replace(TOKEN_EVIL, evil)
    return s


def build_test_url(candidate, payload):
    """Replace EVERY query param value with payload (qsreplace behaviour)."""
    p = urllib.parse.urlparse(candidate)
    try:
        pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    except Exception:
        return None
    if not pairs:
        return None
    safe = "-._~%!$&'()*+,;=:@/?#[]\"{}|\\^`<>"
    new_q = urllib.parse.urlencode([(k, payload) for k, _ in pairs],
                                   quote_via=urllib.parse.quote, safe=safe)
    return urllib.parse.urlunparse((p.scheme, p.netloc, p.path, p.params, new_q, p.fragment))


# ---------------------------------------------------------------- verification
def classify_location(loc, target, ssrf_hosts):
    """-> (kind, host) kind in: external/internal/ssrf/xss/relative/none"""
    loc = (loc or "").strip()
    if not loc:
        return "none", None
    low = loc.lower()
    if low.startswith(("javascript:", "data:", "vbscript:", "jscript:")):
        return "xss", low.split(":", 1)[0]
    m = re.match(r"^/{2,}([^/?#\\]+)", loc)          # //host , ////host
    if m:
        host = extract_host(m.group(1))
    else:
        p = urllib.parse.urlparse(loc)
        if p.netloc:
            host = extract_host(p.netloc)
        elif re.match(r"^[a-z][a-z0-9+.\-]*:", low):  # http:host style
            rest = loc.split(":", 1)[1].lstrip("/")
            host = extract_host(rest.split("/")[0].split("?")[0].split("#")[0])
        else:
            return "relative", None
    if not host:
        return "relative", None
    host = host.strip("[]").lower()
    if is_internal(host, target):
        return "internal", host
    if host in ssrf_hosts:
        return "ssrf", host
    return "external", host


def probe(test_url, payload, target, ssrf_hosts, timeout=8):
    """Request -> follow internal chain (max 5) -> classify.
       returns dict(kind, status, location, chain, host, reflected)"""
    url = test_url
    chain, visited, reflected = [], set(), False
    for _ in range(5):
        if url in visited:
            break
        visited.add(url)
        code, hdrs, body = http_get(url, timeout=timeout)
        chain.append((url, code))
        loc = ""
        if hdrs:
            loc = hdrs.get("Location") or hdrs.get("location") or ""
        kind, host = classify_location(loc, target, ssrf_hosts)
        if code in (301, 302, 303, 307, 308):
            if kind in ("external", "ssrf", "xss"):
                return {"kind": kind, "status": code, "location": loc,
                        "host": host, "chain": chain, "reflected": False}
            if not loc:
                break
            url = urllib.parse.urljoin(url, loc)  # internal / relative hop
            continue
        if code == 200 and body:
            needle = payload[:30]
            try:
                enc = urllib.parse.quote(needle, safe="")
            except Exception:
                enc = needle
            if needle in body or (len(enc) > 10 and enc in body) \
                    or needle in (body or "").replace("\\u00", "%u00"):
                reflected = True
        break
    return {"kind": "none", "status": chain[-1][1] if chain else 0,
            "location": "", "host": None, "chain": chain, "reflected": reflected}


def verdict_label(v, category, level):
    """(is_vuln, level, label)"""
    if v["kind"] == "ssrf":
        return True, "L3", "Open Redirect + SSRF (redirect به هاست داخلی/metadata: %s)" % v["host"]
    if v["kind"] == "xss":
        return True, "L3", "Open Redirect + XSS (redirect به javascript:/data: URI — نیاز به تأیید مرورگر)"
    if v["kind"] == "external":
        if category == "SSRF_COMBO":
            return True, "L3", "Open Redirect + SSRF candidate -> %s" % v["host"]
        if category == "CACHE_COMBO":
            return True, "L2", "Open Redirect + Cache Poisoning candidate -> %s" % v["host"]
        if category == "CRLF_COMBO":
            return True, "L2", "Open Redirect + CRLF/Header Injection candidate -> %s" % v["host"]
        if category == "XSS_COMBO":
            return True, "L3", "Open Redirect + XSS candidate -> %s" % v["host"]
        return True, "L1", "Open Redirect confirmed -> %s (Location: %s)" % (v["host"], v["location"][:100])
    return False, "L1", ""


def probe_engine(candidates, payloads, target, evil, wl, google, ld,
                 ssrf_hosts, outdir, threads=20, timeout=8, max_payloads=0):
    """STEP 6/7 — payload injection + verification (threaded)."""
    if max_payloads:
        payloads = payloads[:max_payloads]
    tasks = []
    for cand in candidates:
        for cat, lvl, pl in payloads:
            pl2 = substitute(pl, target, evil, wl, google, ld)
            u = build_test_url(cand, pl2)
            if u:
                tasks.append((cand, cat, lvl, pl2, u))
    seen, uniq_tasks = set(), []
    for t in tasks:
        if t[4] not in seen:
            seen.add(t[4])
            uniq_tasks.append(t)
    total = len(uniq_tasks)
    info("موتور پیلود: %d کاندیدا × %d پایلود = %d تست" % (len(candidates), len(payloads), total))

    findings, results, counter = [], [], [0]
    lock = __import__("threading").Lock()

    def work(t):
        cand, cat, lvl, pl2, u = t
        v = probe(u, pl2, target, ssrf_hosts, timeout=timeout)
        with lock:
            counter[0] += 1
            if counter[0] % 300 == 0 or counter[0] == total:
                _p("    [~] %d/%d تست انجام شد ..." % (counter[0], total), C.GREY)
        return cand, cat, lvl, pl2, u, v

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(work, t) for t in uniq_tasks]
        for fut in as_completed(futures):
            cand, cat, lvl, pl2, u, v = fut.result()
            results.append((cand, cat, lvl, pl2, u, v))
            is_vuln, vlevel, label = verdict_label(v, cat, lvl)
            if is_vuln:
                findings.append({"candidate": cand, "category": cat, "level": vlevel,
                                 "payload": pl2, "test_url": u, "kind": v["kind"],
                                 "status": v["status"], "location": v["location"],
                                 "host": v["host"], "label": label,
                                 "category_fa": CATEGORY_FA.get(cat, cat)})
                vuln_line("[%s] %s  =>  %s" % (vlevel, u, label))
            elif v["reflected"] and cat == "XSS_COMBO":
                findings.append({"candidate": cand, "category": cat, "level": "L3*",
                                 "payload": pl2, "test_url": u, "kind": "reflection",
                                 "status": v["status"], "location": "",
                                 "host": None,
                                 "label": "Possible XSS (payload در پاسخ 200 منعکس شد — نیاز به تأیید مرورگر)",
                                 "category_fa": CATEGORY_FA.get(cat, cat)})
                vuln_line("[L3*] %s  =>  reflection (possible XSS)" % u)
            v["first_status"] = v["chain"][0][1] if v["chain"] else 0

    # ---- STEP 7 files
    res_path = os.path.join(outdir, "redirect_results.txt")
    with open(res_path, "w", encoding="utf-8") as f:
        f.write("# status\tkind\tlevel\ttest_url\tlocation\n")
        for cand, cat, lvl, pl2, u, v in sorted(results, key=lambda r: -r[5]["first_status"]):
            f.write("%s\t%s\t%s\t%s\t%s\n" % (
                v["first_status"], v["kind"], lvl, u,
                (v["location"] or "").replace("\t", " ").replace("\n", " ")[:200]))
    ok("redirect_results.txt نوشته شد (%d تست — دنبال 301/200 بگرد)" % len(results))

    vul_path = os.path.join(outdir, "vulnerable.txt")
    order = {"L3": 0, "L3*": 1, "L2": 2, "L1": 3}
    findings.sort(key=lambda d: (order.get(d["level"], 9), d["candidate"]))
    with open(vul_path, "w", encoding="utf-8") as f:
        f.write("# Open Redirect findings — %s\n# %s\n\n" % (
            datetime.now().strftime("%Y-%m-%d %H:%M"),
            "LEVEL: L1=OR | L2=OR+CRLF/Cache | L3=OR+XSS/SSRF"))
        cur = None
        for fd in findings:
            if fd["candidate"] != cur:
                cur = fd["candidate"]
                f.write("=== %s ===\n" % cur)
            f.write("  [%s] (%s) %s\n      payload: %s\n      -> %s\n" % (
                fd["level"], fd["category"], fd["label"], fd["payload"][:120],
                (fd["location"] or fd["test_url"])[:200]))
    n301 = sum(1 for r in results if r[5]["first_status"] in (301, 302, 303, 307, 308))
    n200 = sum(1 for r in results if r[5]["first_status"] == 200)
    ok("vulnerable.txt : %d یافته (L1: %d | L2: %d | L3/L3*: %d)" % (
        len(findings),
        sum(1 for d in findings if d["level"] == "L1"),
        sum(1 for d in findings if d["level"] == "L2"),
        sum(1 for d in findings if d["level"].startswith("L3"))))
    _p("    [i] پاسخ‌های ریدایرکت (301/302/307): %d — پاسخ 200: %d" % (n301, n200), C.GREY)
    return findings, res_path, vul_path
# ---------------------------------------------------------------- reports
def write_html_report(outdir, target, findings, stats):
    rows = []
    for fd in findings[:400]:
        color = {"L1": "#2563eb", "L2": "#d97706", "L3": "#dc2626", "L3*": "#b91c1c"}.get(fd["level"], "#555")
        rows.append(
            "<tr><td><span class='badge' style='background:%s'>%s</span></td>"
            "<td>%s</td><td dir='ltr'>%s</td><td dir='ltr' class='mono'>%s</td>"
            "<td dir='ltr' class='mono'>%s</td><td>%s</td></tr>" % (
                color, fd["level"], fd["category_fa"],
                (fd["candidate"][:90] + "…") if len(fd["candidate"]) > 90 else fd["candidate"],
                fd["payload"][:70],
                (fd["location"] or "")[:120] or "-",
                fd["label"]))
    cards = [
        ("کاندیداها", stats.get("candidates", 0), "#0ea5e9"),
        ("کل تست‌ها", stats.get("tests", 0), "#64748b"),
        ("Level 1 — Open Redirect", stats.get("L1", 0), "#2563eb"),
        ("Level 2 — OR+CRLF/Cache", stats.get("L2", 0), "#d97706"),
        ("Level 3 — OR+XSS/SSRF", stats.get("L3", 0), "#dc2626"),
    ]
    html = """<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OpenRed Report — %s</title><style>
body{font-family:Tahoma,Vazirmatn,sans-serif;margin:0;background:#f1f5f9;color:#0f172a}
.wrap{max-width:1100px;margin:0 auto;padding:clamp(12px,3vw,28px)}
h1{font-size:clamp(1.3rem,4vw,2rem)} .cards{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin:18px 0}
.card{background:#fff;border-radius:12px;padding:14px 18px;box-shadow:0 1px 4px rgba(0,0,0,.08)}
.card b{display:block;font-size:clamp(1.2rem,4vw,1.8rem)} .card span{color:#64748b;font-size:.85rem}
.twrap{overflow-x:auto;background:#fff;border-radius:12px;box-shadow:0 1px 4px rgba(0,0,0,.08)}
table{border-collapse:collapse;width:100%%;min-width:640px;font-size:.85rem}
th,td{padding:9px 12px;text-align:right;border-bottom:1px solid #e2e8f0;word-break:break-word}
th{background:#f8fafc;position:sticky;top:0} .badge{color:#fff;border-radius:6px;padding:2px 8px;font-size:.75rem;white-space:nowrap}
.mono{font-family:monospace;font-size:.8rem} footer{color:#64748b;font-size:.8rem;margin-top:14px}
</style></head><body><div class="wrap">
<h1>گزارش OpenRed — تارگت: <span dir="ltr">%s</span></h1>
<p>متد %s | تاریخ: %s</p><div class="cards">%s</div>
<h2>یافته‌ها</h2><div class="twrap"><table><thead><tr><th>سطح</th><th>نوع</th><th>کاندیدا</th><th>پایلود</th><th>Location/شواهد</th><th>توضیح</th></tr></thead><tbody>%s</tbody></table></div>
<footer>OpenRed v%s — فقط برای تست‌های مجاز. یافته‌های XSS به تأیید مرورگر نیاز دارند.</footer>
</div></body></html>""" % (
        target.registrable, target.registrable, stats.get("method", "1"),
        datetime.now().strftime("%Y-%m-%d %H:%M"),
        "".join("<div class='card' style='border-top:3px solid %s'><b>%s</b><span>%s</span></div>" % (c, v, t)
                for t, v, c in cards),
        "".join(rows), VERSION)
    path = os.path.join(outdir, "report.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path


def write_json_summary(outdir, target, findings, stats):
    data = {"target": target.base_url, "generated": datetime.now().isoformat(),
            "stats": stats,
            "findings": [{k: v for k, v in fd.items()} for fd in findings]}
    path = os.path.join(outdir, "summary.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return path


# ---------------------------------------------------------------- orchestrators
def pick_scheme(target, timeout=8):
    """If https unreachable but http is, switch scheme (for IP/local targets)."""
    if "://" in target.raw:  # explicit scheme given -> respect it
        return
    code, _, _ = http_get(target.base_url + "/", timeout=timeout)
    if code == 0:
        code2, _, _ = http_get("http://" + target.netloc + "/", timeout=timeout)
        if code2:
            target.scheme = "http"
            target.base_url = "http://" + target.netloc
            info("https پاسخ نداد -> http انتخاب شد (%s)" % target.base_url)


def method1(target, args, outdir):
    total_steps = 7
    step(1, total_steps, "کراول (gau + waybackurls + katana)")
    files, _ = crawl_target(target, outdir, timeout=args.tool_timeout)

    step(2, total_steps, "ffuf — endpoint discovery")
    files["ffuf_endpoints"] = ffuf_endpoints(target, outdir, args.paths, timeout=args.tool_timeout)

    step(3, total_steps, "ffuf — param fuzzing + paramspider")
    evil_probe = "https://" + (args.evil or "evil.com")
    _, discovered = ffuf_params(target, outdir, args.params, evil_probe, timeout=args.tool_timeout)
    files["paramspider"] = run_paramspider(target, outdir)
    extra_cands = [target.base_url + "/?%s=%s" % (p, evil_probe) for p in discovered]

    step(4, total_steps, "ادغام + حذف تکراری‌ها")
    all_url_path = merge_urls(files.values(), outdir)

    step(5, total_steps, "gf redirect -> uro (کاندیداها)")
    cand_path = filter_candidates(all_url_path, outdir)
    uniq_path = uro_dedupe(cand_path, outdir)
    candidates = read_lines(uniq_path)
    for c in extra_cands:          # params found by ffuf/builtin fuzz
        if c not in candidates:
            candidates.append(c)
    save_lines(uniq_path, candidates)
    ok("کاندیداهای نهایی: %d (شامل پارامترهای کشف‌شده)" % len(candidates))
    if not candidates:
        warn("کاندیدایی پیدا نشد — پایان.")
        return []

    step(6, total_steps, "موتور پیلود + تأیید (L1/L2/L3)")
    payloads = load_payloads(args.payloads)
    cats = {}
    for c_, l_, p_ in payloads:
        cats[c_] = cats.get(c_, 0) + 1
    _p("    [i] پایلودها: %d — " % len(payloads) +
       ", ".join("%s:%d" % (k, v) for k, v in cats.items()), C.GREY)
    ssrf = set(h for h in SSRF_HOSTS if h not in (target.host, target.registrable))
    findings, res_path, vul_path = probe_engine(
        candidates, payloads, target, args.evil, args.whitelisted, args.google,
        args.ld, ssrf, outdir, threads=args.threads, timeout=args.timeout,
        max_payloads=args.max_payloads)

    step(7, total_steps, "گزارش‌ها")
    stats = {"method": "1 (full methodology)", "candidates": len(candidates),
             "tests": len(findings) or None, "L1": sum(1 for d in findings if d["level"] == "L1"),
             "L2": sum(1 for d in findings if d["level"] == "L2"),
             "L3": sum(1 for d in findings if d["level"].startswith("L3"))}
    stats["tests"] = max(stats["candidates"] * len(payloads), len(findings))
    write_json_summary(outdir, target, findings, stats)
    html = write_html_report(outdir, target, findings, stats)
    ok("report.html -> %s" % html)
    ok("summary.json , redirect_results.txt , vulnerable.txt آماده‌اند")
    return findings


QUICK_PAYLOADS = [
    ("BASIC", "https://evil.com"), ("SLASH", "//evil.com"), ("SLASH", "///evil.com"),
    ("SLASH", "////evil.com"), ("AT_USERINFO", "https://whitelisted.com@evil.com"),
    ("AT_USERINFO", "//whitelisted.com@evil.com"), ("AT_USERINFO", "https://whitelisted.com;@evil.com"),
    ("ENCODING", "//%2f%2fevil.com"), ("ENCODING", "%2fevil.com"),
    ("TAB_LF", "%09//evil.com"), ("BACKSLASH", "/\\evil.com"),
    ("WHITELIST", "https://evil.com/.whitelisted.com"), ("WHITELIST", "https://evil.com?whitelisted.com"),
    ("XSS_COMBO", "javascript:alert(document.domain)"),
    ("SSRF_COMBO", "http://169.254.169.254/latest/meta-data/"),
    ("PORT_FRAGMENT", "https://evil.com:80?@whitelisted.com/"),
]


def method2(target, args, outdir):
    _p("\n======== METHOD 2 — Fast (Oralyzer-style, همه کراولرها) ========", C.MAGENTA)
    step(1, 4, "کراول با همه کراولرها (به جای فقط waybackurls)")
    files, _ = crawl_target(target, outdir, timeout=args.tool_timeout)
    merged = merge_urls([files["gau"], files["waybackurls"], files["katana"]], outdir)

    step(2, 4, "gf redirect")
    cand_path = filter_candidates(merged, outdir)
    candidates = read_lines(cand_path)

    step(3, 4, "qsreplace -a (نرمال‌سازی مقادیر)")
    rnd = "a" + "".join(random.choice("0123456789abcdef") for _ in range(10))
    norm = []
    if TOOLS.get("qsreplace"):
        try:
            if TOOLS["qsreplace"].startswith("python:"):
                import qsreplace as _qs
                norm = list(_qs.qsreplace(candidates, [rnd]))
            else:
                p = subprocess.run([TOOLS["qsreplace"], rnd], stdin=open(cand_path),
                                   capture_output=True, text=True, errors="replace")
                norm = [l.strip() for l in p.stdout.splitlines() if l.strip()]
        except Exception:
            norm = []
    if not norm:
        warn("qsreplace در دسترس نیست -> fallback داخلی")
        for u in candidates:
            n = build_test_url(u, rnd)
            if n:
                norm.append(n)
    save_lines(os.path.join(outdir, "qsreplace_random.txt"), norm)
    ok("نرمال‌شده: %d URL" % len(norm))

    step(4, 4, "تست (oralyzer.py یا تستر داخلی)")
    findings = []
    if args.oralyzer and os.path.exists(args.oralyzer):
        info("اجرا: python3 %s -a <url> برای هر کاندیدا" % args.oralyzer)
        for u in norm:
            _p("\n--- oralyzer: %s" % u, C.GREY)
            p = subprocess.run([sys.executable, args.oralyzer, "-a", u],
                               capture_output=True, text=True, timeout=300, errors="replace")
            sys.stdout.write(p.stdout or "")
            if p.stderr:
                sys.stdout.write(p.stderr[:500] + "\n")
            for line in (p.stdout or "").lower().splitlines():
                if "redirect" in line and ("vuln" in line or "open" in line or "302" in line or "301" in line):
                    findings.append({"candidate": u, "category": "ORALYZER", "level": "L1",
                                     "payload": "-", "test_url": u, "kind": "external",
                                     "status": 0, "location": "", "host": None,
                                     "label": "Oralyzer: %s" % line.strip(),
                                     "category_fa": "ابزار Oralyzer"})
    else:
        warn("oralyzer.py پیدا نشد -> تستر داخلی سریع (%d پایلود کلیدی)" % len(QUICK_PAYLOADS))
        ssrf = set(h for h in SSRF_HOSTS if h not in (target.host, target.registrable))
        payloads = [(c, "L1" if c != "XSS_COMBO" and c != "SSRF_COMBO" else "L3", p)
                    for c, p in QUICK_PAYLOADS]
        findings, _, _ = probe_engine(norm, payloads, target, args.evil, args.whitelisted,
                                      args.google, args.ld, ssrf, outdir,
                                      threads=args.threads, timeout=args.timeout)
    stats = {"method": "2 (fast/oralyzer)", "candidates": len(norm),
             "tests": len(norm) * len(QUICK_PAYLOADS),
             "L1": sum(1 for d in findings if d["level"] == "L1"),
             "L2": sum(1 for d in findings if d["level"] == "L2"),
             "L3": sum(1 for d in findings if d["level"].startswith("L3"))}
    write_json_summary(outdir, target, findings, stats)
    write_html_report(outdir, target, findings, stats)
    ok("گزارش‌ها در %s ذخیره شد" % outdir)
    return findings


# ---------------------------------------------------------------- menu / main
def interactive(args):
    banner()
    detect_tools()
    tools_matrix()
    _p("\nورودی تارگت:", C.CYAN)
    _p("  [1] یک تارگت (URL یا دامنه)")
    _p("  [2] لیست تارگت‌ها (فایل — مثلا خروجی subfinder)")
    mode = input("  انتخاب [1/2]: ").strip() or "1"
    targets = []
    if mode == "2":
        path = input("  مسیر فایل لیست: ").strip()
        targets = read_lines(path)
        ok("%d تارگت از %s" % (len(targets), path))
    else:
        targets = [input("  آدرس سایت (مثلا example.com): ").strip()]
    _p("\nمتد تست:", C.CYAN)
    _p("  [1] متد ۱ — پایپ‌لاین کامل متودولوژی (کراول+ffuf+paramspider+gf+uro+پایلود)")
    _p("  [2] متد ۲ — سریع (همه کراولرها + gf + qsreplace + oralyzer-style)")
    args.method = input("  انتخاب [1/2]: ").strip() or "1"
    wl = input("  دامنه معتبر/whitelisted برای تست bypass [Enter=دامنه تارگت]: ").strip()
    if wl:
        args.whitelisted = wl
    return [t for t in targets if t]


def main():
    ap = argparse.ArgumentParser(
        prog="openred.py", description="Open Redirect automation (2 methods)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("--target", help="single target (domain or URL)")
    ap.add_argument("--list", help="file with list of targets (one per line)")
    ap.add_argument("--method", choices=["1", "2"], help="test method (default: interactive)")
    ap.add_argument("--evil", default="evil.com", help="attacker/marker domain (token evil.com)")
    ap.add_argument("--whitelisted", default=None, help="trusted/whitelisted domain (default: target domain)")
    ap.add_argument("--google", default="google.com", help="replace google.com token")
    ap.add_argument("--ld", default=None, help="replace unicode localdomain.pw token (default: keep raw)")
    ap.add_argument("--payloads", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "payloads", "payloads.txt"))
    ap.add_argument("--paths", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlists", "redirect_paths.txt"))
    ap.add_argument("--params", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlists", "redirect_params.txt"))
    ap.add_argument("--threads", type=int, default=20)
    ap.add_argument("--timeout", type=int, default=8, help="per-request timeout (s)")
    ap.add_argument("--tool-timeout", type=int, default=120, help="external tool timeout (s)")
    ap.add_argument("--max-payloads", type=int, default=0, help="limit payload count (0 = all)")
    ap.add_argument("--oralyzer", default=None, help="path to oralyzer.py (Method 2)")
    ap.add_argument("--output", default="openred_output", help="output directory")
    ap.add_argument("--no-banner", action="store_true")
    args = ap.parse_args()

    if not args.no_banner:
        banner()
    detect_tools()
    if not args.no_banner:
        tools_matrix()

    targets = []
    if args.target:
        targets = [args.target]
    elif args.list:
        targets = read_lines(args.list)
        ok("%d تارگت از %s" % (len(targets), args.list))
    else:
        targets = interactive(args)
    if not targets:
        err("تارگتی مشخص نشد")
        sys.exit(1)

    args.method = str(getattr(args, "method", "") or "1")
    args.method = args.method.strip()[:1] or "1"
    for raw in targets:
        t = Target(raw)
        pick_scheme(t)
        _p("\n############ TARGET: %s  (method %s) ############" % (t.base_url, args.method), C.CYAN)
        safe = re.sub(r"[^a-z0-9.\-]", "_", (t.netloc or t.host).lower())
        outdir = os.path.join(args.output, safe, "method" + args.method)
        os.makedirs(outdir, exist_ok=True)
        ok("خروجی: %s" % outdir)
        if args.method == "2":
            findings = method2(t, args, outdir)
        else:
            findings = method1(t, args, outdir)
        if findings:
            _p("\n>>>> %d یافته برای %s — vulnerable.txt / report.html را ببین <<<<" % (len(findings), t.base_url), C.RED)
        else:
            warn("یافته‌ای برای %s ثبت نشد" % t.base_url)


if __name__ == "__main__":
    main()
