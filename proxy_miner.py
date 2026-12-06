"""
proxy_miner.py — captura continua de proxies HTTP sticky user:pass para el registrador.

Adaptado del miner local (Scraper_listos/scraper_proxies_auth.py):
- Extrae candidatos de listas semilla de GitHub + code search (requiere GITHUB_TOKENS).
- Valida: CONNECT TLS a adheart.me + 2 exit IPs identicas (sticky).
- Inserta en la tabla `proxies` del registrador (vivos por defecto; valida los muertos).
"""
from __future__ import annotations

import base64
import json
import os
import random
import re
import socket
import ssl
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from urllib.parse import quote_plus

import requests

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")
TOKENS_FILE = os.environ.get("GITHUB_TOKENS_FILE", os.path.join(DATA_DIR, "github_tokens.txt"))

MINER_CYCLE_SLEEP = int(os.getenv("MINER_CYCLE_SLEEP", "180") or "180")
MINER_MAX_LIVE = int(os.getenv("MINER_MAX_LIVE", "500") or "500")
MINER_REVIVE_INTERVAL = int(os.getenv("MINER_REVIVE_INTERVAL", "6")) * 3600

SEEDS = [
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/ProxyCollector/main/proto/valid_proxies.txt",
    "https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt",
    "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt",
    "https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt",
    "https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http.txt",
]

DORKS = [
    '"http://" "@" proxy',
    '"http://" "@" proxies',
    'filename:proxies.txt "@" "http://"',
    'filename:proxy.txt "@"',
    'filename:proxy_auth.txt',
    '"proxy_username" "proxy_password"',
    '"http_proxy" "@" ":"',
    'extension:env "http://" "@" proxy',
    'extension:json "http://" "@" "proxy"',
    'sticky proxy username password',
    '"user:pass@" proxy',
    'path:proxies "@" "http://"',
]

AUTH_RX = re.compile(
    r"(?i)(?:(?:https?|socks5h?|socks4a?)://)?"
    r"([^\s@/: '\"<>,]{1,80}):([^\s@/'\"<>,]{1,80})@"
    r"([a-z0-9][a-z0-9.\-]{1,90}|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b"
)
IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
PRIVATE = re.compile(r"^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
BAD = {"localhost", "example.com", "127.0.0.1", "0.0.0.0", "your-proxy.com"}

EXIT_HOSTS = [
    ("ifconfig.me", "/ip"),
    ("api64.ipify.org", "/?format=text"),
    ("v4.ident.me", "/"),
]
TIMEOUT = 7.0
VALIDATE_THREADS = 24

PATS = []
PAT_I = [0]
PAT_COOL = {}

LOG = threading.Lock()


def log(msg):
    with LOG:
        print(f"[miner {datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


# ------------------------------------------------------------------ DB bridge

def db_conn():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def proxy_insertar(p):
    """Devuelve True si es candidato nuevo (no existe y quedan menos de MINER_MAX_LIVE vivos)."""
    c = db_conn()
    try:
        cur = c.execute("SELECT 1 FROM proxies WHERE proxy=?", (p,))
        if cur.fetchone():
            return False
        n = c.execute("SELECT COUNT(*) t FROM proxies WHERE vivo=1").fetchone()["t"]
        if n >= MINER_MAX_LIVE:
            return False
        c.execute("INSERT OR IGNORE INTO proxies(proxy) VALUES(?)", (p,))
        c.commit()
        return True
    finally:
        c.close()


def proxy_marcar(p, ok, err=""):
    c = db_conn()
    try:
        if ok:
            c.execute("UPDATE proxies SET vivo=1, usos=usos+1, ultimo_error='' WHERE proxy=?", (p,))
        else:
            c.execute("UPDATE proxies SET vivo=0, ultimo_error=? WHERE proxy=?", (err[:200], p))
        c.commit()
    finally:
        c.close()


def proxy_revivir_candidatos():
    """Cada MINER_REVIVE_INTERVAL horas reincorpora muertos para re-chequeo."""
    corte = datetime.utcnow() - timedelta(hours=MINER_REVIVE_INTERVAL)
    c = db_conn()
    try:
        c.execute("UPDATE proxies SET vivo=1 WHERE vivo=0 AND ultimo_error LIKE '%timeout%'")
        c.commit()
        n = c.total_changes
    finally:
        c.close()
    if n:
        log(f"revividos {n} proxies timeout para re-chequeo")


# ------------------------------------------------------------------ extraccion

def load_pats():
    out = []
    if os.path.isfile(TOKENS_FILE):
        for ln in open(TOKENS_FILE, encoding="utf-8", errors="replace"):
            t = ln.strip()
            if t and t.startswith(("ghp_", "github_pat_")):
                out.append(t)
    for k in ("GITHUB_TOKEN", "GITHUB_TOKENS", "GITHUB_TOKEN_1", "GITHUB_TOKEN_2"):
        v = os.getenv(k, "")
        if v:
            out.extend([x.strip() for x in re.split(r"[,;\s]+", v) if x.strip()])
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def next_pat():
    if not PATS:
        return None
    now = time.time()
    for _ in range(len(PATS)):
        i = PAT_I[0] % len(PATS)
        PAT_I[0] += 1
        if PAT_COOL.get(i, 0) <= now:
            return i, PATS[i]
    return 0, PATS[0]


def gh_get(url, timeout=25):
    for _ in range(min(8, max(2, len(PATS) or 1))):
        got = next_pat()
        if not got:
            return None
        i, tok = got
        try:
            r = requests.get(url, headers={"Authorization": f"Bearer {tok}",
                                           "Accept": "application/vnd.github+json",
                                           "User-Agent": "ProxyMiner/1.0"},
                             timeout=timeout)
        except Exception:
            continue
        if r.status_code == 403 and "rate" in (r.text or "").lower():
            try:
                wait = max(30, int(r.headers.get("X-RateLimit-Reset", "0")) - int(time.time()))
            except Exception:
                wait = 60
            PAT_COOL[i] = time.time() + min(wait, 120)
            continue
        if r.status_code == 401:
            PAT_COOL[i] = time.time() + 3600
            continue
        return r
    return None


def extract(text):
    out, bag = [], set()
    for m in AUTH_RX.finditer(text or ""):
        user, pw, host, port = m.group(1), m.group(2), m.group(3).lower(), str(int(m.group(4)))
        if host in BAD or PRIVATE.match(host):
            continue
        if len(user) < 2 or len(pw) < 2:
            continue
        if user.startswith("#") or pw.startswith("#"):
            continue
        if re.search(r"\dms$", user, re.I) or re.search(r"\dms$", pw, re.I):
            continue
        if user in {"http", "https", "socks5", "socks4", "user", "username", "login"}:
            continue
        if pw in {"pass", "password", "pwd", "secret"}:
            continue
        url = f"http://{user}:{pw}@{host}:{port}"
        if url in bag:
            continue
        bag.add(url)
        out.append(url)
    return out


# ------------------------------------------------------------------ validacion

def parse_exit(raw: bytes):
    body = raw.split(b"\r\n\r\n", 1)[-1].decode("latin-1", "replace").strip()
    line = body.splitlines()[0].strip() if body else ""
    if IPV4.match(line):
        return line
    m = re.search(r"\d{1,3}(?:\.\d{1,3}){3}", body)
    if m:
        return m.group(0)
    return ""


def exit_via_connect(url):
    m = AUTH_RX.search(url)
    if not m:
        return "", 0
    user, pw, host, port = m.group(1), m.group(2), m.group(3), int(m.group(4))
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    for destino, ruta in EXIT_HOSTS:
        t0 = time.time()
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                s.sendall((f"CONNECT {destino}:443 HTTP/1.1\r\nHost: {destino}:443\r\n"
                           f"Proxy-Authorization: Basic {tok}\r\nUser-Agent: curl/8\r\n\r\n").encode())
                buf = b""
                s.settimeout(TIMEOUT)
                while b"\r\n\r\n" not in buf:
                    c = s.recv(2048)
                    if not c:
                        break
                    buf += c
                if b" 200" not in buf.split(b"\r\n", 1)[0]:
                    continue
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                tls = ctx.wrap_socket(s, server_hostname=destino)
                tls.sendall(f"GET {ruta} HTTP/1.1\r\nHost: {destino}\r\n"
                            f"User-Agent: curl/8\r\nConnection: close\r\n\r\n".encode())
                raw = b""
                while len(raw) < 4096:
                    c = tls.recv(4096)
                    if not c:
                        break
                    raw += c
            ip = parse_exit(raw)
            if ip:
                return ip, int((time.time() - t0) * 1000)
        except Exception:
            continue
    return "", 0


def connect_adheart(url):
    m = AUTH_RX.search(url)
    if not m:
        return False
    user, pw, host, port = m.group(1), m.group(2), m.group(3), int(m.group(4))
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.sendall((f"CONNECT adheart.me:443 HTTP/1.1\r\nHost: adheart.me:443\r\n"
                       f"Proxy-Authorization: Basic {tok}\r\nUser-Agent: curl/8\r\n\r\n").encode())
            buf = b""
            s.settimeout(TIMEOUT)
            while b"\r\n\r\n" not in buf:
                c = s.recv(2048)
                if not c:
                    return False
                buf += c
            if b" 200" not in buf.split(b"\r\n", 1)[0]:
                return False
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            tls = ctx.wrap_socket(s, server_hostname="adheart.me")
            return bool(tls.version())
    except Exception:
        return False


def validate(url):
    if not connect_adheart(url):
        return False, "", 0
    ip1, ms1 = exit_via_connect(url)
    if not ip1:
        return False, "", 0
    time.sleep(3)
    ip2, ms2 = exit_via_connect(url)
    if not ip2 or ip1 != ip2:
        return False, "", 0
    return True, ip1, ms1 or ms2


# ------------------------------------------------------------------ ciclo

def ciclo_mine():
    """Barre semillas + code search, valida candidatos y guarda en DB."""
    global PATS
    PATS = load_pats()
    proxy_revivir_candidatos()

    candidatos = []
    for u in SEEDS:
        try:
            r = requests.get(u, timeout=20, headers={"User-Agent": "Mozilla/5.0"})
            if r.status_code == 200:
                candidatos.extend(extract(r.text[:500000]))
        except Exception:
            continue
    log(f"semillas: {len(candidatos)} candidatos extraidos")

    if PATS:
        # barra varios dorks por ciclo (rotando; el orden cambia con random.sample)
        n_dorks = int(os.getenv("MINER_DORKS_POR_CICLO", "6") or "6")
        elegidos = random.sample(DORKS, min(n_dorks, len(DORKS)))
        max_arch = int(os.getenv("MINER_ARCHIVOS_POR_DORK", "40") or "40")
        for qi, q in enumerate(elegidos):
            try:
                r = gh_get(f"https://api.github.com/search/code?q={quote_plus(q)}"
                           f"&page=1&per_page=100&sort=indexed&order=desc")
                if r is None or r.status_code != 200:
                    log(f"code dork {qi+1}/{len(elegidos)} '{q[:40]}' -> HTTP {getattr(r, 'status_code', 'ERR')}")
                    continue
                items = (r.json().get("items") or [])[:max_arch]
                hallados = 0
                for it in items:
                    hu = it.get("html_url") or ""
                    m = re.match(r"https://github.com/([^/]+)/([^/]+)/blob/([^/]+)/(.+)", hu)
                    if not m:
                        continue
                    raw = f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}/{m.group(4)}"
                    try:
                        rr = requests.get(raw, timeout=15, headers={"User-Agent": "Mozilla/5.0"})
                        if rr.status_code == 200:
                            ext = extract(rr.text[:300000])
                            if ext:
                                candidatos.extend(ext)
                                hallados += len(ext)
                    except Exception:
                        continue
                log(f"code dork {qi+1}/{len(elegidos)} '{q[:40]}' -> {len(items)} archivos, {hallados} creds")
            except Exception as e:
                log(f"code dork '{q[:40]}' excepcion: {e}")
    else:
        log("sin GITHUB_TOKENS: solo modo semillas")

    nuevos = 0
    for p in random.sample(candidatos, min(len(candidatos), 400)):
        try:
            if proxy_insertar(p):
                nuevos += 1
        except Exception:
            continue
    log(f"insertados {nuevos} nuevos (pool limite {MINER_MAX_LIVE})")

    pendientes = []
    c = db_conn()
    try:
        pendientes = [r["proxy"] for r in c.execute(
            "SELECT proxy FROM proxies WHERE vivo=1 AND usos=0 LIMIT 200")]
    finally:
        c.close()

    if pendientes:
        log(f"validando {len(pendientes)} pendientes...")
        with ThreadPoolExecutor(max_workers=VALIDATE_THREADS) as ex:
            futs = {ex.submit(validar_y_marcar, p): p for p in pendientes}
            ok = sum(1 for f in as_completed(futs) if f.result())
        log(f"validacion: {ok}/{len(pendientes)} vivos")


def validar_y_marcar(p):
    ok, ip, ms = validate(p)
    if ok:
        proxy_marcar(p, True)
        log(f"VIVO {ms}ms {p}")
    else:
        proxy_marcar(p, False, "validation fallo")
    return ok


def loop_miner():
    log("iniciando loop de mineria")
    while True:
        try:
            ciclo_mine()
        except Exception as e:
            log(f"ciclo con error: {e}")
        time.sleep(MINER_CYCLE_SLEEP)


def arrancar_en_hilo():
    t = threading.Thread(target=loop_miner, daemon=True)
    t.start()
    return t
