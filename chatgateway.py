"""chatgateway.py — Gateway OpenAI-compatible sobre sesiones ChatGPT.

Flujo:
  1) Calienta desde access_token de cuentas `lista` (probe /backend-api/me).
  2) Conversacion: curl_cffi chrome + sentinel PoW + /f/conversation.
  3) Si el AT murio: OTP re-login (Graph SIN proxy) y guarda sesion.
  4) Si no hay sesion caliente, responde 503 rapido (evita Cloudflare 524).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import random
import re
import sqlite3
import threading
import time
import uuid
from datetime import timezone, timedelta

import httpx

try:
    from curl_cffi import requests as cffi
except Exception:  # pragma: no cover
    cffi = None

import openai_auth

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")
SESS_DIR = os.path.join(DATA_DIR, "gw_sess")

CHAT_TIMEOUT = float(os.getenv("GW_CHAT_TIMEOUT", "420"))
SESS_TTL_H = float(os.getenv("GW_SESS_TTL_HORAS", "96"))
WARM_TARGET = int(os.getenv("GW_WARM_SESIONES", "5"))
ALLOW_COLD = os.getenv("GW_ALLOW_COLD_LOGIN", "0").strip() in ("1", "true", "yes")
IMG_COOLDOWN_H = float(os.getenv("GW_IMG_COOLDOWN_HORAS", "20"))
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
DATA_BUILD = "prod-be885abbfcfe7b1f511e88b3003d9ee44757fbad"
IMPERSONATE = "chrome124"

_CUPO_IMG_RE = re.compile(
    r"not enough usage|more will be available|usage available on your plan|"
    r"limit (?:for|on) (?:creating |generating )?images|"
    r"can(?:not|'t) create images|ran out of (?:image )?generations|"
    r"no hay suficiente uso|mas estara disponible|más estará disponible",
    re.I,
)

_mem_sess = {}
_mem_lock = threading.Lock()
_warm_lock = threading.Lock()
_warm_busy = False
_img_exhausted = {}  # email -> unix ts hasta cuando no usar para imagen
_img_ex_lock = threading.Lock()


def _es_cupo_imagen(text: str) -> bool:
    return bool(text and _CUPO_IMG_RE.search(text))


def _marcar_img_agotada(email: str, horas: float = None):
    hasta = time.time() + (horas if horas is not None else IMG_COOLDOWN_H) * 3600
    with _img_ex_lock:
        _img_exhausted[email] = max(_img_exhausted.get(email, 0), hasta)
    with _mem_lock:
        s = _mem_sess.get(email)
        if s:
            s.img_until = hasta
            try:
                s.guardar()
            except Exception:
                pass
            _log(f"img cupo agotado {email} hasta +{IMG_COOLDOWN_H:.0f}h")
            return
    try:
        path = _sess_path(email)
        d = {}
        if os.path.isfile(path):
            d = json.load(open(path, encoding="utf-8"))
        d["email"] = email
        d["img_until"] = hasta
        os.makedirs(SESS_DIR, exist_ok=True)
        json.dump(d, open(path, "w", encoding="utf-8"))
    except Exception:
        pass
    _log(f"img cupo agotado {email} hasta +{IMG_COOLDOWN_H:.0f}h")


def _img_disponible(email: str) -> bool:
    with _img_ex_lock:
        hasta = _img_exhausted.get(email, 0)
    if time.time() < hasta:
        return False
    try:
        sw = SesionWeb(email)
        if sw.img_until and time.time() < sw.img_until:
            with _img_ex_lock:
                _img_exhausted[email] = sw.img_until
            return False
    except Exception:
        pass
    return True


def _log(msg):
    print(f"[gw {datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def _db():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c


# --------------------------------------------------------------- PoW sentinel

def _parse_time():
    now = datetime.datetime.now(timezone(timedelta(hours=-5)))
    return now.strftime("%a %b %d %Y %H:%M:%S") + " GMT-0500 (Colombia Standard Time)"


def _pow_config(user_agent):
    return [
        random.choice([16, 24, 32]) + random.choice([3000, 4000, 6000]),
        _parse_time(),
        None,
        random.random(),
        user_agent,
        None,
        DATA_BUILD,
        "en-US",
        "en-US,es-US,en,es",
        0,
        "webdriver−false",
        "location",
        "document",
        time.perf_counter(),
        str(uuid.uuid4()),
        "",
        8,
        int(time.time()),
    ]


def _pow_answer(seed, diff, config, max_attempts=500000):
    seed_encoded = seed.encode()
    p1 = (json.dumps(config[:3], separators=(",", ":"), ensure_ascii=False)[:-1] + ",").encode()
    p2 = ("," + json.dumps(config[4:9], separators=(",", ":"), ensure_ascii=False)[1:-1] + ",").encode()
    p3 = ("," + json.dumps(config[10:], separators=(",", ":"), ensure_ascii=False)[1:]).encode()
    target = bytes.fromhex(diff) if len(diff) % 2 == 0 else bytes.fromhex(diff + "0")
    for i in range(max_attempts):
        string = p1 + str(i).encode() + p2 + str(i >> 1).encode() + p3
        enc = base64.b64encode(string)
        hv = hashlib.sha3_512(seed_encoded + enc).digest()
        if hv[: len(target)] <= target:
            return enc.decode(), True
    return "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D", False


def _requirements_token(config):
    require, ok = _pow_answer(format(random.random()), "0fffff", config)
    if not ok:
        raise RuntimeError("requirements PoW fail")
    return "gAAAAAC" + require


def _proof_token(required, seed="", difficulty="", user_agent=None):
    if not required:
        return None
    screen = random.choice([3008, 4010, 6000]) * random.choice([1, 2, 4])
    parse_time = datetime.datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    cfg = [
        screen, parse_time, None, 0, user_agent or UA,
        "https://tcr9i.chat.openai.com/v2/35536E1E-65B4-4D96-9D97-6ADB7EFF8147/api.js",
        "dpl=1440a687921de39ff5ee56b92807faaadce73f13",
        "en", "en-US", None,
        "plugins−[object PluginArray]",
        random.choice(["_reactListeningcfilawjnerp", "_reactListening9ne2dfo1i47"]),
        random.choice(["alert", "ontransitionend", "onprogress"]),
    ]
    diff_len = len(difficulty or "")
    for i in range(500000):
        cfg[3] = i
        base = base64.b64encode(json.dumps(cfg).encode()).decode()
        hv = hashlib.sha3_512((seed + base).encode()).digest()
        if not difficulty or hv.hex()[:diff_len] <= difficulty:
            return "gAAAAAB" + base
    return "gAAAAABwQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D" + base64.b64encode(f'"{seed}"'.encode()).decode()


# --------------------------------------------------------------- captura

def guardar_sesion_post_registro(email, access_token, cookies, proxy_raw):
    """Congela la sesion ganadora del registrador (proxy en formato crudo)."""
    os.makedirs(SESS_DIR, exist_ok=True)
    sw = SesionWeb(email)
    sw.at = access_token
    sw.ts = time.time()
    sw.proxy_raw = _normalize_proxy_raw(proxy_raw) or ""
    sw.cookies = dict(cookies or {})
    sw.guardar()
    with _mem_lock:
        _mem_sess[email] = sw
    _log(f"sesion capturada de registro: {email}")


def _normalize_proxy_raw(raw):
    """Acepta ip:port:user:pass o http://user:pass@ip:port -> crudo."""
    if not raw:
        return ""
    s = str(raw).strip()
    if "://" in s or "@" in s:
        s2 = s.replace("socks5://", "").replace("http://", "").replace("https://", "")
        if "@" in s2:
            creds, host = s2.rsplit("@", 1)
            if ":" in host and ":" in creds:
                ip, port = host.split(":", 1)
                user, pw = creds.split(":", 1)
                return f"{ip}:{port}:{user}:{pw}"
        return s2
    return s


# --------------------------------------------------------------- pool

def _pick_account(email=None):
    c = _db()
    try:
        if email:
            r = c.execute("SELECT email FROM cuentas WHERE email=? AND estado='lista'",
                          (email,)).fetchone()
            if not r:
                raise ValueError(f"'{email}' no esta 'lista'")
            return r["email"]
        guardadas = []
        try:
            guardadas = [fn[:-5].replace("_at_", "@") for fn in os.listdir(SESS_DIR)
                         if fn.endswith(".json")]
        except FileNotFoundError:
            pass
        if guardadas:
            rows = c.execute("SELECT email FROM cuentas WHERE estado='lista'").fetchall()
            vivos = {r["email"] for r in rows} & set(guardadas)
            if vivos:
                return random.choice(sorted(vivos))
        r = c.execute(
            "SELECT email FROM cuentas WHERE estado='lista' AND access_token IS NOT NULL "
            "AND access_token!='' ORDER BY ts_registro DESC LIMIT 20"
        ).fetchall()
        if r:
            return random.choice([x["email"] for x in r])
        r = c.execute("SELECT email FROM cuentas WHERE estado='lista' "
                      "ORDER BY RANDOM() LIMIT 1").fetchone()
        if not r:
            raise RuntimeError("sin sesiones 'lista' disponibles")
        return r["email"]
    finally:
        c.close()


def _creds(email):
    c = _db()
    try:
        r = c.execute(
            "SELECT refresh_token, client_id, access_token, proxy FROM cuentas WHERE email=?",
            (email,)).fetchone()
        if not r:
            return None, None, None, None
        return r["refresh_token"], r["client_id"], r["access_token"], r["proxy"]
    finally:
        c.close()


def _proxy_url(raw):
    raw = _normalize_proxy_raw(raw)
    if not raw:
        return None
    p = raw.replace("socks5://", "").replace("http://", "").strip().split(":")
    if len(p) >= 4:
        return f"http://{':'.join(p[2:-1])}:{p[-1]}@{p[0]}:{p[1]}"
    if len(p) == 2:
        return f"http://{p[0]}:{p[1]}"
    return raw if raw.startswith("http") else None


def _proxy_asignar():
    c = _db()
    try:
        r = c.execute("SELECT proxy FROM proxies WHERE vivo=1 "
                      "ORDER BY usos ASC, RANDOM() LIMIT 1").fetchone()
        if r:
            c.execute("UPDATE proxies SET usos=usos+1 WHERE proxy=?", (r["proxy"],))
            c.commit()
        return r["proxy"] if r else ""
    finally:
        c.close()


def _proxy_matar(raw, motivo=""):
    """Marca proxy muerto (403/timeout chatgpt)."""
    if not raw:
        return
    try:
        c = _db()
        c.execute("UPDATE proxies SET vivo=0 WHERE proxy=?", (raw,))
        c.commit()
        c.close()
        _log(f"proxy muerto {(raw or '').split(':')[0]} {motivo}"[:120])
    except Exception:
        pass


def _update_at_db(email, at):
    c = _db()
    try:
        c.execute("UPDATE cuentas SET access_token=?, ts_actualizacion=? WHERE email=?",
                  (at, datetime.datetime.now(timezone.utc).isoformat(), email))
        c.commit()
    finally:
        c.close()


# --------------------------------------------------------------- sesion

def _sess_path(email):
    safe = re.sub(r"[^a-z0-9._@-]", "_", email.lower()).replace("@", "_at_")
    return os.path.join(SESS_DIR, f"{safe}.json")


class SesionWeb:
    def __init__(self, email):
        self.email = email
        self.at = ""
        self.ts = 0.0
        self.proxy_raw = ""
        self.cookies = {}
        self.device_id = ""
        self.img_until = 0.0
        self.cargar()

    def cargar(self):
        try:
            with open(_sess_path(self.email), "r", encoding="utf-8") as f:
                d = json.load(f)
            self.at = d.get("at", "")
            self.ts = d.get("ts", 0)
            self.proxy_raw = d.get("proxy_raw", "")
            self.cookies = d.get("cookies", {}) or {}
            self.device_id = d.get("device_id", "")
            self.img_until = float(d.get("img_until", 0) or 0)
        except Exception:
            pass

    def guardar(self):
        os.makedirs(SESS_DIR, exist_ok=True)
        data = {
            "email": self.email, "at": self.at, "ts": self.ts,
            "proxy_raw": self.proxy_raw, "cookies": self.cookies,
            "device_id": self.device_id, "img_until": self.img_until,
        }
        tmp = _sess_path(self.email) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, _sess_path(self.email))

    def fresca(self):
        return bool(self.at) and (time.time() - self.ts) < SESS_TTL_H * 3600

    def _cffi(self):
        if cffi is None:
            raise RuntimeError("curl_cffi no instalado")
        proxies = None
        purl = _proxy_url(self.proxy_raw)
        if purl:
            proxies = {"http": purl, "https": purl}
        S = cffi.Session(impersonate=IMPERSONATE, proxies=proxies, timeout=CHAT_TIMEOUT)
        for k, v in (self.cookies or {}).items():
            try:
                S.cookies.set(k, v)
            except Exception:
                pass
        return S

    def headers_base(self):
        did = self.device_id or str(uuid.uuid4())
        self.device_id = did
        return {
            "Authorization": f"Bearer {self.at}",
            "User-Agent": UA,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://chatgpt.com",
            "Referer": "https://chatgpt.com/",
            "oai-language": "en-US",
            "oai-device-id": did,
            "oai-client-version": DATA_BUILD,
        }

    def probe_ok(self):
        """Valida AT con /me. Sin proxy primero; 401 = muerto definitivo."""
        original = self.proxy_raw or ""
        intents = [""]
        if original:
            intents.append(original)
        last_err = None
        saw_401 = False
        for px in intents:
            try:
                self.proxy_raw = px
                S = self._cffi()
                S.get("https://chatgpt.com/", timeout=20)
                did = S.cookies.get("oai-did") or self.device_id or str(uuid.uuid4())
                self.device_id = did
                for k, v in S.cookies.items():
                    self.cookies[k] = v
                r = S.get("https://chatgpt.com/backend-api/me",
                          headers=self.headers_base(), timeout=25)
                if r.status_code == 200:
                    return True
                if r.status_code == 401:
                    saw_401 = True
                    break
            except Exception as e:
                last_err = e
        self.proxy_raw = original
        if saw_401:
            _log(f"probe {self.email}: AT 401 revocado")
            self.at = ""
            return False
        if last_err:
            _log(f"probe {self.email}: {last_err}")
        return False


def _sesiones_calientes():
    with _mem_lock:
        return [s for s in _mem_sess.values() if s.fresca()]


def status_snapshot():
    now = time.time()
    mem = []
    for e, s in list(_mem_sess.items()):
        if not s.fresca():
            continue
        mem.append({
            "email": e,
            "edad_min": round((now - s.ts) / 60, 1),
            "img_ok": _img_disponible(e),
        })
    disk = []
    try:
        for fn in os.listdir(SESS_DIR):
            if not fn.endswith(".json"):
                continue
            try:
                d = json.load(open(os.path.join(SESS_DIR, fn), encoding="utf-8"))
                em = d.get("email")
                disk.append({
                    "email": em,
                    "edad_horas": round((now - d.get("ts", 0)) / 3600, 1),
                    "img_ok": _img_disponible(em) if em else False,
                })
            except Exception:
                pass
    except FileNotFoundError:
        pass
    with _img_ex_lock:
        agotadas = [
            {"email": e, "horas_restantes": round((t - now) / 3600, 1)}
            for e, t in _img_exhausted.items() if t > now
        ]
    return {
        "memoria": mem,
        "disco": disk,
        "objetivo_calientes": WARM_TARGET,
        "warm_busy": _warm_busy,
        "allow_cold_login": ALLOW_COLD,
        "img_agotadas": agotadas,
        "img_calientes_ok": sum(1 for m in mem if m.get("img_ok")),
    }


def _sesion_lista(email=None, allow_login=True):
    """Sesion lista: memoria -> disco+probe -> AT de BD+probe -> (opcional) OTP."""
    if email:
        with _mem_lock:
            s = _mem_sess.get(email)
            if s and s.fresca():
                return s
        s = SesionWeb(email)
        if s.fresca() and s.probe_ok():
            s.ts = time.time()
            s.guardar()
            with _mem_lock:
                _mem_sess[email] = s
            return s
        rt, cid, at, proxy = _creds(email)
        if at:
            s.at = at
            s.proxy_raw = _normalize_proxy_raw(proxy) or s.proxy_raw
            s.ts = time.time()
            if s.probe_ok():
                s.guardar()
                with _mem_lock:
                    _mem_sess[email] = s
                return s
        if not allow_login:
            raise RuntimeError(f"{email}: sin sesion caliente")
        s = login(email)
        with _mem_lock:
            _mem_sess[s.email] = s
        return s

    vivas = _sesiones_calientes()
    if vivas:
        return random.choice(vivas)

    # disco
    try:
        for fn in os.listdir(SESS_DIR):
            if not fn.endswith(".json"):
                continue
            try:
                d = json.load(open(os.path.join(SESS_DIR, fn), encoding="utf-8"))
            except Exception:
                continue
            em = d.get("email")
            if not em:
                continue
            try:
                return _sesion_lista(em, allow_login=False)
            except Exception:
                continue
    except FileNotFoundError:
        pass

    # BD access tokens recientes
    c = _db()
    try:
        rows = c.execute(
            "SELECT email FROM cuentas WHERE estado='lista' AND access_token IS NOT NULL "
            "AND access_token!='' ORDER BY ts_registro DESC LIMIT 12"
        ).fetchall()
    finally:
        c.close()
    for row in rows:
        try:
            return _sesion_lista(row["email"], allow_login=False)
        except Exception:
            continue

    if not allow_login:
        raise RuntimeError("sin sesiones calientes")
    email = _pick_account()
    return _sesion_lista(email, allow_login=True)


def _candidatos_imagen(excluir=None, solo_calientes=True):
    """Emails para gen de imagen. Por defecto SOLO memoria caliente (anti-524)."""
    excluir = set(excluir or [])
    out = []
    vivas = [s for s in _sesiones_calientes()
             if s.email not in excluir and _img_disponible(s.email)]
    # mas nuevas primero (mas chance de cupo free intacto)
    vivas.sort(key=lambda s: s.ts, reverse=True)
    out.extend(s.email for s in vivas)
    if solo_calientes:
        return out
    # disco ya probeado (sin re-login lento)
    try:
        for fn in os.listdir(SESS_DIR):
            if not fn.endswith(".json"):
                continue
            try:
                d = json.load(open(os.path.join(SESS_DIR, fn), encoding="utf-8"))
            except Exception:
                continue
            em = d.get("email")
            if not em or em in excluir or em in out or not _img_disponible(em):
                continue
            # solo si ya esta en memoria o acabamos de tenerla fresca en disco
            with _mem_lock:
                if em in _mem_sess and _mem_sess[em].fresca():
                    out.append(em)
    except FileNotFoundError:
        pass
    return out


def _sesion_para_imagen(excluir=None, allow_login=False):
    """Solo sesiones YA calientes + /me vivo + cupo. No OTP en request (anti-524)."""
    for email in _candidatos_imagen(excluir, solo_calientes=True):
        with _mem_lock:
            s = _mem_sess.get(email)
        if not s or not s.fresca() or not _img_disponible(email):
            continue
        if not s.probe_ok():
            _invalidar(email, "401 img precheck")
            continue
        with _mem_lock:
            _mem_sess[email] = s
        return s
    threading.Thread(target=lambda: warm_now(WARM_TARGET), daemon=True).start()
    if allow_login or ALLOW_COLD:
        email = _pick_account()
        return _sesion_lista(email, allow_login=True)
    raise RuntimeError("sin cuentas calientes con cupo de imagen")


# --------------------------------------------------------------- login OTP

def login(email):
    """OTP re-login via curl_cffi + pool de proxies vivos (reintenta si proxy 403)."""
    rt, cid, _, _ = _creds(email)
    if not rt:
        raise RuntimeError(f"{email}: sin refresh_token en BD")
    ultimo = None
    for intento in range(4):
        try:
            c = _db()
            pool = [r["proxy"] for r in c.execute(
                "SELECT proxy FROM proxies WHERE vivo=1 "
                "ORDER BY usos ASC, RANDOM() LIMIT 25"
            ).fetchall()]
            c.close()
            openai_auth.set_proxy_pool(pool)
        except Exception:
            pool = []
        proxy_raw = _proxy_asignar()
        r = openai_auth.login_or_register(
            email, rt, cid, proxy_raw=proxy_raw, crear_cuenta=False)
        if not r.get("error"):
            sw = SesionWeb(email)
            sw.at = r["access_token"]
            sw.ts = time.time()
            sw.proxy_raw = r.get("proxy_raw") or proxy_raw or ""
            sw.cookies = r.get("cookies") or {}
            sw.img_until = 0
            sw.guardar()
            _update_at_db(email, sw.at)
            with _img_ex_lock:
                _img_exhausted.pop(email, None)
            _log(f"login OK {email} (proxy={(sw.proxy_raw or 'direct').split(':')[0]})")
            return sw
        ultimo = r.get("error") or "login fallo"
        low = ultimo.lower()
        if any(x in low for x in ("home 403", "home 429", "proxy", "timeout", "ssl")):
            # matar el proxy primario usado en el intento
            _proxy_matar(proxy_raw, ultimo[:60])
            # si el error menciona otro proxy fallido, no pasa nada
            continue
        # OTP / validate / refresh_token: no reintentar en loop
        break
    raise RuntimeError(ultimo or "login agotado")


def _invalidar(email, motivo):
    """Saca de memoria/disco. Si es token revocado, limpia AT pero deja 'lista'
    para que el warmer pueda re-loguear por OTP. Otros motivos -> error."""
    try:
        os.remove(_sess_path(email))
    except OSError:
        pass
    with _mem_lock:
        _mem_sess.pop(email, None)
    motivo_l = (motivo or "").lower()
    revocado = "401" in motivo_l or "revoc" in motivo_l or "token" in motivo_l
    c = _db()
    try:
        if revocado:
            c.execute(
                "UPDATE cuentas SET access_token='', detalle=?, ts_actualizacion=? "
                "WHERE email=? AND estado='lista'",
                (motivo[:300],
                 datetime.datetime.now(timezone.utc).isoformat(), email))
        else:
            c.execute(
                "UPDATE cuentas SET estado='error', detalle=?, ts_actualizacion=? "
                "WHERE email=? AND estado='lista'",
                (motivo[:300],
                 datetime.datetime.now(timezone.utc).isoformat(), email))
        c.commit()
    finally:
        c.close()
    _log(f"sesion invalidada {email}: {motivo[:80]}")


# --------------------------------------------------------------- warmer

def warm_now(n=None, allow_otp=True):
    """Calienta sesiones. Primero AT vivos; OTP solo si allow_otp (background)."""
    global _warm_busy
    n = n or WARM_TARGET
    with _warm_lock:
        if _warm_busy:
            return status_snapshot()
        _warm_busy = True
    try:
        # limpiar memoria con AT muerto (rapido)
        for s in list(_sesiones_calientes()):
            if not s.probe_ok():
                _invalidar(s.email, "401 warm re-probe")
        vivas = _sesiones_calientes()
        need = max(0, n - len(vivas))
        if need <= 0:
            return status_snapshot()
        c = _db()
        try:
            rows = c.execute(
                "SELECT email, access_token FROM cuentas WHERE estado='lista' "
                "ORDER BY ts_registro DESC LIMIT 50"
            ).fetchall()
        finally:
            c.close()
        warmed = 0
        # pase 1: ATs existentes
        for row in rows:
            if warmed >= need:
                break
            email = row["email"]
            with _mem_lock:
                if email in _mem_sess and _mem_sess[email].fresca():
                    continue
            if not (row["access_token"] or "").strip():
                continue
            try:
                _log(f"warm: probe AT {email}")
                s = _sesion_lista(email, allow_login=False)
                if s.probe_ok():
                    warmed += 1
                    _log(f"warm OK {s.email}")
                else:
                    _invalidar(email, "401 warm probe")
            except Exception as e:
                _log(f"warm skip {email}: {str(e)[:100]}")
        # pase 2: OTP solo en background (NUNCA en request /v1)
        if allow_otp and warmed < need:
            for row in rows:
                if warmed >= need:
                    break
                email = row["email"]
                with _mem_lock:
                    if email in _mem_sess and _mem_sess[email].fresca():
                        continue
                try:
                    _log(f"warm OTP {email}")
                    s = login(email)
                    with _mem_lock:
                        _mem_sess[s.email] = s
                    warmed += 1
                    _log(f"warm OTP OK {s.email}")
                except Exception as e:
                    _log(f"warm OTP skip {email}: {str(e)[:100]}")
        return status_snapshot()
    finally:
        _warm_busy = False


def _prefetch_loop():
    backoff = 15
    while True:
        try:
            vivas = len(_sesiones_calientes())
            if vivas < WARM_TARGET:
                before = vivas
                warm_now(WARM_TARGET)
                after = len(_sesiones_calientes())
                if after > before:
                    backoff = 20
                elif after == 0 and ALLOW_COLD:
                    # ultimo recurso: un OTP
                    try:
                        email = _pick_account()
                        _log(f"warm OTP fallback {email}")
                        _sesion_lista(email, allow_login=True)
                        backoff = 30
                    except Exception as e:
                        _log(f"warm OTP fallo: {str(e)[:100]}")
                        backoff = min(backoff * 2, 600)
                else:
                    backoff = min(backoff * 2, 300)
        except Exception as e:
            _log(f"warm loop: {e}")
        time.sleep(backoff)


def arrancar_en_hilo():
    threading.Thread(target=_prefetch_loop, daemon=True, name="gw-warmer").start()
    # kick inmediato
    threading.Thread(target=lambda: warm_now(WARM_TARGET), daemon=True).start()


# --------------------------------------------------------------- parse msgs

def _plain(c):
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(
            p.get("text", "") if isinstance(p, dict) and p.get("type") == "text"
            else (p.get("text", "") if isinstance(p, dict) else str(p))
            for p in c if not (isinstance(p, dict) and p.get("type") == "image_url")
        )
    return str(c or "")


def _parse_messages(messages):
    textos, imgs = [], []
    for m in messages or []:
        c = m.get("content")
        if m.get("role") == "system":
            textos.insert(0, "(instrucciones) " + _plain(c))
        elif m.get("role") in ("user", "assistant"):
            textos.append(_plain(c))
        if isinstance(c, list):
            for p in c:
                if isinstance(p, dict) and p.get("type") == "image_url":
                    u = (p.get("image_url") or {}).get("url", "")
                    if u:
                        imgs.append(u)
    return "\n\n".join(textos[-30:]) or "hello", imgs[:3]


def _to_data_uri(src, S, headers):
    if src.startswith("data:"):
        return src
    r = S.get(src, headers=headers, timeout=60)
    if r.status_code != 200:
        raise RuntimeError(f"descarga imagen HTTP {r.status_code}")
    mime = r.headers.get("content-type", "image/png").split(";")[0]
    return f"data:{mime};base64,{base64.b64encode(r.content).decode()}"


def _upload_image(S, headers, data_uri):
    """Sube data URI a files API; retorna asset pointer dict."""
    m = re.match(r"data:([^;]+);base64,(.+)", data_uri, re.S)
    if not m:
        raise RuntimeError("data uri invalida")
    mime, b64 = m.group(1), m.group(2)
    raw = base64.b64decode(b64)
    ext = "png" if "png" in mime else "jpg"
    r = S.post(
        "https://chatgpt.com/backend-api/files",
        json={"file_name": f"upload.{ext}", "file_size": len(raw),
              "use_case": "multimodal", "reset_files": False},
        headers=headers, timeout=60,
    )
    r.raise_for_status()
    info = r.json()
    file_id = info.get("file_id") or info.get("id")
    if info.get("upload_url"):
        pu = S.put(
            info["upload_url"], data=raw,
            headers={"Content-Type": mime, "x-ms-blob-type": "BlockBlob",
                     "x-ms-version": "2020-04-08", "Origin": "https://chatgpt.com"},
            timeout=120,
        )
        if pu.status_code not in (200, 201):
            raise RuntimeError(f"put upload {pu.status_code}")
    S.post(f"https://chatgpt.com/backend-api/files/{file_id}/uploaded",
           json={}, headers=headers, timeout=60)
    time.sleep(1.5)
    return {
        "content_type": "image_asset_pointer",
        "asset_pointer": f"file-service://{file_id}",
        "size_bytes": len(raw),
        "width": 1024,
        "height": 1024,
    }


# --------------------------------------------------------------- conversar

def _sentinel_headers(S, headers):
    config = _pow_config(UA)
    p_tok = _requirements_token(config)
    req = S.post(
        "https://chatgpt.com/backend-api/sentinel/chat-requirements",
        json={"p": p_tok}, headers=headers, timeout=60,
    )
    chat_token = None
    proofofwork = None
    if req.status_code == 200:
        cr = req.json()
        chat_token = cr.get("token")
        powm = cr.get("proofofwork") or {}
        if powm.get("required"):
            proofofwork = _proof_token(True, powm.get("seed", ""),
                                       powm.get("difficulty", ""), UA)
    else:
        prep = S.post(
            "https://chatgpt.com/backend-api/sentinel/chat-requirements/prepare",
            json={"p": p_tok}, headers=headers, timeout=60,
        )
        prep.raise_for_status()
        pj = prep.json()
        powm = pj.get("proofofwork") or {}
        if powm.get("required"):
            proofofwork = _proof_token(True, powm.get("seed", ""),
                                       powm.get("difficulty", ""), UA)
        fin_body = {"prepare_token": pj["prepare_token"]}
        if proofofwork:
            fin_body["proofofwork"] = proofofwork
        fin = S.post(
            "https://chatgpt.com/backend-api/sentinel/chat-requirements/finalize",
            json=fin_body, headers=headers, timeout=60,
        )
        fin.raise_for_status()
        chat_token = fin.json().get("token")

    out = {
        **headers,
        "openai-sentinel-chat-requirements-token": chat_token or "",
        "Accept": "text/event-stream",
    }
    if proofofwork:
        out["openai-sentinel-proof-token"] = proofofwork
    return out


def _conversar(sw, texto, pointers, conversation_id=None, system_hints=None):
    S = sw._cffi()
    S.get("https://chatgpt.com/", timeout=20)
    did = S.cookies.get("oai-did") or sw.device_id or str(uuid.uuid4())
    sw.device_id = did
    for k, v in S.cookies.items():
        sw.cookies[k] = v
    headers = sw.headers_base()

    hints = system_hints or ([] if not pointers else ["picture_v2"])
    try:
        S.post(
            "https://chatgpt.com/backend-api/conversation/init",
            json={"gizmo_id": None, "requested_default_model": None,
                  "conversation_id": conversation_id,
                  "timezone_offset_min": -300,
                  "system_hints": hints},
            headers=headers, timeout=30,
        )
    except Exception:
        pass

    sentinel = _sentinel_headers(S, headers)
    msg_id = str(uuid.uuid4())

    # conduit (opcional)
    try:
        pr = S.post(
            "https://chatgpt.com/backend-api/f/conversation/prepare",
            json={"model": "auto", "system_hints": hints,
                  "timezone_offset_min": -300,
                  "conversation_id": conversation_id,
                  "message_id": msg_id, "supports_buffering": True},
            headers={**sentinel, "Accept": "application/json"},
            timeout=30,
        )
        if pr.status_code == 200:
            conduit = (pr.json() or {}).get("conduit_token")
            if conduit:
                sentinel["x-conduit-token"] = conduit
    except Exception:
        pass

    parts = list(pointers) + [texto]
    content = ({"content_type": "text", "parts": parts} if len(parts) == 1
               else {"content_type": "multimodal_text", "parts": parts})
    payload = {
        "action": "next",
        "messages": [{"id": msg_id, "author": {"role": "user"},
                      "content": content, "metadata": {}}],
        "parent_message_id": str(uuid.uuid4()),
        "model": "auto",
        "timezone_offset_min": -300,
        "history_and_training_disabled": False,
        "conversation_mode": {"kind": "primary_assistant"},
        "websocket_request_id": str(uuid.uuid4()),
        "supports_buffering": True,
    }
    if hints:
        payload["system_hints"] = hints
    if conversation_id:
        payload["conversation_id"] = conversation_id

    last = None
    for url in (
        "https://chatgpt.com/backend-api/f/conversation",
        "https://chatgpt.com/backend-api/conversation",
    ):
        r = S.post(url, json=payload, headers=sentinel, timeout=CHAT_TIMEOUT)
        last = r
        if r.status_code == 200:
            return S, headers, r
        if r.status_code in (401, 403, 429):
            return S, headers, r
    return S, headers, last


def _iter_ev_text(body: str):
    for raw in body.splitlines():
        if not raw.startswith("data: "):
            continue
        d = raw[6:]
        if d == "[DONE]":
            break
        try:
            ev = json.loads(d)
        except Exception:
            continue
        if ev.get("error"):
            yield "error", ev["error"]
            continue
        yield "ev", ev


def _extraer(ev):
    msg = ev.get("message") or {}
    role = (msg.get("author") or {}).get("role")
    name = (msg.get("author") or {}).get("name")
    mc = msg.get("content") or {}
    txt, urls, ptrs = [], [], []
    if role in ("assistant", "tool") or name:
        for p in mc.get("parts", []):
            if isinstance(p, str):
                txt.append(p)
            elif isinstance(p, dict) and p.get("asset_pointer"):
                ptrs.append(p)
    for a in (msg.get("metadata") or {}).get("attachments") or []:
        if a.get("url"):
            urls.append(a["url"])
    cum = "".join(txt)
    fin = msg.get("status") == "finished_successfully"
    return cum, ptrs, urls, fin


def _ptr_file_id(ap: str) -> str:
    """Extrae file_id de sediment:// / file-service:// / URL cruda."""
    ap = (ap or "").strip()
    if not ap:
        return ""
    if "://" in ap:
        ap = ap.split("://", 1)[-1]
    # a veces viene path extra
    ap = ap.split("?", 1)[0].strip("/")
    if ap.startswith("files/"):
        ap = ap.split("/", 1)[-1]
    return ap


def _fetch_download_url(S, headers, fid: str, conversation_id: str = None):
    """Resuelve download_url firmado (sediment / file-service)."""
    if not fid:
        return None
    qs = "inline=false"
    if conversation_id:
        qs += f"&conversation_id={conversation_id}"
    urls = [
        f"https://chatgpt.com/backend-api/files/download/{fid}?{qs}",
        f"https://chatgpt.com/backend-api/files/{fid}/download",
    ]
    for url in urls:
        try:
            rr = S.get(url, headers=headers, timeout=45)
        except Exception:
            continue
        if rr.status_code != 200:
            continue
        if rr.content[:2] in (b"\xff\xd8", b"\x89P"):
            return ("bytes", rr.content)
        try:
            j = rr.json()
        except Exception:
            continue
        du = j.get("download_url") or j.get("url") or j.get("downloadUrl")
        if du:
            return ("url", du)
    return None


def _download_bytes(S, headers, url: str):
    """Descarga bytes de imagen; estuary exige Authorization."""
    auth = {
        "Authorization": headers.get("Authorization", ""),
        "User-Agent": headers.get("User-Agent") or UA,
        "Referer": "https://chatgpt.com/",
        "Origin": "https://chatgpt.com",
    }
    # ChatGPT-Account-Id si está
    for k, v in (headers or {}).items():
        if k.lower() in ("chatgpt-account-id", "oai-device-id", "cookie"):
            auth[k] = v
    try:
        img = S.get(url, headers=auth, timeout=90)
    except Exception:
        return None
    if img.status_code == 200 and len(img.content) > 500:
        return img.content
    return None


def _download_ptr(S, headers, ptr, conversation_id=None):
    """Materializa asset_pointer (sediment:// o file-service://) a bytes PNG/JPEG."""
    ap = ptr.get("asset_pointer") or ""
    if not ap:
        return None
    if ap.startswith("http://") or ap.startswith("https://"):
        return _download_bytes(S, headers, ap)

    fid = _ptr_file_id(ap)
    if not fid:
        return None

    got = _fetch_download_url(S, headers, fid, conversation_id)
    if not got:
        return None
    kind, val = got
    if kind == "bytes":
        return val
    blob = _download_bytes(S, headers, val)
    if blob and blob[:2] in (b"\xff\xd8", b"\x89P"):
        return blob
    # algunos estuary devuelven PNG sin magic estricto al inicio (BOM raro)
    if blob and len(blob) > 2000:
        return blob
    return None


def _parse_response(S, headers, r, wait_images=True):
    body = r.content
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    prev, urls, ptrs, conv = "", [], [], None
    # Con wait_images no cortar en el primer finished: la imagen llega
    # DESPUES en mensajes tool (sediment://). Consumir todo el SSE.
    for tipo, ev in _iter_ev_text(body):
        if tipo == "error":
            raise RuntimeError(json.dumps(ev)[:180])
        conv = ev.get("conversation_id") or conv
        msg = ev.get("message") or {}
        conv = (msg.get("metadata") or {}).get("conversation_id") or conv
        conv = msg.get("conversation_id") or conv
        cum, ptrs_ev, urls_ev, fin = _extraer(ev)
        if cum and len(cum) > len(prev):
            prev = cum
        for p in ptrs_ev:
            # dedupe por asset_pointer
            ap = (p.get("asset_pointer") if isinstance(p, dict) else None) or id(p)
            if not any(
                (isinstance(x, dict) and x.get("asset_pointer") == ap) or x is p
                for x in ptrs
            ):
                ptrs.append(p)
        for u in urls_ev:
            if u not in urls:
                urls.append(u)
        if not wait_images and fin and (prev or ptrs or urls):
            break

    # cupo free: no pollar 60s en vano (provoca CF 524)
    if _es_cupo_imagen(prev) and not ptrs and not urls:
        return prev, [], conv

    # poll conversacion si faltan imagenes
    if wait_images and conv and not ptrs and not urls:
        for _ in range(12):
            time.sleep(3)
            cr = S.get(f"https://chatgpt.com/backend-api/conversation/{conv}",
                       headers=headers, timeout=60)
            if cr.status_code != 200:
                continue
            try:
                data = cr.json()
            except Exception:
                continue
            mapping = data.get("mapping") or {}
            for node in mapping.values():
                msg = (node or {}).get("message") or {}
                cum, ptrs_ev, urls_ev, _ = _extraer({"message": msg})
                if cum and len(cum) > len(prev):
                    prev = cum
                for p in ptrs_ev:
                    ap = (p.get("asset_pointer") if isinstance(p, dict) else None) or id(p)
                    if not any(
                        (isinstance(x, dict) and x.get("asset_pointer") == ap) or x is p
                        for x in ptrs
                    ):
                        ptrs.append(p)
                for u in urls_ev:
                    if u not in urls:
                        urls.append(u)
            if _es_cupo_imagen(prev):
                break
            if ptrs or urls:
                break

    if _es_cupo_imagen(prev) and not ptrs and not urls:
        return prev, [], conv

    # materializar pointers a data-uri
    for p in ptrs:
        blob = _download_ptr(S, headers, p, conversation_id=conv)
        if blob:
            mime = "image/png" if blob[:2] == b"\x89P" else "image/jpeg"
            urls.append(f"data:{mime};base64,{base64.b64encode(blob).decode()}")
        else:
            ap = (p.get("asset_pointer") if isinstance(p, dict) else "") or ""
            _log(f"download_ptr fallo: {ap[:70]} conv={conv}")
    return prev, urls, conv


# --------------------------------------------------------------- handlers

def models():
    ids = ["gpt-4o", "gpt-4o-mini", "gpt-4", "gpt-3.5-turbo", "dall-e-3"]
    return {"object": "list",
            "data": [{"id": i, "object": "model", "owned_by": "gpt-gateway"}
                     for i in ids]}


def _require_warm_or_503():
    """Si no hay caliente, dispara warm en background y 503 rapido (anti-524)."""
    if _sesiones_calientes():
        return
    # intentar warm sincrono corto desde AT (sin OTP)
    try:
        warm_now(1)
    except Exception:
        pass
    if _sesiones_calientes():
        return
    if ALLOW_COLD:
        return
    from fastapi import HTTPException
    threading.Thread(target=lambda: warm_now(WARM_TARGET), daemon=True).start()
    raise HTTPException(
        503,
        "gateway frio: calentando sesiones. Reintenta en 10-30s (GET /gw/status).",
    )


def chat(body: dict):
    from fastapi import HTTPException
    if cffi is None:
        raise HTTPException(500, "curl_cffi no instalado en el contenedor")
    stream = bool(body.get("stream"))
    email_req = body.get("account_email")
    conv_prev = body.get("conversation_id")
    texto, imgs_urls = _parse_messages(body.get("messages"))
    quiere_img = bool(imgs_urls) or bool(
        re.search(
            r"generat\w*.{0,60}images?|crea\w*.{0,40}imagen|"
            r"picture_v2|dall-?e|translate.{0,80}(image|ad|anuncio|advert)|"
            r"recreate|regenera|make.{0,40}image|draw.{0,40}|"
            r"anuncio|advertisement|product ad",
            texto, re.I,
        )
    )

    if not email_req:
        _require_warm_or_503()

    ultimo = None
    usados = set()
    for intento in range(6 if quiere_img else 4):
        try:
            allow = ALLOW_COLD or bool(email_req)
            try:
                if email_req and email_req not in usados:
                    sw = _sesion_lista(email_req, allow_login=allow)
                elif quiere_img:
                    # tras cupo/fallo de account_email, rota a otra con cupo
                    sw = _sesion_para_imagen(excluir=usados, allow_login=allow)
                else:
                    sw = _sesion_lista(None, allow_login=allow)
            except Exception:
                if not allow:
                    if quiere_img:
                        # calentar mas ATs en background y 503 claro
                        threading.Thread(
                            target=lambda: warm_now(WARM_TARGET), daemon=True
                        ).start()
                        raise HTTPException(
                            503,
                            "sin cupo de imagen en sesiones calientes; "
                            "POST /gw/warm y reintenta en 20-40s "
                            "(o espera reset diario del plan free).",
                        )
                    _require_warm_or_503()
                raise
            usados.add(sw.email)
            S = sw._cffi()
            headers = sw.headers_base()
            try:
                S.get("https://chatgpt.com/", timeout=20)
                did = S.cookies.get("oai-did") or sw.device_id
                sw.device_id = did
                headers = sw.headers_base()
            except Exception:
                pass

            pointers = []
            for u in imgs_urls:
                uri = _to_data_uri(u, S, headers)
                pointers.append(_upload_image(S, headers, uri))

            S2, headers2, r = _conversar(sw, texto, pointers, conv_prev)
            if r.status_code == 401:
                _invalidar(sw.email, "401 conversation")
                ultimo = "401"
                continue
            if r.status_code == 403:
                ultimo = f"403: {r.text[:120]}"
                _log(f"403 {sw.email}: {r.text[:100]}")
                with _mem_lock:
                    _mem_sess.pop(sw.email, None)
                continue
            if r.status_code == 429:
                ultimo = "429"
                time.sleep(5)
                continue
            if r.status_code != 200:
                ultimo = f"HTTP {r.status_code}: {r.text[:130]}"
                continue

            text, urls, conv_out = _parse_response(
                S2, headers2, r, wait_images=quiere_img
            )
            if quiere_img and _es_cupo_imagen(text) and not urls:
                _marcar_img_agotada(sw.email)
                ultimo = f"cupo imagen {sw.email}"
                continue
            if quiere_img and not urls and not text:
                ultimo = "sin imagen ni texto"
                continue
            # vision/gen: si pide imagen y solo texto de cupo ya rotamos;
            # si pide imagen y hay texto util sin url, devolver (modelo rechazo)
            if stream:
                return _stream_fake(text)
            contenido = text + "".join(f"\n\n![imagen]({u})" for u in urls)
            return {
                "id": f"chatcmpl-{uuid.uuid4().hex[:24]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": "gpt-4o",
                "conversation_id": conv_out,
                "account_email": sw.email,
                "choices": [{"index": 0,
                             "message": {"role": "assistant", "content": contenido},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }
        except HTTPException:
            raise
        except Exception as e:
            ultimo = f"{type(e).__name__}: {e}"
            _log(f"intento {intento + 1} fallo: {ultimo[:140]}")
    if quiere_img and "cupo" in (ultimo or ""):
        raise HTTPException(
            503,
            f"todas las sesiones probaron sin cupo de imagen ({ultimo}). "
            "Calenta cuentas nuevas (POST /jobs/start + /gw/warm) o espera reset.",
        )
    raise HTTPException(502, f"gateway: {ultimo or 'sin sesiones'}")


def _stream_fake(text):
    from fastapi.responses import StreamingResponse
    rid = f"chatcmpl-{uuid.uuid4().hex[:24]}"
    created = int(time.time())

    def gen():
        chunk = 40
        for i in range(0, len(text), chunk):
            delta = text[i:i + chunk]
            yield "data: " + json.dumps({
                "id": rid, "object": "chat.completion.chunk",
                "created": created, "model": "gpt-4o",
                "choices": [{"index": 0, "delta": {"content": delta},
                             "finish_reason": None}],
            }) + "\n\n"
        yield "data: " + json.dumps({
            "id": rid, "object": "chat.completion.chunk", "created": created,
            "model": "gpt-4o",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        }) + "\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


def images_generations(body: dict):
    from fastapi import HTTPException
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        raise HTTPException(400, "prompt requerido")
    # NUNCA OTP aqui (provoca CF 524). Solo memoria ya caliente.
    cands = _candidatos_imagen(solo_calientes=True)
    if not cands:
        threading.Thread(
            target=lambda: warm_now(WARM_TARGET, allow_otp=True), daemon=True
        ).start()
        raise HTTPException(
            503,
            "sin cuentas calientes con cupo de imagen; calentando en background. "
            "POST /gw/warm y reintenta en 30-90s (o POST /jobs/start para cuentas nuevas).",
        )
    urls, ultimo = [], None
    usados = set()
    t0 = time.time()
    for intento in range(min(4, len(cands) + 1)):
        if time.time() - t0 > 80:
            ultimo = (ultimo or "") + " | timeout anti-524"
            break
        try:
            sw = _sesion_para_imagen(excluir=usados, allow_login=False)
            usados.add(sw.email)
            S, headers, r = _conversar(
                sw, f"Please generate one image: {prompt}", [],
                system_hints=["picture_v2"],
            )
            if r.status_code == 401:
                _invalidar(sw.email, "401 images")
                ultimo = "401"
                continue
            if r.status_code == 403:
                ultimo = f"403: {r.text[:100]}"
                with _mem_lock:
                    _mem_sess.pop(sw.email, None)
                continue
            if r.status_code != 200:
                ultimo = f"HTTP {r.status_code}"
                continue
            text, urls, _ = _parse_response(S, headers, r, wait_images=True)
            if urls:
                break
            if _es_cupo_imagen(text):
                _marcar_img_agotada(sw.email)
                ultimo = f"cupo imagen {sw.email}"
                continue
            ultimo = (text or "")[:160] or "sin imagen"
        except RuntimeError as e:
            ultimo = str(e)
            _log(f"images intento {intento + 1}: {ultimo[:120]}")
            break
        except Exception as e:
            ultimo = f"{type(e).__name__}: {e}"
            _log(f"images intento {intento + 1}: {ultimo[:120]}")
            if "401" in ultimo:
                continue
    if not urls:
        code = 503 if ("cupo" in (ultimo or "") or "sin cuentas" in (ultimo or "")) else 502
        raise HTTPException(
            code,
            f"images: {ultimo or 'sin resultado'}. "
            "POST /jobs/start + /gw/warm para cuentas con cupo, o espera reset diario.",
        )
    return {"created": int(time.time()), "data": [{"url": u} for u in urls]}
