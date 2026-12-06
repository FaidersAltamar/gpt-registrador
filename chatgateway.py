"""chatgateway.py — Gateway IA estilo OpenAI con sesiones web persistentes.

Formula probada (de herramientas/refresh_sessions.py y test_definitivo_imagen.py):
chatgpt.com/backend-api solo acepta conversaciones desde una sesion web que hizo
el login completo (cookies + fingerprint). Un access_token desnudo da 403
'Unusual activity'. Por eso el gateway:

  1. Mantiene una sesion curl_cffi(chrome) POR CUENTA, persistida en
     /data/gw_sess/<email>.json (cookies + accessToken + ts).
  2. Si la sesion no existe o expiro (> GW_SESS_TTL_HORAS), hace el flujo
     completo de login passwordless: csrf -> signin -> OTP via Graph API
     (refresh_token de la cuenta) -> validate -> /api/auth/session.
  3. Conversa con esa sesion; 401 => sesion invalidada y re-login.

Endpoints (montados en app.py):
  POST /v1/chat/completions    texto + imagenes de entrada (vision), stream opt.
  POST /v1/images/generations  prompt -> url de imagen
  GET  /v1/models
"""

import json
import os
import re
import time
import uuid
import base64
import sqlite3
import random
import threading
import datetime

import requests
from curl_cffi import requests as cffi_requests

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")
SESS_DIR = os.path.join(DATA_DIR, "gw_sess")

CHAT_TIMEOUT = float(os.getenv("GW_CHAT_TIMEOUT", "420"))
SESS_TTL_H = float(os.getenv("GW_SESS_TTL_HORAS", "96"))
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"

_log_lock = threading.Lock()
_mem_sess = {}          # email -> SesionWeb con Session viva en memoria
_mem_lock = threading.Lock()
_build_lock = threading.Lock()

WARM_TARGET = int(os.getenv("GW_WARM_SESIONES", "3"))


def _prefetch_loop():
    """Mantiene WARM_TARGET sesiones web calientes en background."""
    while True:
        try:
            vivas = [e for e, s in _mem_sess.items() if s.fresca()]
            faltan = max(0, WARM_TARGET - len(vivas))
            if faltan:
                try:
                    email = _pick_account()
                except Exception:
                    time.sleep(60)
                    continue
                if email in _mem_sess:
                    _mem_sess.pop(email, None)
                try:
                    _log(f"warm: preparando sesion {email}")
                    _sesion_lista(email)
                except Exception as e:
                    _log(f"warm fallo {email}: {str(e)[:100]}")
                    time.sleep(20)
        except Exception:
            pass
        time.sleep(30)


def arrancar_en_hilo():
    threading.Thread(target=_prefetch_loop, daemon=True).start()


def _sesion_lista(email):
    """Devuelve SesionWeb viva de memoria o crea/login una nueva."""
    with _mem_lock:
        s = _mem_sess.get(email)
        if s is not None and s.fresca():
            return s
    s = SesionWeb(email)
    if s.at and (time.time() - s.ts) < SESS_TTL_H * 3600:
        # revival desde disco: reconstituir cliente con cookies
        s.cliente()
        try:
            with open(_sess_path(email), "r", encoding="utf-8") as f:
                for k, v in json.load(f).get("cookies", {}).items():
                    s.s.cookies.set(k, v, domain=".chatgpt.com")
            with _mem_lock:
                _mem_sess[email] = s
            return s
        except Exception:
            pass
    with _build_lock:
        # re-check tras esperar el lock (otro hilo pudo loginearla)
        with _mem_lock:
            s2 = _mem_sess.get(email)
            if s2 is not None and s2.fresca():
                return s2
        s.login()
        with _mem_lock:
            _mem_sess[email] = s
        return s


def _log(msg):
    with _log_lock:
        print(f"[gw {datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def _db():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c


# --------------------------------------------------------------- pool cuentas

def _pick_account(email=None):
    c = _db()
    try:
        if email:
            r = c.execute("SELECT email FROM cuentas WHERE email=? AND estado='lista'",
                          (email,)).fetchone()
            if not r:
                raise ValueError(f"'{email}' no esta 'lista'")
            return r["email"]
        r = c.execute("""SELECT email FROM cuentas WHERE estado='lista'
                         ORDER BY RANDOM() LIMIT 1""").fetchone()
        if not r:
            raise RuntimeError("sin sesiones 'lista' disponibles")
        return r["email"]
    finally:
        c.close()


def _creds(email):
    c = _db()
    try:
        r = c.execute("SELECT refresh_token, client_id FROM cuentas WHERE email=?",
                      (email,)).fetchone()
        return (r["refresh_token"], r["client_id"]) if r else (None, None)
    finally:
        c.close()


# --------------------------------------------------------------- sesiones

def _sess_path(email):
    safe = re.sub(r"[^a-z0-9._@-]", "_", email.lower())
    return os.path.join(SESS_DIR, f"{safe}.json")


class SesionWeb:
    def __init__(self, email):
        self.email = email
        self.at = ""
        self.ts = 0.0
        self.proxy_raw = ""      # formato ip:p-u:w de la tabla proxies
        self.s = None            # curl_cffi Session
        self.cargar()

    # -------- persistencia
    def guardar(self):
        os.makedirs(SESS_DIR, exist_ok=True)
        data = {"email": self.email, "at": self.at, "ts": self.ts,
                "proxy_raw": self.proxy_raw,
                "cookies": self.s.cookies.get_dict()}
        tmp = _sess_path(self.email) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, _sess_path(self.email))

    def cargar(self):
        try:
            with open(_sess_path(self.email), "r", encoding="utf-8") as f:
                d = json.load(f)
            self.at = d.get("at", "")
            self.ts = d.get("ts", 0)
            self.proxy_raw = d.get("proxy_raw", "")
        except Exception:
            pass

    def fresca(self):
        return bool(self.at) and self.s is not None and \
            (time.time() - self.ts) < SESS_TTL_H * 3600

    # -------- infraestructura http
    def cliente(self):
        if self.s is None:
            self.s = cffi_requests.Session(impersonate="chrome")
            purl = _proxy_url(self.proxy_raw)
            if purl:
                self.s.proxies = {"http": purl, "https": purl}
        return self.s

    def restaurar_cookies(self):
        """Recrea la session curl_cffi y le inyecta las cookies guardadas."""
        self.cliente()
        for k, v in (json.load(open(_sess_path(self.email), encoding="utf-8"))
                     .get("cookies", {})).items():
            self.s.cookies.set(k, v, domain=".chatgpt.com")

    # -------- login completo (formula refresh_sessions.py)
    def login(self):
        rt, cid = _creds(self.email)
        if not rt:
            raise RuntimeError(f"{self.email}: sin refresh_token en BD")

        # asignar proxy FRESCO en cada intento (la ruleta de proxies públicos
        # quema muchos ante auth.openai.com; reintentar con otro)
        self.proxy_raw = _proxy_asignar(self.email)

        # 1) Graph token (lectura de buzón; va directo, sin proxy)
        gat = requests.post("https://login.live.com/oauth20_token.srf", data={
            "client_id": cid, "grant_type": "refresh_token",
            "refresh_token": rt, "scope": "offline_access Mail.Read"},
            timeout=25).json().get("access_token")
        if not gat:
            raise RuntimeError("no se pudo renovar token Graph")
        GH = {"Authorization": f"Bearer {gat}"}

        # 2) sesión chrome con proxy pegajoso
        self.s = cffi_requests.Session(impersonate="chrome")
        purl = _proxy_url(self.proxy_raw)
        if purl:
            self.s.proxies = {"http": purl, "https": purl}

        # 3) csrf + signin + trigger OTP
        csrf = self.s.get("https://chatgpt.com/api/auth/csrf", timeout=20).json()["csrfToken"]
        au = self.s.post(
            "https://chatgpt.com/api/auth/signin/openai?prompt=login"
            "&screen_hint=login_or_signup&login_hint=" + self.email,
            data={"callbackUrl": "https://chatgpt.com/", "csrfToken": csrf,
                  "json": "true"}, timeout=25).json()["url"]
        self.s.get(au, allow_redirects=True, timeout=30)
        self.s.get("https://auth.openai.com/api/accounts/email-otp/send",
                   headers={"Referer": "https://auth.openai.com/create-account/password"},
                   timeout=25)
        trigger = time.time()

        # 4) leer OTP del buzón (paciencia larga: hasta ~150s)
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(trigger - 5))
        otp = None
        for _ in range(25):
            time.sleep(6)
            for fid in ("inbox", "junkemail"):
                try:
                    msgs = requests.get(
                        f"https://graph.microsoft.com/v1.0/me/mailFolders/{fid}/messages",
                        params={"$top": 3, "$orderby": "receivedDateTime desc",
                                "$filter": f"receivedDateTime ge {cutoff}",
                                "$select": "subject,from,body"},
                        headers=GH, timeout=20).json().get("value", [])
                except Exception:
                    continue
                for m in msgs:
                    if "openai" not in m.get("from", {}).get("emailAddress",
                                                             {}).get("address", "").lower():
                        continue
                    txt = re.sub(r"<[^>]+>", " ",
                                 str(m.get("body", {}).get("content", ""))) + \
                          " " + (m.get("subject") or "")
                    mm = re.search(r"(^|[^0-9])([0-9]{6})([^0-9]|$)", txt)
                    if mm:
                        otp = mm.group(2)
                if otp:
                    break
            if otp:
                break
        if not otp:
            raise RuntimeError("OTP no llegado en 150s")

        # 5) validar OTP y continuar
        rv = self.s.post("https://auth.openai.com/api/accounts/email-otp/validate",
                         json={"code": otp},
                         headers={"Accept": "application/json",
                                  "Referer": "https://auth.openai.com/email-verification"},
                         timeout=30)
        if rv.status_code != 200:
            raise RuntimeError(f"validate HTTP {rv.status_code}")
        try:
            jv = rv.json()
        except Exception:
            jv = {}
        cont = jv.get("continue_url", "")
        if cont:
            try:
                self.s.get(cont if cont.startswith("http")
                           else "https://auth.openai.com" + cont,
                           allow_redirects=True, timeout=30)
            except Exception:
                pass
        time.sleep(2)

        # 6) access token de la sesión
        at = self.s.get("https://chatgpt.com/api/auth/session",
                        timeout=30).json().get("accessToken", "")
        if not at:
            raise RuntimeError("sesion sin accessToken")
        self.at = at
        self.ts = time.time()

        # 6.5) warm-up (formula probada: home + /me ANTES de la primera conversacion)
        try:
            self.s.get("https://chatgpt.com/", timeout=20)
        except Exception:
            pass
        try:
            self.s.get("https://chatgpt.com/backend-api/me",
                       headers={"Authorization": f"Bearer {at}"}, timeout=20)
        except Exception:
            pass

        self.guardar()
        _log(f"login OK {self.email} (proxy {self.proxy_raw.split(':')[0] if self.proxy_raw else '-'})")
        return self


def _proxy_url(raw):
    """ip:puerto:user:pass -> http://user:pass@ip:puerto"""
    if not raw:
        return None
    p = raw.replace("socks5://", "").replace("http://", "").strip().split(":")
    if len(p) >= 4:
        return f"http://{':'.join(p[2:-1])}:{p[-1]}@{p[0]}:{p[1]}"
    if len(p) == 2:
        return f"http://{p[0]}:{p[1]}"
    return raw


def _proxy_asignar(email):
    """Toma el proxy vivo menos usado y lo deja marcado como de esta cuenta."""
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


def _sesion_lista(email):
    """Devuelve SesionWeb lista para conversar (cache disco o login)."""
    with _build_lock:
        s = SesionWeb(email)
        if s.fresca():
            try:
                s.restaurar_cookies()
                return s
            except Exception:
                pass
        s.login()
        return s


def _invalidar(email, motivo):
    try:
        os.remove(_sess_path(email))
    except OSError:
        pass
    c = _db()
    try:
        c.execute("UPDATE cuentas SET estado='error', detalle=?, ts_actualizacion=? "
                  "WHERE email=? AND estado='lista'",
                  (motivo[:300],
                   datetime.datetime.now(datetime.timezone.utc).isoformat(), email))
        c.commit()
    finally:
        c.close()
    _log(f"sesion invalidada {email}: {motivo[:80]}")


# --------------------------------------------------------------- imagenes in

def _to_data_uri(src, s):
    if src.startswith("data:"):
        return src
    r = s.get(src, timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"descarga imagen HTTP {r.status_code}")
    mime = r.headers.get("content-type", "image/png").split(";")[0]
    return f"data:{mime};base64,{base64.b64encode(r.content).decode()}"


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


def _plain(c):
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(p.get("text", "") if isinstance(p, dict) else str(p)
                         for p in c)
    return str(c or "")


# --------------------------------------------------------------- conversar

def _conversar(sw, texto, imgs_uris, conversation_id=None):
    parts = list(imgs_uris) + [texto]
    if len(parts) == 1:
        content = {"content_type": "text", "parts": parts}
    else:
        content = {"content_type": "multimodal_text", "parts": parts}
    payload = {
        "action": "next",
        "messages": [{"id": str(uuid.uuid4()), "author": {"role": "user"},
                      "content": content, "metadata": {}}],
        "parent_message_id": str(uuid.uuid4()),
        "model": "auto",
        "timezone_offset_min": -300,
        "history_and_training_disabled": False,
        "conversation_mode": {"kind": "primary_assistant"},
        "websocket_request_id": str(uuid.uuid4()),
    }
    if conversation_id:
        payload["conversation_id"] = conversation_id
    return sw.cliente().post(
        "https://chatgpt.com/backend-api/conversation", json=payload,
        headers={"Accept": "text/event-stream", "Referer": "https://chatgpt.com/",
                 "Origin": "https://chatgpt.com",
                 "Authorization": f"Bearer {sw.at}"},
        stream=True, timeout=CHAT_TIMEOUT)


def _iter_ev(resp):
    for raw in resp.iter_lines(decode_unicode=True):
        if not raw or not raw.startswith("data: "):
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
    if msg.get("author", {}).get("role") != "assistant":
        return None, [], [], False
    mc = msg.get("content") or {}
    txt, ptrs, urls = [], [], []
    for p in mc.get("parts", []):
        if isinstance(p, str):
            txt.append(p)
        elif isinstance(p, dict) and p.get("content_type") == "image_asset_pointer":
            ptrs.append(p)
    atts = (msg.get("metadata") or {}).get("attachments") or []
    for a in atts:
        if a.get("url"):
            urls.append(a["url"])
    cum = "".join(txt)
    fin = msg.get("status") == "finished_successfully"
    return cum, ptrs, urls, fin


# --------------------------------------------------------------- handlers

def models():
    ids = ["gpt-4o", "gpt-4o-mini", "gpt-4", "gpt-3.5-turbo", "dall-e-3"]
    return {"object": "list",
            "data": [{"id": i, "object": "model", "owned_by": "gpt-gateway"}
                     for i in ids]}


def chat(body: dict):
    from fastapi import HTTPException
    stream = bool(body.get("stream"))
    email_req = body.get("account_email")
    conv_prev = body.get("conversation_id")
    texto, imgs_urls = _parse_messages(body.get("messages"))

    ultimo = None
    for intento in range(4):
        try:
            email = _pick_account(email_req)
            sw = _sesion_lista(email)
            if not imgs_urls:
                uris = []
            else:
                uris = [_to_data_uri(u, sw.cliente()) for u in imgs_urls]
            r = _conversar(sw, texto, uris, conv_prev)
            if r.status_code == 401:
                _invalidar(email, "401 en conversation")
                ultimo = "401 sesion"
                continue
            if r.status_code == 403:
                _invalidar(email, f"403 conversation: {r.text[:120]}")
                ultimo = "403 conversation"
                continue
            if r.status_code == 429:
                ultimo = "429 rate limit"
                time.sleep(8)
                continue
            if r.status_code != 200:
                ultimo = f"HTTP {r.status_code}: {r.text[:150]}"
                continue

            if stream:
                return _stream(r, sw.email)
            return _acumular(r, sw.email)
        except RuntimeError as e:
            ultimo = str(e)
            _log(f"intento {intento+1} fallo: {ultimo[:140]}")
            if "OTP" in ultimo or "Graph" in ultimo:
                break
        except Exception as e:
            ultimo = f"{type(e).__name__}: {e}"
            _log(f"intento {intento+1} fallo: {ultimo[:140]}")
    raise HTTPException(502, f"gateway: {ultimo or 'sin sesiones'}")


def _acumular(resp, email):
    from fastapi import HTTPException
    prev, urls, conv_out, t0 = "", [], None, time.time()
    for tipo, ev in _iter_ev(resp):
        if tipo == "error":
            raise HTTPException(502, f"chatgpt: {json.dumps(ev)[:180]}")
        conv_out = ev.get("conversation_id") or conv_out
        cum, ptrs, urls_ev, fin = _extraer(ev)
        if cum and len(cum) > len(prev):
            prev = cum
        urls.extend(u for u in urls_ev if u not in urls)
        if fin and (prev or urls):
            break
        if time.time() - t0 > CHAT_TIMEOUT:
            break
    contenido = prev + "".join(f"\n\n![imagen]({u})" for u in urls)
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:24]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": "gpt-4o",
        "conversation_id": conv_out,
        "account_email": email,
        "choices": [{"index": 0,
                     "message": {"role": "assistant", "content": contenido},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def _stream(resp, email):
    from fastapi.responses import StreamingResponse
    rid = f"chatcmpl-{uuid.uuid4().hex[:24]}"
    created = int(time.time())

    def gen():
        prev, t0 = "", time.time()
        try:
            for tipo, ev in _iter_ev(resp):
                if tipo == "error":
                    break
                cum, _, _, fin = _extraer(ev)
                if cum and len(cum) > len(prev):
                    delta = cum[len(prev):]
                    prev = cum
                    yield "data: " + json.dumps({
                        "id": rid, "object": "chat.completion.chunk",
                        "created": created, "model": "gpt-4o",
                        "choices": [{"index": 0, "delta": {"content": delta},
                                     "finish_reason": None}]}) + "\n\n"
                if fin and prev:
                    break
                if time.time() - t0 > CHAT_TIMEOUT:
                    break
            yield "data: " + json.dumps({
                "id": rid, "object": "chat.completion.chunk", "created": created,
                "model": "gpt-4o",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
            }) + "\n\n"
            yield "data: [DONE]\n\n"
        except Exception as e:
            yield f"data: {json.dumps({'error': {'message': str(e)[:180]}})}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


def images_generations(body: dict):
    from fastapi import HTTPException
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        raise HTTPException(400, "prompt requerido")
    n = int(body.get("n", 1))
    urls, ultimo = [], None
    for _ in range(max(1, n)):
        for intento in range(2):
            try:
                email = _pick_account()
                sw = _sesion_lista(email)
                r = _conversar(sw, f"Please generate one image: {prompt}", [])
                if r.status_code in (401, 403):
                    _invalidar(email, f"{r.status_code} images")
                    continue
                if r.status_code != 200:
                    ultimo = f"HTTP {r.status_code}"
                    continue
                prev, t0 = "", time.time()
                for tipo, ev in _iter_ev(r):
                    if tipo == "error":
                        raise RuntimeError(json.dumps(ev)[:160])
                    cum, _, urls_ev, fin = _extraer(ev)
                    if cum and len(cum) > len(prev):
                        prev = cum
                    urls.extend(u for u in urls_ev if u not in urls)
                    if fin and urls:
                        break
                    if time.time() - t0 > CHAT_TIMEOUT:
                        break
                if urls:
                    break
                ultimo = prev[:160] or "sin imagen en respuesta"
            except Exception as e:
                ultimo = f"{type(e).__name__}: {e}"
    if not urls:
        raise HTTPException(502, f"images: {ultimo or 'sin resultado'}")
    return {"created": int(time.time()), "data": [{"url": u} for u in urls]}
