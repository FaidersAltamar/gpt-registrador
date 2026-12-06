"""chatgateway.py — Gateway IA estilo OpenAI reutilizando sesiones de registro.

Arquitectura (final, probada):
  El auto_worker registra cuentas con httpx.Client (flujo _flujo_registro de
  app.py) y funciona ~50%. Al tener exito, llama guardar_sesion_post_registro()
  que persiste cookies + proxy + access_token en /data/gw_sess/<email>.json.
  El gateway CONSUME esas sesiones: httpx.Client con el MISMO proxy y las
  MISMAS cookies => la sesion que acaba de crear la cuenta es la que conversa.
  Si no hay sesion cached, hace login completo espejando _flujo_registro.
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
import httpx

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")
SESS_DIR = os.path.join(DATA_DIR, "gw_sess")

CHAT_TIMEOUT = float(os.getenv("GW_CHAT_TIMEOUT", "420"))
SESS_TTL_H = float(os.getenv("GW_SESS_TTL_HORAS", "96"))
WARM_TARGET = int(os.getenv("GW_WARM_SESIONES", "3"))
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"

_mem_sess = {}
_mem_lock = threading.Lock()
_build_lock = threading.Lock()


def _log(msg):
    print(f"[gw {datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def _db():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c


# --------------------------------------------------------------- captura

def guardar_sesion_post_registro(email, access_token, cookies, proxy_raw):
    """Llamado por app.py tras registrar OK: congela la sesion ganadora."""
    os.makedirs(SESS_DIR, exist_ok=True)
    sw = SesionWeb(email)
    sw.at = access_token
    sw.ts = time.time()
    sw.proxy_raw = proxy_raw or ""
    sw.cookies = dict(cookies or {})
    sw.guardar()
    _log(f"sesion capturada de registro: {email}")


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
        # preferir cuentas con sesion guardada en disco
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
        r = c.execute("SELECT refresh_token, client_id FROM cuentas WHERE email=?",
                      (email,)).fetchone()
        return (r["refresh_token"], r["client_id"]) if r else (None, None)
    finally:
        c.close()


def _proxy_url(raw):
    if not raw:
        return None
    p = raw.replace("socks5://", "").replace("http://", "").strip().split(":")
    if len(p) >= 4:
        return f"http://{':'.join(p[2:-1])}:{p[-1]}@{p[0]}:{p[1]}"
    if len(p) == 2:
        return f"http://{p[0]}:{p[1]}"
    return raw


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
        self.cargar()

    def cargar(self):
        try:
            with open(_sess_path(self.email), "r", encoding="utf-8") as f:
                d = json.load(f)
            self.at = d.get("at", "")
            self.ts = d.get("ts", 0)
            self.proxy_raw = d.get("proxy_raw", "")
            self.cookies = d.get("cookies", {})
        except Exception:
            pass

    def guardar(self):
        os.makedirs(SESS_DIR, exist_ok=True)
        data = {"email": self.email, "at": self.at, "ts": self.ts,
                "proxy_raw": self.proxy_raw, "cookies": self.cookies}
        tmp = _sess_path(self.email) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, _sess_path(self.email))

    def fresca(self):
        return bool(self.at) and self.cookies and \
            (time.time() - self.ts) < SESS_TTL_H * 3600

    def cliente(self):
        """httpx.Client identico al del registro (mismo proxy+cookies+UA)."""
        purl = _proxy_url(self.proxy_raw)
        cli = httpx.Client(proxy=purl, timeout=CHAT_TIMEOUT,
                           follow_redirects=True,
                           headers={"User-Agent": UA})
        for k, v in self.cookies.items():
            cli.cookies.set(k, v, domain=".chatgpt.com")
        return cli


def _sesion_lista(email=None):
    """SesionWeb lista: memoria -> disco -> login nuevo."""
    if email:
        with _mem_lock:
            s = _mem_sess.get(email)
            if s and s.fresca():
                return s
        s = SesionWeb(email)
        if s.fresca():
            with _mem_lock:
                _mem_sess[email] = s
            return s
        s = login(email)
        with _mem_lock:
            _mem_sess[s.email] = s
        return s
    # sin email: preferir memoria caliente
    with _mem_lock:
        vivas = [s for s in _mem_sess.values() if s.fresca()]
        if vivas:
            return random.choice(vivas)
    email = _pick_account()
    return _sesion_lista(email)


def login(email):
    """Login espejando _flujo_registro. Prueba hasta 4 proxies distintos."""
    rt, cid = _creds(email)
    if not rt:
        raise RuntimeError(f"{email}: sin refresh_token en BD")

    ultimo_err = None
    for intento_px in range(4):
        proxy_raw = _proxy_asignar()
        purl = _proxy_url(proxy_raw)
        try:
            sw = _login_con_proxy(email, rt, cid, proxy_raw, purl)
            if sw:
                return sw
        except _Validate403 as e:
            ultimo_err = e
            _log(f"login {email}: validate 403 con proxy "
                 f"{proxy_raw.split(':')[0] if proxy_raw else '-'}; probando otro")
            continue
        except Exception as e:
            ultimo_err = e
            _log(f"login {email} fallo: {str(e)[:100]}")
            continue
    raise ultimo_err or RuntimeError("login agotado")


class _Validate403(Exception):
    pass


def _login_con_proxy(email, rt, cid, proxy_raw, purl):
    """Un intento de login completo con un proxy dado. Devuelve SesionWeb."""

    # Graph directo (sin proxy, igual que _flujo_registro usa http proxy?
    # _flujo_registro usa el proxy para TODO; espejamos)
    http = httpx.Client(proxy=purl, timeout=30, follow_redirects=True,
                        headers={"User-Agent": UA})

    tok = http.post("https://login.live.com/oauth20_token.srf",
                    data={"client_id": cid, "grant_type": "refresh_token",
                          "refresh_token": rt,
                          "scope": "offline_access Mail.Read"})
    if tok.status_code != 200:
        raise RuntimeError(f"refresh_token invalido ({tok.status_code})")
    GH = {"Authorization": "Bearer " + tok.json()["access_token"]}

    csrf = http.get("https://chatgpt.com/api/auth/csrf").json().get("csrfToken")
    if not csrf:
        raise RuntimeError("sin csrf")
    au = http.post("https://chatgpt.com/api/auth/signin/openai",
                   params={"prompt": "login", "screen_hint": "login_or_signup",
                           "login_hint": email},
                   data={"callbackUrl": "https://chatgpt.com/",
                         "csrfToken": csrf, "json": "true"}).json().get("url")
    if not au:
        raise RuntimeError("sin authorize url")
    http.get(au)
    time.sleep(random.uniform(2, 4))
    http.get("https://auth.openai.com/api/accounts/email-otp/send",
             headers={"Referer": "https://auth.openai.com/create-account/password"})

    trigger = time.time()
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(trigger - 5))
    otp = None
    for _ in range(25):
        time.sleep(6)
        for fid in ("inbox", "junkemail"):
            try:
                msgs = http.get(
                    f"https://graph.microsoft.com/v1.0/me/mailFolders/{fid}/messages",
                    params={"$top": 3, "$orderby": "receivedDateTime desc",
                            "$filter": f"receivedDateTime ge {cutoff}",
                            "$select": "subject,from,body"},
                    headers=GH).json().get("value", [])
            except Exception:
                continue
            for m in msgs:
                de = m.get("from", {}).get("emailAddress", {}).get("address", "")
                if "openai" in de.lower():
                    cuerpo = re.sub(r"<[^>]+>", " ",
                                    str(m.get("body", {}).get("content", "")))
                    mm = re.search(r"(^|[^0-9])([0-9]{6})([^0-9]|$)",
                                   cuerpo + " " + (m.get("subject") or ""))
                    if mm:
                        otp = mm.group(2)
            if otp:
                break
        if otp:
            break
    if not otp:
        raise RuntimeError("OTP no llegado en 150s")

    val = http.post("https://auth.openai.com/api/accounts/email-otp/validate",
                    json={"code": otp},
                    headers={"Accept": "application/json",
                             "Referer": "https://auth.openai.com/email-verification"})
    if val.status_code != 200:
        raise _Validate403(f"validate {val.status_code}")
    try:
        cont = val.json().get("continue_url", "")
    except Exception:
        cont = ""
    if cont:
        try:
            http.get(cont if cont.startswith("http")
                     else "https://auth.openai.com" + cont)
        except Exception:
            pass
    time.sleep(2)

    ses = http.get("https://chatgpt.com/api/auth/session").json()
    at = ses.get("accessToken", "")
    if not at:
        raise RuntimeError("sesion vacia")

    sw = SesionWeb(email)
    sw.at = at
    sw.ts = time.time()
    sw.proxy_raw = proxy_raw
    sw.cookies = dict(http.cookies)
    sw.guardar()
    _log(f"login OK {email} (proxy {proxy_raw.split(':')[0] if proxy_raw else '-'})")
    return sw


def _invalidar(email, motivo):
    try:
        os.remove(_sess_path(email))
    except OSError:
        pass
    with _mem_lock:
        _mem_sess.pop(email, None)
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


# --------------------------------------------------------------- warmer

def _prefetch_loop():
    backoff = 20
    while True:
        try:
            with _mem_lock:
                vivas = sum(1 for s in _mem_sess.values() if s.fresca())
            if vivas < WARM_TARGET:
                email = _pick_account()
                try:
                    _log(f"warm: preparando sesion {email}")
                    _sesion_lista(email)
                    backoff = 20       # exito: resetear backoff
                except Exception as e:
                    _log(f"warm fallo {email}: {str(e)[:100]}")
                    backoff = min(backoff * 2, 600)   # hasta 10 min de pausa
                    time.sleep(backoff)
                    continue
        except Exception:
            pass
        time.sleep(backoff)


def arrancar_en_hilo():
    threading.Thread(target=_prefetch_loop, daemon=True).start()


# --------------------------------------------------------------- parse

def _plain(c):
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(p.get("text", "") if isinstance(p, dict) else str(p)
                         for p in c)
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


def _to_data_uri(src, cli):
    if src.startswith("data:"):
        return src
    r = cli.get(src)
    if r.status_code != 200:
        raise RuntimeError(f"descarga imagen HTTP {r.status_code}")
    mime = r.headers.get("content-type", "image/png").split(";")[0]
    return f"data:{mime};base64,{base64.b64encode(r.content).decode()}"


# --------------------------------------------------------------- conversar

def _conversar(sw, texto, uris, conversation_id=None):
    parts = list(uris) + [texto]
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
    cli = sw.cliente()
    r = cli.post("https://chatgpt.com/backend-api/conversation", json=payload,
                 headers={"Accept": "text/event-stream",
                          "Referer": "https://chatgpt.com/",
                          "Origin": "https://chatgpt.com",
                          "Authorization": f"Bearer {sw.at}"},
                 timeout=CHAT_TIMEOUT)
    return cli, r


def _iter_ev(r):
    for raw in r.iter_lines():
        if not raw or not raw.startswith("data: "):
            continue
        d = raw[6:] if isinstance(raw, str) else raw.decode()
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
    txt, urls = [], []
    for p in mc.get("parts", []):
        if isinstance(p, str):
            txt.append(p)
    atts = (msg.get("metadata") or {}).get("attachments") or []
    for a in atts:
        if a.get("url"):
            urls.append(a["url"])
    cum = "".join(txt)
    fin = msg.get("status") == "finished_successfully"
    return cum, [], urls, fin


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
            sw = _sesion_lista(email_req)
            cli = sw.cliente()
            uris = [_to_data_uri(u, cli) for u in imgs_urls]
            cli, r = _conversar(sw, texto, uris, conv_prev)
            if r.status_code == 401:
                _invalidar(sw.email, "401 conversation")
                ultimo = "401"
                continue
            if r.status_code == 403:
                _invalidar(sw.email, f"403: {r.text[:120]}")
                ultimo = "403"
                continue
            if r.status_code == 429:
                ultimo = "429"
                time.sleep(8)
                continue
            if r.status_code != 200:
                ultimo = f"HTTP {r.status_code}: {r.text[:130]}"
                continue
            if stream:
                return _stream(r)
            return _acumular(r, sw.email)
        except Exception as e:
            ultimo = f"{type(e).__name__}: {e}"
            _log(f"intento {intento+1} fallo: {ultimo[:140]}")
    raise HTTPException(502, f"gateway: {ultimo or 'sin sesiones'}")


def _acumular(r, email):
    from fastapi import HTTPException
    prev, urls, conv_out, t0 = "", [], None, time.time()
    for tipo, ev in _iter_ev(r):
        if tipo == "error":
            raise HTTPException(502, f"chatgpt: {json.dumps(ev)[:180]}")
        conv_out = ev.get("conversation_id") or conv_out
        cum, _, urls_ev, fin = _extraer(ev)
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


def _stream(r):
    from fastapi.responses import StreamingResponse
    rid = f"chatcmpl-{uuid.uuid4().hex[:24]}"
    created = int(time.time())

    def gen():
        prev, t0 = "", time.time()
        try:
            for tipo, ev in _iter_ev(r):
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
    urls, ultimo = [], None
    for intento in range(3):
        try:
            sw = _sesion_lista()
            _, r = _conversar(sw, f"Please generate one image: {prompt}", [])
            if r.status_code in (401, 403):
                _invalidar(sw.email, f"{r.status_code} images")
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
