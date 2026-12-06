"""chatgateway.py — Gateway de consumo de IA estilo OpenAI sobre sesiones ChatGPT.

Expuesto via app.py:
  POST /v1/chat/completions   -> texto e imagen de entrada (vision), texto de salida
  POST /v1/images/generations -> prompt -> imagen generada (URL)
  GET  /v1/models             -> modelos virtuales soportados

Traduce mensajes estilo OpenAI al protocolo interno de chatgpt.com
(/backend-api/conversation, SSE) usando access_tokens del pool 'lista'.
Selecciona automaticamente sesion + proxy vivo por peticion; si una sesion
responde 401/403 se marca 'error' y rota.

Extensión: el cuerpo puede incluir "account_email" para fijar una cuenta
concreta (necesario si se mantiene conversacion con conversation_id).
"""

import json
import time
import uuid
import base64
import random
import sqlite3
import threading
import datetime
import os

import requests

try:
    from curl_cffi import requests as cffi_requests
    HAS_CFFI = True
except ImportError:
    HAS_CFFI = False

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")

CHAT_TIMEOUT = float(os.getenv("GW_CHAT_TIMEOUT", "240"))
WARMUP = os.getenv("GW_WARMUP", "1") in ("1", "true", "True")

_lock = threading.Lock()
_cycle_idx = 0

MODELS = ["gpt-4o", "gpt-4o-mini", "gpt-4", "gpt-3.5-turbo", "dall-e-3"]

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def _log(msg):
    print(f"[gw {datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def _db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


# ------------------------------------------------------------- pool sesiones

def _pick_session(email=None):
    """Devuelve (email, access_token). Rotacion round-robin entre 'lista'."""
    global _cycle_idx
    c = _db()
    try:
        if email:
            r = c.execute("SELECT email, access_token FROM cuentas "
                          "WHERE email=? AND estado='lista'", (email,)).fetchone()
            if not r:
                raise ValueError(f"account_email '{email}' no esta en estado 'lista'")
            return r["email"], r["access_token"]
        rows = c.execute("SELECT email, access_token FROM cuentas "
                         "WHERE estado='lista' ORDER BY ts_registro DESC").fetchall()
    finally:
        c.close()
    if not rows:
        raise RuntimeError("sin sesiones 'lista': importa cuentas y espera registros")
    with _lock:
        idx = _cycle_idx % len(rows)
        _cycle_idx += 1
    return rows[idx]["email"], rows[idx]["access_token"]


def _pick_proxy():
    c = _db()
    try:
        r = c.execute("SELECT proxy FROM proxies WHERE vivo=1 "
                      "ORDER BY usos ASC, RANDOM() LIMIT 1").fetchone()
    finally:
        c.close()
    if not r:
        return None
    partes = r["proxy"].replace("socks5://", "").replace("http://", "").strip().split(":")
    if len(partes) >= 4:
        ip, port = partes[0], partes[1]
        u, w = ":".join(partes[2:-1]), partes[-1]
        return f"http://{u}:{w}@{ip}:{port}"
    if len(partes) == 2:
        return f"http://{partes[0]}:{partes[1]}"
    return r["proxy"]


def _marcar_proxy_url(purl, ok):
    if not purl:
        return
    c = _db()
    try:
        bare = purl.split("@")[-1]  # ip:port (aprox) — no crítico si no matchea
        if ok:
            c.execute("UPDATE proxies SET usos=usos+1 WHERE vivo=1 AND proxy LIKE ?",
                      (f"%{bare}%",))
        else:
            c.execute("UPDATE proxies SET vivo=0, ultimo_error='gw-fallo' "
                      "WHERE vivo=1 AND proxy LIKE ?", (f"%{bare}%",))
        c.commit()
    finally:
        c.close()


def _marcar_sesion_mala(email, motivo):
    c = _db()
    try:
        c.execute("UPDATE cuentas SET estado='error', detalle=?, ts_actualizacion=? "
                  "WHERE email=? AND estado='lista'",
                  (motivo[:300], datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   email))
        c.commit()
    finally:
        c.close()


# ------------------------------------------------------------- clientes http

_SESSION_CACHE = {}          # email -> cffi session con cookies persistentes
_CACHE_LOCK = threading.Lock()


class _Cli:
    """Cliente HTTP sobre curl_cffi (fingerprint Chrome) con cookies persistentes
    por cuenta. Es la formula probada contra 'Unusual activity':
    la misma sesion que auto hiso el login es la que habla con backend-api."""

    def __init__(self, proxy, email=None):
        self.proxy = proxy
        self.email = email
        self.mode = "cffi" if HAS_CFFI else "requests"
        self.s = self._nueva()

    def _nueva(self):
        if HAS_CFFI:
            s = cffi_requests.Session(impersonate="chrome")
        else:
            s = requests.Session()
            s.headers.update({"User-Agent": UA})
        if self.proxy:
            s.proxies = {"http": self.proxy, "https": self.proxy}
        return s

    @property
    def s(self):
        return self._s

    @s.setter
    def s(self, val):
        self._s = val

    def get(self, url, **kw):
        kw.setdefault("timeout", CHAT_TIMEOUT)
        return self._s.get(url, **kw)

    def post(self, url, **kw):
        kw.setdefault("timeout", CHAT_TIMEOUT)
        return self._s.post(url, **kw)

    def put(self, url, **kw):
        kw.setdefault("timeout", CHAT_TIMEOUT)
        return self._s.put(url, **kw)

    def upgrade_if_cf(self, resp):
        """Con curl_cffi primario apenas hay CF challenge; si ocurre, sesion nueva."""
        if resp.status_code != 403 or self.mode != "cffi":
            return resp
        self._s = self._nueva()
        return None  # senal para reintentar


# ------------------------------------------------------------ imagenes

def _png_size(b):
    if len(b) > 24 and b[:8] == b"\x89PNG\r\n\x1a\n":
        import struct
        w, h = struct.unpack(">II", b[16:24])
        return w, h
    return None


def _jpeg_size(b):
    if len(b) > 4 or b[:2] != b"\xff\xd8":
        i = 2
        while i + 9 < len(b):
            if b[i] != 0xFF:
                i += 1
                continue
            marker = b[i + 1]
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                import struct
                h, w = struct.unpack(">HH", b[i + 5:i + 9])
                return w, h
            seg = int.from_bytes(b[i + 2:i + 4], "big") if i + 4 <= len(b) else 0
            i += 2 + max(seg, 2)
    return None


def _dims(b):
    return _png_size(b) or _jpeg_size(b) or (1024, 1024)


def _to_data_uri(src, cli):
    """URL http(s) o data:; devuelve (data_uri, bytes)."""
    if src.startswith("data:"):
        head, _, b64 = src.partition(",")
        raw = base64.b64decode(b64)
        return src, raw
    r = cli.get(src)
    if r.status_code != 200:
        raise RuntimeError(f"descarga imagen {src[:60]} HTTP {r.status_code}")
    raw = r.content
    mime = r.headers.get("content-type", "image/png").split(";")[0]
    return f"data:{mime};base64,{base64.b64encode(raw).decode()}", raw


def _upload_image(cli, at, fname, raw):
    """Sube imagen al file-service de ChatGPT y devuelve asset pointer dict."""
    dims = _dims(raw)
    size = len(raw)
    r = cli.post(
        "https://chatgpt.com/backend-api/files",
        json={"file_name": fname, "file_size": size, "usecase": "context"},
        headers=_hdr(at, json_body=True),
    )
    if r.status_code != 200:
        raise RuntimeError(f"/files HTTP {r.status_code}: {r.text[:150]}")
    info = r.json()
    file_id, upload_url = info["file_id"], info["upload_url"]
    pu = cli.put(upload_url, data=raw,
                 headers={"Content-Type": "application/octet-stream",
                          "x-ms-blob-type": "BlockBlob"})
    if pu.status_code not in (200, 201):
        raise RuntimeError(f"PUT upload HTTP {pu.status_code}")
    return {
        "content_type": "image_asset_pointer",
        "asset_pointer": f"file-service://{file_id}",
        "size_bytes": size,
        "width": dims[0], "height": dims[1],
    }


def _hdr(at, json_body=False, stream=False):
    h = {
        "Authorization": f"Bearer {at}",
        "User-Agent": UA,
        "Referer": "https://chatgpt.com/",
        "Origin": "https://chatgpt.com",
        "Accept": "text/event-stream" if stream else "application/json",
    }
    if json_body:
        h["Content-Type"] = "application/json"
    return h


# ------------------------------------------------------------ parsing openai

def _parse_messages(messages):
    """Extrae (texto_acumulado, [imagenes]) de messages OpenAI."""
    textos, imgs = [], []
    for m in messages or []:
        role = m.get("role")
        if role == "system":
            textos.insert(0, "(instrucciones) " + _plain(m.get("content")))
        elif role in ("user", "assistant"):
            textos.append(_plain(m.get("content")))
        cont = m.get("content")
        if isinstance(cont, list):
            for p in cont:
                if isinstance(p, dict) and p.get("type") == "image_url":
                    u = (p.get("image_url") or {}).get("url", "")
                    if u:
                        imgs.append(u)
    return "\n\n".join(textos[-30:]) or "hello", imgs[:4]


def _plain(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        partes = []
        for p in content:
            if isinstance(p, str):
                partes.append(p)
            elif isinstance(p, dict) and p.get("type") == "text":
                partes.append(p.get("text", ""))
        return "\n".join(partes)
    return str(content or "")


# ------------------------------------------------------------ ciclo chatgpt

def _run_conversation(cli, at, texto, pointers, conversation_id=None):
    """POST /backend-api/conversation y devuelve generador de eventos SSE dicts."""
    parts = list(pointers)
    parts.append(texto)
    content = parts[0] if (len(parts) == 1 and isinstance(parts[0], str)) else \
        {"content_type": "multimodal_text", "parts": parts}
    if isinstance(content, str):
        content = {"content_type": "text", "parts": [texto]}
    payload = {
        "action": "next",
        "messages": [{
            "id": str(uuid.uuid4()),
            "author": {"role": "user"},
            "content": content,
            "metadata": {},
        }],
        "parent_message_id": str(uuid.uuid4()),
        "model": "auto",
        "timezone_offset_min": -300,
        "history_and_training_disabled": False,
        "conversation_mode": {"kind": "primary_assistant"},
        "websocket_request_id": str(uuid.uuid4()),
    }
    if conversation_id:
        payload["conversation_id"] = conversation_id

    r = cli.post("https://chatgpt.com/backend-api/conversation",
                 json=payload, headers=_hdr(at, json_body=True, stream=True),
                 stream=True)
    if r.status_code == 403:
        if cli.upgrade_if_cf(r) is None:
            r = cli.post("https://chatgpt.com/backend-api/conversation",
                         json=payload, headers=_hdr(at, json_body=True, stream=True),
                         stream=True)
    if r.status_code == 401:
        raise _SesionMala("access_token invalido/expirado (401)")
    if r.status_code == 429:
        raise _SesionMala("rate limit 429 en la sesion")
    if r.status_code != 200:
        raise RuntimeError(f"conversation HTTP {r.status_code}: {r.text[:200]}")
    return r


class _SesionMala(Exception):
    pass


def _iter_events(resp):
    """Itera eventos SSE -> (tipo, data_dict)."""
    for raw in resp.iter_lines(decode_unicode=True):
        if not raw or not raw.startswith("data: "):
            continue
        dato = raw[6:]
        if dato == "[DONE]":
            break
        try:
            ev = json.loads(dato)
        except Exception:
            continue
        if ev.get("error"):
            yield "error", ev["error"]
            continue
        yield "evento", ev


def _extract(ev):
    """De un evento devuelve (cumulado_texto, imagenes_ptrs, attachments, terminado)."""
    msg = ev.get("message") or {}
    if msg.get("author", {}).get("role") != "assistant":
        return None, [], [], False
    mc = msg.get("content") or {}
    textos, ptrs = [], []
    for p in mc.get("parts", []):
        if isinstance(p, str):
            textos.append(p)
        elif isinstance(p, dict) and p.get("content_type") == "image_asset_pointer":
            ptrs.append(p)
    cumulado = "".join(textos) if mc.get("content_type") == "text" else \
        "\n".join(t for t in textos if t)
    atts = (msg.get("metadata") or {}).get("attachments") or []
    fin = msg.get("status") == "finished_successfully" or msg.get("end_turn") is True
    return cumulado, ptrs, atts, fin


# ------------------------------------------------------------ handlers

def models():
    return {"object": "list", "data": [
        {"id": m, "object": "model", "owned_by": "gpt-gateway"} for m in MODELS]}


def chat(body: dict):
    """POST /v1/chat/completions. Devuelve JSON OpenAI o StreamingResponse-like dict."""
    stream = bool(body.get("stream"))
    email_req = body.get("account_email")
    conversation_id = body.get("conversation_id")
    texto, imgs_urls = _parse_messages(body.get("messages"))

    intentos = 0
    ultimo_error = None
    while intentos < 3:
        intentos += 1
        email, at = _pick_session(email_req)
        proxy = _pick_proxy()
        cli = _Cli(proxy, email=email)
        try:
            if WARMUP:
                try:
                    w = cli.get("https://chatgpt.com/")
                    if w.status_code == 403:
                        cli.upgrade_if_cf(w)
                    cli.get("https://chatgpt.com/backend-api/me",
                            headers=_hdr(at))
                except Exception:
                    pass

            # subir imagenes si hay
            pointers = []
            for i, src in enumerate(imgs_urls):
                uri, raw = _to_data_uri(src, cli)
                fn = f"img{i}_{int(time.time())}.png"
                pointers.append(_upload_image(cli, at, fn, raw))

            if stream:
                return _chat_stream(cli, at, email, texto, pointers, conversation_id)

            r = _run_conversation(cli, at, texto, pointers, conversation_id)
            prev, imagenes, atts = "", [], []
            started = time.time()
            conv_out = None
            for tipo, ev in _iter_events(r):
                if tipo == "error":
                    raise RuntimeError(f"chatgpt error: {json.dumps(ev)[:200]}")
                conv_out = ev.get("conversation_id") or conv_out
                cum, ptrs, atts_ev, fin = _extract(ev)
                if cum is not None and len(cum) > len(prev):
                    prev = cum
                if atts_ev:
                    atts = atts_ev
                if ptrs:
                    imagenes = ptrs
                if fin and (prev or imagenes):
                    break
                if time.time() - started > CHAT_TIMEOUT:
                    break

            _marcar_proxy_url(proxy, True)
            contenido = prev
            for a in atts:
                u = a.get("url")
                if u:
                    contenido += f"\n\n![imagen]({u})"
            for p in imagenes:
                ap = p.get("asset_pointer", "")
                if ap.startswith("sediment://"):
                    fid = ap.split("//")[-1]
                    contenido += f"\n\n![imagen](https://files.oaiusercontent.com/file-{fid})"
            return {
                "id": f"chatcmpl-{uuid.uuid4().hex[:24]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": body.get("model", "gpt-4o"),
                "conversation_id": conv_out,
                "account_email": email,
                "choices": [{"index": 0,
                             "message": {"role": "assistant", "content": contenido},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }
        except _SesionMala as e:
            _marcar_sesion_mala(email, str(e))
            ultimo_error = str(e)
            _log(f"{email} sesion mala: {e}; rotando")
            if email_req:
                break
            continue
        except Exception as e:
            _marcar_proxy_url(proxy, False)
            ultimo_error = f"{type(e).__name__}: {e}"
            _log(f"intento {intentos} fallo: {ultimo_error[:160]}")
    from fastapi import HTTPException
    raise HTTPException(502, f"gateway: {ultimo_error or 'sin sesiones'}")


def _chat_stream(cli, at, email, texto, pointers, conversation_id):
    """Devuelve StreamingResponse en formato chunk OpenAI."""
    from fastapi.responses import StreamingResponse
    rid = f"chatcmpl-{uuid.uuid4().hex[:24]}"
    created = int(time.time())

    def gen():
        try:
            r = _run_conversation(cli, at, texto, pointers, conversation_id)
            prev = ""
            started = time.time()
            for tipo, ev in _iter_events(r):
                if tipo == "error":
                    break
                cum, ptrs, atts, fin = _extract(ev)
                if cum and len(cum) > len(prev):
                    delta = cum[len(prev):]
                    prev = cum
                    yield "data: " + json.dumps({
                        "id": rid, "object": "chat.completion.chunk",
                        "created": created, "model": "gpt-4o",
                        "choices": [{"index": 0,
                                     "delta": {"content": delta},
                                     "finish_reason": None}]
                    }) + "\n\n"
                if fin and (prev or atts):
                    break
                if time.time() - started > CHAT_TIMEOUT:
                    break
            yield "data: " + json.dumps({
                "id": rid, "object": "chat.completion.chunk",
                "created": created, "model": "gpt-4o",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
            }) + "\n\n"
            yield "data: [DONE]\n\n"
        except Exception as e:
            yield "data: " + json.dumps({
                "error": {"message": str(e)[:200]}}) + "\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


def images_generations(body: dict):
    """POST /v1/images/generations {prompt} -> {data:[{url}]}."""
    prompt = (body.get("prompt") or "").strip()
    if not prompt:
        from fastapi import HTTPException
        raise HTTPException(400, "prompt requerido")
    intentos, ultimo = 0, None
    while intentos < 3:
        intentos += 1
        email, at = _pick_session()
        proxy = _pick_proxy()
        cli = _Cli(proxy, email=email)
        try:
            if WARMUP:
                try:
                    w = cli.get("https://chatgpt.com/")
                    if w.status_code == 403:
                        cli.upgrade_if_cf(w)
                    cli.get("https://chatgpt.com/backend-api/me", headers=_hdr(at))
                except Exception:
                    pass
            r = _run_conversation(
                cli, at,
                f"Please generate one image: {prompt}", [])
            urls, prev = [], ""
            started = time.time()
            for tipo, ev in _iter_events(r):
                if tipo == "error":
                    raise RuntimeError(json.dumps(ev)[:200])
                cum, ptrs, atts, fin = _extract(ev)
                if cum and len(cum) > len(prev):
                    prev = cum
                for a in atts:
                    if a.get("url") and a["url"] not in urls:
                        urls.append(a["url"])
                if fin and urls:
                    break
                if time.time() - started > CHAT_TIMEOUT:
                    break
            _marcar_proxy_url(proxy, True)
            if not urls:
                ultimo = prev[:200] or "sin url de imagen en la respuesta"
                continue
            return {"created": int(time.time()), "data": [{"url": u} for u in urls]}
        except _SesionMala as e:
            _marcar_sesion_mala(email, str(e))
            ultimo = str(e)
            continue
        except Exception as e:
            _marcar_proxy_url(proxy, False)
            ultimo = f"{type(e).__name__}: {e}"
    from fastapi import HTTPException
    raise HTTPException(502, f"images: {ultimo or 'sin sesiones'}")
