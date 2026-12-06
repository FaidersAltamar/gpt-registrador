"""openai_auth.py — Login/registro ChatGPT con curl_cffi (anti validate 403).

Graph/Microsoft siempre DIRECTO (sin proxy).
auth.openai.com / chatgpt.com: curl_cffi chrome124, primero DIRECTO, luego proxy.
"""

from __future__ import annotations

import random
import re
import time
from typing import Optional

import httpx

try:
    from curl_cffi import requests as cffi
except Exception:  # pragma: no cover
    cffi = None

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
# chrome131 si el curl_cffi del contenedor lo soporta; fallback a 124
IMPERSONATE = "chrome131"
IMPERSONATE_FALLBACKS = ("chrome131", "chrome124", "chrome120")


def _proxy_url(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    s = str(raw).strip()
    if s.startswith("http://") or s.startswith("https://") or s.startswith("socks5://"):
        return s.replace("socks5://", "http://")
    if "@" in s:
        return f"http://{s}"
    p = s.split(":")
    if len(p) >= 4:
        return f"http://{':'.join(p[2:-1])}:{p[-1]}@{p[0]}:{p[1]}"
    if len(p) == 2:
        return f"http://{p[0]}:{p[1]}"
    return None


def _cffi_session(proxy_raw: Optional[str] = None):
    if cffi is None:
        raise RuntimeError("curl_cffi no instalado")
    proxies = None
    purl = _proxy_url(proxy_raw)
    if purl:
        proxies = {"http": purl, "https": purl}
    last = None
    for imp in IMPERSONATE_FALLBACKS:
        try:
            return cffi.Session(impersonate=imp, proxies=proxies, timeout=45)
        except Exception as e:
            last = e
            continue
    raise RuntimeError(f"curl_cffi session: {last}")


def graph_headers(refresh_token: str, client_id: str) -> dict:
    r = httpx.post(
        "https://login.live.com/oauth20_token.srf",
        data={
            "client_id": client_id,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "scope": "offline_access Mail.Read",
        },
        timeout=30,
        headers={"User-Agent": UA},
    )
    if r.status_code != 200:
        raise RuntimeError(f"refresh_token invalido ({r.status_code})")
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def wait_otp(GH: dict, trigger: float, timeout_s: int = 100) -> Optional[str]:
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(trigger - 5))
    end = time.time() + timeout_s
    while time.time() < end:
        time.sleep(5)
        for fid in ("inbox", "junkemail"):
            try:
                msgs = httpx.get(
                    f"https://graph.microsoft.com/v1.0/me/mailFolders/{fid}/messages",
                    params={
                        "$top": 5,
                        "$orderby": "receivedDateTime desc",
                        "$filter": f"receivedDateTime ge {cutoff}",
                        "$select": "subject,from,body",
                    },
                    headers=GH,
                    timeout=25,
                ).json().get("value", [])
            except Exception:
                continue
            for m in msgs:
                de = (m.get("from") or {}).get("emailAddress", {}).get("address", "")
                if "openai" not in de.lower():
                    continue
                cuerpo = re.sub(r"<[^>]+>", " ", str((m.get("body") or {}).get("content", "")))
                txt = cuerpo + " " + (m.get("subject") or "")
                mm = re.search(r"(^|[^0-9])([0-9]{6})([^0-9]|$)", txt)
                if mm:
                    return mm.group(2)
    return None


def _auth_headers(referer: str = "https://auth.openai.com/email-verification"):
    return {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Origin": "https://auth.openai.com",
        "Referer": referer,
        "User-Agent": UA,
        "oai-language": "en-US",
    }


def login_or_register(email: str, refresh_token: str, client_id: str,
                      proxy_raw: Optional[str] = None,
                      crear_cuenta: bool = True) -> dict:
    """Devuelve {access_token, cookies, proxy_raw, detalle} o {error}."""
    if cffi is None:
        return {"error": "curl_cffi no instalado"}

    try:
        GH = graph_headers(refresh_token, client_id)
    except Exception as e:
        return {"error": str(e)}

    # VPS IP suele estar quemada en auth.openai.com → proxy primero, directo ultimo
    intentos = []
    if proxy_raw:
        intentos.append(proxy_raw)
    # extras opcionales (lista de crudos)
    extras = []
    try:
        extras = list(proxy_pool() or [])
    except Exception:
        extras = []
    for px in extras:
        if px and px not in intentos:
            intentos.append(px)
        if len(intentos) >= 6:
            break
    if None not in intentos:
        intentos.append(None)  # directo al final

    ultimo = None
    for px in intentos:
        try:
            return _login_once(email, GH, px, crear_cuenta=crear_cuenta)
        except Exception as e:
            ultimo = f"{type(e).__name__}: {e}"
            continue
    return {"error": ultimo or "login agotado"}


_PROXY_POOL = []


def set_proxy_pool(raw_list):
    global _PROXY_POOL
    _PROXY_POOL = [p for p in (raw_list or []) if p]


def proxy_pool():
    return list(_PROXY_POOL)


def _login_once(email: str, GH: dict, proxy_raw: Optional[str],
                crear_cuenta: bool = True) -> dict:
    S = _cffi_session(proxy_raw)
    home = S.get("https://chatgpt.com/", timeout=30)
    if home.status_code >= 400:
        # 403/429 de chatgpt.com casi siempre = IP/proxy quemado → rotar
        raise RuntimeError(f"chatgpt home {home.status_code}")

    csrf_r = S.get(
        "https://chatgpt.com/api/auth/csrf",
        headers={"User-Agent": UA, "Accept": "application/json",
                 "Referer": "https://chatgpt.com/"},
        timeout=20,
    )
    try:
        csrf = csrf_r.json().get("csrfToken")
    except Exception:
        raise RuntimeError(f"csrf no-json HTTP {csrf_r.status_code}")
    if not csrf:
        raise RuntimeError("sin csrf")

    au_r = S.post(
        "https://chatgpt.com/api/auth/signin/openai",
        params={
            "prompt": "login",
            "screen_hint": "login_or_signup",
            "login_hint": email,
        },
        data={
            "callbackUrl": "https://chatgpt.com/",
            "csrfToken": csrf,
            "json": "true",
        },
        timeout=25,
    )
    try:
        au = au_r.json().get("url")
    except Exception:
        raise RuntimeError(f"signin no-json HTTP {au_r.status_code}")
    if not au:
        raise RuntimeError("sin authorize url")

    r1 = S.get(au, allow_redirects=True, timeout=40)
    if r1.status_code >= 400:
        raise RuntimeError(f"authorize {r1.status_code}")

    time.sleep(random.uniform(1.5, 3.0))
    # Visitar la página de verificación antes del send (anti validate 403)
    try:
        S.get(
            "https://auth.openai.com/email-verification",
            headers={
                "Accept": "text/html,application/xhtml+xml",
                "User-Agent": UA,
                "Referer": "https://auth.openai.com/",
            },
            timeout=25,
        )
    except Exception:
        pass

    send = S.get(
        "https://auth.openai.com/api/accounts/email-otp/send",
        headers=_auth_headers("https://auth.openai.com/email-verification"),
        timeout=30,
    )
    if send.status_code >= 400:
        raise RuntimeError(f"otp send {send.status_code}: {send.text[:80]}")

    trigger = time.time()
    otp = wait_otp(GH, trigger, timeout_s=100)
    if not otp:
        raise RuntimeError("OTP no recibido")

    # validate: reintentar 1x con pausa corta (OTP recién llegado / CF)
    val = None
    for attempt in range(2):
        val = S.post(
            "https://auth.openai.com/api/accounts/email-otp/validate",
            json={"code": otp},
            headers=_auth_headers("https://auth.openai.com/email-verification"),
            timeout=30,
        )
        if val.status_code == 200:
            break
        # 403 a veces es timing/CSRF de página; refrescar y reintentar mismo OTP
        if val.status_code == 403 and attempt == 0:
            try:
                S.get(
                    "https://auth.openai.com/email-verification",
                    headers={"User-Agent": UA, "Accept": "text/html"},
                    timeout=20,
                )
            except Exception:
                pass
            time.sleep(1.5)
            continue
        break
    if val is None or val.status_code != 200:
        code = val.status_code if val is not None else "?"
        body = (val.text[:120] if val is not None else "")
        raise RuntimeError(f"validate {code}: {body}")

    cont = ""
    try:
        cont = val.json().get("continue_url", "")
    except Exception:
        pass
    if cont:
        S.get(
            cont if cont.startswith("http") else "https://auth.openai.com" + cont,
            allow_redirects=True,
            timeout=35,
        )

    nombre = (
        f"{random.choice(['Alex', 'Sam', 'Jordan', 'Taylor', 'Casey'])} "
        f"{random.choice(['Smith', 'Lee', 'Wong', 'Patel', 'Kim'])}"
    )
    if crear_cuenta:
        bd = (f"{random.randint(1980, 2002)}-"
              f"{random.randint(1, 12):02d}-"
              f"{random.randint(1, 28):02d}")
        cre = S.post(
            "https://auth.openai.com/api/accounts/create_account",
            json={"name": nombre, "birthdate": bd},
            headers={
                **_auth_headers(),
                "Referer": "https://auth.openai.com/about-you",
            },
            timeout=30,
        )
        # 200 = signup nuevo; 4xx a veces = ya existe / ya paso about-you
        if cre.status_code == 200:
            try:
                cont2 = cre.json().get("continue_url", "")
            except Exception:
                cont2 = ""
            if cont2:
                S.get(
                    cont2 if cont2.startswith("http")
                    else "https://auth.openai.com" + cont2,
                    allow_redirects=True,
                    timeout=35,
                )
        elif cre.status_code not in (400, 409):
            raise RuntimeError(f"create_account {cre.status_code}: {cre.text[:120]}")

    time.sleep(2)
    ses = S.get("https://chatgpt.com/api/auth/session", timeout=30).json()
    at = ses.get("accessToken", "")
    if not at:
        raise RuntimeError("sesion vacia")

    cookies = {}
    try:
        for c in S.cookies:
            # curl_cffi cookie jar
            name = getattr(c, "name", None) or (c[0] if isinstance(c, tuple) else None)
            val_c = getattr(c, "value", None) or (c[1] if isinstance(c, tuple) else None)
            if name and val_c is not None:
                cookies[str(name)] = str(val_c)
    except Exception:
        try:
            cookies = dict(S.cookies)
        except Exception:
            cookies = {}

    return {
        "access_token": at,
        "cookies": cookies,
        "proxy_raw": proxy_raw or "",
        "detalle": nombre,
    }
