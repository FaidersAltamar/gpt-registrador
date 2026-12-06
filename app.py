"""
Registrador de cuentas ChatGPT — microservicio
================================================
Flujo: importar cuentas Outlook (email|pass|refresh_token|client_id),
importar proxies, lanzar trabajos de registro, guardar sesiones.

Endpoints admin (header X-Admin-Token):
  POST /accounts/import   {"texto": "email|pass|rt|cid\n..."}
  POST /proxies/import    {"texto": "ip:puerto:user:pass\n..." (una por linea)}
  POST /jobs/start        {"cantidad": 5}
  GET  /status
  GET  /accounts?estado=nueva
  GET  /sessions?limit=50
  GET  /proxies
"""
import os, io, sys, time, json, sqlite3, random, re, threading, uuid, traceback
from typing import Optional
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse

import auto_worker
import proxy_miner
import janitor
import chatgateway

APP_TOKEN = os.environ.get("ADMIN_TOKEN", "reg_admin_DEFAULTCAMBIAME")
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")
SESS_TXT = os.path.join(DATA_DIR, "chatgpt_sessions.txt")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

app = FastAPI(title="Registrador ChatGPT", version="1.0")

# ---------------------------------------------------------------- helpers DB

def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS cuentas(
      email TEXT PRIMARY KEY, password TEXT, refresh_token TEXT, client_id TEXT,
      estado TEXT DEFAULT 'nueva',               -- nueva|en_proceso|lista|error|muerta
      detalle TEXT, proxy TEXT, intentos INTEGER DEFAULT 0,
      access_token TEXT, ts_registro TEXT, ts_actualizacion TEXT
    );
    CREATE TABLE IF NOT EXISTS proxies(
      proxy TEXT PRIMARY KEY, vivo INTEGER DEFAULT 1, usos INTEGER DEFAULT 0,
      ultimo_error TEXT
    );
    CREATE TABLE IF NOT EXISTS jobs(
      id TEXT PRIMARY KEY, cantidad INTEGER, ok INTEGER DEFAULT 0,
      fallo INTEGER DEFAULT 0, estado TEXT DEFAULT 'corriendo',
      creado TEXT, actualizado TEXT, log TEXT
    );
    """)
    c.commit(); c.close()

init_db()

def chequear_token(x_admin_token: Optional[str]):
    if APP_TOKEN and x_admin_token != APP_TOKEN:
        raise HTTPException(401, "X-Admin-Token invalido")

# ---------------------------------------------------------------- cola

class ColaTrabajos:
    def __init__(self):
        self.evento = threading.Event()
        self.hilo: Optional[threading.Thread] = None

    def despertar(self):
        self.evento.set()
        if not (self.hilo and self.hilo.is_alive()):
            self.hilo = threading.Thread(target=self._corredor, daemon=True)
            self.hilo.start()

    def _corredor(self):
        while True:
            self.evento.wait(); self.evento.clear()
            job = self._tomar_job()
            if not job:
                continue
            self._ejecutar(job)

    def _tomar_job(self):
        c = db()
        row = c.execute("SELECT * FROM jobs WHERE estado='corriendo' ORDER BY creado LIMIT 1").fetchone()
        c.close()
        return dict(row) if row else None

    def _log(self, job_id, msg):
        c = db()
        c.execute("UPDATE jobs SET log=COALESCE(log,'')||?, actualizado=? WHERE id=?",
                  (msg + "\n", datetime.now(timezone.utc).isoformat(), job_id))
        c.commit(); c.close()
        print(f"[job {job_id[:8]}] {msg}", flush=True)

    def _ejecutar(self, job):
        self._log(job["id"], f"iniciando registro de {job['cantidad']} cuenta(s)")
        for _ in range(job["cantidad"]):
            if self._tomar_job()["id"] != job["id"]:
                return
            res = registrar_una(job["id"])
            c = db()
            campo = "ok" if res == "ok" else "fallo"
            c.execute(f"UPDATE jobs SET {campo}={campo}+1, actualizado=? WHERE id=?",
                      (datetime.now(timezone.utc).isoformat(), job["id"]))
            c.commit(); c.close()
        c = db()
        c.execute("UPDATE jobs SET estado='terminado', actualizado=? WHERE id=?",
                  (datetime.now(timezone.utc).isoformat(), job["id"]))
        c.commit(); c.close()
        self._log(job["id"], "job terminado")

COLA = ColaTrabajos()

# ---------------------------------------------------------------- proxy pick

def proxy_libre(c):
    fila = c.execute(
        "SELECT proxy FROM proxies WHERE vivo=1 "
        "ORDER BY usos ASC, RANDOM() LIMIT 1").fetchone()
    return fila["proxy"] if fila else None

def marcar_proxy(proxy, ok, err=""):
    c = db()
    if ok:
        c.execute("UPDATE proxies SET usos=usos+1, ultimo_error='' WHERE proxy=?", (proxy,))
    else:
        vivo = 0 if "timeout" in err.lower() or "proxy" in err.lower() else 1
        c.execute("UPDATE proxies SET vivo=?, ultimo_error=? WHERE proxy=?", (vivo, err[:200], proxy))
    c.commit(); c.close()

def formato_proxy(p):
    """ip:puerto:user:pass -> http://user:pass@ip:puerto"""
    partes = p.replace("socks5://", "").replace("http://", "").strip().split(":")
    if len(partes) >= 4:
        ip, port, u, w = partes[0], partes[1], ":".join(partes[2:-1]), partes[-1]
        return f"http://{u}:{w}@{ip}:{port}"
    if len(partes) == 2:
        return f"http://{partes[0]}:{partes[1]}"
    return p

# ---------------------------------------------------------------- registro

def registrar_una(job_id):
    """Toma una cuenta 'nueva', registra en ChatGPT, guarda sesion."""
    c = db()
    cuenta = c.execute("SELECT * FROM cuentas WHERE estado='nueva' LIMIT 1").fetchone()
    if not cuenta:
        c.close(); return "sin_cuentas"
    email = cuenta["email"]
    c.execute("UPDATE cuentas SET estado='en_proceso', intentos=intentos+1,"
              " ts_actualizacion=? WHERE email=?",
              (datetime.now(timezone.utc).isoformat(), email))
    c.commit(); c.close()

    proxy_crudo = proxy_libre(db())
    proxy = formato_proxy(proxy_crudo) if proxy_crudo else None
    c = db(); c.execute("UPDATE cuentas SET proxy=? WHERE email=?", (proxy_crudo, email)); c.commit(); c.close()

    def fallar(detalle):
        muerte = "no podemos crear" in detalle.lower() or "unusual" in detalle.lower()
        cc = db()
        cc.execute("UPDATE cuentas SET estado=?, detalle=?, ts_actualizacion=? WHERE email=?",
                   ("muerta" if muerte else "error", detalle[:300],
                    datetime.now(timezone.utc).isoformat(), email))
        cc.commit(); cc.close()
        COLA._log(job_id, f"FALLO {email}: {detalle[:120]}")
        if proxy_crudo:
            marcar_proxy(proxy_crudo, False, detalle)
        return "fallo"

    try:
        r = _flujo_registro(email, cuenta["refresh_token"], cuenta["client_id"], proxy)
    except Exception as e:
        return fallar(f"{type(e).__name__}: {e}")

    if r.get("error"):
        return fallar(r["error"])

    at = r["access_token"]
    c = db()
    c.execute("UPDATE cuentas SET estado='lista', access_token=?, detalle=?,"
              " ts_registro=?, ts_actualizacion=? WHERE email=?",
              (at, r.get("detalle", ""), datetime.now(timezone.utc).isoformat(),
               datetime.now(timezone.utc).isoformat(), email))
    c.commit(); c.close()
    with open(SESS_TXT, "a", encoding="utf-8") as f:
        f.write(f"{email}|{at}\n")
    COLA._log(job_id, f"OK {email}")
    if proxy_crudo:
        marcar_proxy(proxy_crudo, True)
    return "ok"


def _flujo_registro(email, refresh_token, client_id, proxy):
    """Todo el flujo probado: refresh token -> signin -> OTP por Graph ->
    validate -> create_account -> callback -> session."""
    http = httpx.Client(proxies=proxy, timeout=30, follow_redirects=True,
                        headers={"User-Agent": UA})

    tok = http.post("https://login.live.com/oauth20_token.srf",
                    data={"client_id": client_id, "grant_type": "refresh_token",
                          "refresh_token": refresh_token,
                          "scope": "offline_access Mail.Read"})
    if tok.status_code != 200:
        return {"error": f"refresh_token invalido ({tok.status_code})"}
    graph_tok = tok.json()["access_token"]
    GH = {"Authorization": "Bearer " + graph_tok}

    csrf = http.get("https://chatgpt.com/api/auth/csrf").json().get("csrfToken")
    if not csrf:
        return {"error": "sin csrf de chatgpt"}
    au = http.post("https://chatgpt.com/api/auth/signin/openai",
                   params={"prompt": "login", "screen_hint": "login_or_signup",
                           "login_hint": email},
                   data={"callbackUrl": "https://chatgpt.com/",
                         "csrfToken": csrf, "json": "true"}).json().get("url")
    if not au:
        return {"error": "sin authorize url"}
    http.get(au)
    time.sleep(random.uniform(2, 4))

    send = http.get("https://auth.openai.com/api/accounts/email-otp/send",
                    headers={"Referer": "https://auth.openai.com/create-account/password"})
    if send.status_code >= 400:
        return {"error": f"otp send {send.status_code}"}

    trigger = time.time()
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(trigger - 5))
    otp = None
    for _ in range(10):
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
                    cuerpo = re.sub(r"<[^>]+>", " ", str(m.get("body", {}).get("content", "")))
                    mm = re.search(r"(^|[^0-9])([0-9]{6})([^0-9]|$)",
                                   cuerpo + " " + (m.get("subject") or ""))
                    if mm:
                        otp = mm.group(2)
            if otp:
                break
        if otp:
            break
    if not otp:
        return {"error": "OTP no recibido"}

    val = http.post("https://auth.openai.com/api/accounts/email-otp/validate",
                    json={"code": otp},
                    headers={"Accept": "application/json",
                             "Referer": "https://auth.openai.com/email-verification"})
    if val.status_code != 200:
        return {"error": f"validate {val.status_code}"}

    bd = f"{random.randint(1980, 2002)}-{random.randint(1, 12):02d}-{random.randint(1, 28):02d}"
    nombre = f"{random.choice(['Alex','Sam','Jordan','Taylor','Casey'])} {random.choice(['Smith','Lee','Wong','Patel','Kim'])}"
    cre = http.post("https://auth.openai.com/api/accounts/create_account",
                    json={"name": nombre, "birthdate": bd},
                    headers={"Accept": "application/json",
                             "Content-Type": "application/json",
                             "Origin": "https://auth.openai.com",
                             "Referer": "https://auth.openai.com/about-you"})
    if cre.status_code != 200:
        return {"error": f"create_account {cre.status_code}: {cre.text[:120]}"}
    cont = cre.json().get("continue_url", "")
    if cont:
        http.get(cont if cont.startswith("http") else "https://auth.openai.com" + cont)
    time.sleep(2)

    ses = http.get("https://chatgpt.com/api/auth/session").json()
    at = ses.get("accessToken", "")
    if not at:
        return {"error": "sesion vacia"}
    # congelar sesion ganadora para el gateway (mismo cliente/proxy/cookies)
    try:
        chatgateway.guardar_sesion_post_registro(
            email, at, dict(http.cookies), proxy)
    except Exception:
        pass
    return {"access_token": at, "detalle": nombre}

# ---------------------------------------------------------------- endpoints

@app.on_event("startup")
def arranque():
    COLA.despertar()


@app.get("/")
def raiz():
    return {"svc": "registrador", "docs": "/docs"}


# ------------------------------------------- gateway IA (estilo OpenAI)

@app.post("/v1/chat/completions")
def gw_chat(body: dict, authorization: Optional[str] = Header(None)):
    # Auth opcional: Bearer <ADMIN_TOKEN> o X-Admin-Token si viene
    tok = authorization.replace("Bearer ", "").strip() if authorization else None
    if APP_TOKEN and tok != APP_TOKEN:
        # permitir tambien X-Admin-Token via body fallback
        raise HTTPException(401, "Bearer token invalido")
    return chatgateway.chat(body)


@app.post("/v1/images/generations")
def gw_images(body: dict, authorization: Optional[str] = Header(None)):
    tok = authorization.replace("Bearer ", "").strip() if authorization else None
    if APP_TOKEN and tok != APP_TOKEN:
        raise HTTPException(401, "Bearer token invalido")
    return chatgateway.images_generations(body)


@app.get("/v1/models")
def gw_models(authorization: Optional[str] = Header(None)):
    tok = authorization.replace("Bearer ", "").strip() if authorization else None
    if APP_TOKEN and tok != APP_TOKEN:
        raise HTTPException(401, "Bearer token invalido")
    return chatgateway.models()


@app.get("/gw/status")
def gw_status(x_admin_token: Optional[str] = Header(None)):
    """Estado del gateway: sesiones calientes en memoria y en disco."""
    chequear_token(x_admin_token)
    mem = [{"email": e, "edad_min": round((time.time() - s.ts) / 60, 1)}
           for e, s in chatgateway._mem_sess.items()]
    disk = []
    try:
        for fn in os.listdir(chatgateway.SESS_DIR):
            try:
                d = json.load(open(os.path.join(chatgateway.SESS_DIR, fn),
                                   encoding="utf-8"))
                disk.append({"email": d.get("email"), "edad_horas":
                             round((time.time() - d.get("ts", 0)) / 3600, 1)})
            except Exception:
                pass
    except FileNotFoundError:
        pass
    return {"memoria": mem, "disco": disk,
            "objetivo_calientes": chatgateway.WARM_TARGET}


@app.post("/accounts/import")
def importar_cuentas(body: dict, x_admin_token: Optional[str] = Header(None)):
    chequear_token(x_admin_token)
    texto = body.get("texto", "")
    agregadas = duplicadas = 0
    c = db()
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea or "|" not in linea:
            continue
        partes = linea.split("|")
        if len(partes) < 4:
            continue
        email, pw, rt, cid = partes[0].strip().lower(), partes[1], partes[2], partes[3]
        cur = c.execute("SELECT 1 FROM cuentas WHERE email=?", (email,))
        if cur.fetchone():
            duplicadas += 1
            continue
        c.execute("INSERT INTO cuentas(email,password,refresh_token,client_id)"
                  " VALUES(?,?,?,?)", (email, pw, rt, cid))
        agregadas += 1
    c.commit(); n_total = c.execute("SELECT COUNT(*) t FROM cuentas WHERE estado='nueva'").fetchone()["t"]
    c.close()
    return {"agregadas": agregadas, "duplicadas": duplicadas, "total_en_espera": n_total}


@app.post("/proxies/import")
def importar_proxies(body: dict, x_admin_token: Optional[str] = Header(None)):
    chequear_token(x_admin_token)
    texto = body.get("texto", "")
    agregados = 0
    c = db()
    for linea in texto.splitlines():
        p = linea.strip()
        if not p or p.startswith("#"):
            continue
        try:
            c.execute("INSERT OR IGNORE INTO proxies(proxy) VALUES(?)", (p,))
            agregados += 1
        except Exception:
            pass
    c.commit(); n = c.execute("SELECT COUNT(*) t, SUM(vivo) v FROM proxies").fetchone()
    c.close()
    return {"agregados": agregados, "total": n["t"], "vivos": n["v"] or 0}


@app.post("/jobs/start")
def iniciar_job(body: dict, x_admin_token: Optional[str] = Header(None)):
    chequear_token(x_admin_token)
    cantidad = int(body.get("cantidad", 5))
    jid = uuid.uuid4().hex
    c = db()
    c.execute("INSERT INTO jobs(id,cantidad,creado,actualizado) VALUES(?,?,?,?)",
              (jid, cantidad, datetime.now(timezone.utc).isoformat(),
               datetime.now(timezone.utc).isoformat()))
    c.commit(); c.close()
    COLA.despertar()
    return {"job_id": jid, "cantidad": cantidad}


@app.get("/status")
def estado(x_admin_token: Optional[str] = Header(None)):
    chequear_token(x_admin_token)
    c = db()
    por_estado = {r["estado"]: r["t"] for r in
                  c.execute("SELECT estado, COUNT(*) t FROM cuentas GROUP BY estado")}
    n_proxies = c.execute("SELECT COUNT(*) t, SUM(vivo) v FROM proxies").fetchone()
    jobs = [dict(r) for r in c.execute(
        "SELECT * FROM jobs ORDER BY creado DESC LIMIT 10")]
    c.close()
    return {"cuentas": por_estado, "proxies": {"total": n_proxies["t"], "vivos": n_proxies["v"] or 0},
            "jobs": jobs}


@app.get("/accounts")
def listar_cuentas(estado_filter: str = Query(None, alias="estado"),
                   limit: int = 50, x_admin_token: Optional[str] = Header(None)):
    chequear_token(x_admin_token)
    c = db()
    q = "SELECT email,estado,detalle,intentos,ts_registro FROM cuentas"
    args = []
    if estado_filter:
        q += " WHERE estado=?"; args.append(estado_filter)
    q += " LIMIT ?"; args.append(limit)
    filas = [dict(r) for r in c.execute(q, args)]
    c.close()
    return filas


@app.get("/sessions")
def sesiones(limit: int = 50, solo_validas: bool = True,
             x_admin_token: Optional[str] = Header(None)):
    """Sesiones access_token listas para consumir (sistema de creativos)."""
    chequear_token(x_admin_token)
    c = db()
    q = "SELECT email, access_token, ts_registro FROM cuentas WHERE estado='lista'"
    if solo_validas:
        q += " ORDER BY ts_registro DESC"
    q += " LIMIT ?"
    filas = [dict(r) for r in c.execute(q, (limit,))]
    c.close()
    return filas


@app.get("/proxies")
def listar_proxies(x_admin_token: Optional[str] = Header(None)):
    chequear_token(x_admin_token)
    c = db()
    filas = [dict(r) for r in c.execute("SELECT * FROM proxies LIMIT 200")]
    c.close()
    return filas


# ------------------------------------------------------- loops automaticos

@app.on_event("startup")
def arranque_loops():
    """Arranca miner de proxies + worker de creacion automatica."""
    try:
        auto_worker.arrancar_en_hilo()
    except Exception as e:
        print(f"[startup] auto_worker no arranco: {e}", flush=True)
    try:
        proxy_miner.arrancar_en_hilo()
    except Exception as e:
        print(f"[startup] proxy_miner no arranco: {e}", flush=True)
    try:
        janitor.arrancar_en_hilo()
    except Exception as e:
        print(f"[startup] janitor no arranco: {e}", flush=True)
    try:
        chatgateway.arrancar_en_hilo()
    except Exception as e:
        print(f"[startup] gateway warmer no arranco: {e}", flush=True)


@app.get("/janitor/status")
def janitor_status(x_admin_token: Optional[str] = Header(None)):
    """Reporte del ultimo barrido de limpieza."""
    chequear_token(x_admin_token)
    return {"activo": True, **janitor.REPORT}


@app.get("/auto/status")
def auto_status(x_admin_token: Optional[str] = Header(None)):
    """Estado de los loops automaticos (miner + worker)."""
    chequear_token(x_admin_token)
    c = db()
    por_estado = {r["estado"]: r["t"] for r in
                  c.execute("SELECT estado, COUNT(*) t FROM cuentas GROUP BY estado")}
    n_prox_vivos = c.execute("SELECT COUNT(*) t FROM proxies WHERE vivo=1").fetchone()["t"]
    n_prox_total = c.execute("SELECT COUNT(*) t FROM proxies").fetchone()["t"]
    job_activo = c.execute(
        "SELECT id, cantidad, ok, fallo, creado FROM jobs WHERE estado='corriendo'").fetchone()
    c.close()
    return {
        "auto_worker": {
            "activo": True,
            "batch": auto_worker.AUTO_BATCH,
            "intervalo_seg": auto_worker.AUTO_CHECK_INTERVAL,
            "ttl_sesion_dias": auto_worker.SESSION_TTL_DIAS,
            "stock_minimo": auto_worker.STOCK_MINIMO,
        },
        "proxy_miner": {"activo": True, "max_vivos": proxy_miner.MINER_MAX_LIVE},
        "cuentas": por_estado,
        "proxies": {"vivos": n_prox_vivos, "total": n_prox_total},
        "job_en_curso": dict(job_activo) if job_activo else None,
    }


@app.post("/auto/config")
def auto_config(body: dict, x_admin_token: Optional[str] = Header(None)):
    """Ajusta parametros del worker automatico en caliente."""
    chequear_token(x_admin_token)
    if "batch" in body:
        auto_worker.AUTO_BATCH = max(1, int(body["batch"]))
    if "intervalo" in body:
        auto_worker.AUTO_CHECK_INTERVAL = max(30, int(body["intervalo"]))
    if "ttl_dias" in body:
        auto_worker.SESSION_TTL_DIAS = max(1, int(body["ttl_dias"]))
    if "stock_minimo" in body:
        auto_worker.STOCK_MINIMO = max(0, int(body["stock_minimo"]))
    if "max_proxies_vivos" in body:
        proxy_miner.MINER_MAX_LIVE = max(50, int(body["max_proxies_vivos"]))
    return {
        "batch": auto_worker.AUTO_BATCH,
        "intervalo_seg": auto_worker.AUTO_CHECK_INTERVAL,
        "ttl_sesion_dias": auto_worker.SESSION_TTL_DIAS,
        "stock_minimo": auto_worker.STOCK_MINIMO,
        "max_proxies_vivos": proxy_miner.MINER_MAX_LIVE,
    }


@app.post("/tokens/import")
def importar_tokens(body: dict, x_admin_token: Optional[str] = Header(None)):
    """Sube PATs de GitHub al volumen del VPS para el miner de proxies.

    Body: {"tokens": "ghp_xxx\nghp_yyy..."} o {"tokens": ["ghp_...", ...]}
    Se fusionan con lo ya guardado (sin duplicados). Quedan SOLO en
    DATA_DIR/github_tokens.txt dentro del VPS (nunca en el repo).
    """
    chequear_token(x_admin_token)
    bruto = body.get("tokens", "")
    if isinstance(bruto, list):
        bruto = "\n".join(str(t) for t in bruto)
    nuevos = 0
    existentes = []
    ruta = proxy_miner.TOKENS_FILE
    if os.path.isfile(ruta):
        for ln in open(ruta, encoding="utf-8", errors="replace"):
            t = ln.strip()
            if t and not t.startswith("#"):
                existentes.append(t)
    ya = set(existentes)
    for ln in bruto.splitlines():
        t = ln.strip()
        if t and t.startswith(("ghp_", "github_pat_")) and t not in ya:
            existentes.append(t)
            ya.add(t)
            nuevos += 1
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        f.write("\n".join(existentes) + ("\n" if existentes else ""))
    return {"total_guardados": len(existentes), "agregados": nuevos,
            "ruta": ruta}


@app.get("/tokens/count")
def contar_tokens(x_admin_token: Optional[str] = Header(None)):
    """Cuantos PATs tiene el miner cargados (sin mostrar valores)."""
    chequear_token(x_admin_token)
    n = 0
    if os.path.isfile(proxy_miner.TOKENS_FILE):
        for ln in open(proxy_miner.TOKENS_FILE, encoding="utf-8", errors="replace"):
            if ln.strip().startswith(("ghp_", "github_pat_")):
                n += 1
    return {"tokens": n, "ruta": proxy_miner.TOKENS_FILE}
