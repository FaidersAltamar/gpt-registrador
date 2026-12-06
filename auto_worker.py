"""
auto_worker.py — creacion autonoma de cuentas para que ganen antiguedad.

Logica cada AUTO_CHECK_INTERVAL seg:
  - Si hay cuentas 'nueva' en cola y suficientes proxies vivos y no hay job
    corriendo -> lanza un job de AUTO_BATCH registros.
  - Sesiones 'lista' mas viejas que SESSION_TTL dias se marcan 'expirada'
    (sus tokens mueren solos; el pool se mantiene fresco).
  - Objetivo de stock: si el numero de cuentas 'lista' cae por debajo de
    STOCK_MINIMO y no hay 'nueva' en cola, solo avisa en el log (las cuentas
    entran por /accounts/import).

Asi las cuentas registradas hoy empiezan a "madurar" desde el minuto 1 y
cuando el sistema de creativos las necesite ya tienen antiguedad.
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from datetime import datetime, timezone

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")

AUTO_CHECK_INTERVAL = int(os.getenv("AUTO_CHECK_INTERVAL", "120") or "120")
AUTO_BATCH = int(os.getenv("AUTO_BATCH", "5") or "5")
AUTO_MIN_PROXIES = int(os.getenv("AUTO_MIN_PROXIES", "5") or "5")
SESSION_TTL_DIAS = int(os.getenv("SESSION_TTL_DIAS", "20") or "20")
STOCK_MINIMO = int(os.getenv("STOCK_MINIMO", "30") or "30")

LOG = threading.Lock()


def log(msg):
    with LOG:
        print(f"[auto {datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def db_conn():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def hay_job_corriendo():
    c = db_conn()
    try:
        r = c.execute("SELECT 1 FROM jobs WHERE estado='corriendo' LIMIT 1").fetchone()
        return bool(r)
    finally:
        c.close()


def lanzar_job(batch):
    import uuid
    jid = uuid.uuid4().hex
    ahora = datetime.now(timezone.utc).isoformat()
    c = db_conn()
    try:
        c.execute("INSERT INTO jobs(id,cantidad,creado,actualizado) VALUES(?,?,?,?)",
                  (jid, batch, ahora, ahora))
        c.commit()
    finally:
        c.close()
    from app import COLA
    COLA.despertar()
    log(f"job auto lanzado {jid[:8]} batch={batch}")


def expirar_viejas():
    c = db_conn()
    try:
        n = c.execute(
            "UPDATE cuentas SET estado='expirada', "
            "detalle='TTL de sesion cumplido' "
            "WHERE estado='lista' AND ts_registro IS NOT NULL AND ts_registro <> '' "
            "AND julianday('now') - julianday(ts_registro) > ?",
            (SESSION_TTL_DIAS,)).rowcount
        c.commit()
    finally:
        c.close()
    if n:
        log(f"{n} sesiones marcadas expiradas (TTL {SESSION_TTL_DIAS}d)")


def tick():
    c = db_conn()
    try:
        filas = {r["estado"]: r["t"] for r in
                 c.execute("SELECT estado, COUNT(*) t FROM cuentas GROUP BY estado")}
        n_prox = c.execute("SELECT COUNT(*) t FROM proxies WHERE vivo=1").fetchone()["t"]
    finally:
        c.close()

    nuevas = filas.get("nueva", 0)
    listas = filas.get("lista", 0)
    en_proc = filas.get("en_proceso", 0)

    expirar_viejas()

    if listas < STOCK_MINIMO:
        log(f"stock bajo ({listas} < {STOCK_MINIMO}): importa mas cuentas")

    if nuevas == 0:
        return
    if en_proc > 0:
        return
    if n_prox < AUTO_MIN_PROXIES:
        log(f"esperando proxies ({n_prox} vivos < {AUTO_MIN_PROXIES})")
        return
    if hay_job_corriendo():
        return

    batch = min(AUTO_BATCH, nuevas)
    log(f"disparo automatico: {nuevas} nuevas, {n_prox} proxies vivos")
    lanzar_job(batch)


def loop_auto():
    log(f"iniciado | batch={AUTO_BATCH} cada {AUTO_CHECK_INTERVAL}s | "
        f"TTL sesion={SESSION_TTL_DIAS}d | stock min={STOCK_MINIMO}")
    # primer tick rapido tras el arranque
    time.sleep(20)
    while True:
        try:
            tick()
        except Exception as e:
            log(f"tick con error: {e}")
        time.sleep(AUTO_CHECK_INTERVAL)


def arrancar_en_hilo():
    t = threading.Thread(target=loop_auto, daemon=True)
    t.start()
    return t
