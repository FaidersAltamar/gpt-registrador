"""janitor.py — Limpieza automatica de basura generada por el scraper.

Reglas de retencion (todas configurables por variable de entorno):

  Tabla proxies:
    - Muertos (vivo=0) mas viejos que JANITOR_PROXY_DEAD_DAYS (def 3) -> DELETE
    - Muertos por auth/refused (no timeout) no se reviven; aqui se eliminan.
    - Si el pool vivo supera MINER_MAX_LIVE, los excedentes mas viejos se purgan.
    - Vacuum cada JANITOR_VACUUM_HOURS (def 24h) para devolver espacio al disco.

  Tabla jobs:
    - Terminados ('terminado') mas viejos que JANITOR_JOB_DAYS (def 7) -> DELETE
    - 'corriendo' colgados mas de JANITOR_STUCK_JOB_HRS (def 6h) -> marcados error

  Tabla cuentas:
    - 'muerta' o 'error' con intentos >= JANITOR_ACC_MIN_TRIES (def 2) y mas
      viejas que JANITOR_ACC_DEAD_DAYS (def 14) -> DELETE (libera emails fallidos)

  Archivo chatgpt_sessions.txt:
    - Se trunca manteniendo las ultimas JANITOR_SESS_KEEP (def 2000) lineas.

Todo corre en un hilo daemon cada JANITOR_INTERVAL_MIN (def 60 min).
La primera pasada ocurre JANITOR_FIRST_RUN_MIN tras el arranque (def 10 min)
para no competir con el arranque del miner/auto_worker.

Diseno seguro: nunca toca estados 'nueva', 'en_proceso', 'lista' ni
proxies vivos. Dry-run opcional con JANITOR_DRYRUN=1 (solo reporta).
"""

import os
import sqlite3
import threading
import time
import datetime

# Rutas propias (evita import circular con app.py)
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "registrador.db")
SESS_TXT = os.path.join(DATA_DIR, "chatgpt_sessions.txt")

# ------------------------------------------------------------------ config

INTERVAL_MIN = int(float(os.getenv("JANITOR_INTERVAL_MIN", "60")))
FIRST_RUN_MIN = int(float(os.getenv("JANITOR_FIRST_RUN_MIN", "10")))
DRYRUN = os.getenv("JANITOR_DRYRUN", "0") in ("1", "true", "True")

PROXY_DEAD_DAYS = int(float(os.getenv("JANITOR_PROXY_DEAD_DAYS", "3")))
JOB_DAYS = int(float(os.getenv("JANITOR_JOB_DAYS", "7")))
STUCK_JOB_HRS = int(float(os.getenv("JANITOR_STUCK_JOB_HRS", "6")))
ACC_DEAD_DAYS = int(float(os.getenv("JANITOR_ACC_DEAD_DAYS", "14")))
ACC_MIN_TRIES = int(float(os.getenv("JANITOR_ACC_MIN_TRIES", "2")))
SESS_KEEP = int(os.getenv("JANITOR_SESS_KEEP", "2000"))
VACUUM_HOURS = int(float(os.getenv("JANITOR_VACUUM_HOURS", "24")))

LOG = threading.Lock()

REPORT = {
    "ultima_ejecucion": None,
    "proxies_muertos_eliminados": 0,
    "proxies_excedente_eliminados": 0,
    "jobs_viejos_eliminados": 0,
    "jobs_colgados_reiniciados": 0,
    "cuentas_muertas_eliminadas": 0,
    "sesiones_truncadas": 0,
    "ultimo_vacuum": None,
}


def log(msg):
    with LOG:
        print(f"[janitor {datetime.datetime.now().strftime('%H:%M:%S')}] {msg}",
              flush=True)


def db_conn():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


# ------------------------------------------------------------------ reglas

def clean_proxies_muertos():
    """Elimina proxies muertos con mas de PROXY_DEAD_DAYS dias desde el ultimo error."""
    corte = (datetime.datetime.utcnow() -
             datetime.timedelta(days=PROXY_DEAD_DAYS)).isoformat()
    # proxies.no guarda timestamps -> usamos la fila sqlite rowid combinada con
    # una tabla auxiliar ts_clean que llena este modulo.
    c = db_conn()
    try:
        c.execute("""CREATE TABLE IF NOT EXISTS janitor_ts(
                       proxy TEXT PRIMARY KEY, marcado_muerto TEXT)""")
        # registrar fecha de los que acaban de morir y aun no tienen marca
        c.execute("""INSERT OR IGNORE INTO janitor_ts(proxy, marcado_muerto)
                     SELECT proxy, ? FROM proxies
                     WHERE vivo=0""", (datetime.datetime.utcnow().isoformat(),))
        # los que reviven se sacan del registro
        c.execute("""DELETE FROM janitor_ts WHERE proxy IN
                     (SELECT proxy FROM proxies WHERE vivo=1)""")
        c.commit()
        filas = c.execute("""SELECT p.proxy FROM proxies p
                             JOIN janitor_ts t ON t.proxy=p.proxy
                             WHERE p.vivo=0 AND t.marcado_muerto < ?
                             AND p.ultimo_error NOT LIKE '%auth%'
                             AND p.ultimo_error NOT LIKE '%refused%'""",
                          (corte,)).fetchall()
        total = len(filas)
        if total and not DRYRUN:
            c.execute("""DELETE FROM proxies WHERE proxy IN
                         (SELECT proxy FROM janitor_ts
                          WHERE marcado_muerto < ?)""", (corte,))
            c.execute("DELETE FROM janitor_ts WHERE marcado_muerto < ?", (corte,))
            c.commit()
        log(f"proxies muertos >{PROXY_DEAD_DAYS}d: {total} eliminados")
        REPORT["proxies_muertos_eliminados"] = total
    finally:
        c.close()


def clean_proxies_excedente(max_live=500):
    """Si hay mas de max_live vivos, purga los mas viejos (menor rowid)."""
    c = db_conn()
    try:
        total = c.execute("SELECT COUNT(*) t FROM proxies WHERE vivo=1").fetchone()["t"]
        excedente = max(0, total - max_live)
        if excedente:
            if not DRYRUN:
                c.execute("""DELETE FROM proxies WHERE proxy IN (
                               SELECT proxy FROM proxies WHERE vivo=1
                               ORDER BY rowid ASC LIMIT ?)""", (excedente,))
                c.commit()
            log(f"excedente de pool: {excedente} vivos purgados (limite {max_live})")
        REPORT["proxies_excedente_eliminados"] = excedente
    finally:
        c.close()


def clean_jobs():
    now = datetime.datetime.utcnow()
    corte_done = (now - datetime.timedelta(days=JOB_DAYS)).isoformat()
    corte_stuck = (now - datetime.timedelta(hours=STUCK_JOB_HRS)).isoformat()
    c = db_conn()
    try:
        colgados = c.execute(
            """SELECT id FROM jobs WHERE estado='corriendo' AND creado < ?""",
            (corte_stuck,)).fetchall()
        if colgados and not DRYRUN:
            c.execute("""UPDATE jobs SET estado='error',
                         actualizado=? WHERE estado='corriendo' AND creado < ?""",
                      (now.isoformat(), corte_stuck))
            c.commit()
        REPORT["jobs_colgados_reiniciados"] = len(colgados)

        viejos = c.execute(
            """SELECT COUNT(*) t FROM jobs
               WHERE estado IN ('terminado','error') AND creado < ?""",
            (corte_done,)).fetchone()["t"]
        if viejos and not DRYRUN:
            c.execute("""DELETE FROM jobs
                         WHERE estado IN ('terminado','error') AND creado < ?""",
                      (corte_done,))
            c.commit()
        REPORT["jobs_viejos_eliminados"] = viejos
        log(f"jobs: {viejos} borrados (>{JOB_DAYS}d), "
            f"{len(colgados)} colgados marcados error")
    finally:
        c.close()


def clean_cuentas():
    corte = (datetime.datetime.utcnow() -
             datetime.timedelta(days=ACC_DEAD_DAYS)).isoformat()
    c = db_conn()
    try:
        viejas = c.execute(
            """SELECT COUNT(*) t FROM cuentas
               WHERE estado IN ('muerta','error')
                 AND intentos >= ?
                 AND ts_actualizacion IS NOT NULL AND ts_actualizacion < ?""",
            (ACC_MIN_TRIES, corte)).fetchone()["t"]
        if viejas and not DRYRUN:
            c.execute("""DELETE FROM cuentas
                         WHERE estado IN ('muerta','error')
                           AND intentos >= ?
                           AND ts_actualizacion < ?""",
                      (ACC_MIN_TRIES, corte))
            c.commit()
        REPORT["cuentas_muertas_eliminadas"] = viejas
        if viejas:
            log(f"cuentas muertas/error >{ACC_DEAD_DAYS}d: {viejas} eliminadas")
    finally:
        c.close()


def clean_sessions_txt():
    """Trunca chatgpt_sessions.txt dejando las ultimas SESS_KEEP lineas."""
    if not os.path.exists(SESS_TXT):
        REPORT["sesiones_truncadas"] = 0
        return
    try:
        with open(SESS_TXT, "r", encoding="utf-8", errors="replace") as f:
            lineas = f.readlines()
        if len(lineas) <= SESS_KEEP:
            REPORT["sesiones_truncadas"] = 0
            return
        recorte = len(lineas) - SESS_KEEP
        if not DRYRUN:
            tmp = SESS_TXT + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(lineas[recorte:])
            os.replace(tmp, SESS_TXT)
        log(f"chatgpt_sessions.txt truncado: -{recorte} lineas (queda {SESS_KEEP})")
        REPORT["sesiones_truncadas"] = recorte
    except OSError as e:
        log(f"error truncando sesiones: {e}")


_last_vacuum = 0.0


def maybe_vacuum():
    global _last_vacuum
    if _last_vacuum and (time.time() - _last_vacuum) < VACUUM_HOURS * 3600:
        return
    c = db_conn()
    try:
        if not DRYRUN:
            c.execute("VACUUM")
        _last_vacuum = time.time()
        REPORT["ultimo_vacuum"] = datetime.datetime.utcnow().isoformat()
        log("VACUUM de registrador.db completado")
    finally:
        c.close()


# ------------------------------------------------------------------ loop

def ciclo_janitor():
    log(f"iniciando barrido{' (DRY-RUN)' if DRYRUN else ''}")
    try:
        clean_proxies_muertos()
    except Exception as e:
        log(f"error limpiando proxies muertos: {e}")
    try:
        clean_proxies_excedente()
    except Exception as e:
        log(f"error en excedente de pool: {e}")
    try:
        clean_jobs()
    except Exception as e:
        log(f"error limpiando jobs: {e}")
    try:
        clean_cuentas()
    except Exception as e:
        log(f"error limpiando cuentas: {e}")
    try:
        clean_sessions_txt()
    except Exception as e:
        log(f"error truncando sesiones: {e}")
    try:
        maybe_vacuum()
    except Exception as e:
        log(f"error en vacuum: {e}")
    REPORT["ultima_ejecucion"] = datetime.datetime.utcnow().isoformat()


def loop_janitor():
    log(f"activo | intervalo={INTERVAL_MIN}min | primera pasada en {FIRST_RUN_MIN}min"
        f"{' | DRY-RUN' if DRYRUN else ''}")
    time.sleep(FIRST_RUN_MIN * 60)
    while True:
        try:
            ciclo_janitor()
        except Exception as e:
            log(f"ciclo con error: {e}")
        time.sleep(INTERVAL_MIN * 60)


def arrancar_en_hilo():
    t = threading.Thread(target=loop_janitor, daemon=True)
    t.start()
    return t
