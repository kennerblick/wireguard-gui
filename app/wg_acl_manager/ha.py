"""Redundanz (wg-ha): Zustand des HA-Verbunds anzeigen.

Im HA-Betrieb (Repo "wireguard", Verzeichnis ha/) laeuft diese App nur auf dem
MASTER; keepalived und wg-ha-notify starten und stoppen den Container, der
wg-ha-watchdog kopiert DB und wg0.conf alle 2 Minuten zum Partner. Die
wg-ha-Skripte schreiben ihren Zustand nach /run/wg-ha/status.json, das per
docker-compose.ha.yml read-only in den Container gemountet ist. Fehlt die
Datei, gibt es kein HA - dann zeigt die App nichts dazu an.

Bewusst nur lesend: Rollenwechsel und Synchronisation bleiben Sache von
keepalived/wg-ha, die App greift nicht ein.
"""

import json
import os
import time

from . import app, config

STATES = {"MASTER", "BACKUP", "FAULT", "STOP"}


def _ago(seconds):
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    return f"{seconds // 3600} h"


def read_status(path=None, now=None):
    """Liest status.json und bewertet ihn. None, wenn es keine Datei gibt
    (kein HA-Betrieb). Sonst ein dict mit den Rohwerten, Altersangaben und
    einer Liste deutscher Warnungen."""
    path = path or config.HA_STATUS_FILE
    now = int(now if now is not None else time.time())
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            raise ValueError("kein JSON-Objekt")
    except (OSError, ValueError) as e:
        return {"error": f"HA-Status nicht lesbar: {e}", "warnings": [f"HA-Status nicht lesbar ({path})."]}

    def num(key):
        value = raw.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) else 0

    state = raw.get("state") if raw.get("state") in STATES else "UNKNOWN"
    status = {
        "node": str(raw.get("node") or "?"),
        "role": str(raw.get("role") or "?"),
        "state": state,
        "is_master": state == "MASTER",
        "peer_reachable": num("peer_reachable") == 1,
        "failover_mine": num("failover_mine"),  # 1 hier, 0 anderer Knoten, 2 unbekannt
        "hub_up": num("hub_up") == 1,
        "handshakes_recent": num("handshakes_recent"),
        "acl_chains": num("acl_chains"),
        "age": max(0, now - num("timestamp")) if num("timestamp") else None,
        "sync_age": max(0, now - num("last_sync_sent")) if num("last_sync_sent") else None,
        "error": None,
    }
    status["age_text"] = "vor " + _ago(status["age"]) if status["age"] is not None else "unbekannt"
    status["sync_text"] = "vor " + _ago(status["sync_age"]) if status["sync_age"] is not None else "noch keiner"

    warnings = []
    if not status["is_master"]:
        warnings.append(
            f"Dieser Knoten ({status['node']}) ist {state}, nicht MASTER. Aenderungen hier "
            "werden beim naechsten Sync vom MASTER ueberschrieben."
        )
    if status["age"] is None or status["age"] > config.HA_STATUS_MAX_AGE:
        warnings.append(
            f"HA-Status ist veraltet (Stand: {status['age_text']}). Laeuft der "
            "wg-ha-watchdog-Timer?"
        )
    if not status["peer_reachable"]:
        warnings.append(
            "Partner ueber wg1 nicht erreichbar: keine Synchronisation und kein Failover moeglich."
        )
    if status["is_master"] and status["failover_mine"] == 0:
        warnings.append("Die Failover-IP zeigt nicht auf diesen Knoten - die Peers landen beim Partner.")
    if status["is_master"] and status["sync_age"] is not None and status["sync_age"] > config.HA_SYNC_MAX_AGE:
        warnings.append(
            f"Letzter Sync zum Partner {status['sync_text']}. Aenderungen seitdem "
            "gingen bei einem Failover verloren."
        )
    status["warnings"] = warnings
    return status


@app.context_processor
def inject_ha_status():
    """Fuer das Warnbanner in base.html und das Dashboard. Eine kleine
    Datei pro Seitenaufruf - kein Grund fuer einen Cache."""
    return {"ha_status": read_status()}
