"""Zentrale Konfiguration: alles, was aus Umgebungsvariablen gelesen wird.

Reines Konstanten-Modul ohne Flask-Abhaengigkeit - kann von jedem anderen
Modul gefahrlos importiert werden, ohne Zirkelbezuege zu riskieren.
"""

import os
import re
import secrets

DB_PATH = "/data/db/wgacl.db"
SSH_KEY = "/data/ssh/id_ed25519"
SSH_CONTROL_DIR = os.path.dirname(SSH_KEY)


WG_SERVER_TUNNEL_IP = os.environ.get("WG_SERVER_TUNNEL_IP", "10.250.0.1")
WG_SERVER_SSH_USER = os.environ.get("WG_SERVER_SSH_USER", "root")
WG_SERVER_ENDPOINT = os.environ.get("WG_SERVER_ENDPOINT", "")
TARGET_WG_INTERFACE = os.environ.get("TARGET_WG_INTERFACE", "wg0")
# Eigene Tunnel-IP des Containers im ssh-Modus (siehe entrypoint.sh) - dieser
# Peer traegt die SSH-Verbindung und wird von der PSK-Umstellung ausgenommen.
CONTAINER_WG_IP = os.environ.get("CONTAINER_WG_IP", "10.250.0.250")

# Redundanz (wg-ha, siehe ha.py): Zustandsdatei der wg-ha-Skripte, per
# docker-compose.ha.yml read-only eingebunden. Fehlt sie, gibt es kein HA.
# Grenzwerte wie die Zabbix-Makros {$WGHA.STATUS.MAXAGE}/{$WGHA.SYNC.MAXAGE}.
HA_STATUS_FILE = os.environ.get("HA_STATUS_FILE", "/run/wg-ha/status.json")
HA_STATUS_MAX_AGE = 300
HA_SYNC_MAX_AGE = 600

EXEC_MODE = os.environ.get("EXEC_MODE", "ssh").strip().lower()
if EXEC_MODE not in ("ssh", "local"):
    print(f"[app] WARNUNG: unbekannter EXEC_MODE={EXEC_MODE!r} - falle zurueck auf 'ssh'.")
    EXEC_MODE = "ssh"
print(f"[app] Ausfuehrungsmodus: {EXEC_MODE}")

ADMIN_USER = os.environ.get("ADMIN_USER", "")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
if not ADMIN_USER or not ADMIN_PASSWORD:
    print(
        "[app] WARNUNG: ADMIN_USER/ADMIN_PASSWORD nicht gesetzt - "
        "die Web-UI ist ohne Anmeldung erreichbar (siehe README/.env.example)."
    )

# Signiert die Session (Flash-Meldungen, CSRF-Token). Leer oder einer der
# bekannten Platzhalter aus Compose/.env.example -> zufaelliger Wert pro
# Prozessstart: sicher, nur verfallen offene Formulare bei einem Neustart.
_FLASK_SECRET_PLACEHOLDERS = {"", "dev-secret-change-me", "change-me-in-production"}
FLASK_SECRET = os.environ.get("FLASK_SECRET", "").strip()
if FLASK_SECRET in _FLASK_SECRET_PLACEHOLDERS:
    FLASK_SECRET = secrets.token_hex(32)
    print("[app] HINWEIS: FLASK_SECRET nicht gesetzt - nutze zufaelligen Wert (gilt bis zum Neustart).")

# "icmp" hat keinen Port: erlaubt alle ICMP-Typen (Ping, Unreachable, ...).
VALID_PROTOCOLS = {"tcp", "udp", "icmp", "all"}
SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-()]{1,64}$")
# Einzelner Port ("10006") oder Bereich ("2500-3300", wie ihn iptables --dport
# als "start:end" erwartet - siehe firewall.build_apply_script()).
SERVICE_PORT_RE = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")
LABEL_RE = re.compile(r"^[A-Za-z0-9 _.\-()]{1,64}$")
TAG_NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-()]{1,64}$")

SYSLOG_PORT_LINUX = os.environ.get("PROVISION_SYSLOG_PORT_LINUX", "5141")
SYSLOG_PORT_MIKROTIK = os.environ.get("PROVISION_SYSLOG_PORT_MIKROTIK", "5140")


def _parse_ip_range(env_name: str, default: str) -> tuple:
    """Liest env_name als 'start-end' (letztes Oktett des Subnetzes, z.B.
    '201-245') fuer suggest_free_ip()'s Typ-Bereiche. Ungueltiger Wert faellt
    mit Warnung auf den Standard zurueck, statt beim Start abzustuerzen."""
    raw = os.environ.get(env_name, default)
    try:
        start_s, end_s = raw.split("-", 1)
        start, end = int(start_s), int(end_s)
        if start > end:
            raise ValueError("start > end")
        return start, end
    except ValueError:
        print(f"[app] WARNUNG: {env_name}={raw!r} ungueltig (erwartet 'start-end'), nutze Standard {default!r}.")
        start_s, end_s = default.split("-", 1)
        return int(start_s), int(end_s)


# Feste IP-Bereiche (letztes Oktett) je Client-Typ innerhalb des WG-Subnetzes -
# "Client bereitstellen" schlaegt je gewaehltem Typ die naechste freie IP aus
# dem passenden Bereich vor (siehe provisioning.suggest_free_ip()), statt
# irgendeine freie IP im gesamten Subnetz zu nehmen. Ueberschreibbar, falls
# ein Deployment eine andere Aufteilung als diese (aus einer echten
# Produktiv-Config abgeleitete) Standardaufteilung nutzt.
IP_RANGE_SERVER = _parse_ip_range("IP_RANGE_SERVER", "11-50")
IP_RANGE_ROUTER = _parse_ip_range("IP_RANGE_ROUTER", "101-150")
IP_RANGE_CLIENT = _parse_ip_range("IP_RANGE_CLIENT", "201-245")
IP_RANGES_BY_KIND = {"server": IP_RANGE_SERVER, "router": IP_RANGE_ROUTER, "client": IP_RANGE_CLIENT}

BUILTIN_SERVICES = [
    # name, protocol, port  (port=None -> alle Ports; "start-end" -> Portbereich)
    ("SSH", "tcp", 22),
    ("RDP", "tcp", 3389),
    ("HTTPS-Alt (8443)", "tcp", 8443),
    ("PostgreSQL", "tcp", 5432),
    ("Proxmox VE", "tcp", 8006),
    ("HTTP", "tcp", 80),
    ("HTTPS", "tcp", 443),
    # Veeam Agent -> Backupserver (VBR/Repository): VBR-Service/Agent-Kommunikation
    # auf 10006, Data-Mover-Verbindung fuer die eigentliche Datenuebertragung auf
    # dem Repository-/Gateway-Server im Bereich 2500-3300.
    ("Veeam VBR", "tcp", 10006),
    ("Veeam Data Mover", "tcp", "2500-3300"),
    # Bausteine fuer die FreeIPA-Dienstgruppe (siehe BUILTIN_SERVICE_GROUPS) -
    # je Protokoll ein eigener Dienst, da ein Dienst genau ein Protokoll traegt.
    ("DNS (TCP)", "tcp", 53),
    ("DNS (UDP)", "udp", 53),
    ("Kerberos (TCP)", "tcp", 88),
    ("Kerberos (UDP)", "udp", 88),
    ("NTP", "udp", 123),
    ("LDAP", "tcp", 389),
    ("LDAPS", "tcp", 636),
    ("Kerberos kpasswd (TCP)", "tcp", 464),
    ("Kerberos kpasswd (UDP)", "udp", 464),
    ("Ping (ICMP)", "icmp", None),
    ("Alle Ports", "all", None),
]

# Dienstgruppen: benannte Buendel von Diensten (z.B. alle Ports, die ein
# FreeIPA-Client zum IPA-Server braucht), die eine Freigabe (siehe
# policies.py) als Ganzes erlaubt. Mitglieder werden nur beim ERSTEN Anlegen
# der Gruppe gesetzt (db.run_migrations()) - spaetere Anpassungen in der UI
# ueberschreibt ein Neustart nicht.
BUILTIN_SERVICE_GROUPS = [
    ("FreeIPA", [
        "HTTP", "HTTPS", "LDAP", "LDAPS",
        "Kerberos (TCP)", "Kerberos (UDP)",
        "Kerberos kpasswd (TCP)", "Kerberos kpasswd (UDP)",
        "DNS (TCP)", "DNS (UDP)", "NTP",
    ]),
]

# Tags, die "Client bereitstellen" automatisch je Plattform vergibt.
PROVISION_PLATFORM_TAGS = {
    "linux": "linux",
    "windows": "windows",
    "mikrotik": "mikrotik",
}
