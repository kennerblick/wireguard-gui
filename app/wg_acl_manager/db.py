"""SQLite-Datenzugriff: eine Verbindung pro Request (Flask `g`), Schema und
additive Migrationen fuer bereits bestehende Datenbanken.
"""

import os
import sqlite3

from flask import g

from . import app, config

_db_ready = False


def get_db():
    """Liefert die Request-lokale DB-Verbindung; initialisiert das Schema
    beim allerersten Zugriff (lazy statt beim Modul-Import - so hat auch ein
    Test-Import dieses Moduls keinen Seiteneffekt auf das Dateisystem)."""
    global _db_ready
    if not _db_ready:
        init_db()
        _db_ready = True
    if "db" not in g:
        g.db = sqlite3.connect(config.DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(config.DB_PATH), exist_ok=True)
    db = sqlite3.connect(config.DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            wg_ip TEXT UNIQUE NOT NULL,
            label TEXT NOT NULL,
            restricted INTEGER NOT NULL DEFAULT 1,
            kind TEXT NOT NULL DEFAULT 'client' CHECK (kind IN ('server', 'router', 'client')),
            system TEXT CHECK (system IS NULL OR system IN ('windows', 'linux', 'mikrotik')),
            notes TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS services (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            protocol TEXT NOT NULL,
            port INTEGER,
            is_builtin INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL
        );

        CREATE TABLE IF NOT EXISTS client_tags (
            client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
            PRIMARY KEY (client_id, tag_id)
        );

        CREATE TABLE IF NOT EXISTS client_networks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            cidr TEXT NOT NULL,
            UNIQUE(client_id, cidr)
        );

        CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            dest_ip TEXT NOT NULL,
            dest_tag_id INTEGER REFERENCES tags(id) ON DELETE CASCADE,
            service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS service_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            is_builtin INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS service_group_members (
            group_id INTEGER NOT NULL REFERENCES service_groups(id) ON DELETE CASCADE,
            service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
            PRIMARY KEY (group_id, service_id)
        );

        CREATE TABLE IF NOT EXISTS policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            src_tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
            dest_tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
            service_group_id INTEGER NOT NULL REFERENCES service_groups(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS apply_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER,
            timestamp TEXT NOT NULL,
            success INTEGER NOT NULL,
            output TEXT
        );
        """
    )
    run_migrations(db)
    db.commit()
    db.close()


def run_migrations(db):
    """Additive Schema-/Daten-Aenderungen fuer bereits bestehende Datenbanken.

    Fuer eine neu angelegte DB deckt bereits das CREATE TABLE oben alle
    Spalten ab - hier wird nur nachgezogen, was eine schon existierende DB
    (aelterer Stand) noch nicht hat (Schema) bzw. der Standarddienste-Seed
    (Daten, siehe unten). Jede Migration prueft vorher, ob sie noetig ist,
    und ist damit gefahrlos wiederholt ausfuehrbar.

    Gruppen-Regeln (rules.dest_tag_id) speichern in dest_ip den Sentinel-
    Wert "" statt NULL - das erspart eine riskante Aenderung der
    bestehenden "dest_ip TEXT NOT NULL"-Constraint (SQLite kann eine
    Spalten-Constraint nicht per ALTER TABLE lockern, nur per kompletter
    Tabellen-Neuerstellung). Anwendungscode behandelt dest_ip == "" und
    dest_tag_id IS NOT NULL einheitlich als "Ziel ist eine Gruppe" (siehe
    acl.resolve_rule_targets()).
    """
    existing_columns = {row["name"] for row in db.execute("PRAGMA table_info(rules)").fetchall()}
    if "dest_tag_id" not in existing_columns:
        db.execute("ALTER TABLE rules ADD COLUMN dest_tag_id INTEGER REFERENCES tags(id) ON DELETE CASCADE")

    client_columns = {row["name"] for row in db.execute("PRAGMA table_info(clients)").fetchall()}
    if "kind" not in client_columns:
        # Bewusst OHNE Backfill anhand vorhandener client_networks-Zeilen:
        # genau solche verwaisten/versehentlich falsch zugeordneten Zeilen
        # (z.B. ein verwaltetes Netz auf einem gewoehnlichen Client statt auf
        # dem tatsaechlichen Router) sind der Grund fuer diese Unterscheidung -
        # ein automatisches Backfill wuerde die falsche Zuordnung nur
        # mitnehmen statt sie sichtbar zu machen. Nach dem Update muss ein
        # echter Router/Server einmalig ueber die Typ-Auswahl auf der
        # Berechtigungen-Seite (wieder) als solcher markiert werden; sein
        # bestehendes verwaltetes Netz bleibt in der DB und auf dem Server
        # unveraendert aktiv, ist bis dahin nur nicht mehr über die UI
        # editierbar.
        db.execute(
            "ALTER TABLE clients ADD COLUMN kind TEXT NOT NULL DEFAULT 'client' "
            "CHECK (kind IN ('server', 'router', 'client'))"
        )

    if "system" not in client_columns:
        # "System" (Windows/Linux/MikroTik) ist bewusst UNABHAENGIG von "kind"
        # (Server/Router/Client): kind beschreibt die Rolle in der Netz-
        # Organisation (Verwaltete Netze etc.), system die Art der WG-Konfiguration
        # (welches Provisionierungs-Skript/Setup) - ein Server kann Linux ODER
        # Windows sein, waehrend ein Router in der Praxis fast immer MikroTik
        # ist. NULL = unbekannt/nicht gesetzt (z.B. importierte Alt-Clients).
        db.execute(
            "ALTER TABLE clients ADD COLUMN system TEXT "
            "CHECK (system IS NULL OR system IN ('windows', 'linux', 'mikrotik'))"
        )

    # Seed/Nachzug der Standarddienste (config.BUILTIN_SERVICES) - deckt sowohl
    # eine frische DB (Tabelle leer) als auch neu hinzugekommene Eintraege
    # (z.B. Veeam) in einer laengst initialisierten DB ab. "INSERT OR IGNORE"
    # ueberspringt Namen, die bereits existieren (auch falls jemand zufaellig
    # einen eigenen Dienst gleichen Namens angelegt hat) - kein Ueberschreiben,
    # rein additiv.
    for name, proto, port in config.BUILTIN_SERVICES:
        db.execute(
            "INSERT OR IGNORE INTO services (name, protocol, port, is_builtin) VALUES (?, ?, ?, 1)",
            (name, proto, port),
        )

    # Standard-Dienstgruppen (config.BUILTIN_SERVICE_GROUPS): Mitglieder nur
    # setzen, wenn die Gruppe in DIESEM Lauf neu angelegt wurde - sonst wuerde
    # jeder Neustart in der UI entfernte Dienste wieder hinzufuegen. Die
    # Tabellen selbst legt das CREATE TABLE IF NOT EXISTS oben auch in
    # bestehenden Datenbanken an (keine ALTER-Migration noetig).
    for group_name, service_names in config.BUILTIN_SERVICE_GROUPS:
        cur = db.execute(
            "INSERT OR IGNORE INTO service_groups (name, is_builtin) VALUES (?, 1)",
            (group_name,),
        )
        if cur.rowcount != 1:
            continue
        for service_name in service_names:
            db.execute(
                """
                INSERT OR IGNORE INTO service_group_members (group_id, service_id)
                SELECT ?, id FROM services WHERE name = ?
                """,
                (cur.lastrowid, service_name),
            )
