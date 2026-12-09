"""Dienstgruppen und Freigaben ("Zielgruppen").

Eine Dienstgruppe buendelt mehrere Dienste unter einem Namen (z.B.
"FreeIPA" = HTTP, HTTPS, LDAP(S), Kerberos, kpasswd, DNS, NTP). Eine
Freigabe verbindet drei Dinge:

    Quellgruppe (Tag)  --[Dienstgruppe]-->  Zielgruppe (Tag)

und bedeutet: jedes Mitglied der Quellgruppe darf jedes Mitglied der
Zielgruppe auf allen Diensten der Dienstgruppe erreichen. Beispiel:
Quellgruppe "ipa-clients", Zielgruppe "ipa-server", Dienstgruppe "FreeIPA".

Freigaben sind zusaetzlich zu den Einzelregeln (rules) eines Clients -
acl.apply_client() holt sich ueber policy_rule_rows() die daraus folgenden
flachen Zeilen und gibt sie zusammen mit den aufgeloesten Einzelregeln an
firewall.build_apply_script(), das von Freigaben nichts weiss. Wie bei
Gruppen-Regeln wirkt eine Aenderung der Gruppen-MITGLIEDSCHAFT erst nach
erneutem "Anwenden"; Anlegen/Loeschen einer Freigabe und Aendern einer
Dienstgruppe wenden die betroffenen Clients dagegen sofort an (siehe
routes/policies.py).
"""

import datetime
import sqlite3

from . import config, tags


# --- Dienstgruppen -----------------------------------------------------------

def list_service_groups(db):
    return db.execute("SELECT * FROM service_groups ORDER BY is_builtin DESC, name").fetchall()


def create_service_group(db, name: str):
    """Legt eine Dienstgruppe an. Gibt (ok, fehlertext_oder_None) zurueck."""
    name = name.strip()
    if not config.SERVICE_NAME_RE.match(name):
        return False, "Ungueltiger Name (erlaubt: Buchstaben, Zahlen, Leerzeichen, . _ - ( ))."
    try:
        db.execute("INSERT INTO service_groups (name, is_builtin) VALUES (?, 0)", (name,))
        db.commit()
        return True, None
    except sqlite3.IntegrityError:
        return False, f"Eine Dienstgruppe namens {name!r} existiert bereits."


def delete_service_group(db, group_id: int):
    """Loescht eine eigene Dienstgruppe. Gibt (ok, fehlertext_oder_None)
    zurueck. Standardgruppen sind geschuetzt; eine Gruppe, die noch von einer
    Freigabe genutzt wird, ebenfalls - sonst wuerde ON DELETE CASCADE die
    Freigabe stillschweigend mitloeschen."""
    group = db.execute("SELECT * FROM service_groups WHERE id = ?", (group_id,)).fetchone()
    if not group:
        return False, "Dienstgruppe nicht gefunden."
    if group["is_builtin"]:
        return False, "Standard-Dienstgruppen koennen nicht geloescht werden."
    in_use = db.execute(
        "SELECT COUNT(*) c FROM policies WHERE service_group_id = ?", (group_id,)
    ).fetchone()["c"]
    if in_use:
        return False, f"Dienstgruppe wird noch in {in_use} Freigabe(n) verwendet - erst dort entfernen."
    db.execute("DELETE FROM service_groups WHERE id = ?", (group_id,))
    db.commit()
    return True, None


def get_service_group_member_ids(db, group_id: int) -> set:
    rows = db.execute(
        "SELECT service_id FROM service_group_members WHERE group_id = ?", (group_id,)
    ).fetchall()
    return {row["service_id"] for row in rows}


def set_service_group_members(db, group_id: int, service_ids: set):
    """Ersetzt die komplette Dienstliste einer Dienstgruppe."""
    db.execute("DELETE FROM service_group_members WHERE group_id = ?", (group_id,))
    for service_id in service_ids:
        db.execute(
            "INSERT OR IGNORE INTO service_group_members (group_id, service_id) VALUES (?, ?)",
            (group_id, service_id),
        )
    db.commit()


def service_group_services(db, group_id: int):
    """Dienst-Zeilen (name, protocol, port) einer Dienstgruppe."""
    return db.execute(
        """
        SELECT s.id, s.name, s.protocol, s.port
        FROM services s
        JOIN service_group_members m ON m.service_id = s.id
        WHERE m.group_id = ?
        ORDER BY s.name
        """,
        (group_id,),
    ).fetchall()


# --- Freigaben ---------------------------------------------------------------

def list_policies(db):
    return db.execute(
        """
        SELECT p.id, p.name, p.src_tag_id, p.dest_tag_id, p.service_group_id,
               st.name AS src_tag_name, dt.name AS dest_tag_name,
               sg.name AS service_group_name
        FROM policies p
        JOIN tags st ON st.id = p.src_tag_id
        JOIN tags dt ON dt.id = p.dest_tag_id
        JOIN service_groups sg ON sg.id = p.service_group_id
        ORDER BY p.name
        """
    ).fetchall()


def create_policy(db, name: str, src_tag_id: int, dest_tag_id: int, service_group_id: int):
    """Legt eine Freigabe an. Gibt (ok, fehlertext_oder_None) zurueck."""
    name = name.strip()
    if not config.SERVICE_NAME_RE.match(name):
        return False, "Ungueltiger Name (erlaubt: Buchstaben, Zahlen, Leerzeichen, . _ - ( ))."
    for table, row_id, label in (
        ("tags", src_tag_id, "Quellgruppe"),
        ("tags", dest_tag_id, "Zielgruppe"),
        ("service_groups", service_group_id, "Dienstgruppe"),
    ):
        if not db.execute(f"SELECT 1 FROM {table} WHERE id = ?", (row_id,)).fetchone():
            return False, f"{label} nicht gefunden."
    try:
        db.execute(
            "INSERT INTO policies (name, src_tag_id, dest_tag_id, service_group_id, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (name, src_tag_id, dest_tag_id, service_group_id, datetime.datetime.utcnow().isoformat()),
        )
        db.commit()
        return True, None
    except sqlite3.IntegrityError:
        return False, f"Eine Freigabe namens {name!r} existiert bereits."


def delete_policy(db, policy_id: int):
    db.execute("DELETE FROM policies WHERE id = ?", (policy_id,))
    db.commit()


def policies_for_client(db, client_id: int):
    """Freigaben, deren Quellgruppe dieser Client angehoert."""
    return db.execute(
        """
        SELECT p.id, p.name, p.dest_tag_id, p.service_group_id,
               dt.name AS dest_tag_name, sg.name AS service_group_name
        FROM policies p
        JOIN client_tags ct ON ct.tag_id = p.src_tag_id
        JOIN tags dt ON dt.id = p.dest_tag_id
        JOIN service_groups sg ON sg.id = p.service_group_id
        WHERE ct.client_id = ?
        ORDER BY p.name
        """,
        (client_id,),
    ).fetchall()


def policy_rule_rows(db, client_id: int):
    """Flache {"dest_ip", "protocol", "port"}-Zeilen, die sich fuer diesen
    Client aus allen Freigaben ergeben, deren Quellgruppe er angehoert - je
    Mitglied der Zielgruppe (ohne den Client selbst) mal je Dienst der
    Dienstgruppe. Doppelte Zeilen (z.B. zwei Freigaben mit ueberlappenden
    Diensten) werden zusammengefasst. Leere Ziel- oder Dienstgruppe ergibt
    keine Zeile, keinen Fehler."""
    rows = []
    seen = set()
    for policy in policies_for_client(db, client_id):
        dest_ips = tags.tag_member_ips(db, policy["dest_tag_id"], exclude_client_id=client_id)
        services = service_group_services(db, policy["service_group_id"])
        for ip in dest_ips:
            for s in services:
                key = (ip, s["protocol"], s["port"])
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"dest_ip": ip, "protocol": s["protocol"], "port": s["port"]})
    return rows


def affected_client_ids_for_policy(db, policy_id: int) -> set:
    """Mitglieder der Quellgruppe einer Freigabe - die Clients, deren Chain
    sich beim Anlegen/Loeschen dieser Freigabe aendert."""
    rows = db.execute(
        """
        SELECT ct.client_id FROM policies p
        JOIN client_tags ct ON ct.tag_id = p.src_tag_id
        WHERE p.id = ?
        """,
        (policy_id,),
    ).fetchall()
    return {row["client_id"] for row in rows}


def affected_client_ids_for_service_group(db, group_id: int) -> set:
    """Quellgruppen-Mitglieder aller Freigaben, die diese Dienstgruppe nutzen."""
    rows = db.execute(
        """
        SELECT DISTINCT ct.client_id FROM policies p
        JOIN client_tags ct ON ct.tag_id = p.src_tag_id
        WHERE p.service_group_id = ?
        """,
        (group_id,),
    ).fetchall()
    return {row["client_id"] for row in rows}
