"""Berechtigungen: Clients anlegen/importieren/entfernen und ihre Firewall-
Regeln pflegen - alles, was frueher Teil des Dashboards war, plus die
Schnellzugriff-Matrix fuer "volle Freigabe", frueher Teil des Netzplans.
Reine Gruppen-Zuordnung (welcher Client traegt welches Tag) liegt in
routes/tags.py - hier wird eine Gruppe nur noch als Regel-Ziel ausgewaehlt.
"""

import datetime
import ipaddress
import json
import sqlite3

from flask import flash, redirect, render_template, request, url_for

from .. import acl, app, config, firewall, networks, tags, wireguard
from ..db import get_db

GROUP_LABELS = [("router", "MikroTik-Router"), ("server", "Externe Server"), ("client", "Clients")]

_REDIRECT_TARGETS = {"permissions", "index"}


def _redirect_next(default="permissions"):
    """Redirect-Ziel nach einer Formular-Aktion - Formulare aus dem
    Berechtigungen-Dialog auf dem Dashboard (siehe templates/
    _permission_panel.html) schicken ein verstecktes "next"-Feld mit, damit
    man nach dem Speichern dort landet, wo man war, statt immer auf
    /permissions umgeleitet zu werden. Nur bekannte, feste Ziele zulaessig
    (kein offener Redirect ueber Nutzereingaben)."""
    target = request.form.get("next", default)
    if target not in _REDIRECT_TARGETS:
        target = default
    return redirect(url_for(target))


@app.route("/permissions")
def permissions():
    db = get_db()
    clients = db.execute("SELECT * FROM clients ORDER BY wg_ip").fetchall()
    groups = {"router": [], "server": [], "client": []}
    for c in clients:
        groups[c["kind"]].append(c)

    rules_ctx = acl.build_rules_context(db)
    rules_by_client = rules_ctx["rules_by_client"]
    services_flat = rules_ctx["services_flat"]
    all_tags = rules_ctx["all_tags"]
    known_destinations = rules_ctx["known_destinations"]
    known_networks = rules_ctx["known_networks"]

    client_tag_ids = {c["id"]: tags.get_client_tag_ids(db, c["id"]) for c in clients}
    client_tag_names = {
        c["id"]: sorted(t["name"] for t in all_tags if t["id"] in client_tag_ids[c["id"]])
        for c in clients
    }
    client_networks = {c["id"]: networks.list_client_networks(db, c["id"]) for c in clients}

    restricted_clients = [c for c in clients if c["restricted"]]
    _, ip_to_name = wireguard.peer_lookup_maps()
    target_by_ip = {c["wg_ip"]: c["label"] for c in clients}
    for ip, name in ip_to_name.items():
        target_by_ip.setdefault(ip, name)
    all_targets = [{"ip": ip, "label": label} for ip, label in sorted(target_by_ip.items(), key=lambda kv: kv[1])]
    # Verwaltete Netze (LAN hinter einem Client, z.B. MikroTik) sind ebenfalls
    # gueltige Ziele fuer die Schnellzugriff-Matrix, nicht nur einzelne Peers -
    # sonst waere "voller Zugriff auf das LAN hinter Router X" dort ueberhaupt
    # nicht waehlbar, nur muehsam per CIDR im Regel-Formular jedes Clients.
    all_targets.extend(
        {"ip": row["cidr"], "label": f"LAN hinter {row['client_label']} ({row['cidr']})"}
        for row in networks.all_networks_with_client(db)
    )
    all_targets.sort(key=lambda t: t["label"])

    all_ports_service_id = acl.get_all_ports_service_id(db)
    full_access_targets = {}
    if all_ports_service_id is not None:
        for c in restricted_clients:
            rows = db.execute(
                "SELECT dest_ip FROM rules WHERE client_id = ? AND service_id = ? AND dest_tag_id IS NULL",
                (c["id"], all_ports_service_id),
            ).fetchall()
            full_access_targets[c["id"]] = [row["dest_ip"] for row in rows]

    return render_template(
        "permissions.html",
        clients=clients,
        group_labels=GROUP_LABELS,
        groups=groups,
        wg_server_ip=config.WG_SERVER_TUNNEL_IP,
        rules_by_client=rules_by_client,
        policies_by_client=rules_ctx["policies_by_client"],
        services_flat=services_flat,
        wg_interface=config.TARGET_WG_INTERFACE,
        known_destinations=known_destinations,
        known_networks=known_networks,
        all_tags=all_tags,
        client_tag_names=client_tag_names,
        client_networks=client_networks,
        restricted_clients=restricted_clients,
        all_clients_json=json.dumps([
            {"id": c["id"], "label": c["label"], "wg_ip": c["wg_ip"]} for c in restricted_clients
        ]),
        all_targets_json=json.dumps(all_targets),
        full_access_targets_json=json.dumps(full_access_targets),
    )


@app.route("/clients/import", methods=["POST"])
def import_peers():
    db = get_db()
    imported, skipped, ambiguous = acl.import_peers_from_config(db)
    if imported:
        flash(
            f"{imported} Peer(s) aus der WireGuard-Config importiert (eingeschraenkt, ohne Regeln - "
            f"wie beim manuellen Hinzufuegen). Zugriffsrechte bitte anhand der tatsaechlichen Firewall-Regeln "
            f"('Wartung' -> 'Firewall-Regeln') nachtragen, bevor du 'Anwenden' klickst. "
            f"{skipped} bereits vorhanden.",
            "success",
        )
    else:
        flash(f"Keine neuen Peers gefunden ({skipped} bereits vorhanden, oder Config nicht lesbar).", "success")
    if ambiguous:
        flash(
            f"{len(ambiguous)} Peer(s) NICHT importiert, da ihre eigene Tunnel-IP nicht sicher "
            f"ermittelbar ist (AllowedIPs deckt ein ganzes Subnetz ab, z.B. ein Admin-Rechner mit "
            f"Zugriff auf alle Peers): {', '.join(ambiguous)}. Bitte im [Peer]-Block dieser Clients auf "
            f"dem Zielserver eine zweite Kommentarzeile '#IP: x.x.x.x' mit der tatsaechlichen eigenen "
            f"IP ergaenzen und danach erneut importieren.",
            "error",
        )
    return redirect(url_for("permissions"))


@app.route("/clients/add", methods=["POST"])
def add_client():
    db = get_db()
    wg_ip_raw = request.form["wg_ip"].strip()
    label = request.form["label"].strip()
    restricted = 1 if request.form.get("restricted") == "on" else 0
    kind = request.form.get("kind", "client").strip().lower()
    if kind not in ("server", "router", "client"):
        kind = "client"
    system = request.form.get("system", "").strip().lower() or None
    if system not in (None, "windows", "linux", "mikrotik"):
        system = None
    try:
        wg_ip = str(ipaddress.ip_address(wg_ip_raw))
    except ValueError:
        flash(f"Ungueltige Tunnel-IP: {wg_ip_raw!r}", "error")
        return redirect(url_for("permissions"))
    if wg_ip == config.WG_SERVER_TUNNEL_IP:
        flash(f"{wg_ip} ist die Tunnel-IP des WG-Servers selbst (WG_SERVER_TUNNEL_IP) - kein gueltiger Client.", "error")
        return redirect(url_for("permissions"))
    try:
        db.execute(
            "INSERT INTO clients (wg_ip, label, restricted, kind, system) VALUES (?, ?, ?, ?, ?)",
            (wg_ip, label, restricted, kind, system),
        )
        db.commit()
        flash(f"Client {label} ({wg_ip}) hinzugefuegt.", "success")
    except sqlite3.IntegrityError:
        flash(f"Ein Client mit IP {wg_ip} existiert bereits.", "error")
    return redirect(url_for("permissions"))


@app.route("/clients/<int:client_id>/kind/set", methods=["POST"])
def set_client_kind(client_id):
    """Setzt die Gruppe (Server/MikroTik-Router/Client) eines Clients - die
    Organisation der WG-Verbindung: u.a. massgeblich dafuer, ob er
    "Verwaltete Netze" pflegen darf (siehe routes/networks.py fuer die
    serverseitige Absicherung, die das zusaetzlich zur UI durchsetzt) und
    aus welchem IP-Bereich "Client bereitstellen" ihm eine IP vorschlaegt
    (siehe provisioning.suggest_free_ip()). Unabhaengig von "system" (Art
    der WG-Konfiguration, siehe set_client_system())."""
    db = get_db()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if not client:
        flash("Client nicht gefunden.", "error")
        return redirect(url_for("permissions"))
    kind = request.form.get("kind", "").strip().lower()
    if kind not in ("server", "router", "client"):
        flash(f"Ungueltiger Typ: {kind!r}", "error")
        return redirect(url_for("permissions"))
    db.execute("UPDATE clients SET kind = ? WHERE id = ?", (kind, client_id))
    db.commit()
    flash(f"{client['label']}: Typ auf {kind!r} gesetzt.", "success")
    return redirect(url_for("permissions"))


@app.route("/clients/<int:client_id>/system/set", methods=["POST"])
def set_client_system(client_id):
    """Setzt das System (Windows/Linux/MikroTik) eines Clients - die Art der
    WG-Konfiguration/des Provisionierungs-Skripts, unabhaengig von "kind"
    (Organisation der Verbindung, siehe set_client_kind()). Leerer Wert =
    unbekannt/nicht gesetzt."""
    db = get_db()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if not client:
        flash("Client nicht gefunden.", "error")
        return redirect(url_for("permissions"))
    system = request.form.get("system", "").strip().lower() or None
    if system not in (None, "windows", "linux", "mikrotik"):
        flash(f"Ungueltiges System: {system!r}", "error")
        return redirect(url_for("permissions"))
    db.execute("UPDATE clients SET system = ? WHERE id = ?", (system, client_id))
    db.commit()
    flash(f"{client['label']}: System auf {system or 'unbekannt'!r} gesetzt.", "success")
    return redirect(url_for("permissions"))


@app.route("/clients/<int:client_id>/toggle", methods=["POST"])
def toggle_client(client_id):
    db = get_db()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if not client:
        flash("Client nicht gefunden.", "error")
        return redirect(url_for("permissions"))
    new_val = 0 if client["restricted"] else 1
    db.execute("UPDATE clients SET restricted = ? WHERE id = ?", (new_val, client_id))
    db.commit()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    ok, out = acl.apply_client(db, client)
    if ok:
        flash(f"{client['label']}: Einschraenkung {'aktiviert' if new_val else 'deaktiviert'} und angewendet.", "success")
    else:
        flash(f"{client['label']}: Aenderung gespeichert, aber Anwenden fehlgeschlagen: {out}", "error")
    return redirect(url_for("permissions"))


@app.route("/clients/<int:client_id>/wg_ip/set", methods=["POST"])
def set_client_wg_ip(client_id):
    """Aendert die Tunnel-IP eines Clients - sowohl die App-interne
    Firewall-Chain als auch (falls der Peer unter der ALTEN IP in der
    Ziel-Config gefunden wird) die tatsaechlichen AllowedIPs des WireGuard-
    Peers auf dem Server, live per "wg set" UND persistent per Config-
    Rewrite (wireguard.set_peer_allowed_ips(), inkl. Kernel-Route - siehe
    dort). Deckt zwei Faelle ab:

    1. Korrektur der App-eigenen Buchfuehrung, wenn der tatsaechliche Peer
       laengst die eingegebene IP hat (z.B. weil "Peers importieren" vor der
       Ambiguitaets-Erkennung in wireguard.peer_own_ip() faelschlich eine
       Netzwerk-Adresse uebernommen hatte) - hier findet sich kein Peer
       unter der ALTEN IP mehr (der ja schon unter der neuen laeuft), das
       AllowedIPs-Update wird uebersprungen (mit Hinweis), nur die App-Seite
       wird nachgezogen.
    2. Tatsaechliches Umziehen eines Peers auf eine neue IP (z.B. von einem
       versehentlich falsch vergebenen in den passenden IP-Bereich seines
       Typs) - hier wird der Peer unter der ALTEN IP gefunden, seine
       AllowedIPs auf die neue IP (plus vorhandene verwaltete Netze)
       umgeschrieben. WICHTIG: das Geraet selbst (z.B. die RouterOS-
       Interface-Adresse eines MikroTiks) muss zusaetzlich UNABHAENGIG davon
       manuell auf die neue IP umgestellt werden - das kann diese App nicht
       fuer dich erledigen, nur die Server-Seite (Peer-Eintrag + Firewall).

    Ein reines Update der DB-Spalte ohne beides wuerde eine verwaiste Chain
    unter der alten (falschen) IP zuruecklassen, die nie zum tatsaechlichen
    Traffic passt."""
    db = get_db()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if not client:
        flash("Client nicht gefunden.", "error")
        return redirect(url_for("permissions"))

    raw = request.form.get("wg_ip", "").strip()
    try:
        new_ip = str(ipaddress.ip_address(raw))
    except ValueError:
        flash(f"Ungueltige Tunnel-IP: {raw!r}", "error")
        return redirect(url_for("permissions"))
    if new_ip == config.WG_SERVER_TUNNEL_IP:
        flash(f"{new_ip} ist die Tunnel-IP des WG-Servers selbst (WG_SERVER_TUNNEL_IP) - kein gueltiger Client.", "error")
        return redirect(url_for("permissions"))

    old_ip = client["wg_ip"]
    if new_ip == old_ip:
        flash("Keine Aenderung.", "success")
        return redirect(url_for("permissions"))

    hook_chain = firewall.detect_hook_chain()
    wireguard.run_on_target(firewall.build_remove_script(old_ip, hook_chain))

    peer_note = None
    peers = wireguard.fetch_wg_peers_from_config()
    peer = next((p for p in peers if wireguard.peer_own_ip(p) == old_ip), None)
    if peer is not None:
        current_networks = [row["cidr"] for row in networks.list_client_networks(db, client_id)]
        allowed_ips = ",".join([f"{new_ip}/32", *current_networks])
        ok_peer, out_peer = wireguard.set_peer_allowed_ips(peer["pubkey"], allowed_ips)
        if ok_peer:
            peer_note = "AllowedIPs des WireGuard-Peers auf dem Server ebenfalls aktualisiert."
        else:
            peer_note = f"ACHTUNG: AllowedIPs-Update des Peers auf dem Server fehlgeschlagen: {out_peer}"
    else:
        peer_note = (
            "Kein Peer unter der bisherigen IP in der Ziel-Config gefunden - nur die App-interne "
            "Firewall-Regel wurde umgezogen, AllowedIPs auf dem Server unveraendert."
        )

    try:
        db.execute("UPDATE clients SET wg_ip = ? WHERE id = ?", (new_ip, client_id))
        db.commit()
    except sqlite3.IntegrityError:
        flash(f"Ein Client mit IP {new_ip} existiert bereits.", "error")
        return redirect(url_for("permissions"))

    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    ok, out = acl.apply_client(db, client)
    category = "success" if ok and "ACHTUNG" not in peer_note else "error"
    if ok:
        flash(f"{client['label']}: Tunnel-IP von {old_ip} auf {new_ip} geaendert und angewendet. {peer_note}", category)
    else:
        flash(f"{client['label']}: IP geaendert, aber Anwenden fehlgeschlagen: {out}. {peer_note}", "error")
    return redirect(url_for("permissions"))


@app.route("/clients/<int:client_id>/delete", methods=["POST"])
def delete_client(client_id):
    db = get_db()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if client:
        hook_chain = firewall.detect_hook_chain()
        wireguard.run_on_target(firewall.build_remove_script(client["wg_ip"], hook_chain))
        db.execute("DELETE FROM clients WHERE id = ?", (client_id,))
        db.commit()
        flash(f"Client {client['label']} entfernt, Firewall-Regeln zurueckgebaut.", "success")
    return redirect(url_for("permissions"))


@app.route("/rules/add", methods=["POST"])
def add_rule():
    db = get_db()
    client_id = int(request.form["client_id"])
    service_id = int(request.form["service_id"])
    dest_tag_raw = request.form.get("dest_tag_id", "").strip()

    if dest_tag_raw:
        try:
            dest_tag_id = int(dest_tag_raw)
        except ValueError:
            flash("Ungueltige Gruppe.", "error")
            return _redirect_next()
        dest_ip = ""  # Sentinel: Ziel ist eine Gruppe, siehe db.run_migrations()
    else:
        dest_ip_raw = request.form.get("dest_ip", "").strip()
        dest_ip = firewall.validate_dest_ip(dest_ip_raw)
        if dest_ip is None:
            flash(f"Ungueltige Ziel-IP/CIDR: {dest_ip_raw!r}", "error")
            return _redirect_next()
        dest_tag_id = None

    db.execute(
        "INSERT INTO rules (client_id, dest_ip, dest_tag_id, service_id, created_at) VALUES (?, ?, ?, ?, ?)",
        (client_id, dest_ip, dest_tag_id, service_id, datetime.datetime.utcnow().isoformat()),
    )
    db.commit()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    ok, out = acl.apply_client(db, client)
    if ok:
        flash("Regel hinzugefuegt und angewendet.", "success")
    else:
        flash(f"Regel gespeichert, aber Anwenden fehlgeschlagen: {out}", "error")
    return _redirect_next()


@app.route("/rules/<int:rule_id>/delete", methods=["POST"])
def delete_rule(rule_id):
    db = get_db()
    rule = db.execute("SELECT * FROM rules WHERE id = ?", (rule_id,)).fetchone()
    if not rule:
        return _redirect_next()
    client_id = rule["client_id"]
    db.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
    db.commit()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    ok, out = acl.apply_client(db, client)
    if ok:
        flash("Regel entfernt und angewendet.", "success")
    else:
        flash(f"Regel entfernt, aber Anwenden fehlgeschlagen: {out}", "error")
    return _redirect_next()


@app.route("/apply/<int:client_id>", methods=["POST"])
def apply_single(client_id):
    db = get_db()
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if not client:
        flash("Client nicht gefunden.", "error")
        return redirect(url_for("permissions"))
    ok, out = acl.apply_client(db, client)
    flash(f"{client['label']}: {'erfolgreich angewendet' if ok else 'Fehler: ' + out}",
          "success" if ok else "error")
    return redirect(url_for("permissions"))


@app.route("/apply_all", methods=["POST"])
def apply_all():
    db = get_db()
    clients = db.execute("SELECT * FROM clients").fetchall()
    errors = []
    for client in clients:
        ok, out = acl.apply_client(db, client)
        if not ok:
            errors.append(f"{client['label']}: {out}")
    if errors:
        flash("Fehler bei: " + "; ".join(errors), "error")
    else:
        flash(f"Alle {len(clients)} Clients erfolgreich angewendet.", "success")
    return redirect(url_for("permissions"))


@app.route("/permissions/full-access/set", methods=["POST"])
def set_full_access_targets():
    db = get_db()
    client_id = int(request.form["client_id"])
    client = db.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if not client:
        flash("Client nicht gefunden.", "error")
        return redirect(url_for("permissions"))
    if not client["restricted"]:
        flash(f"{client['label']} ist uneingeschraenkt - hat bereits Zugriff auf alles.", "error")
        return redirect(url_for("permissions"))

    all_ports_service_id = acl.get_all_ports_service_id(db)
    if all_ports_service_id is None:
        flash("Dienst 'Alle Ports' nicht gefunden - Datenbank inkonsistent.", "error")
        return redirect(url_for("permissions"))

    desired = set()
    for raw_ip in request.form.getlist("targets"):
        ip = raw_ip.strip()
        if not ip or ip == client["wg_ip"]:
            continue
        if firewall.validate_dest_ip(ip) is None:
            flash(f"Ungueltiges Ziel ignoriert: {ip!r}", "error")
            continue
        desired.add(ip)

    existing_rows = db.execute(
        "SELECT id, dest_ip FROM rules WHERE client_id = ? AND service_id = ? AND dest_tag_id IS NULL",
        (client_id, all_ports_service_id),
    ).fetchall()
    existing_by_ip = {row["dest_ip"]: row["id"] for row in existing_rows}

    added, removed = acl.diff_target_sets(set(existing_by_ip.keys()), desired)

    for ip in added:
        db.execute(
            "INSERT INTO rules (client_id, dest_ip, service_id, created_at) VALUES (?, ?, ?, ?)",
            (client_id, ip, all_ports_service_id, datetime.datetime.utcnow().isoformat()),
        )
    for ip in removed:
        db.execute("DELETE FROM rules WHERE id = ?", (existing_by_ip[ip],))
    if added or removed:
        db.commit()
        ok, out = acl.apply_client(db, client)
        if ok:
            flash(
                f"{client['label']}: {len(added)} Ziel(e) hinzugefuegt, {len(removed)} entfernt, angewendet.",
                "success",
            )
        else:
            flash(f"{client['label']}: Aenderungen gespeichert, aber Anwenden fehlgeschlagen: {out}", "error")
    else:
        flash("Keine Aenderung.", "success")
    return redirect(url_for("permissions"))
