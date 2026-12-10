"""Seite "PSK": PresharedKey fuer bestehende Peers nachruesten/rotieren
(siehe psk_rotation.py). Der neue PSK entsteht im Browser und kommt nur per
POST-Body an - nie in URL, DB, Log oder Flash."""

import datetime

from flask import abort, flash, jsonify, redirect, render_template, request, url_for

from .. import app, config, provisioning, psk_rotation, wireguard
from ..db import get_db
from . import provisioning as provisioning_routes


def _live_peers_by_ip():
    """Ordnet die Live-Peers (mit has_psk) ihrer eigenen Tunnel-IP zu.
    Gibt (dict ip -> peer, fehler_oder_None)."""
    peers, err = wireguard.fetch_wg_status()
    if err:
        return {}, err
    ownip_by_pubkey = {}
    for cp in wireguard.fetch_wg_peers_from_config():
        ip = wireguard.peer_own_ip(cp)
        if ip and cp.get("pubkey"):
            ownip_by_pubkey[cp["pubkey"]] = ip
    by_ip = {}
    for p in peers:
        ip = ownip_by_pubkey.get(p["pubkey"])
        if ip:
            by_ip[ip] = p
    return by_ip, None


def _is_own_tunnel(client):
    return config.EXEC_MODE == "ssh" and client["wg_ip"] == config.CONTAINER_WG_IP


def _fmt_time(epoch):
    # Mit Zeitzone: der Container laeuft ohne TZ-Variable in UTC.
    return datetime.datetime.fromtimestamp(epoch).astimezone().strftime("%d.%m.%Y %H:%M:%S %Z")


def _load_client(client_id):
    client = get_db().execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    if not client:
        abort(404)
    return client


def _read_inputs():
    """(psk, window_secs, fehler_oder_None) aus dem POST-Formular."""
    psk = provisioning.validate_wg_psk(request.form.get("psk", ""))
    if not psk:
        return None, None, "Ungueltiger oder fehlender PresharedKey."
    window = psk_rotation.parse_window_minutes(request.form.get("window", ""))
    if window is None:
        return None, None, (
            f"Frist muss zwischen {psk_rotation.WINDOW_MIN_MINUTES} und "
            f"{psk_rotation.WINDOW_MAX_MINUTES} Minuten liegen."
        )
    return psk, window, None


def _peer_or_error(client):
    """Live-Peer zum Client: (peer, fehler_oder_None)."""
    if _is_own_tunnel(client):
        return None, "Das ist der Tunnel dieser App (CONTAINER_WG_IP) - wird nicht umgestellt."
    by_ip, err = _live_peers_by_ip()
    if err:
        return None, f"WireGuard-Status nicht lesbar: {err}"
    peer = by_ip.get(client["wg_ip"])
    if not peer or not provisioning.validate_wg_pubkey(peer["pubkey"]):
        return None, f"Kein Peer mit der Tunnel-IP {client['wg_ip']} auf dem Server gefunden."
    return peer, None


@app.route("/psk")
def psk_overview():
    db = get_db()
    clients = db.execute("SELECT * FROM clients ORDER BY label").fetchall()
    by_ip, wg_error = _live_peers_by_ip()
    pending, log, status_error = psk_rotation.fetch_status() if not wg_error else ([], [], None)

    label_by_pubkey = {}
    rows = []
    for c in clients:
        peer = by_ip.get(c["wg_ip"])
        if peer:
            label_by_pubkey[peer["pubkey"]] = c["label"]
        rows.append({"client": c, "peer": peer, "own_tunnel": _is_own_tunnel(c)})
    pending_pubkeys = {p["pubkey"] for p in pending}

    for entry in pending:
        entry["label"] = label_by_pubkey.get(entry["pubkey"], entry["pubkey"][:16] + "...")
        entry["deadline_text"] = _fmt_time(entry["deadline"])
    for entry in log:
        entry["label"] = label_by_pubkey.get(entry["pubkey"], entry["pubkey"][:16] + "...")
        entry["time_text"] = _fmt_time(entry["time"])

    return render_template(
        "psk.html",
        rows=rows,
        wg_error=wg_error,
        status_error=status_error,
        pending=pending,
        pending_pubkeys=pending_pubkeys,
        log=log,
        systems=SYSTEMS,
    )


@app.route("/psk/<int:client_id>")
def psk_client(client_id):
    client = _load_client(client_id)
    peer, error = _peer_or_error(client)
    pending = []
    if peer:
        all_pending, _log, status_error = psk_rotation.fetch_status()
        if status_error:
            error = f"Status der Umstellungen nicht lesbar: {status_error}"
        pending = [p for p in all_pending if p["pubkey"] == peer["pubkey"]]
        for entry in pending:
            entry["deadline_text"] = _fmt_time(entry["deadline"])
    return render_template(
        "psk_client.html",
        client=client,
        peer=peer,
        error=error,
        pending=pending,
        window_default=psk_rotation.WINDOW_DEFAULT_MINUTES,
        window_min=psk_rotation.WINDOW_MIN_MINUTES,
        window_max=psk_rotation.WINDOW_MAX_MINUTES,
        systems=SYSTEMS,
    )


SYSTEMS = {"linux": "Linux", "windows": "Windows", "mikrotik": "MikroTik"}


@app.route("/psk/<int:client_id>/system", methods=["POST"])
def psk_set_system(client_id):
    """System eines Peers setzen - bestimmt, welches Client-Skript die
    Umstellung liefert (gleiche Bedeutung wie auf "Berechtigungen")."""
    client = _load_client(client_id)
    system = request.form.get("system", "").strip().lower() or None
    if system is not None and system not in SYSTEMS:
        flash(f"Ungueltiges System: {system!r}", "error")
    else:
        db = get_db()
        db.execute("UPDATE clients SET system = ? WHERE id = ?", (system, client_id))
        db.commit()
        flash(f"{client['label']}: System auf {SYSTEMS.get(system, 'unbekannt')} gesetzt.", "success")
    if request.form.get("back") == "overview":
        return redirect(url_for("psk_overview"))
    return redirect(url_for("psk_client", client_id=client_id))


@app.route("/psk/<int:client_id>/client-script", methods=["POST"])
def psk_client_script(client_id):
    client = _load_client(client_id)

    def fail(message):
        # Per fetch: Meldung direkt anzeigen - ein Neuladen wuerde den PSK
        # in der Seite verwerfen.
        if request.headers.get("X-Requested-With") == "fetch":
            return message, 400, {"Content-Type": "text/plain; charset=utf-8"}
        flash(message, "error")
        return redirect(url_for("psk_client", client_id=client_id))

    psk, window, error = _read_inputs()
    if error:
        return fail(error)
    if _is_own_tunnel(client):
        return fail("Der Tunnel dieser App wird nicht umgestellt.")
    ok, hub_pubkey = wireguard.run_on_target(f"wg show {config.TARGET_WG_INTERFACE} public-key")
    hub_pubkey = provisioning.validate_wg_pubkey(hub_pubkey or "") if ok else None
    if not hub_pubkey:
        return fail("Public Key des Servers nicht ermittelbar.")
    content, filename, mimetype = psk_rotation.render_client_script(
        client["system"], client["label"], client["wg_ip"], hub_pubkey, psk, window,
    )
    return provisioning_routes._download(content, filename, mimetype)


@app.route("/psk/<int:client_id>/start", methods=["POST"])
def psk_start(client_id):
    """Stellt den Hub um. Per fetch (X-Requested-With) als JSON, damit die
    Seite mit dem PSK im Speicher offen bleibt; ohne JS per Redirect."""
    client = _load_client(client_id)
    ok, message = _start(client)
    if request.headers.get("X-Requested-With") == "fetch":
        response = jsonify({"ok": ok, "message": message})
    else:
        flash(message, "success" if ok else "error")
        response = redirect(url_for("psk_client", client_id=client_id))
    response.headers.update(provisioning_routes.NO_STORE_HEADERS)
    return response


def _start(client):
    psk, window, error = _read_inputs()
    if error:
        return False, error
    peer, error = _peer_or_error(client)
    if error:
        return False, error
    ok, deadline, out = psk_rotation.start_rotation(peer["pubkey"], psk, window)
    if not ok:
        # out enthaelt nur Meldungen des Scripts (FEHLER: ...), nie den PSK -
        # trotzdem sicherheitshalber herausfiltern.
        return False, f"Umstellung auf dem Hub fehlgeschlagen: {out.replace(psk, '***').strip()}"
    return True, (
        f"{client['label']}: Hub nutzt jetzt den neuen PSK. Bestaetigung, sobald ein "
        f"Handshake gelingt - sonst automatische Ruecknahme um {_fmt_time(deadline)}."
    )
