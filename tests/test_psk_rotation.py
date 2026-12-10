import base64
import os
import subprocess
import time

import pytest

from wg_acl_manager import app, config, csrf, psk_rotation, wireguard

HUB = base64.b64encode(b"h" * 32).decode()
PEER = base64.b64encode(b"p" * 32).decode()
OTHER = base64.b64encode(b"o" * 32).decode()
PSK = base64.b64encode(b"s" * 32).decode()
OLD_PSK = base64.b64encode(b"a" * 32).decode()

posix_only = pytest.mark.skipif(os.name == "nt", reason="braucht echtes bash, setsid, flock")


# --- Script-Bausteine --------------------------------------------------------

def test_parse_window_minutes():
    assert psk_rotation.parse_window_minutes("10") == 600
    assert psk_rotation.parse_window_minutes("5") == 300
    assert psk_rotation.parse_window_minutes("60") == 3600
    for bad in ("4", "61", "", "abc", None, "10; rm -rf /"):
        assert psk_rotation.parse_window_minutes(bad) is None


def test_start_script_keeps_psk_out_of_arguments():
    script = psk_rotation.build_start_script(PEER, PSK, 600)
    psk_lines = [line for line in script.splitlines() if PSK in line]
    # Genau eine Stelle: printf (Builtin) in die 600er-Datei, nie in wg/awk-Argumenten.
    assert psk_lines == [f"printf '%s\\n' '{PSK}' > \"$STATE/$ID.new\""]
    assert 'wg set "$IFACE" peer "$PUB" preshared-key "$STATE/$ID.new"' in script
    assert "umask 077" in script
    assert "Fuer diesen Peer laeuft bereits eine PSK-Umstellung" in script
    assert "@@" not in script


def test_start_script_rejects_invalid_keys():
    with pytest.raises(ValueError):
        psk_rotation.build_start_script("x'; reboot; '", PSK, 600)
    with pytest.raises(ValueError):
        psk_rotation.build_start_script(PEER, "kaputt", 600)


def test_watchdog_has_no_placeholders_or_secrets():
    assert "@@" not in psk_rotation.WATCHDOG_SCRIPT
    assert "getline psk < pskfile" in psk_rotation.WATCHDOG_SCRIPT
    # Waechter liegt komplett in main(): spaeteres Ueberschreiben stoert ihn nicht.
    assert psk_rotation.WATCHDOG_SCRIPT.rstrip().endswith('main "$@"\nexit')


def test_parse_status():
    out = (
        f"PENDING {PEER} 1900000000\n"
        f"LOG 1800000000 {OTHER} zurueckgesetzt\n"
        f"LOG 1800000100 {PEER} bestaetigt\n"
        "Rauschen\n"
    )
    pending, log = psk_rotation.parse_status(out)
    assert pending == [{"pubkey": PEER, "deadline": 1900000000}]
    assert [e["result"] for e in log] == ["bestaetigt", "zurueckgesetzt"]


@pytest.mark.parametrize("system,suffix", [
    ("linux", ".sh"), ("windows", ".ps1"), ("mikrotik", ".rsc"), (None, ".txt"),
])
def test_client_scripts(system, suffix):
    content, filename, _ = psk_rotation.render_client_script(system, "C1", "10.250.0.30", HUB, PSK, 600)
    assert filename == f"psk-C1{suffix}"
    assert PSK in content
    assert HUB in content
    assert psk_rotation.SECRET_NOTE in content
    assert "@@" not in content


def test_linux_client_script_uses_watchdog_for_hub_peer():
    content, _, _ = psk_rotation.render_client_script("linux", "C1", "10.250.0.30", HUB, PSK, 600)
    assert content.startswith("#!/bin/bash\n")
    assert f"PUB='{HUB}'" in content
    assert "IFACE='wg0'" in content
    assert "WINDOW=600" in content


def test_mikrotik_client_script_checks_after_window():
    content, _, _ = psk_rotation.render_client_script("mikrotik", "R1", "10.250.0.101", HUB, PSK, 900)
    assert ":delay 900s" in content
    assert "$hs >= 900s" in content
    assert f'preshared-key="{PSK}"' in content


@posix_only
@pytest.mark.parametrize("script", [
    lambda: psk_rotation.build_start_script(PEER, PSK, 600),
    lambda: psk_rotation.build_status_script(),
    lambda: psk_rotation.WATCHDOG_SCRIPT,
    lambda: psk_rotation.render_client_script("linux", "C1", "10.250.0.30", HUB, PSK, 600)[0],
])
def test_bash_syntax(script):
    result = subprocess.run(["bash", "-n"], input=script().encode(), capture_output=True)
    assert result.returncode == 0, result.stderr.decode()


# --- Waechter end-to-end mit einem falschen "wg" --------------------------

FAKE_WG = """#!/bin/bash
D="$FAKEWG_DIR"
case "$1 $3" in
  "show preshared-keys") printf '%s\\t%s\\n' "$(cat "$D/pub")" "$(cat "$D/psk")" ;;
  "show latest-handshakes") printf '%s\\t%s\\n' "$(cat "$D/pub")" "$(cat "$D/hs")" ;;
  "set peer")
    if [ "$6" = /dev/null ]; then echo "(none)" > "$D/psk"; else cat "$6" > "$D/psk"; fi ;;
  *) echo "unerwartet: $*" >&2; exit 1 ;;
esac
"""

CONF = f"""[Interface]
PrivateKey = geheim
ListenPort = 51820

[Peer]
#Anderer
PublicKey = {OTHER}
PresharedKey = {OLD_PSK}
AllowedIPs = 10.250.0.5/32

[Peer]
#Ziel
PublicKey = {PEER}
@@PSK_LINE@@AllowedIPs = 10.250.0.30/32
"""


def run_rotation(tmp_path, old_psk, handshake, window, wait=True):
    fake = tmp_path / "fakewg"
    fake.mkdir()
    (fake / "pub").write_text(PEER + "\n")
    (fake / "psk").write_text((old_psk or "(none)") + "\n")
    (fake / "hs").write_text(f"{handshake}\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "wg").write_text(FAKE_WG)
    (bindir / "wg").chmod(0o755)
    conf = tmp_path / "wg0.conf"
    conf.write_text(CONF.replace("@@PSK_LINE@@", f"PresharedKey = {old_psk}\n" if old_psk else ""))
    state = tmp_path / "state"

    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", FAKEWG_DIR=str(fake))
    script = psk_rotation.build_start_script(PEER, PSK, window, iface="wg0", conf=str(conf), state_dir=str(state))
    result = subprocess.run(["bash", "-s"], input=script.encode(), capture_output=True, env=env, timeout=30)
    assert result.returncode == 0, result.stderr.decode()
    assert result.stdout.decode().startswith("OK ")

    if wait:
        wait_for_decision(state)
    return fake, conf, state, env


def wait_for_decision(state):
    deadline = time.time() + 30
    while list(state.glob("*.pending")) and time.time() < deadline:
        time.sleep(0.2)
    assert not list(state.glob("*.pending")), "Waechter hat nicht entschieden"


@posix_only
def test_watchdog_confirms_and_persists_new_psk(tmp_path):
    fake, conf, state, _ = run_rotation(tmp_path, OLD_PSK, handshake=9999999999, window=300)
    assert (fake / "psk").read_text().strip() == PSK
    text = conf.read_text()
    assert f"PublicKey = {PEER}\nPresharedKey = {PSK}\nAllowedIPs = 10.250.0.30/32" in text
    assert text.count(f"PresharedKey = {PSK}") == 1
    # Anderer Peer unveraendert, alter PSK des Ziels weg.
    assert f"PublicKey = {OTHER}\nPresharedKey = {OLD_PSK}\n" in text
    assert text.count(OLD_PSK) == 1
    assert (state / "log").read_text().split()[1:] == [PEER, "bestaetigt"]
    assert not list(state.glob("*.new")) and not list(state.glob("*.old"))


@posix_only
def test_watchdog_inserts_psk_for_peer_without_one(tmp_path):
    fake, conf, _, _ = run_rotation(tmp_path, None, handshake=9999999999, window=300)
    assert f"PublicKey = {PEER}\nPresharedKey = {PSK}\nAllowedIPs" in conf.read_text()


@posix_only
def test_watchdog_reverts_without_handshake(tmp_path):
    fake, conf, state, _ = run_rotation(tmp_path, OLD_PSK, handshake=0, window=1)
    assert (fake / "psk").read_text().strip() == OLD_PSK
    assert PSK not in conf.read_text()
    assert (state / "log").read_text().split()[1:] == [PEER, "zurueckgesetzt"]


@posix_only
def test_watchdog_reverts_to_no_psk(tmp_path):
    fake, conf, _, _ = run_rotation(tmp_path, None, handshake=0, window=1)
    assert (fake / "psk").read_text().strip() == "(none)"
    assert "PresharedKey = " + PSK not in conf.read_text()


@posix_only
def test_status_restarts_dead_watchdog(tmp_path):
    """Container-Neustart im local-Modus: Waechter weg, Frist abgelaufen ->
    das Status-Script stoesst ihn neu an, er nimmt die Umstellung zurueck."""
    fake, conf, state, env = run_rotation(tmp_path, OLD_PSK, handshake=0, window=300, wait=False)
    subprocess.run(["pkill", "-f", f"{state}/watchdog.sh"], check=False)
    time.sleep(0.5)
    pending = next(state.glob("*.pending"))
    text = pending.read_text()
    pending.write_text("\n".join(
        "DEADLINE=1" if line.startswith("DEADLINE=") else line for line in text.splitlines()
    ) + "\n")
    assert (fake / "psk").read_text().strip() == PSK

    script = psk_rotation.build_status_script(iface="wg0", conf=str(conf), state_dir=str(state))
    result = subprocess.run(["bash", "-s"], input=script.encode(), capture_output=True, env=env, timeout=30)
    assert result.returncode == 0, result.stderr.decode()
    assert f"PENDING {PEER} 1" in result.stdout.decode()
    wait_for_decision(state)
    assert (fake / "psk").read_text().strip() == OLD_PSK


@posix_only
def test_watchdog_discards_when_live_psk_changed(tmp_path):
    """Failover/wg syncconf: auf dem Interface steht ein anderer PSK als der
    gesetzte -> nichts bestaetigen, nichts zuruecksetzen."""
    fake, conf, state, _ = run_rotation(tmp_path, OLD_PSK, handshake=0, window=300, wait=False)
    (fake / "psk").write_text(OTHER + "\n")
    (fake / "hs").write_text("9999999999\n")
    wait_for_decision(state)
    assert (fake / "psk").read_text().strip() == OTHER
    assert PSK not in conf.read_text()
    assert (state / "log").read_text().split()[1:] == [PEER, "verworfen"]


# --- Routen ---------------------------------------------------------------

def fake_target(scripts, start_out="OK 1900000000"):
    def run(script, timeout=15):
        scripts.append(script)
        if "dump" in script:
            return True, f"interface\n{PEER}\toff\t198.51.100.4:51820\t10.250.0.30/32\t0\t1\t2\t25\n"
        if "grep -viE" in script:
            return True, f"[Peer]\n#C1\nPublicKey = {PEER}\nAllowedIPs = 10.250.0.30/32\n"
        if "public-key" in script:
            return True, HUB + "\n"
        if "WINDOW=" in script:
            return start_out.startswith("OK"), start_out
        return True, ""
    return run


@pytest.fixture
def web(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(config, "ADMIN_USER", "")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "")
    from wg_acl_manager import db
    monkeypatch.setattr(db, "_db_ready", False)
    scripts = []
    monkeypatch.setattr(wireguard, "run_on_target", fake_target(scripts))
    app.config["TESTING"] = True
    client = app.test_client()
    with app.app_context():
        conn = db.get_db()
        conn.execute("INSERT INTO clients (wg_ip, label, restricted, kind, system) VALUES ('10.250.0.30', 'C1', 1, 'client', 'linux')")
        conn.commit()
    with client.session_transaction() as sess:
        sess[csrf.SESSION_KEY] = "tok"
    client.scripts = scripts
    return client


def flashes(client):
    with client.session_transaction() as sess:
        return [msg for _, msg in sess.get("_flashes", [])]


def test_overview_and_client_page_render(web):
    body = web.get("/psk").get_data(as_text=True)
    assert "C1" in body and "Nachruesten" in body
    body = web.get("/psk/1").get_data(as_text=True)
    assert "Client-Skript herunterladen" in body
    assert 'name="csrf_token" value="tok"' in body


def test_client_script_download_is_post_only_and_not_cached(web):
    assert web.get("/psk/1/client-script").status_code == 405
    resp = web.post("/psk/1/client-script", data={"psk": PSK, "window": "10", "csrf_token": "tok"})
    assert resp.status_code == 200
    assert resp.headers["Cache-Control"] == "no-store"
    assert "psk-C1.sh" in resp.headers["Content-Disposition"]
    assert PSK in resp.get_data(as_text=True)


def test_start_requires_csrf(web):
    assert web.post("/psk/1/start", data={"psk": PSK, "window": "10"}).status_code == 400


def test_start_runs_hub_script_and_keeps_psk_out_of_response(web):
    resp = web.post(
        "/psk/1/start",
        data={"psk": PSK, "window": "10", "csrf_token": "tok"},
        headers={"X-Requested-With": "fetch"},
    )
    data = resp.get_json()
    assert data["ok"] is True
    assert PSK not in resp.get_data(as_text=True)
    assert resp.headers["Cache-Control"] == "no-store"
    start = [s for s in web.scripts if "WINDOW=" in s]
    assert len(start) == 1
    assert f"PUB='{PEER}'" in start[0] and "WINDOW=600" in start[0] and PSK in start[0]


def test_start_without_js_redirects_with_flash(web):
    resp = web.post("/psk/1/start", data={"psk": PSK, "window": "10", "csrf_token": "tok"})
    assert resp.status_code == 302
    assert all(PSK not in m for m in flashes(web))


def test_start_rejects_bad_input(web):
    for data in ({"psk": "kaputt", "window": "10"}, {"psk": PSK, "window": "500"}):
        resp = web.post("/psk/1/start", data={**data, "csrf_token": "tok"}, headers={"X-Requested-With": "fetch"})
        assert resp.get_json()["ok"] is False
    assert not [s for s in web.scripts if "WINDOW=" in s]


def test_start_refuses_own_tunnel_in_ssh_mode(web, monkeypatch):
    monkeypatch.setattr(config, "EXEC_MODE", "ssh")
    monkeypatch.setattr(config, "CONTAINER_WG_IP", "10.250.0.30")
    resp = web.post("/psk/1/start", data={"psk": PSK, "window": "10", "csrf_token": "tok"},
                    headers={"X-Requested-With": "fetch"})
    assert resp.get_json()["ok"] is False
    assert not [s for s in web.scripts if "WINDOW=" in s]


def test_failed_start_masks_psk(web, monkeypatch):
    scripts = []
    monkeypatch.setattr(wireguard, "run_on_target", fake_target(scripts, start_out=f"FEHLER {PSK}"))
    resp = web.post("/psk/1/start", data={"psk": PSK, "window": "10", "csrf_token": "tok"},
                    headers={"X-Requested-With": "fetch"})
    assert resp.get_json()["ok"] is False
    assert PSK not in resp.get_data(as_text=True)


def client_system(web):
    from wg_acl_manager import db
    with app.app_context():
        return db.get_db().execute("SELECT system FROM clients WHERE id = 1").fetchone()["system"]


def test_set_system_from_psk_pages(web):
    resp = web.post("/psk/1/system", data={"system": "mikrotik", "csrf_token": "tok"})
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/psk/1")
    assert client_system(web) == "mikrotik"
    resp = web.post("/psk/1/system", data={"system": "", "back": "overview", "csrf_token": "tok"})
    assert resp.headers["Location"].endswith("/psk")
    assert client_system(web) is None


def test_set_system_rejects_unknown_value_and_needs_csrf(web):
    web.post("/psk/1/system", data={"system": "windows", "csrf_token": "tok"})
    web.post("/psk/1/system", data={"system": "amiga", "csrf_token": "tok"})
    assert client_system(web) == "windows"
    assert web.post("/psk/1/system", data={"system": "linux"}).status_code == 400


def test_system_decides_client_script(web):
    web.post("/psk/1/system", data={"system": "windows", "csrf_token": "tok"})
    resp = web.post("/psk/1/client-script", data={"psk": PSK, "window": "10", "csrf_token": "tok"})
    assert "psk-C1.ps1" in resp.headers["Content-Disposition"]


def test_client_script_error_is_plain_text_for_fetch(web):
    resp = web.post("/psk/1/client-script", data={"psk": "kaputt", "window": "10", "csrf_token": "tok"},
                    headers={"X-Requested-With": "fetch"})
    assert resp.status_code == 400
    assert "PresharedKey" in resp.get_data(as_text=True)


def test_client_page_offers_system_select_and_psk_paste(web):
    body = web.get("/psk/1").get_data(as_text=True)
    assert 'action="/psk/1/system"' in body
    assert 'id="psk-paste"' in body
    assert "beforeunload" in body
