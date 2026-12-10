import base64
import os
import subprocess

import pytest

from wg_acl_manager import app, config, csrf, provisioning, wireguard

HUB = base64.b64encode(b"h" * 32).decode()
PEER = base64.b64encode(b"p" * 32).decode()
PSK = base64.b64encode(b"s" * 32).decode()


# --- PSK-Validierung und Skript-Vorlagen ------------------------------------

def test_validate_wg_psk():
    assert provisioning.validate_wg_psk("") is None
    assert provisioning.validate_wg_psk("  ") is None
    assert provisioning.validate_wg_psk(f" {PSK} ") == PSK
    assert provisioning.validate_wg_psk("kein-base64") is False
    assert provisioning.validate_wg_psk(base64.b64encode(b"x" * 16).decode()) is False


@pytest.mark.parametrize("render", [
    lambda psk: provisioning.render_linux_script("C", "10.250.0.201", HUB, "hub:51820", "10.250.0.0/24", None, psk=psk),
    lambda psk: provisioning.render_windows_script("C", "10.250.0.201", HUB, "hub:51820", "10.250.0.0/24", psk=psk),
    lambda psk: provisioning.render_ubuntu_desktop_config("C", "10.250.0.201", HUB, "hub:51820", "10.250.0.0/24", psk=psk),
])
def test_config_templates_include_psk_only_when_given(render):
    with_psk = render(PSK)
    assert f"PresharedKey = {PSK}\n" in with_psk
    assert provisioning.SECRET_NOTE in with_psk
    assert "@@" not in with_psk

    without = render(None)
    assert "PresharedKey" not in without
    assert provisioning.SECRET_NOTE not in without
    assert "@@" not in without


def test_linux_script_keeps_shebang_first_with_psk():
    script = provisioning.render_linux_script("C", "10.250.0.201", HUB, "hub:51820", "10.250.0.0/24", None, psk=PSK)
    assert script.startswith("#!/bin/bash\n")


def test_mikrotik_script_sets_preshared_key_attribute():
    script = provisioning.render_mikrotik_script("R", "10.250.0.101", HUB, "hub:51820", "10.250.0.0/24", None, psk=PSK)
    assert f'persistent-keepalive=25s preshared-key="{PSK}"' in script
    assert "@@" not in script
    assert "preshared-key" not in provisioning.render_mikrotik_script(
        "R", "10.250.0.101", HUB, "hub:51820", "10.250.0.0/24", None,
    )


# --- Registrierung auf dem Server -------------------------------------------

def capture_scripts(monkeypatch):
    scripts = []
    monkeypatch.setattr(wireguard, "run_on_target", lambda s, timeout=15: (scripts.append(s) or (True, "")))
    return scripts


def test_register_peer_with_psk_uses_tempfile_and_writes_config(monkeypatch):
    scripts = capture_scripts(monkeypatch)
    provisioning.register_peer_on_target(PEER, "10.250.0.30", "Test", psk=PSK)
    script = scripts[0]
    assert "PSKFILE=$(mktemp)" in script
    assert "trap 'rm -f \"$PSKFILE\"' EXIT" in script
    assert f'wg set wg0 peer {PEER} preshared-key "$PSKFILE" allowed-ips 10.250.0.30/32' in script
    assert f"PresharedKey = {PSK}\\n" in script
    # Der PSK steht nie direkt in der wg-Befehlszeile.
    assert all(PSK not in line for line in script.splitlines() if line.startswith("wg set"))


def test_register_peer_without_psk_is_unchanged(monkeypatch):
    scripts = capture_scripts(monkeypatch)
    provisioning.register_peer_on_target(PEER, "10.250.0.30", "Test")
    assert "PSKFILE" not in scripts[0]
    assert "PresharedKey" not in scripts[0]
    assert f"wg set wg0 peer {PEER} allowed-ips 10.250.0.30/32" in scripts[0]


# --- Keine Geheimnisse beim Lesen vom Server --------------------------------

def test_config_reads_filter_private_and_preshared_keys(monkeypatch):
    scripts = capture_scripts(monkeypatch)
    wireguard.fetch_wg_peers_from_config()
    wireguard.fetch_wg_interface_info()
    assert len(scripts) == 2
    for script in scripts:
        assert script == wireguard.config_without_secrets_command()
        assert "PrivateKey|PresharedKey" in script
        assert not script.startswith("cat ")


def test_status_uses_filtered_dump_and_reports_psk_state(monkeypatch):
    filtered = (
        "interface\n"
        f"{PEER}\ton\t1.2.3.4:51820\t10.250.0.11/32\t0\t1\t2\toff\n"
        f"{HUB}\toff\t(none)\t10.250.0.12/32\t0\t0\t0\toff\n"
    )
    scripts = []
    monkeypatch.setattr(
        wireguard, "run_on_target", lambda s, timeout=15: (scripts.append(s) or (True, filtered))
    )
    peers, err = wireguard.fetch_wg_status()
    assert err is None
    assert scripts == [wireguard.dump_without_secrets_command()]
    assert [p["has_psk"] for p in peers] == [True, False]


@pytest.mark.skipif(os.name == "nt", reason="braucht echtes bash/awk mit POSIX-PATH")
def test_dump_filter_removes_private_key_and_psk(tmp_path, monkeypatch):
    fake_wg = tmp_path / "wg"
    fake_wg.write_text(
        "#!/bin/bash\n"
        "printf 'SERVERPRIV=\\tSERVERPUB=\\t51820\\toff\\n'\n"
        "printf 'P1=\\t(none)\\t1.2.3.4:5\\t10.250.0.11/32\\t1\\t2\\t3\\toff\\n'\n"
        "printf 'P2=\\tSECRETPSK=\\t(none)\\t10.250.0.12/32\\t0\\t0\\t0\\toff\\n'\n"
    )
    fake_wg.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    out = subprocess.run(
        ["bash", "-c", wireguard.dump_without_secrets_command()], capture_output=True, text=True, env=env, check=True,
    ).stdout
    assert "SERVERPRIV" not in out
    assert "SECRETPSK" not in out
    assert out.splitlines()[1].split("\t")[1] == "off"
    assert out.splitlines()[2].split("\t")[1] == "on"


def test_local_mode_passes_script_via_stdin(monkeypatch):
    calls = []

    class Result:
        returncode = 0
        stdout = b"ok"
        stderr = b""

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return Result()

    monkeypatch.setattr(config, "EXEC_MODE", "local")
    monkeypatch.setattr(wireguard.subprocess, "run", fake_run)
    ok, out = wireguard.run_on_target(f"echo {PSK}")
    assert ok and out == "ok"
    args, kwargs = calls[0]
    assert args == ["bash", "-s"]
    assert kwargs["input"] == f"echo {PSK}".encode()
    assert PSK not in " ".join(args)


# --- CSRF und POST-only fuer Geheimnisse ------------------------------------

@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(config, "ADMIN_USER", "")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "")
    from wg_acl_manager import db
    monkeypatch.setattr(db, "_db_ready", False)
    monkeypatch.setattr(wireguard, "run_on_target", lambda s, timeout=15: (True, ""))
    app.config["TESTING"] = True
    return app.test_client()


def set_token(client, token="t0k3n"):
    with client.session_transaction() as sess:
        sess[csrf.SESSION_KEY] = token
    return token


def test_post_without_csrf_token_is_rejected(client):
    resp = client.post("/tags/add", data={"name": "ipa-server"})
    assert resp.status_code == 400
    assert "CSRF" in resp.get_data(as_text=True)


def test_post_with_wrong_csrf_token_is_rejected(client):
    set_token(client)
    resp = client.post("/tags/add", data={"name": "ipa-server", "csrf_token": "falsch"})
    assert resp.status_code == 400


def test_post_with_valid_csrf_token_passes(client):
    token = set_token(client)
    resp = client.post("/tags/add", data={"name": "ipa-server", "csrf_token": token})
    assert resp.status_code == 302


def test_rendered_forms_carry_csrf_token(client):
    body = client.get("/tags").get_data(as_text=True)
    with client.session_transaction() as sess:
        token = sess[csrf.SESSION_KEY]
    assert f'name="csrf_token" value="{token}"' in body


def test_provision_script_is_post_only(client):
    assert client.get("/provision/script?label=x&ip=10.250.0.201&platform=linux").status_code == 405


def test_provision_script_rejects_invalid_psk(client):
    token = set_token(client)
    resp = client.post("/provision/script", data={
        "label": "x", "ip": "10.250.0.201", "platform": "linux", "psk": "kaputt", "csrf_token": token,
    })
    assert resp.status_code == 302
    with client.session_transaction() as sess:
        flashes = [msg for _, msg in sess.get("_flashes", [])]
    assert any("PresharedKey" in msg for msg in flashes)


def test_provision_script_requires_psk(client):
    token = set_token(client)
    resp = client.post("/provision/script", data={
        "label": "x", "ip": "10.250.0.201", "platform": "linux", "psk": "", "csrf_token": token,
    })
    assert resp.status_code == 302
    with client.session_transaction() as sess:
        flashes = [msg for _, msg in sess.get("_flashes", [])]
    assert any("PresharedKey fehlt" in msg for msg in flashes)
