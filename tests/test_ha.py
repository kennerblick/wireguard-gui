import json

import pytest

from wg_acl_manager import app, config, ha, wireguard

NOW = 1_900_000_000


def write_status(tmp_path, **overrides):
    data = {
        "node": "upload", "role": "dual-role", "state": "MASTER", "state_code": 1,
        "hub_up": 1, "app_running": 1, "client_up": 0, "peer_reachable": 1,
        "failover_mine": 1, "failover_checked": NOW - 60, "last_sync_sent": NOW - 90,
        "last_sync_received": 0, "handshakes_recent": 12, "acl_chains": 20, "timestamp": NOW - 30,
    }
    data.update(overrides)
    path = tmp_path / "status.json"
    path.write_text(json.dumps(data))
    return str(path)


def test_no_status_file_means_no_ha(tmp_path):
    assert ha.read_status(str(tmp_path / "fehlt.json"), now=NOW) is None


def test_healthy_master_has_no_warnings(tmp_path):
    status = ha.read_status(write_status(tmp_path), now=NOW)
    assert status["is_master"] and status["peer_reachable"]
    assert status["warnings"] == []
    assert status["sync_text"] == "vor 90 s"
    assert status["age_text"] == "vor 30 s"


@pytest.mark.parametrize("overrides,expected", [
    ({"state": "BACKUP"}, "nicht MASTER"),
    ({"timestamp": NOW - 3600}, "veraltet"),
    ({"peer_reachable": 0}, "Partner ueber wg1 nicht erreichbar"),
    ({"failover_mine": 0}, "Failover-IP zeigt nicht auf diesen Knoten"),
    ({"last_sync_sent": NOW - 1200}, "Letzter Sync zum Partner vor 20 min"),
])
def test_warnings(tmp_path, overrides, expected):
    status = ha.read_status(write_status(tmp_path, **overrides), now=NOW)
    assert any(expected in w for w in status["warnings"]), status["warnings"]


def test_no_sync_yet_is_not_a_warning(tmp_path):
    status = ha.read_status(write_status(tmp_path, last_sync_sent=0), now=NOW)
    assert status["sync_text"] == "noch keiner"
    assert status["warnings"] == []


def test_unknown_state_and_garbage_values(tmp_path):
    status = ha.read_status(write_status(tmp_path, state="$(reboot)", peer_reachable="ja", timestamp=None), now=NOW)
    assert status["state"] == "UNKNOWN"
    assert not status["peer_reachable"]
    assert status["age_text"] == "unbekannt"


def test_broken_file_reports_error(tmp_path):
    path = tmp_path / "status.json"
    path.write_text("{kaputt")
    status = ha.read_status(str(path), now=NOW)
    assert status["error"] and status["warnings"]


@pytest.fixture
def web(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setattr(config, "ADMIN_USER", "")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "")
    from wg_acl_manager import db
    monkeypatch.setattr(db, "_db_ready", False)
    monkeypatch.setattr(wireguard, "run_on_target", lambda s, timeout=15: (False, "kein Server"))
    app.config["TESTING"] = True
    return app.test_client()


def test_pages_without_ha_show_nothing(web, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "HA_STATUS_FILE", str(tmp_path / "fehlt.json"))
    body = web.get("/").get_data(as_text=True)
    assert "Redundanz" not in body


def test_dashboard_panel_and_banner(web, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "HA_STATUS_FILE", write_status(tmp_path, state="BACKUP", timestamp=0))
    body = web.get("/").get_data(as_text=True)
    assert "<h2>Redundanz</h2>" in body
    assert "upload" in body and "BACKUP" in body
    # Banner erscheint auf jeder Seite, nicht nur auf dem Dashboard.
    tags_body = web.get("/tags").get_data(as_text=True)
    assert "Redundanz: Dieser Knoten (upload) ist BACKUP" in tags_body
