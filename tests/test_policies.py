import sqlite3

import pytest

from wg_acl_manager import acl, config, db, firewall, policies, tags, wireguard


@pytest.fixture
def conn(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test.db"))
    db.init_db()
    connection = sqlite3.connect(config.DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    yield connection
    connection.close()


def add_client(conn, wg_ip, label, restricted=1):
    conn.execute(
        "INSERT INTO clients (wg_ip, label, restricted) VALUES (?, ?, ?)",
        (wg_ip, label, restricted),
    )
    conn.commit()
    return conn.execute("SELECT id FROM clients WHERE wg_ip = ?", (wg_ip,)).fetchone()["id"]


def group_id(conn, name):
    return conn.execute("SELECT id FROM service_groups WHERE name = ?", (name,)).fetchone()["id"]


def service_id(conn, name):
    return conn.execute("SELECT id FROM services WHERE name = ?", (name,)).fetchone()["id"]


@pytest.fixture
def ipa_setup(conn):
    """Zwei IPA-Server, zwei IPA-Clients, Freigabe ipa-clients -> ipa-server (FreeIPA)."""
    servers = tags.get_or_create_tag(conn, "ipa-server")
    clients = tags.get_or_create_tag(conn, "ipa-clients")
    ipa1 = add_client(conn, "10.250.0.11", "ipa1")
    ipa2 = add_client(conn, "10.250.0.12", "ipa2")
    web = add_client(conn, "10.250.0.21", "web")
    laptop = add_client(conn, "10.250.0.201", "laptop")
    tags.set_tag_members(conn, servers, {ipa1, ipa2})
    tags.set_tag_members(conn, clients, {web, laptop})
    ok, err = policies.create_policy(conn, "IPA", clients, servers, group_id(conn, "FreeIPA"))
    assert ok, err
    return {"servers": servers, "clients": clients, "ipa1": ipa1, "ipa2": ipa2, "web": web, "laptop": laptop}


def test_freeipa_group_is_seeded_with_its_services(conn):
    names = {s["name"] for s in policies.service_group_services(conn, group_id(conn, "FreeIPA"))}
    assert names == set(dict(config.BUILTIN_SERVICE_GROUPS)["FreeIPA"])


def test_seed_does_not_restore_members_removed_by_user(conn):
    gid = group_id(conn, "FreeIPA")
    policies.set_service_group_members(conn, gid, {service_id(conn, "HTTPS")})
    db.run_migrations(conn)
    conn.commit()
    assert policies.get_service_group_member_ids(conn, gid) == {service_id(conn, "HTTPS")}


def test_policy_rule_rows_cover_every_server_and_service(conn, ipa_setup):
    rows = policies.policy_rule_rows(conn, ipa_setup["web"])
    services = policies.service_group_services(conn, group_id(conn, "FreeIPA"))
    assert len(rows) == 2 * len(services)
    assert {r["dest_ip"] for r in rows} == {"10.250.0.11", "10.250.0.12"}
    assert {"dest_ip": "10.250.0.11", "protocol": "udp", "port": 88} in rows
    assert {"dest_ip": "10.250.0.12", "protocol": "tcp", "port": 636} in rows


def test_policy_does_not_apply_to_destination_members(conn, ipa_setup):
    assert policies.policy_rule_rows(conn, ipa_setup["ipa1"]) == []


def test_policy_excludes_self_when_in_both_groups(conn, ipa_setup):
    tags.set_tag_members(conn, ipa_setup["clients"], {ipa_setup["web"], ipa_setup["ipa1"]})
    rows = policies.policy_rule_rows(conn, ipa_setup["ipa1"])
    assert {r["dest_ip"] for r in rows} == {"10.250.0.12"}


def test_overlapping_policies_are_deduplicated(conn, ipa_setup):
    ok, err = policies.create_policy(
        conn, "IPA doppelt", ipa_setup["clients"], ipa_setup["servers"], group_id(conn, "FreeIPA")
    )
    assert ok, err
    rows = policies.policy_rule_rows(conn, ipa_setup["web"])
    assert len(rows) == len({(r["dest_ip"], r["protocol"], r["port"]) for r in rows})


def test_create_policy_validates(conn, ipa_setup):
    ok, err = policies.create_policy(conn, "IPA", ipa_setup["clients"], ipa_setup["servers"], group_id(conn, "FreeIPA"))
    assert not ok and "existiert bereits" in err
    ok, err = policies.create_policy(conn, "x", 9999, ipa_setup["servers"], group_id(conn, "FreeIPA"))
    assert not ok and "Quellgruppe" in err
    ok, err = policies.create_policy(conn, "$$", ipa_setup["clients"], ipa_setup["servers"], group_id(conn, "FreeIPA"))
    assert not ok


def test_affected_clients_are_source_members(conn, ipa_setup):
    pid = conn.execute("SELECT id FROM policies").fetchone()["id"]
    expected = {ipa_setup["web"], ipa_setup["laptop"]}
    assert policies.affected_client_ids_for_policy(conn, pid) == expected
    assert policies.affected_client_ids_for_service_group(conn, group_id(conn, "FreeIPA")) == expected


def test_service_group_in_use_or_builtin_cannot_be_deleted(conn, ipa_setup):
    ok, err = policies.delete_service_group(conn, group_id(conn, "FreeIPA"))
    assert not ok and "Standard" in err

    assert policies.create_service_group(conn, "Monitoring") == (True, None)
    mon = group_id(conn, "Monitoring")
    policies.create_policy(conn, "Mon", ipa_setup["servers"], ipa_setup["clients"], mon)
    ok, err = policies.delete_service_group(conn, mon)
    assert not ok and "Freigabe" in err


def test_deleting_tag_removes_policy(conn, ipa_setup):
    tags.delete_tag(conn, ipa_setup["servers"])
    assert policies.list_policies(conn) == []


def test_apply_client_includes_policy_rules_in_script(conn, ipa_setup, monkeypatch):
    scripts = []

    def fake_run(script, timeout=15):
        scripts.append(script)
        return True, ""

    monkeypatch.setattr(wireguard, "run_on_target", fake_run)
    client = conn.execute("SELECT * FROM clients WHERE id = ?", (ipa_setup["laptop"],)).fetchone()
    ok, _ = acl.apply_client(conn, client)
    assert ok
    script = scripts[-1]
    chain = firewall.chain_name("10.250.0.201")
    assert f"-A {chain} -d 10.250.0.11 -p udp --dport 88 -j ACCEPT" in script
    assert f"-A {chain} -d 10.250.0.12 -p tcp --dport 389 -j ACCEPT" in script
