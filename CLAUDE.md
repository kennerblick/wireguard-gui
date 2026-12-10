# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

# WireGuard ACL Manager

Docker-Container mit Web-GUI (Flask + rohes `sqlite3`, Jinja2 ohne
JS-Framework), der festlegt, welcher Peer eines Hub-and-Spoke-WireGuard-
Servers welche Ziele/Dienste erreichen darf. Umgesetzt als `iptables`-Chain
`WGACL_<ip>` je eingeschränktem Client, eingehängt in `DOCKER-USER` (falls
vorhanden) bzw. `FORWARD`. UI-Texte und Code-Kommentare sind deutsch
(Umlaute meist als ae/oe/ue geschrieben).

## Befehle

```bash
pip install -r requirements-dev.txt          # Flask, waitress, pytest
pytest -q                                    # komplette Suite (so läuft auch CI, Python 3.12)
pytest tests/test_policies.py -q             # eine Datei
pytest tests/test_tags.py::test_create_tag_validates_name -q   # ein Test
cd app && WG_SERVER_TUNNEL_IP=127.0.0.1 python app.py           # Dev-Server ohne echten WG-Server
docker compose up -d --build                                    # EXEC_MODE=ssh
docker compose -f docker-compose.local.yml up -d --build        # EXEC_MODE=local
```

- Kein Linter/Formatter, kein `pyproject.toml`/`pytest.ini`: `tests/conftest.py`
  hängt `app/` an `sys.path`, deshalb `pytest` immer aus dem Repo-Root.
- Tests brauchen keinen SSH-/WG-Zugriff: alles, was den Zielserver anfasst,
  wird per `monkeypatch.setattr(wireguard, "run_on_target", ...)` ersetzt; DB-
  Tests legen per `config.DB_PATH` + `db.init_db()` eine Temp-DB an.
- Unter Windows schlägt `test_networks.py::test_set_peer_allowed_ips_rewrites_only_matching_peer_block`
  fehl (der Test baut `PATH` mit `:`-Trenner und ruft echtes `bash` auf) - in
  CI (Linux) grün, kein Regressionssignal. Ebenso werden unter Windows die
  POSIX-Tests (`posix_only`, u.a. die Wächter-Durchläufe in
  `tests/test_psk_rotation.py` mit falschem `wg`) übersprungen - die laufen
  nur unter Linux (CI, WSL).
- Ohne WG-Server schlägt `run_on_target()` einfach fehl; CRUD funktioniert
  trotzdem, nur Status/Anwenden zeigen Fehler. Echter End-to-End-Test
  braucht einen Linux-Host mit WireGuard + iptables (z.B. Wegwerf-VM).

## Ausführungsmodi (`EXEC_MODE`)

Jeder Befehl auf dem Zielserver läuft über `wireguard.run_on_target(script)`:

- **`ssh`** (Standard, `docker-compose.yml`): Container läuft auf separater
  Maschine, baut einen WG-Tunnel nur zur Tunnel-IP des Servers auf und führt
  Bash-Scripts per SSH aus (Ed25519-Key und WG-Keypair erzeugt
  `entrypoint.sh` beim ersten Start unter `/data`; SSH nutzt `ControlMaster`).
- **`local`** (`docker-compose.local.yml`, `network_mode: host` +
  `NET_ADMIN`): Script wird per `bash -c` direkt ausgeführt. Weil ein
  Container-Neustart hier meist ein Host-Reboot ist, baut `create_app()` über
  `acl.reapply_all_on_startup()` alle Chains aus der DB neu auf. Basic-Auth
  (`ADMIN_USER`/`ADMIN_PASSWORD`) ist hier praktisch Pflicht.

## Architektur

`app/app.py` ist nur ein Shim (`app = create_app()`) für `waitress-serve app:app`
bzw. `python app.py`. Alles andere liegt im Package `app/wg_acl_manager/`:
ein globales `app = Flask(...)` in `__init__.py`; `routes/*.py` registrieren
sich per `@app.route` beim Import (Liste in `routes/__init__.py` - neue
Routen-Module dort eintragen). Fachlogik:

| Modul | Zuständigkeit |
|---|---|
| `config.py` | alle Env-Werte, Regexe, `BUILTIN_SERVICES`, `BUILTIN_SERVICE_GROUPS` |
| `db.py` | Verbindung, Schema, `run_migrations()` |
| `auth.py`, `csrf.py` | Basic-Auth bzw. CSRF-Prüfung (beide `before_request`) |
| `wireguard.py` | `run_on_target()`, WG-Status/-Config lesen, `peer_own_ip()`, AllowedIPs setzen |
| `firewall.py` | Hook-Erkennung, `build_apply_script()`/`build_remove_script()`, Ist-Zustand parsen |
| `acl.py` | DB-Regeln → Firewall (`apply_client()`, `apply_clients()`), Import, Netzplan-Daten |
| `tags.py` | Gruppen (Tags) und Mitgliedschaft |
| `policies.py` | Dienstgruppen und Freigaben (siehe unten) |
| `networks.py` | verwaltete Netze (LAN hinter einem Router) |
| `provisioning.py` | Setup-Skripte für neue Peers, `register_peer_on_target()` |
| `ha.py` | Redundanz: liest `/run/wg-ha/status.json` (wg-ha), Warnungen + Context-Processor `ha_status` |
| `psk_rotation.py` | PSK nachrüsten/rotieren: Hub-Script mit Rückfall-Wächter, Client-Skripte |

**Testbarkeits-Konvention (bei jeder Änderung einhalten):** Cross-Modul-
Aufrufe immer modul-qualifiziert (`from . import wireguard` →
`wireguard.run_on_target(...)`), nie `from .wireguard import run_on_target` -
sonst greift das `monkeypatch` der Tests nicht. Prüfen mit
`grep -rn "^from \.\(config\|wireguard\|firewall\|acl\|tags\|policies\|provisioning\|networks\|db\)\+ import" app`.

### Vom Datenmodell zur iptables-Chain

`acl.apply_client(db, client)`:
1. Uneingeschränkter Client → `build_remove_script()` (Chain weg, Mesh-Regel des Servers gilt).
2. Sonst Einzelregeln aus `rules` laden → `resolve_rule_targets()` expandiert
   Gruppen-Regeln (`dest_tag_id`) zu Mitglieder-IPs (ohne den Client selbst).
3. Dazu `policies.policy_rule_rows()`: Zeilen aus allen Freigaben, deren
   Quellgruppe der Client angehört.
4. `firewall.build_apply_script()` bekommt nur flache
   `{dest_ip, protocol, port}`-Zeilen - es kennt weder Gruppen noch
   Freigaben, und das soll so bleiben (sicherheitskritische Stelle).

Das Script ist idempotent: Chain anlegen/flushen, `ACCEPT` je Zeile, `DROP`,
dann eine einmalige `ESTABLISHED,RELATED`-Regel (auf `-i/-o <iface>`
beschränkt) **an Position 1** der Hook-Chain und der Sprung des Clients
**an Position 2**. Grund: Chains filtern nur nach Quelle, ohne diese Regel
würden Antworten in der Chain des antwortenden Peers verworfen. Die Positionen
nicht ändern, sonst verdrängt ein später angewendeter Client die Regel.
Portbereiche werden als `"start-end"` gespeichert und erst im Script zu
`start:end`.

**Geheimnisse:** Server-Config und `wg show … dump` werden nur über
`wireguard.config_without_secrets_command()` bzw. `dump_without_secrets_command()`
gelesen - `PrivateKey`/`PresharedKey` werden schon auf dem Server entfernt
(Dump-Feld 2 wird zu `on`/`off` → `has_psk`). Nie wieder `cat …/wg0.conf`
oder einen ungefilterten Dump einführen. `run_on_target()` übergibt Scripts in
beiden Modi per stdin (`bash -s`), nie als Argument (Prozessliste).

Eingaben, die ins Script fließen, werden vorher validiert
(`validate_dest_ip()`, Protokoll-Whitelist, Namens-Regexe in `config.py`).
Neue Felder, die im Script landen, brauchen dieselbe Behandlung (Command-
Injection).

**Wann wird angewendet?** Regel anlegen/löschen, Einschränkung umschalten,
Freigabe anlegen/löschen und Dienstgruppe ändern wenden die betroffenen
Clients sofort an. Änderungen an Gruppen-**Mitgliedschaften** wirken erst
nach erneutem „Anwenden“ (einzeln oder „Alle anwenden“).

### Datenmodell (SQLite, `/data/db/wgacl.db`)

- `clients` (wg_ip, label, restricted, `kind` server/router/client, `system`
  windows/linux/mikrotik/NULL). `kind` und `system` sind unabhängig: Rolle im
  Netz vs. Art des Setup-Skripts.
- `services` (name, protocol tcp/udp/icmp/all, port: Zahl, `"start-end"` oder NULL = alle, bei icmp immer NULL → `-p icmp`; tcp/udp ohne Port → `-p tcp`/`-p udp` ohne `--dport`, nur `all` hat keinen Protokollfilter; `is_builtin` schützt vor Löschen)
- `tags` + `client_tags` - frei anlegbare Gruppen, n:m
- `rules` - **entweder** `dest_ip` (IP/CIDR oder Sentinel `"any"`) **oder**
  `dest_tag_id`; bei Gruppen-Regeln steht in `dest_ip` der Sentinel `""`
  (nicht NULL, um die `NOT NULL`-Constraint nicht per Tabellen-Neubau ändern
  zu müssen)
- `service_groups` + `service_group_members` - Bündel von Diensten (z.B. FreeIPA)
- `policies` (src_tag_id, dest_tag_id, service_group_id) - Freigaben
- `client_networks` - verwaltete Netze je Router
- `apply_log` - Historie der Anwendungsversuche

Migrationen in `db.run_migrations()` sind ausschließlich additiv und
wiederholbar (`ALTER TABLE ... ADD COLUMN` nach `PRAGMA table_info`-Prüfung,
neue Tabellen per `CREATE TABLE IF NOT EXISTS`). Standarddienste werden per
`INSERT OR IGNORE` nachgezogen; Standard-Dienstgruppen bekommen ihre
Mitglieder **nur beim ersten Anlegen**, damit Anpassungen in der UI einen
Neustart überleben. `kind` wurde bewusst ohne Backfill eingeführt.

### Freigaben und Dienstgruppen (Seite „Freigaben“, `/policies`)

Freigabe = „alle Mitglieder der Quellgruppe dürfen alle Mitglieder der
Zielgruppe auf allen Diensten der Dienstgruppe erreichen“, z.B. Quellgruppe
`ipa-clients` → Zielgruppe `ipa-server` mit Dienstgruppe `FreeIPA`
(HTTP/S, LDAP/S, Kerberos und kpasswd TCP+UDP, DNS TCP+UDP, NTP). Gilt nur für
eingeschränkte Clients, zusätzlich zu Einzelregeln; Doppelte Zeilen werden
zusammengefasst, der Client selbst ist nie Ziel. Ein Dienst ist an genau ein
Protokoll gebunden, deshalb gibt es z.B. „DNS (TCP)“ und „DNS (UDP)“ als
getrennte Dienste.
Schutzregeln: Standard-Dienstgruppen nicht löschbar; eine Dienstgruppe in
Benutzung ebenfalls; ein Dienst in einer Dienstgruppe ebenfalls. Das Löschen
eines Tags entfernt per `ON DELETE CASCADE` auch Regeln und Freigaben, die ihn
nutzen. `routes/policies.py` ermittelt die betroffenen Clients **vor** dem
Löschen einer Freigabe. Im Berechtigungs-Panel erscheinen geerbte Freigaben als
Badges (`policies_by_client` aus `acl.build_rules_context()`), im Netzplan als
Kanten zum Zielgruppen-Knoten.

### Peers, IPs und Routing

- **`wireguard.peer_own_ip(peer)`** ist die einzige Quelle für „eigene
  Tunnel-IP eines Config-Peers“ (Import, Lookup, freie IP). Präzedenz:
  eindeutiges `AllowedIPs` (`/32` oder Host-Adresse mit breiterer Maske)
  gewinnt immer; nur wenn dort die Netzwerk-Adresse steht (z.B.
  `10.250.0.0/24`), zählt ein `#IP: x.x.x.x`-Kommentar im `[Peer]`-Block,
  sonst `None`. Nie raten: eine falsche IP ergibt eine Chain, die nie trifft.
  Peer-Namen kommen aus der ersten Kommentarzeile (`#Name`) des Blocks.
- **Import** (`acl.import_peers_from_config()`) legt neue Peers als
  eingeschränkt **ohne Regeln** an, ändert nichts an der Firewall, überspringt
  mehrdeutige Peers (meldet sie) und übernimmt erkannte verwaltete Netze
  (dann `kind = "router"`).
- **Verwaltete Netze** nur für `kind == "router"` (serverseitig in
  `routes/networks.py` erzwungen; Leeren geht immer). Damit ein Netz
  tatsächlich erreichbar ist, braucht es drei Ebenen: ACL-Regel, AllowedIPs
  des Peers (`wg set` live + Config-Datei per awk, nur im passenden
  `[Peer]`-Block) **und** `ip route replace <cidr> dev <iface>`
  (`route_replace_lines()`), weil `wg set` die Kernel-Routingtabelle nicht
  anfasst.
- **AllowedIPs-Update-Skript** für Windows/Linux-Clients nimmt bewusst alle
  verwalteten Netze auf (die Chain blockt ohnehin). Ein Windows-Tunnel-Dienst
  liest seine `.conf` nur bei der Installation - Änderungen erfordern
  `/uninstalltunnelservice` + `/installtunnelservice`, kein Neustart.

### Client bereitstellen (`/provision`)

- Der private WG-Schlüssel wird **immer auf dem Client** erzeugt (im
  generierten Skript bzw. vom Nutzer selbst); die App sieht oder speichert ihn
  nie. Die Ubuntu-Desktop-Variante gibt ein `.conf` mit
  `PrivateKey`-Platzhalter aus. Diese Eigenschaft nicht aufweichen.
- Zwei Schritte: Skript mit vorgeschlagener IP (`suggest_free_ip(db, kind)`,
  Bereiche je Typ aus `IP_RANGE_SERVER/ROUTER/CLIENT`, letztes Oktett) →
  Public Key zurück → `register_peer_on_target()` (live + persistent,
  idempotent über Pubkey). Ubuntu Desktop: ein Schritt, Pubkey vorab,
  immer `kind="client"`, Tag `linux`.
- Werden verwaltete Netze angegeben, wird `kind` automatisch auf `router`
  gesetzt. Plattform-Tags kommen aus `config.PROVISION_PLATFORM_TAGS`.
- **PresharedKey:** pro Peer, im Browser erzeugt (`provision.html`,
  `crypto.getRandomValues`), deshalb ist Schritt 1 (`/provision/script`) ein
  POST - ein PSK darf nie in eine URL. Geprüft mit `validate_wg_psk()`;
  `_read_psk()` verlangt einen PSK (Pflicht seit alle Peers einen haben -
  nicht wieder optional machen), in die Vorlagen über `_psk_values()`
  (`@@PSK_LINE@@`, `@@PSK_ATTR@@` für RouterOS, `@@SECRET_NOTE@@`),
  auf dem Server per mktemp-Datei + `wg set … preshared-key` und als
  `PresharedKey`-Zeile im `[Peer]`-Block. Nie in DB, Log, Flash oder URL;
  Downloads tragen `Cache-Control: no-store`. Kein globaler PSK für alle
  Peers (ein kompromittiertes Gerät gäbe sonst alle preis).

### PSK nachrüsten/rotieren (`/psk`, `psk_rotation.py`)

WireGuard kennt kein Übergangsfenster mit zwei PSKs, deshalb pro Peer mit
Rückfall-Wächter auf **beiden** Seiten: `build_start_script()` sichert den
alten PSK auf dem Hub (`/etc/wireguard/.wgacl-psk/<id>.old`, 600), setzt
den neuen live und startet `watchdog.sh` per `setsid nohup`. Der Wächter
bestätigt bei einem Handshake **nach** seinem Startzeitpunkt (der gelingt
nur, wenn beide Seiten den neuen PSK haben) und schreibt erst dann die
Server-Config; ohne Handshake bis Fristende setzt er den alten Wert zurück
(`(none)` → `preshared-key /dev/null`). Das Linux-Client-Skript nutzt
dasselbe Start-Script und denselben Wächter mit dem Hub als Peer;
Windows (Config + Dienst neu anlegen, wartet im Vordergrund) und MikroTik
(`:execute` eines Prüfskripts) sinngemäß. Damit landen beide Seiten immer
im selben Zustand. Eigenschaften, die erhalten bleiben müssen:
- Der alte PSK verlässt den Hub nie; der neue steht im Script nur in einer
  `printf`-Zeile (Builtin), awk liest ihn per `getline` aus der Datei.
- `WATCHDOG_SCRIPT` ohne Platzhalter/Geheimnisse, Körper in `main()` und
  Ersetzen per `mv` (bash liest Scripts während der Ausführung).
- Ein Wächter pro Peer (`flock`); `build_status_script()` stößt verwaiste
  Wächter neu an - beim Aufruf von `/psk` und über `resume_pending()` beim
  Start im local-Modus (Container-Neustart tötet den Wächter).
- „Hub umstellen“ läuft per `fetch` (JSON bei `X-Requested-With: fetch`),
  damit die Seite mit dem PSK im JS-Speicher offen bleibt und das
  Client-Skript danach noch passt. Der Download läuft ebenfalls per
  `fetch` (Fehler als Text/400), damit `beforeunload` nur warnt, wenn genau
  eine Seite umgestellt ist. Ein PSK aus einem schon ausgeführten
  Client-Skript kann eingefügt werden (nur im Browser, kein eigener Endpunkt).
- `system` ist auch auf `/psk` setzbar (`psk_set_system`, eigene Route mit
  festem Rücksprung statt `_redirect_next`).
- Der Tunnel der App selbst (`CONTAINER_WG_IP`, ssh-Modus) ist ausgenommen.
- Der Wächter handelt nur, solange auf dem Interface noch sein PSK aktiv ist
  (sonst `verworfen`, nichts ändern) - wichtig für Failover und
  `wg syncconf` im HA-Betrieb.

### Redundanz (`ha.py`)

HA-Verbund aus dem Repo `wireguard` (`ha/`): zwei Knoten, keepalived über
den Link-Tunnel `wg1`, Failover-IP des Hosters, die App läuft nur auf dem
MASTER; `wg-ha-watchdog` synchronisiert DB und `wg0.conf` alle 2 Minuten.
Die App liest nur `status.json` (Mount `/run/wg-ha:ro` in dessen
`docker-compose.ha.yml`) und zeigt Panel + Banner; sie startet keine
Rollenwechsel und keinen Sync. Fehlt die Datei, ist `ha_status` `None`.
Grenzwerte wie die Zabbix-Makros (`HA_STATUS_MAX_AGE` 300 s,
`HA_SYNC_MAX_AGE` 600 s). Die App verwaltet weiterhin nur
`TARGET_WG_INTERFACE`; `wg1`/`wgclient` nie anfassen.

### CSRF

`csrf.py` prüft bei jedem POST das Feld `csrf_token` (oder Header
`X-CSRF-Token`) gegen die Session; ohne gültiges Token gibt es 400. **Jedes
neue POST-Formular braucht** `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`.
`csrf_token` ist ein Jinja-Global (nicht Context-Processor), damit es auch in
importierten Makros funktioniert. In Tests: Token per
`client.session_transaction()` unter `csrf.SESSION_KEY` setzen (siehe
`tests/test_psk_security.py`). `FLASK_SECRET` leer/Platzhalter → zufälliger
Wert pro Start.

### Sonstiges, das man leicht falsch macht

- Formulare tragen ein verstecktes `next`; `routes/permissions.py:_redirect_next()`
  akzeptiert nur feste Ziele (kein offener Redirect). `next` nicht als lokalen
  Variablennamen verwenden (verdeckt `next()`).
- Dashboard und Berechtigungen teilen sich `templates/_permission_panel.html`
  (importiertes Makro, bekommt Daten nur als Parameter, nicht aus dem
  Render-Kontext) und `acl.build_rules_context()`.
- Der Ist-Zustand der Firewall (Wartungsseite) interpretiert nur einfache
  `-s/-d/-p/--dport`-Regeln; Regeln mit `!` oder `-m` bleiben bewusst Rohtext.

## Bekannte Lücken

1. `run_on_target()` ohne Retry/Backoff.
2. Basic-Auth ohne Rate-Limiting/Lockout; die App selbst spricht kein TLS
   (Reverse-Proxy nötig, sobald PSKs oder Zugangsdaten übers Netz gehen).
3. PSK-Rotation nur pro Peer, kein „alle rotieren“ (Warteschlange). Die
   Windows- und MikroTik-Skripte der Rotation sind nicht auf echten Geräten
   getestet, nur der Bash-Wächter (mit falschem `wg`).
