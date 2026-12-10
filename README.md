# WireGuard ACL Manager

Docker-Container mit Web-GUI zur Verwaltung, welcher WireGuard-Peer in
einem Hub-and-Spoke-Mesh auf welche Ziele und Dienste zugreifen darf. Setzt
auf die iptables-`DOCKER-USER`-Chain auf dem Zielserver auf (falls
vorhanden, sonst auf `FORWARD` - siehe "Allgemeine Nutzung" unten).

Es gibt zwei Betriebsarten (`EXEC_MODE` in `.env`):

- **`ssh`** (Standard) - der Container läuft auf einer **separaten**
  Maschine (z.B. deinem Admin-Rechner), baut selbst einen WireGuard-Tunnel
  zum Ziel-Server auf und verwaltet dort per SSH die iptables-Regeln. Siehe
  Abschnitt "Einrichtung (EXEC_MODE=ssh)".
- **`local`** - der Container läuft **direkt auf dem WireGuard-Server
  selbst** und verwaltet iptables ohne Tunnel/SSH direkt auf dem Host.
  Siehe Abschnitt "Betrieb direkt auf dem WG-Server (EXEC_MODE=local)".

## Funktionsweise (EXEC_MODE=ssh)

- Der Container baut selbst einen WireGuard-Tunnel zum Zielserver auf (nur
  zu dessen Tunnel-IP, nicht zum ganzen `/24` - Least Privilege).
- Über diesen Tunnel verbindet sich der Container per SSH zum Zielserver
  und verwaltet dort gezielt iptables-Regeln.
- Für jeden in der App als "eingeschränkt" markierten Client wird eine
  eigene Chain (`WGACL_<ip-mit-unterstrichen>`) angelegt: erst die
  erlaubten `ACCEPT`-Regeln (Ziel + Dienst), dann ein abschließendes
  `DROP`. Ein Sprung dorthin wird oben in `DOCKER-USER` eingefügt - **vor**
  einer eventuell bestehenden pauschalen Mesh-Regel.
- Clients, die nicht in der App auftauchen (oder als "uneingeschränkt"
  markiert sind), bleiben von der Grundkonfiguration des Zielservers
  abgedeckt - was das konkret bedeutet, hängt von eurem Setup ab (siehe
  Punkt 3 unter "Nutzung").

Im `local`-Modus entfällt der Tunnel/SSH-Schritt komplett: derselbe
Chain-Mechanismus (`WGACL_*`, `DROP`, Hook in `DOCKER-USER`/`FORWARD`)
wird stattdessen direkt auf dem Host ausgeführt, auf dem der Container
läuft.

## Voraussetzungen

- Docker + Docker Compose installiert (auf dem Admin-Rechner bei
  `EXEC_MODE=ssh`, bzw. auf dem WG-Server selbst bei `EXEC_MODE=local`).
- Der Client, den du einschränken willst, muss bereits als regulärer
  WireGuard-Peer auf dem Zielserver eingetragen sein (oder per "Client
  bereitstellen" neu angelegt werden, siehe "Nutzung").
- `iptables-persistent` auf dem Zielserver installiert (für dauerhafte
  Regeln über Neustarts hinweg, relevant für **nicht** von dieser App
  verwaltete Grundregeln). Für die von dieser App selbst erzeugten
  `WGACL_*`-Regeln reicht das nicht zwingend aus (siehe "Persistenz" unten).

## Einrichtung (EXEC_MODE=ssh)

### 1. Konfiguration

```bash
cp .env.example .env
```

`.env` ausfüllen: `WG_SERVER_PUBKEY` und `WG_SERVER_ENDPOINT` aus eurer
bestehenden Doku eintragen, `CONTAINER_WG_IP` auf ein freies Oktett setzen
(z.B. `10.250.0.250`), `FLASK_SECRET` mit `openssl rand -hex 32` erzeugen.
Sobald die Web-UI aus einem gemeinsam genutzten Netz erreichbar sein soll,
zusätzlich `ADMIN_USER`/`ADMIN_PASSWORD` setzen (siehe Sicherheitshinweise).

### 2. Container bauen und starten

```bash
docker compose up -d --build
```

### 3. Logs prüfen - Container-Keys ablesen

```bash
docker compose logs -f
```

Der Container gibt beim ersten Start zwei Schlüssel aus:

```
Container-WG-Public-Key (auf dem Zielserver als Peer eintragen, falls noch nicht geschehen):
  <WG_PUBKEY>

Container-SSH-Public-Key (auf dem Zielserver in ~/.ssh/authorized_keys eintragen):
  ssh-ed25519 AAAA... wg-acl-manager
```

### 4. Container als WireGuard-Peer auf dem Zielserver eintragen

```bash
wg set wg0 peer <WG_PUBKEY> allowed-ips 10.250.0.250/32
```

Und dauerhaft in `/etc/wireguard/wg0.conf`:
```
[Peer]
#wg-acl-manager (lokales Management-Tool)
PublicKey = <WG_PUBKEY>
AllowedIPs = 10.250.0.250/32
```

### 5. SSH-Key auf dem Zielserver hinterlegen

```bash
echo "ssh-ed25519 AAAA... wg-acl-manager" >> ~/.ssh/authorized_keys
```
(auf dem Zielserver, im Home-Verzeichnis des in `.env` gewählten `WG_SERVER_SSH_USER`)

### 6. Container neu starten und testen

```bash
docker compose restart
```

Web-UI öffnen: http://localhost:8080

Das Dashboard sollte oben den "WireGuard-Status" des Zielservers anzeigen
(alle aktuellen Peers mit Handshake-Zeiten) - das bestätigt, dass Tunnel
und SSH-Zugriff funktionieren.

## Betrieb direkt auf dem WG-Server (EXEC_MODE=local)

Für den Fall, dass wg-acl-manager nicht separat, sondern direkt auf dem
WireGuard-Hub selbst laufen soll - kein eigener Tunnel, kein SSH-Key, die
App manipuliert iptables direkt auf dem Host.

**Wichtig - Trade-off:** Der Container läuft dafür mit `network_mode: host`
und `cap_add: NET_ADMIN`, sieht also das komplette Host-Netzwerk (nicht nur
eine einzelne Tunnel-IP wie im `ssh`-Modus) und kann theoretisch beliebige
iptables-Regeln auf dem Host setzen. Das ist für einen alleinstehenden
WG-Server ein akzeptabler, deutlich einfacherer Trade-off - `ADMIN_USER`/
`ADMIN_PASSWORD` daher **unbedingt** setzen, siehe Sicherheitshinweise.

**Wichtig - Dateisystem:** `network_mode: host` teilt nur die Netzwerk-
Namespaces, **nicht** das Dateisystem. `iptables`/`wg show` funktionieren
trotzdem (die wirken direkt auf den geteilten Netzwerk-Namespace), aber um
die Peer-Namen aus `/etc/wireguard/<interface>.conf` zu lesen (siehe
"Nutzung" unten) und um neue Peers ("Client bereitstellen") bzw. deren
AllowedIPs ("Verwaltete Netze" pro Client) dauerhaft in der Config
einzutragen, mountet `docker-compose.local.yml` `/etc/wireguard`
**beschreibbar** in den Container. Ohne diesen Mount zeigt die
Namensspalte nur "-" an, und beide genannten Schreib-Features schlagen mit
"Read-only file system" fehl.

### 1. Repo auf dem WG-Server klonen und konfigurieren

```bash
git clone https://github.com/kennerblick/wireguard-gui.git
cd wireguard-gui
cp .env.example .env
```

In `.env`:
```
EXEC_MODE=local
TARGET_WG_INTERFACE=wg0      # tatsaechlicher Interface-Name auf diesem Host
WG_SERVER_ENDPOINT=<oeffentliche IP oder Hostname>:<Port>   # fuer "Client bereitstellen"
FLASK_SECRET=<openssl rand -hex 32>
ADMIN_USER=<admin>
ADMIN_PASSWORD=<starkes-passwort>
```
Die übrigen `WG_SERVER_*`-Variablen (Pubkey, Tunnel-IP, SSH-User) werden in
diesem Modus nicht benötigt/ignoriert.

### 2. Container bauen und starten

```bash
docker compose -f docker-compose.local.yml up -d --build
```

Kein Peer-Eintrag, kein SSH-Key-Deployment nötig - das entfällt komplett in
diesem Modus.

### 3. Testen

Web-UI öffnen: `http://<server-ip>:8080` (Basic-Auth-Login mit den oben
gesetzten Zugangsdaten). Das Dashboard sollte den echten `wg show`-Status
sowie den erkannten Hook-Punkt (`DOCKER-USER`/`FORWARD`) anzeigen - beides
wird jetzt direkt auf diesem Host abgefragt, ohne Tunnel/SSH.

**Hinweis Port-Konflikt:** Wegen `network_mode: host` bindet die App direkt
an Port 8080 auf allen Host-Interfaces - sicherstellen, dass der Port noch
frei ist (`ss -tlnp | grep 8080`).

**Hinweis Persistenz:** Im `local`-Modus baut die App beim Container-(Neu-)
Start automatisch alle in der DB gespeicherten Client-Regeln neu auf (siehe
"Persistenz" unten) - ein separates `iptables-persistent`/
`netfilter-persistent` ist für die `WGACL_*`-Regeln dieser App also nicht
zwingend nötig, wohl aber für eure sonstige, nicht von dieser App verwaltete
iptables-Grundkonfiguration.

## Nutzung

1. **Client hinzufügen**: Tunnel-IP + Bezeichnung eintragen. Neu
   hinzugefügte Clients sind standardmäßig "eingeschränkt" - ohne Regeln
   bedeutet das: **kein** Zugriff auf irgendetwas im Mesh (nur `DROP`). Der
   WireGuard-Peer muss dafür bereits existieren - für einen komplett neuen
   Peer siehe "Client bereitstellen" (Punkt 9).
2. **Regeln hinzufügen**: Pro Client entweder eine Ziel-IP/CIDR (oder `any`)
   **oder** eine Gruppe + Dienst wählen. Wird sofort angewendet. Eine
   Gruppen-Regel ("erlaube Zugriff auf alle MikroTiks") gilt für alle
   aktuellen Mitglieder dieser Gruppe - siehe Punkt 10 ("Gruppen").
3. **Einschränkung umschalten**: Ein Client kann jederzeit auf
   "uneingeschränkt" gesetzt werden - dann baut diese App ihre eigene Chain
   für ihn zurück, und es greift wieder das, was ohne wg-acl-manager auf dem
   Zielserver konfiguriert ist (je nach Setup z.B. eine pauschale Mesh-Regel,
   oder auch nur "darf zum Hub"). **Was das im Einzelfall genau bedeutet,
   hängt von eurer tatsächlichen Firewall-Grundkonfiguration ab** - siehe
   "Wartung" → "Firewall-Regeln (Ist-Zustand)", nicht pauschal annehmen.
4. **Dienste verwalten**: Unter "Dienste" eigene Ports/Protokolle
   ergänzen (auch Portbereiche wie `2500-3300`), zusätzlich zu den
   mitgelieferten Standarddiensten (SSH, RDP, HTTPS-Alt 8443, PostgreSQL,
   Proxmox VE, HTTP, HTTPS, Veeam VBR (10006), Veeam Data Mover
   (2500-3300), "Ping (ICMP)", "Alle Ports"). Protokoll ICMP hat keinen
   Port und erlaubt alle ICMP-Typen; die Ping-Antworten laufen über die
   `ESTABLISHED,RELATED`-Regel.
5. **Wartung**: Unter "Wartung" lassen sich verwaiste `WGACL_*`-Chains auf
   dem Zielserver finden und entfernen - z.B. wenn ein Client-Datensatz
   direkt in der Datenbank gelöscht wurde statt über "Entfernen" in der UI.
6. **Netzplan**: Unter "Netzplan" zeigt ein Graph, welcher Peer wohin darf -
   Linie zwischen zwei Peers = mindestens eine Regel erlaubt Zugriff, Maus
   auf die Linie halten zeigt den/die erlaubten Dienst(e). Darunter lässt
   sich voller Zugriff ("Alle Ports") von einem Peer auf beliebige andere
   Peers per Dropdown (Quelle) + Mehrfachauswahl (Ziele, mit Checkbox)
   umschalten - bereits erlaubte Ziele sind vorausgewählt. Einzelne,
   dienstspezifische Regeln bleiben davon unberührt und werden weiterhin
   über das Dashboard verwaltet. Der Graph zeigt nur, was **in dieser App**
   als Regel hinterlegt ist - nicht zwangsläufig, was auf dem Zielserver
   tatsächlich (z.B. durch manuell gesetzte Regeln) erlaubt ist.
7. **Peers importieren**: Button auf dem Dashboard liest die WireGuard-Config
   des Zielservers aus und legt für alle dort vorhandenen, aber in dieser App
   noch unbekannten Peers einen Client-Datensatz an (eingeschränkt, ohne
   Regeln - ändert nichts an der Firewall). Nützlich, um ein bestehendes
   WG-Netz erstzuerfassen, ohne jeden Peer einzeln eintippen zu müssen.
   Wichtig: das behauptet **nichts** über die tatsächlichen Zugriffsrechte
   des Peers - die anhand der echten Firewall-Regeln (siehe Punkt 8) manuell
   nachtragen, bevor für diesen Client "Anwenden" geklickt wird (sonst würde
   er ggf. von allem abgeschnitten, auch vom Hub).
8. **Firewall-Regeln (Ist-Zustand)**: Unter "Wartung" zeigt ein zweiter
   Abschnitt die tatsächlichen `DOCKER-USER`-/`FORWARD`-Regeln vom
   Zielserver, mit Peer-Namen annotiert - read-only, ändert nichts. Eine
   Tabelle interpretiert einfache Regeln automatisch (auch praktisch für
   von Hand gesetzte Policy-Regeln außerhalb dieser App); alles
   Komplexere (Module, Negation, ...) bleibt als Rohtext zum manuellen
   Nachlesen. Damit lässt sich der reale Ist-Zustand nachvollziehen, bevor
   man ihn in dieser App nachbildet.
9. **Client bereitstellen**: Zwei-Schritte-Assistent für einen komplett
   neuen WireGuard-Peer (Windows/Linux/MikroTik). Schritt 1 generiert ein
   Setup-Skript bzw. eine Config mit einer automatisch vorgeschlagenen
   freien Tunnel-IP zum Herunterladen und Ausführen auf dem neuen Gerät -
   der private Schlüssel wird dabei **nur lokal auf diesem Gerät erzeugt
   und verlässt es nie**. Schritt 2 nimmt den vom Skript ausgegebenen
   Public Key entgegen und registriert den Peer live (`wg set`, ohne
   Neustart) sowie dauerhaft (Eintrag in der Server-Config) - und legt
   einen passenden, eingeschränkten Client-Datensatz ohne Regeln an.
   Zusätzlich wird automatisch eine zur Plattform passende Gruppe
   zugewiesen (`linux`, `windows` oder `mikrotik`, siehe Punkt 10) - so
   lassen sich plattformweite Regeln ("erlaube Zugriff für alle MikroTiks")
   ohne weiteren manuellen Schritt sofort nutzen.

   Für **Ubuntu Desktop** gibt es zusätzlich einen umgekehrten
   Ein-Schritt-Ablauf ("Public Key zuerst"): Public Key selbst lokal auf dem
   Desktop erzeugen (z.B. `wg genkey | tee privatekey | wg pubkey >
   publickey`, oder über die "Netzwerk"-Einstellungen beim Anlegen einer
   WireGuard-Verbindung) und hier eintragen - der Peer wird sofort
   registriert, und man bekommt direkt eine fertige, unter "Einstellungen →
   Netzwerk → VPN → + → Aus Datei importieren..." importierbare
   `.conf`-Datei zurück. Auch hier gilt: der private Schlüssel wird von
   dieser App nie gesehen - der `PrivateKey`-Wert in der Datei ist ein
   Platzhalter und muss vor dem Import durch den eigenen ersetzt werden.
10. **Gruppen**: Unter "Gruppen" lassen sich beliebige Gruppen (Tags) anlegen,
    umbenennen und löschen - z.B. `mikrotik`, `server`, `buero`. Jeder Client
    kann auf dem Dashboard mehreren Gruppen gleichzeitig zugeordnet werden
    (Checkbox-Zeile in der Client-Karte). Beim Anlegen einer Regel (Punkt 2)
    kann statt einer einzelnen Ziel-IP eine Gruppe gewählt werden - die Regel
    gilt dann für **alle aktuellen Mitglieder** dieser Gruppe, z.B. "erlaube
    HTTPS-Zugriff auf alle MikroTiks". Ändert sich die Gruppenzugehörigkeit
    (neues Mitglied, entferntes Mitglied), wirkt sich das erst nach erneutem
    "Anwenden" für den jeweiligen Client aus - konsistent mit allen anderen
    Änderungen. Im Netzplan wird eine Gruppen-Regel als eine Kante zu einem
    Sammel-Knoten "Gruppe: &lt;Name&gt;" dargestellt, statt zu jedem
    Mitglied einzeln, um den Graphen übersichtlich zu halten.
11. **Verwaltete Netze (LAN hinter einem Router, z.B. MikroTik)**: Viele
    MikroTik-Router verwalten selbst ein eigenes lokales Netz (z.B.
    `192.168.88.0/24`). In der Client-Karte im Dashboard lässt sich unter
    "Verwaltete Netze" eine Liste solcher Netze (kommagetrennt) hinterlegen -
    genauso bei "Client bereitstellen" direkt beim Anlegen eines neuen
    MikroTik-Clients. Diese Netze werden danach im Ziel-Feld beim
    Regel-Hinzufügen als bekanntes Ziel vorgeschlagen ("LAN hinter
    RouterA"), sodass sich Zugriff auf das Netz hinter einem Router erlauben
    lässt, ohne die CIDR auswendig eintippen zu müssen. Wichtig: die App
    trägt diese Netze zusätzlich automatisch in die `AllowedIPs` des Peers
    auf dem WireGuard-Server ein (live per `wg set`, dauerhaft in der
    Server-Config) - ohne das würde der Server Pakete an dieses Netz gar
    nicht erst zum Router weiterleiten, unabhängig von den ACL-Regeln
    dieser App. Beim "Peers importieren" werden bereits so konfigurierte
    Netze automatisch erkannt und übernommen.
12. **Freigaben und Dienstgruppen**: Unter "Freigaben" wird ein ganzes
    Bündel von Diensten für eine Gruppe von Clients auf eine Gruppe von
    Zielen freigegeben, statt jede Kombination einzeln als Regel anzulegen.
    Eine **Dienstgruppe** fasst mehrere Dienste zusammen; vorhanden ist
    bereits `FreeIPA` (HTTP/HTTPS, LDAP/LDAPS, Kerberos und kpasswd TCP+UDP,
    DNS TCP+UDP, NTP), eigene Dienstgruppen lassen sich anlegen und per
    Checkbox befüllen. Eine **Freigabe** verbindet Quellgruppe, Zielgruppe
    und Dienstgruppe, z.B.:
    - Gruppe `ipa-server` mit den FreeIPA-Servern anlegen,
    - Gruppe `ipa-clients` mit allen Servern und Clients, die FreeIPA nutzen,
    - Freigabe `ipa-clients` → `ipa-server` mit Dienstgruppe `FreeIPA`.

    Jedes eingeschränkte Mitglied der Quellgruppe darf danach alle Mitglieder
    der Zielgruppe auf allen Diensten der Dienstgruppe erreichen (zusätzlich
    zu seinen Einzelregeln). Anlegen/Löschen einer Freigabe und Ändern einer
    Dienstgruppe werden für alle betroffenen Clients sofort angewendet;
    geänderte Gruppen-Mitgliedschaften wirken wie bei Gruppen-Regeln erst
    nach erneutem "Anwenden". In der Client-Karte erscheinen geerbte
    Freigaben als Badge, im Netzplan als Kante zur Zielgruppe.
13. **PresharedKey**: Bei "Client bereitstellen" bekommt jeder neue Peer
    immer einen eigenen PSK (ohne PSK lehnt der Server die Bereitstellung
    ab). Für Linux, Windows, MikroTik und Ubuntu Desktop landet der PSK in
    Skript bzw. Config und wird bei der
    Registrierung auf dem Server gesetzt. Das Dashboard zeigt je Peer ein
    "PSK"-Badge, wenn auf dem Server ein PSK gesetzt ist.
14. **PSK nachrüsten/rotieren**: Unter "PSK" (oder per Link in der
    Dashboard-Zeile) bekommt ein bestehender Peer einen neuen PSK. Ablauf:
    Frist wählen (5-60 Minuten, Standard 10), Client-Skript herunterladen
    und auf dem Client ausführen, "Hub umstellen" klicken - Reihenfolge
    egal, beides innerhalb der Frist. Beide Seiten warten auf einen
    Handshake mit dem neuen PSK; kommt keiner, stellen beide den alten Wert
    wieder her, der Tunnel bleibt also nie dauerhaft getrennt. Erst nach
    der Bestätigung wird der PSK in die Server-Config geschrieben. Der
    Tunnel braucht in der Frist etwas Verkehr (PersistentKeepalive genügt).
    Fertige Skripte gibt es für Linux (wg-quick, `wg0`), Windows (von dieser
    App eingerichteter Tunnel-Dienst; Fenster bis zum Ende offen lassen)
    und MikroTik (RouterOS 7; Router in der Frist nicht neu starten), sonst
    eine Anleitung zum manuellen Eintragen. Welches Skript es gibt, bestimmt
    das System des Peers - auf der Seite "PSK" (Übersicht und Peer-Seite)
    oder unter "Berechtigungen" änderbar. Laufende Umstellungen und der
    Verlauf stehen auf der Seite "PSK". Ist nur eine Seite umgestellt, warnt
    der Browser vor dem Schließen. War die Seite trotzdem zu, nachdem das
    Client-Skript lief: den PSK aus dem Skript unter "Client-Skript schon
    ausgeführt…" einfügen und den Hub umstellen, solange die Frist auf dem
    Client läuft - oder die automatische Rücknahme abwarten.

**Peer-Namen im Dashboard/Netzplan:** Die Spalte "Name" im WireGuard-Status
sowie die Beschriftungen im Netzplan werden aus der WireGuard-Config des
Ziels gelesen - die **erste Zeile direkt unter `[Peer]`** muss dafür ein
Kommentar mit dem Anzeigenamen sein, z.B.:
```
[Peer]
#Buero-Router
PublicKey = ...
AllowedIPs = 10.250.0.5/32
```
Ohne diesen Kommentar wird ersatzweise die IP (oder, falls der Peer als
Client in der App angelegt ist, dessen "Bezeichnung") angezeigt. "Client
bereitstellen" (Punkt 9) trägt diesen Kommentar automatisch ein.

**Peers mit weiterreichendem Zugriff (AllowedIPs = ganzes Subnetz):** Normalerweise
steht in `AllowedIPs` die eigene `/32`-Adresse des Peers, aus der die App
seine Tunnel-IP ableitet. Bei einem Peer, der auf das gesamte Mesh
zugreifen darf (z.B. ein Admin-Rechner), deckt `AllowedIPs` stattdessen
das ganze Subnetz ab (z.B. `10.250.0.0/24`) - daraus lässt sich die
eigene IP nicht mehr ableiten. Für diesen Fall zusätzlich eine zweite
Kommentarzeile `#IP: x.x.x.x` mit der tatsächlichen eigenen Tunnel-IP
angeben:
```
[Peer]
#PC-Admin
#IP: 10.250.0.201
PublicKey = ...
AllowedIPs = 10.250.0.0/24
```
Ohne diese Zeile würde die App fälschlich die Netzwerk-Adresse (`10.250.0.0`)
als IP dieses Peers annehmen - sowohl beim Anzeigen als auch beim
Importieren ("Peers importieren") und bei der freien-IP-Vorschlagsfunktion
("Client bereitstellen").

## Allgemeine Nutzung

Das Tool geht davon aus, dass der Ziel-WireGuard-Server ein Linux-Host mit
`iptables` ist, bei dem Peer-zu-Peer-Traffic durch den Server selbst
geroutet wird (Hub-and-Spoke, `net.ipv4.ip_forward=1`). Zwei Dinge werden
beim Start/bei jedem "Anwenden" automatisch erkannt und im Dashboard
angezeigt:

- **Einhängepunkt der Regeln:** Existiert eine `DOCKER-USER`-Chain (typisch
  bei Servern mit Docker), werden die Client-Chains dort eingehängt. Sonst
  direkt oben in `FORWARD`.
- **IP-Forwarding-Status:** Wird als Warnung angezeigt, falls inaktiv - dann
  liefe die ganze ACL-Logik ins Leere, weil gar kein Peer-zu-Peer-Traffic
  durch den Server geht.

**`TARGET_WG_INTERFACE`** (Standard `wg0`) muss auf den tatsächlichen
Interface-Namen des Ziel-WG-Servers gesetzt werden - das ist NICHT
zwangsläufig `wg0`, z.B. wenn ein Router einen abweichenden Namen für sein
WireGuard-Interface verwendet.

**Persistenz:** Das Tool versucht `netfilter-persistent save` - ist das auf
dem Zielserver nicht installiert, werden die Regeln trotzdem angewendet,
aber mit einer Warnung im Log, dass sie einen Neustart nicht überleben. Im
`EXEC_MODE=local` baut die App ihre eigenen `WGACL_*`-Regeln bei jedem
Container-(Neu-)Start ohnehin automatisch aus der DB neu auf (siehe oben) -
`netfilter-persistent` ist dort für diese Regeln optional, für sonstige
(nicht von dieser App verwaltete) iptables-Regeln auf dem Host aber weiter
empfehlenswert.

## Redundanz (wg-ha)

Für den Betrieb mit zwei Hub-Knoten (keepalived, Failover-IP des Hosters,
Link-Tunnel `wg1`) gibt es im Repo `wireguard` das Verzeichnis `ha/`; dort
steht auch die Einrichtung. Die App läuft dabei nur auf dem MASTER, der
`wg-ha-watchdog` kopiert DB und `wg0.conf` alle 2 Minuten zum Partner. Die
App selbst schaltet nichts um, sie zeigt nur an:

- **Dashboard, Abschnitt "Redundanz":** Knoten und Rolle, Zustand
  (MASTER/BACKUP/...), Partner über `wg1` erreichbar, wohin die
  Failover-IP zeigt, letzter Sync zum Partner.
- **Warnbanner auf jeder Seite**, wenn der Knoten nicht MASTER ist (Änderungen
  würden überschrieben), der Status älter als 5 Minuten ist, der Partner
  nicht erreichbar ist, die Failover-IP beim Partner liegt oder der letzte
  Sync älter als 10 Minuten ist.

Quelle ist `/run/wg-ha/status.json` der wg-ha-Skripte, eingebunden über
`docker-compose.ha.yml` (Pfad per `HA_STATUS_FILE` änderbar). Ohne die
Datei gibt es keine Anzeige. Die App verwaltet nur `wg0`; `wg1` und der
Client-Tunnel `wgclient` des Standby-Knotens bleiben unberührt.

Zu beachten:
- Änderungen der letzten 2 Minuten vor einem Failover (neue Peers, Regeln,
  bestätigte PSKs) fehlen auf dem neuen MASTER.
- Eine laufende PSK-Umstellung endet bei einem Failover: Der Wächter auf
  dem alten Knoten wird mit dem Container gestoppt. Startet er später
  wieder, prüft er zuerst, ob noch der von ihm gesetzte PSK aktiv ist, und
  verwirft die Umstellung sonst, ohne etwas zu ändern ("verworfen" im
  Verlauf). Hatte der Client in der Zeit schon bestätigt, hat er den neuen
  PSK, der neue MASTER den alten - dann den PSK des Peers erneut rotieren.

## Sicherheitshinweise

- **EXEC_MODE=ssh:** Der SSH-Zugriff erfolgt aktuell mit dem `root`-User auf
  dem Zielserver (Standard in `.env`). Für mehr Härtung: eigenen User auf
  dem Zielserver anlegen, der per `sudoers` nur `iptables`,
  `netfilter-persistent` und `wg show` ohne Passwort ausführen darf, und
  `WG_SERVER_SSH_USER` entsprechend anpassen.
- **EXEC_MODE=local:** Der Container läuft mit `network_mode: host` +
  `cap_add: NET_ADMIN` und hat damit vollen Zugriff auf die Host-Netzwerk-
  konfiguration (nicht nur auf seine eigenen `WGACL_*`-Chains). `ADMIN_USER`/
  `ADMIN_PASSWORD` sind hier praktisch Pflicht, nicht nur "empfohlen".
- `FLASK_SECRET` individuell setzen. Ist es leer oder ein bekannter
  Platzhalter, nutzt die App einen zufälligen Wert pro Start.
- **CSRF-Schutz:** Jedes Formular trägt ein Token, das zur Sitzung passen
  muss. Eine fremde Webseite kann deshalb keine Aktionen in der App
  auslösen, auch wenn der Browser bereits per Basic-Auth angemeldet ist.
- **HTTPS:** Die App selbst spricht nur HTTP. Werden PresharedKeys genutzt
  (siehe unten) oder ist der Port über den lokalen Rechner hinaus erreichbar,
  einen Reverse-Proxy mit TLS davorsetzen - sonst gehen Basic-Auth-Daten und
  PSKs im Klartext über das Netz.
- **Schlüssel des Servers bleiben auf dem Server:** Beim Lesen von
  `wg0.conf` und `wg show … dump` filtert die App `PrivateKey`- und
  `PresharedKey`-Werte schon auf dem Zielserver heraus; sie erreichen den
  Container nie.
- Die Web-UI hat standardmäßig **keine Authentifizierung** - nur für den
  lokalen Rechner/vertrauenswürdiges Netz gedacht. Sobald der Port darüber
  hinaus erreichbar ist, `ADMIN_USER`/`ADMIN_PASSWORD` in `.env` setzen -
  dann verlangt die App HTTP-Basic-Auth. Alternativ/zusätzlich einen
  Reverse-Proxy mit OAuth davorsetzen.
- Ziel-IPs/CIDRs und Dienst-Protokolle/-Ports werden serverseitig validiert
  (`ipaddress`-Modul bzw. Whitelist), bevor sie in das generierte
  iptables-Script einfließen - das schließt Command-Injection über das
  Formular. Trotzdem gilt: Wer Zugriff auf die Web-UI hat, kann beliebige
  iptables-Regeln auf dem Zielserver erzeugen - Zugriff entsprechend
  einschränken (siehe oben).
- Generierte Client-Configs/-Skripte ("Client bereitstellen") enthalten den
  Public Key und Endpoint des Servers, aber **keinen** privaten Schlüssel
  der App oder anderer Peers - der private Schlüssel des neuen Clients wird
  ausschließlich lokal auf dessen eigenem Gerät erzeugt.
- **PresharedKey (PSK):** Jeder neu bereitgestellte Peer bekommt
  zwingend einen eigenen, zufälligen PSK. Er wird im Browser erzeugt
  (`crypto.getRandomValues`), nur per POST übertragen (nie in einer URL),
  in die Anleitung und die Server-Config geschrieben und von der App
  **nicht gespeichert**. Heruntergeladene Dateien mit PSK enthalten einen
  Warnhinweis und sollten nach dem Einrichten gelöscht werden. Bewusst kein
  gemeinsamer PSK für alle Peers: ein kompromittiertes Gerät würde sonst
  den PSK aller Verbindungen preisgeben. Hinweis: Bei einem verlorenen
  Gerät hilft ein neuer PSK nicht (der Finder hat auch den privaten
  Schlüssel) - dann den Peer entfernen.
- **PSK-Rotation:** Der alte PSK verlässt den Server nie. Während einer
  Umstellung liegen alter und neuer Wert auf dem Server unter
  `/etc/wireguard/.wgacl-psk/` (Verzeichnis 700, Dateien 600) und werden
  nach der Entscheidung gelöscht. Auf MikroTik steht der alte PSK bis zum
  Fristende im temporären Skript `wgacl-psk-check`.

## Troubleshooting

**Dashboard zeigt "Konnte Status nicht abrufen" (EXEC_MODE=ssh):**
- Prüfen, ob der WG-Tunnel steht: `docker compose exec wg-acl-manager wg show wg0`
- Prüfen, ob der SSH-Key auf dem Zielserver hinterlegt ist (Schritt 5)
- Prüfen, ob `WG_SERVER_TUNNEL_IP` in `.env` mit der tatsächlichen Tunnel-IP
  des Zielservers übereinstimmt (Standard: `10.250.0.1`)

**Dashboard zeigt "Konnte Status nicht abrufen" (EXEC_MODE=local):**
- Prüfen, ob `TARGET_WG_INTERFACE` wirklich dem echten Interface-Namen auf
  diesem Host entspricht: `wg show` (auf dem Host, außerhalb des Containers)
- Prüfen, ob der Container tatsächlich mit `network_mode: host` läuft:
  `docker inspect wg-acl-manager --format '{{.HostConfig.NetworkMode}}'`
  sollte `host` ausgeben
- Prüfen, ob `cap_add: NET_ADMIN` gesetzt ist (siehe `docker-compose.local.yml`)

**Namensspalte im WireGuard-Status zeigt nur "-" (EXEC_MODE=local):**
- Prüfen, ob der Bind-Mount aktiv ist:
  `docker compose -f docker-compose.local.yml exec wg-acl-manager cat /etc/wireguard/wg0.conf`
  sollte die echte Host-Config zeigen, nicht leer/Fehler sein
- Falls das Volume erst nachträglich zu `docker-compose.local.yml` hinzugefuegt
  wurde: Container einmal neu erstellen (Volume-Aenderungen wirken erst nach
  einem `up -d`, nicht nach einem reinen `restart`):
  `docker compose -f docker-compose.local.yml up -d`
- Prüfen, ob im jeweiligen `[Peer]`-Block wirklich die **erste** Zeile ein
  `#Name`-Kommentar ist (nicht erst nach `PublicKey`/`AllowedIPs`)

**Regeln werden gespeichert, aber "Anwenden fehlgeschlagen":**
- EXEC_MODE=ssh: Fehlermeldung aus der Flash-Message zeigt meist direkt die
  SSH-/iptables-Fehlerausgabe. Häufigste Ursache: SSH-Key noch nicht in
  `authorized_keys`, oder `WG_SERVER_SSH_USER` hat keine Root-/sudo-Rechte
  für `iptables`.
- EXEC_MODE=local: Fehlermeldung zeigt die iptables-Fehlerausgabe direkt.
  Häufigste Ursache: Container läuft nicht mit `NET_ADMIN`/`network_mode:
  host`, oder läuft nicht als root im Container.

## Entwicklung & Tests

Im Container läuft die App produktiv über `waitress` (WSGI). Für lokale
UI-Iteration ohne Docker/echten WG-Server reicht der Flask-Dev-Server
(siehe `CLAUDE.md`).

Unit-Tests (v.a. für die iptables-Script-Generierung und Eingabevalidierung)
liegen unter `tests/`:

```bash
pip install -r requirements-dev.txt
pytest
```

CI (`.github/workflows/tests.yml`) führt diese Tests bei jedem Push aus.
