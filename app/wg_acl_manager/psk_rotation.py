"""PresharedKey fuer einen bestehenden Peer nachruesten oder rotieren.

WireGuard kennt kein Uebergangsfenster mit zwei gueltigen PSKs: sobald Hub und
Peer unterschiedliche Werte haben, scheitert der naechste Handshake, und nach
spaetestens ~3 Minuten (Ablauf der laufenden Session) ist der Tunnel weg. Eine
Umstellung laeuft deshalb pro Peer mit einem Rueckfall-Waechter auf BEIDEN
Seiten:

1. Hub (start_rotation): alter PSK wird auf dem Hub in eine root-only-Datei
   gesichert, der neue live gesetzt ("wg set ... preshared-key"), dann startet
   im Hintergrund watchdog.sh.
2. Peer: das Skript aus render_client_script() macht dasselbe auf dem Client
   (Linux mit demselben Waechter, Windows/MikroTik sinngemaess).
3. Beide Waechter warten auf einen Handshake NACH ihrem Startzeitpunkt. Ein
   solcher Handshake gelingt nur, wenn beide Seiten den neuen PSK haben - also
   bestaetigt ihn jeder Waechter (Hub: erst jetzt wird die Server-Config
   geschrieben). Kommt bis zum Fristende keiner, setzt jeder Waechter seine
   Seite auf den alten Wert zurueck. Beide Seiten landen so immer im selben
   Zustand, auch wenn eine Seite nie umgestellt wurde.
4. Ist auf dem Interface ein anderer PSK aktiv als der gesetzte (Failover
   mit synchronisierter Config, manueller Eingriff), verwirft der Waechter
   die Umstellung, ohne etwas zu aendern.

Geheimnisse: der neue PSK wird im Browser erzeugt und nur per POST-Body
uebertragen (siehe routes/psk.py), der alte verlaesst den Hub nie. Im Script
steht der neue PSK nur in einer printf-Zeile (Builtin, keine Prozessliste);
awk liest ihn aus der Datei statt per -v. Die Dateien liegen in STATE_DIR
(700) mit Rechten 600 und werden nach der Entscheidung geloescht.
"""

import base64

from . import config, wireguard

STATE_DIR = "/etc/wireguard/.wgacl-psk"
WINDOW_MIN_MINUTES = 5
WINDOW_MAX_MINUTES = 60
WINDOW_DEFAULT_MINUTES = 10

# Bewusst ohne Platzhalter und ohne Geheimnisse: dieselbe Datei laeuft auf
# dem Hub und auf Linux-Clients. Alles steckt in main() und wird erst am Ende
# aufgerufen - bash liest Scripts zeilenweise waehrend der Ausfuehrung, so
# stoert ein spaeteres Ueberschreiben dieser Datei einen laufenden Waechter
# nicht (zusaetzlich wird sie per mv mit neuem Inode ersetzt).
WATCHDOG_SCRIPT = r"""#!/bin/bash
# wg-acl-manager: Rueckfall-Waechter fuer eine PSK-Umstellung (automatisch
# erzeugt, enthaelt keine Geheimnisse). Aufruf: watchdog.sh ID IFACE CONF
main() {
  set -u
  local ID=$1 IFACE=$2 CONF=$3
  local STATE
  STATE=$(cd "$(dirname "$0")" && pwd)
  local P="$STATE/$ID"
  exec 9>"$P.lock"
  flock -n 9 || exit 0
  [ -f "$P.pending" ] || exit 0
  local PUB START DEADLINE
  PUB=$(sed -n 's/^PUB=//p' "$P.pending")
  START=$(sed -n 's/^START=//p' "$P.pending")
  DEADLINE=$(sed -n 's/^DEADLINE=//p' "$P.pending")

  # Nur handeln, solange auf dem Interface noch der PSK aktiv ist, den diese
  # Umstellung gesetzt hat. Sonst hat jemand anderes umgestellt - z.B.
  # wg-quick/wg syncconf aus einer (per wg-ha synchronisierten) Config nach
  # einem Failover oder ein manueller Eingriff. Dann weder bestaetigen noch
  # zuruecksetzen, um diesen neueren Stand nicht zu ueberschreiben.
  local result=revert hs cur new
  new=$(cat "$P.new")
  while :; do
    cur=$(wg show "$IFACE" preshared-keys 2>/dev/null | awk -v p="$PUB" '$1 == p { print $2 }')
    if [ "$cur" != "$new" ]; then result=discard; break; fi
    hs=$(wg show "$IFACE" latest-handshakes 2>/dev/null | awk -v p="$PUB" '$1 == p { print $2 }')
    if [ -n "$hs" ] && [ "$hs" -gt "$START" ]; then result=confirm; break; fi
    [ "$(date +%s)" -ge "$DEADLINE" ] && break
    sleep 5
  done

  local msg
  if [ "$result" = discard ]; then
    msg=verworfen
  elif [ "$result" = confirm ]; then
    if persist "$PUB" "$P.new" "$CONF"; then msg=bestaetigt; else msg=bestaetigt-config-fehler; fi
  else
    local src="$P.old"
    [ "$(cat "$P.old")" = "(none)" ] && src=/dev/null
    if wg set "$IFACE" peer "$PUB" preshared-key "$src"; then msg=zurueckgesetzt; else msg=rueckfall-fehler; fi
  fi
  printf '%s %s %s\n' "$(date +%s)" "$PUB" "$msg" >> "$STATE/log"
  logger -t wgacl-psk "PSK-Umstellung fuer $PUB: $msg" 2>/dev/null || true
  rm -f "$P.pending" "$P.new" "$P.old"
  tail -n 200 "$STATE/log" > "$STATE/log.tmp" && mv "$STATE/log.tmp" "$STATE/log"
  rm -f "$P.lock"
}

# Schreibt den neuen PSK dauerhaft in den [Peer]-Block mit diesem PublicKey
# (vorhandene PresharedKey-Zeilen dort ersetzen, sonst nach PublicKey
# einfuegen). Andere Bloecke bleiben unberuehrt. Der PSK kommt per Datei,
# nicht als Argument.
persist() {
  local PUB=$1 PSKFILE=$2 CONF=$3
  [ -f "$CONF" ] || return 1
  awk -v pub="$PUB" -v pskfile="$PSKFILE" '
    function flush(   i) {
      for (i = 1; i <= n; i++) {
        if (hit && buf[i] ~ /^[ \t]*PresharedKey[ \t]*=/) continue
        print buf[i]
        if (hit && buf[i] ~ /^[ \t]*PublicKey[ \t]*=/) print "PresharedKey = " psk
      }
      if (hit) found = 1
      n = 0; hit = 0
    }
    BEGIN { getline psk < pskfile; close(pskfile) }
    /^[ \t]*\[/ { flush(); inpeer = ($0 ~ /^[ \t]*\[[Pp]eer\]/) }
    {
      buf[++n] = $0
      if (inpeer && $0 ~ /^[ \t]*PublicKey[ \t]*=/) {
        v = $0; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t\r]+$/, "", v)
        if (v == pub) hit = 1
      }
    }
    END { flush(); if (!found) exit 2 }
  ' "$CONF" > "$CONF.wgacl-tmp" || { rm -f "$CONF.wgacl-tmp"; return 1; }
  chmod 600 "$CONF.wgacl-tmp" && mv "$CONF.wgacl-tmp" "$CONF"
}

main "$@"
exit
"""

_INSTALL_WATCHDOG = (
    'mkdir -p "$STATE"\n'
    'chmod 700 "$STATE"\n'
    "cat > \"$STATE/watchdog.sh.tmp\" <<'WGACL_WATCHDOG_EOF'\n"
    + WATCHDOG_SCRIPT
    + "WGACL_WATCHDOG_EOF\n"
    'mv "$STATE/watchdog.sh.tmp" "$STATE/watchdog.sh"\n'
)

START_SCRIPT_TEMPLATE = """set -euo pipefail
IFACE='@@IFACE@@'
CONF='@@CONF@@'
STATE='@@STATE@@'
PUB='@@PUB@@'
WINDOW=@@WINDOW@@
umask 077
@@INSTALL_WATCHDOG@@ID=$(printf '%s' "$PUB" | sha256sum | cut -c1-16)
if [ -e "$STATE/$ID.pending" ]; then
  echo "FEHLER: Fuer diesen Peer laeuft bereits eine PSK-Umstellung." >&2
  exit 3
fi
OLD=$(wg show "$IFACE" preshared-keys | awk -v p="$PUB" '$1 == p { print $2 }')
if [ -z "$OLD" ]; then
  echo "FEHLER: Peer $PUB ist auf $IFACE nicht aktiv." >&2
  exit 4
fi
printf '%s\\n' "$OLD" > "$STATE/$ID.old"
printf '%s\\n' '@@PSK@@' > "$STATE/$ID.new"
START=$(date +%s)
printf 'PUB=%s\\nSTART=%s\\nDEADLINE=%s\\n' "$PUB" "$START" "$((START + WINDOW))" > "$STATE/$ID.pending"
if ! wg set "$IFACE" peer "$PUB" preshared-key "$STATE/$ID.new"; then
  rm -f "$STATE/$ID.pending" "$STATE/$ID.new" "$STATE/$ID.old"
  echo "FEHLER: wg set fehlgeschlagen." >&2
  exit 5
fi
setsid nohup bash "$STATE/watchdog.sh" "$ID" "$IFACE" "$CONF" >/dev/null 2>&1 </dev/null &
echo "OK $((START + WINDOW))"
"""

STATUS_SCRIPT_TEMPLATE = """IFACE='@@IFACE@@'
CONF='@@CONF@@'
STATE='@@STATE@@'
[ -d "$STATE" ] || exit 0
umask 077
@@INSTALL_WATCHDOG@@for f in "$STATE"/*.pending; do
  [ -e "$f" ] || continue
  id=$(basename "$f" .pending)
  # Waechter (wieder) anstossen - z.B. nach einem Container-Neustart im
  # local-Modus. Laeuft er noch, beendet sich die Kopie sofort (flock).
  setsid nohup bash "$STATE/watchdog.sh" "$id" "$IFACE" "$CONF" >/dev/null 2>&1 </dev/null &
  printf 'PENDING %s %s\\n' "$(sed -n 's/^PUB=//p' "$f")" "$(sed -n 's/^DEADLINE=//p' "$f")"
done
if [ -f "$STATE/log" ]; then tail -n 50 "$STATE/log" | sed 's/^/LOG /'; fi
exit 0
"""


def _fill(template: str, **values) -> str:
    for key, val in values.items():
        template = template.replace(f"@@{key}@@", str(val))
    return template


def _valid_key(value) -> bool:
    try:
        return len(base64.b64decode(value or "", validate=True)) == 32
    except Exception:
        return False


def parse_window_minutes(raw):
    """Fristlaenge aus dem Formular (Minuten) -> Sekunden oder None."""
    try:
        minutes = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if not WINDOW_MIN_MINUTES <= minutes <= WINDOW_MAX_MINUTES:
        return None
    return minutes * 60


def build_start_script(peer_pubkey, psk, window_secs, iface=None, conf=None, state_dir=STATE_DIR):
    """Bash-Script, das auf EINER Seite (Hub oder Linux-Client) den PSK fuer
    peer_pubkey umstellt und den Waechter startet. peer_pubkey und psk muessen
    validiert sein (Base64 - kein Zeichen, das in einfachen Anfuehrungszeichen
    stoert); die Pruefung hier ist eine zweite Sicherung gegen Injection."""
    if not _valid_key(peer_pubkey) or not _valid_key(psk):
        raise ValueError("ungueltiger Schluessel")
    iface = iface or config.TARGET_WG_INTERFACE
    return _fill(
        START_SCRIPT_TEMPLATE,
        IFACE=iface,
        CONF=conf or f"/etc/wireguard/{iface}.conf",
        STATE=state_dir,
        PUB=peer_pubkey,
        WINDOW=int(window_secs),
        INSTALL_WATCHDOG=_INSTALL_WATCHDOG,
        PSK=psk,
    )


def build_status_script(iface=None, conf=None, state_dir=STATE_DIR):
    iface = iface or config.TARGET_WG_INTERFACE
    return _fill(
        STATUS_SCRIPT_TEMPLATE,
        IFACE=iface,
        CONF=conf or f"/etc/wireguard/{iface}.conf",
        STATE=state_dir,
        INSTALL_WATCHDOG=_INSTALL_WATCHDOG,
    )


def start_rotation(peer_pubkey, psk, window_secs):
    """Stellt den PSK auf dem Hub um. Gibt (ok, deadline_epoch_oder_None, text)."""
    ok, out = wireguard.run_on_target(build_start_script(peer_pubkey, psk, window_secs))
    deadline = None
    for line in out.splitlines():
        if line.startswith("OK "):
            try:
                deadline = int(line[3:].strip())
            except ValueError:
                pass
    return ok and deadline is not None, deadline, out


def parse_status(out: str):
    """PENDING-/LOG-Zeilen des Status-Scripts -> (pending, log)."""
    pending, log = [], []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "PENDING" and parts[2].isdigit():
            pending.append({"pubkey": parts[1], "deadline": int(parts[2])})
        elif len(parts) == 4 and parts[0] == "LOG" and parts[1].isdigit():
            log.append({"time": int(parts[1]), "pubkey": parts[2], "result": parts[3]})
    log.reverse()  # neueste zuerst
    return pending, log


def fetch_status():
    """Laufende Umstellungen und Verlauf vom Hub. Stoesst dabei verwaiste
    Waechter wieder an. Gibt (pending, log, fehler_oder_None)."""
    ok, out = wireguard.run_on_target(build_status_script())
    if not ok:
        return [], [], out
    pending, log = parse_status(out)
    return pending, log, None


def resume_pending():
    """Beim Start im local-Modus: Waechter, die mit dem alten Container
    gestorben sind, neu starten (sonst bliebe der Hub auf dem neuen PSK, ohne
    dass ihn jemand bestaetigt oder zuruecknimmt)."""
    _pending, _log, err = fetch_status()
    if err:
        print(f"[app] WARNUNG: PSK-Waechter konnten nicht geprueft werden: {err.strip()[:200]}")


# --- Client-Seite ---------------------------------------------------------

SECRET_NOTE = (
    "ACHTUNG: enthaelt einen geheimen PresharedKey. Nach dem Ausfuehren "
    "loeschen und nicht weitergeben."
)

LINUX_CLIENT_TEMPLATE = """#!/bin/bash
# psk-@@LABEL@@.sh - PresharedKey-Umstellung fuer @@LABEL@@ (@@IP@@)
# Automatisch erzeugt von wg-acl-manager.
# @@SECRET_NOTE@@
#
# Als root auf dem Client ausfuehren. Setzt den neuen PSK fuer den Hub-Peer
# auf wg0 live und startet im Hintergrund einen Waechter: kommt innerhalb von
# @@MINUTES@@ Minuten ein Handshake mit dem neuen PSK zustande, wird er in
# /etc/wireguard/wg0.conf eingetragen, sonst wird der alte Wert
# wiederhergestellt. Der Hub muss im selben Zeitraum umgestellt werden
# (wg-acl-manager -> PSK -> "Hub umstellen"). Ergebnis: journalctl -t wgacl-psk
# bzw. /etc/wireguard/.wgacl-psk/log
if [ "$(id -u)" -ne 0 ]; then echo "Bitte als root ausfuehren." >&2; exit 1; fi
@@START_SCRIPT@@echo "Neuer PSK ist live, Waechter laeuft im Hintergrund (Frist @@MINUTES@@ Minuten)."
"""

WINDOWS_CLIENT_TEMPLATE = """# psk-@@LABEL@@.ps1 - PresharedKey-Umstellung fuer @@LABEL@@ (@@IP@@)
# Automatisch erzeugt von wg-acl-manager.
# @@SECRET_NOTE@@
#
# Als Administrator ausfuehren und das Fenster bis zum Ende offen lassen
# (hoechstens @@MINUTES@@ Minuten). Traegt den neuen PSK in die Tunnel-Config
# ein, legt den Dienst neu an und wartet auf einen Handshake. Kommt keiner,
# wird die alte Config wiederhergestellt. Der Hub muss im selben Zeitraum
# umgestellt werden (wg-acl-manager -> PSK -> "Hub umstellen").
# Bei einem Abbruch: Sicherung "<config>.wgacl-backup" zurueckkopieren und
# den Dienst wie unten neu anlegen.

$WgExe = 'C:\\Program Files\\WireGuard\\wg.exe'
$WireGuardExe = 'C:\\Program Files\\WireGuard\\wireguard.exe'
$Label = '@@LABEL@@'
$ConfigFile = 'C:\\WireGuard-Configs\\@@LABEL@@.conf'
$HubPubKey = '@@HUB_PUBKEY@@'
$NewPsk = '@@PSK@@'
$WindowSec = @@WINDOW@@

if (-not (Test-Path $ConfigFile)) {
    Write-Error "Config nicht gefunden: $ConfigFile - Tunnel wurde nicht von wg-acl-manager eingerichtet, PSK bitte manuell eintragen."
    exit 1
}

$lines = @(Get-Content $ConfigFile)
$start = -1; $end = $lines.Count - 1; $blockStart = 0; $isPeer = $false
for ($i = 0; $i -lt $lines.Count; $i++) {
    $l = $lines[$i]
    if ($l -match '^\\s*\\[') {
        if ($start -ge 0) { $end = $i - 1; break }
        $blockStart = $i
        $isPeer = $l -match '^\\s*\\[Peer\\]'
    } elseif ($isPeer -and ($l -match '^\\s*PublicKey\\s*=\\s*(\\S+)\\s*$') -and ($Matches[1] -eq $HubPubKey)) {
        $start = $blockStart
    }
}
if ($start -lt 0) {
    Write-Error "Kein [Peer]-Block mit dem Public Key des Hubs in $ConfigFile gefunden."
    exit 1
}
$out = foreach ($i in 0..($lines.Count - 1)) {
    $l = $lines[$i]
    $inBlock = ($i -ge $start) -and ($i -le $end)
    if ($inBlock -and $l -match '^\\s*PresharedKey\\s*=') { continue }
    $l
    if ($inBlock -and $l -match '^\\s*PublicKey\\s*=') { "PresharedKey = $NewPsk" }
}

function Reinstall-Tunnel {
    & $WireGuardExe /uninstalltunnelservice $Label
    Start-Sleep -Seconds 2
    & $WireGuardExe /installtunnelservice $ConfigFile
}

$Backup = "$ConfigFile.wgacl-backup"
Copy-Item $ConfigFile $Backup -Force
$StartTs = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
Set-Content -Path $ConfigFile -Value $out -Encoding ASCII
Write-Host "Neuer PSK eingetragen, lege Tunnel-Dienst neu an..."
Reinstall-Tunnel

$Deadline = $StartTs + $WindowSec
$Ok = $false
Write-Host "Warte auf Handshake mit dem neuen PSK (hoechstens $([int]($WindowSec / 60)) Minuten)..."
while ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt $Deadline) {
    Start-Sleep -Seconds 5
    $hs = & $WgExe show $Label latest-handshakes 2>$null | ForEach-Object {
        $p = $_ -split '\\s+'
        if ($p[0] -eq $HubPubKey) { [int64]$p[1] }
    }
    if ($hs -and $hs -gt $StartTs) { $Ok = $true; break }
}

if ($Ok) {
    Remove-Item $Backup -Force
    Write-Host "Bestaetigt: Handshake mit dem neuen PSK, Umstellung abgeschlossen."
} else {
    Copy-Item $Backup $ConfigFile -Force
    Remove-Item $Backup -Force
    Write-Warning "Kein Handshake bis Fristende - stelle die alte Config wieder her."
    Reinstall-Tunnel
}
"""

# RouterOS: als Ganzes ins Terminal einfuegen. Der Block {} haelt die
# lokalen Variablen zusammen; der Pruefskript-Text bekommt den alten PSK zur
# Laufzeit vom Router selbst (die App kennt ihn nicht).
MIKROTIK_CLIENT_TEMPLATE = """# psk-@@LABEL@@.rsc - PresharedKey-Umstellung fuer @@LABEL@@ (@@IP@@)
# Automatisch erzeugt von wg-acl-manager.
# @@SECRET_NOTE@@
#
# Im RouterOS-Terminal (v7) als Ganzes einfuegen. Setzt den neuen PSK fuer
# den Hub-Peer und prueft nach @@MINUTES@@ Minuten, ob seitdem ein Handshake
# stattgefunden hat - sonst wird der alte Wert wiederhergestellt. Der Hub
# muss im selben Zeitraum umgestellt werden (wg-acl-manager -> PSK -> "Hub
# umstellen"). Router waehrend der Frist nicht neu starten. Ergebnis im Log
# (/log print where message~"wgacl").
{
:local hub "@@HUB_PUBKEY@@"
:local pid [/interface/wireguard/peers/find public-key=$hub]
:if ([:len $pid] != 1) do={ :error "Hub-Peer nicht (eindeutig) gefunden" }
:local old [/interface/wireguard/peers/get $pid preshared-key]
/system/script/remove [find name="wgacl-psk-check"]
/system/script/add name="wgacl-psk-check" dont-require-permissions=yes source=(":delay @@WINDOW@@s\\r\\n:local p [/interface/wireguard/peers/find public-key=\\"" . $hub . "\\"]\\r\\n:local hs [/interface/wireguard/peers/get \\$p last-handshake]\\r\\n:if ([:typeof \\$hs] != \\"time\\" || \\$hs >= @@WINDOW@@s) do={ /interface/wireguard/peers/set \\$p preshared-key=\\"" . $old . "\\"; :log warning \\"wgacl: kein Handshake, alter PSK wiederhergestellt\\" } else={ :log info \\"wgacl: neuer PSK bestaetigt\\" }\\r\\n/system/script/remove [find name=\\"wgacl-psk-check\\"]")
/interface/wireguard/peers/set $pid preshared-key="@@PSK@@"
:execute script="/system/script/run wgacl-psk-check"
:put "Neuer PSK gesetzt, Pruefung laeuft im Hintergrund (@@MINUTES@@ Minuten)."
}
"""

MANUAL_CLIENT_TEMPLATE = """PresharedKey-Umstellung fuer @@LABEL@@ (@@IP@@)
Automatisch erzeugt von wg-acl-manager.
@@SECRET_NOTE@@

Fuer dieses System gibt es kein fertiges Skript. Im [Peer]-Block des Hubs
(PublicKey = @@HUB_PUBKEY@@) die Zeile

PresharedKey = @@PSK@@

eintragen bzw. ersetzen - genau so, OHNE Anfuehrungszeichen (sonst laedt
WireGuard die Config nicht) - und den Tunnel neu verbinden (NetworkManager:
Verbindung bearbeiten -> WireGuard -> Peer -> Preshared key).

Der Hub muss innerhalb von @@MINUTES@@ Minuten umgestellt werden
(wg-acl-manager -> PSK -> "Hub umstellen"). Kommt in dieser Zeit kein
Handshake mit dem neuen PSK zustande, setzt der Hub den alten Wert zurueck -
dann hier ebenfalls den alten Wert wiederherstellen.
"""


def render_client_script(system, label, ip, hub_pubkey, psk, window_secs):
    """Skript fuer die Client-Seite: (inhalt, dateiname, mimetype).
    label/ip/hub_pubkey/psk muessen validiert sein."""
    if not _valid_key(hub_pubkey) or not _valid_key(psk):
        raise ValueError("ungueltiger Schluessel")
    values = {
        "LABEL": label,
        "IP": ip,
        "HUB_PUBKEY": hub_pubkey,
        "PSK": psk,
        "WINDOW": int(window_secs),
        "MINUTES": int(window_secs) // 60,
        "SECRET_NOTE": SECRET_NOTE,
    }
    if system == "linux":
        start = build_start_script(hub_pubkey, psk, window_secs, iface="wg0")
        return _fill(LINUX_CLIENT_TEMPLATE, START_SCRIPT=start, **values), f"psk-{label}.sh", "text/x-shellscript"
    if system == "windows":
        return _fill(WINDOWS_CLIENT_TEMPLATE, **values), f"psk-{label}.ps1", "text/plain"
    if system == "mikrotik":
        return _fill(MIKROTIK_CLIENT_TEMPLATE, **values), f"psk-{label}.rsc", "text/plain"
    return _fill(MANUAL_CLIENT_TEMPLATE, **values), f"psk-{label}.txt", "text/plain"
