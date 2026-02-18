# Netcup Firewall Home-IP Updater

Aktualisiert automatisch Firewall-Regeln mit der aktuellen Home-IP (IPv4 und/oder IPv6).

---

## Features

- ✅ **IPv4 und IPv6 Support** — jede Regel individuell konfigurierbar
- ✅ **Mehrere Regeln & Policies** — beliebig viele gleichzeitig verwalten
- ✅ **Konfigurierbare IP-Services** — eigene Services zur IP-Ermittlung hinzufügen
- ✅ **Externe Config-Datei** — Einstellungen getrennt vom Code
- ✅ **Automatisches Token-Refresh** — kein manuelles Re-Login nötig
- ✅ **Intelligentes Update** — nur bei tatsächlicher IP-Änderung

---

## Installation

```bash
# Abhängigkeiten installieren
pip install requests PyYAML --break-system-packages

# Script + Config herunterladen
# (beide Dateien müssen im gleichen Verzeichnis liegen)
```

---

## Einmaliges Setup

### 1. Config-Datei erstellen

Kopiere `config.yaml` ins gleiche Verzeichnis wie das Script und passe sie an:

```yaml
user_id: "DEINE_INTERNE_USER_ID"  # siehe Schritt 2

rules:
  "DEINE_POLICY_ID":               # siehe Schritt 3
    - SSH_FROM_HOME: ipv4          # nur IPv4
    - SSH_V6: ipv6                 # nur IPv6
    - ADMIN: both                  # IPv4 UND IPv6
```

### 2. Authentifizierung + User-ID

```bash
python3 netcup_firewall_update.py --setup
```

Im Browser die angezeigte URL öffnen, mit Netcup-Konto anmelden.
Nach erfolgreicher Anmeldung wird die **interne User-ID** angezeigt → in `config.yaml` eintragen.

### 3. Policy-ID herausfinden

```bash
python3 netcup_firewall_update.py --policies
```

Policy-ID → in `config.yaml` unter `rules:` eintragen.

### 4. Regeln konfigurieren

```yaml
rules:
  "55078":
    - SSH_FROM_HOME: ipv4       # Regel-Name + IP-Typ
    - IMMICH_FROM_HOME: ipv4
    - ADMIN_V6: ipv6
    - GRAFANA: both             # setzt IPv4 UND IPv6
```

**IP-Typen:**
- `ipv4` — nur IPv4-Adresse (z.B. `82.140.62.175/32`)
- `ipv6` — nur IPv6-Adresse (z.B. `2a02:8109:abcd::/64`)
- `both` — beide IPs als separate Einträge

### 5. Testen

```bash
# Status aller konfigurierten Regeln anzeigen
python3 netcup_firewall_update.py --rules

# Einmaliges Update (erzwungen)
python3 netcup_firewall_update.py --force
```

---

## Cronjob einrichten

```bash
crontab -e
```

Zeile hinzufügen (alle 30 Minuten):

```
*/30 * * * * cd /pfad/zu/script && python3 netcup_firewall_update.py
```

**Wichtig:** `cd` ins Script-Verzeichnis, damit `config.yaml` gefunden wird!

---

## Befehle

| Befehl | Beschreibung |
|---|---|
| *(kein Argument)* | IP aktualisieren (nur bei Änderung) |
| `--force` | Immer alle Regeln aktualisieren |
| `--setup` | Einmaliges OAuth2-Login |
| `--rules` | Konfigurierte Regeln + aktuellen Status anzeigen |
| `--policies` | Alle verfügbaren Policies auflisten |
| `--whoami` | Eingeloggten User + interne ID anzeigen |
| `--config FILE` | Alternative Config-Datei verwenden |

---

## Config-Datei (`config.yaml`)

### Vollständiges Beispiel

```yaml
# Interne User-ID (Herausfinden: --setup oder --whoami)
user_id: "12345"

# Token- und Log-Dateien
refresh_token_file: "~/.netcup_refresh_token"
logfile: "~/.netcup_firewall_update.log"

# Services zum IP-Ermitteln (erste erfolgreiche wird verwendet)
ip_services:
  ipv4:
    - "https://api.ipify.org"
    - "https://ifconfig.me/ip"
    - "https://icanhazip.com"
    - "https://api.my-ip.io/ip"

  ipv6:
    - "https://api6.ipify.org"
    - "https://ifconfig.me/ip"
    - "https://icanhazip.com"
    - "https://api.my-ip.io/ip"

# Firewall-Regeln
rules:
  "12345":                      # Policy-ID
    - SSH_FROM_HOME: ipv4       # Regel: nur IPv4
    - SSH_V6: ipv6              # Regel: nur IPv6
    - ADMIN_PANEL: both         # Regel: IPv4 + IPv6

  "54321":                      # zweite Policy
    - VPN_HOME: ipv4
```

### IP-Services anpassen

Du kannst beliebige Services hinzufügen oder die Reihenfolge ändern.
Das Script probiert sie der Reihe nach durch, bis eine antwortet.

**Eigene IPv6-Service hinzufügen:**
```yaml
ip_services:
  ipv6:
    - "https://mein-service.example.com/ipv6"
    - "https://api6.ipify.org"
```

---

## IPv6-Besonderheiten

### Prefix vs. einzelne Adresse

- Wenn dein IP-Service ein `/64`-Prefix zurückgibt (z.B. `2a02:8109:abcd::/64`), wird das direkt verwendet
- Wenn eine einzelne IPv6-Adresse zurückgegeben wird, fügt das Script `/128` hinzu

---

## Token-Verwaltung

Das Refresh-Token wird bei jedem Lauf automatisch erneuert — solange das Script
regelmäßig läuft, ist kein erneutes `--setup` nötig.

Bei längerer (TODO nachschauen wie lange... müsste im token stehen) Pause muss man sich neu einloggen:

```bash
python3 netcup_firewall_update.py --setup
```

### Platzhalter in `config.yaml`

```yaml
user_id: "DEINE_INTERNE_USER_ID"

rules:
  "DEINE_POLICY_ID":
    - SSH_FROM_HOME: ipv4
```

### Optional: `config.example.yaml` mit Beispiel-Config committen
---

## Sicherheit

```bash
# Script
chmod 700 netcup_firewall_update.py

# Token-Datei ist automatisch chmod 600
ls -la ~/.netcup_refresh_token

# Config-Datei
chmod 600 config.yaml
```

---
