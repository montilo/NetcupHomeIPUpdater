# Netcup Firewall Home-IP Updater
Aktualisiert automatisch beliebig viele Firewall-Regeln mit der aktuellen Home-IP.

---

## Voraussetzungen

```bash
pip install requests --break-system-packages
```

---

## Einmaliges Setup

### 1. Authentifizierung (Browser nötig)

```bash
python3 netcup_firewall_update.py --setup
```

Im Browser die angezeigte URL öffnen, mit Netcup-Konto anmelden und Zugriff bestätigen.
Das Refresh-Token wird in `~/.netcup_refresh_token` gespeichert.

### 2. Interne User-ID herausfinden

Die interne User-ID ist **nicht** der Login-Name! Nach dem Setup wird sie automatisch angezeigt.
Alternativ:

```bash
python3 netcup_firewall_update.py --whoami
```

→ `USER_ID` oben im Script eintragen (z.B. `"123456"`).

### 3. Policy-ID herausfinden

```bash
python3 netcup_firewall_update.py --policies
```

→ `POLICY_ID` im `RULES`-Dict eintragen.

### 4. Regeln konfigurieren

Den `RULES`-Block oben im Script anpassen:

```python
RULES = {
    "12345": [             # Policy-ID
        "SSH_FROM_HOME",   # exakte Beschreibung der Regel im SCP
        "..."
    ],
    "78901": [             # zweite Policy (optional)
        "VPN_HOME",
    ],
}
```

Die Beschreibungen müssen exakt mit den Regel-Namen im SCP übereinstimmen.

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

```
*/30 * * * * python3 /<pfad>/netcup_firewall_update.py
```

Das Script aktualisiert nur wenn sich die IP tatsächlich geändert hat.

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

---

## Token-Verwaltung

Das Refresh-Token wird bei jedem Lauf automatisch erneuert — solange das Script
regelmäßig läuft, ist kein erneutes `--setup` nötig.

Bei längerer (TODO nachschauen wie lange... müsste im token stehen) Pause muss man sich neu einloggen:

```bash
python3 netcup_firewall_update.py --setup
```

---

## Sicherheit

```bash
# Script
chmod 700 netcup_firewall_update.py

# Token-Datei ist automatisch chmod 600
ls -la ~/.netcup_refresh_token
```
