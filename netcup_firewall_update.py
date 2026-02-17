#!/usr/bin/env python3
"""
Netcup SCP Firewall IP-Updater
Aktualisiert beliebig viele Firewall-Regeln mit der aktuellen Home-IP.
"""

import requests
import json
import sys
import re
import time
import argparse
import datetime
from pathlib import Path



# KONFIGURATION
# Interne User-ID (nicht der Login-Name!)
# Herausfinden mit: python3 netcup_firewall_update.py --whoami
USER_ID = "123456"

# Token- und Log-Dateien
REFRESH_TOKEN_FILE = Path.home() / ".netcup_refresh_token"
LOGFILE            = Path.home() / ".netcup_firewall_update.log"

# ----------------------------------------------------------------------------
# Regeln die mit der Home-IP aktualisiert werden sollen
#
# Format pro Eintrag:
#   "POLICY_ID": ["REGEL_BESCHREIBUNG_1", "REGEL_BESCHREIBUNG_2", ...]
#
# Beispiel mit einer Policy und mehreren Regeln:
#   RULES = {
#       "12345": ["SSH_FROM_HOME", "ADMIN_FROM_HOME", "GRAFANA_FROM_HOME"],
#   }
#
# Beispiel mit mehreren Policies:
#   RULES = {
#       "12345": ["SSH_FROM_HOME"],
#       "67890": ["VPN_HOME", "BACKUP_HOME"],
#   }
# ----------------------------------------------------------------------------
RULES = {
    "55078": [
        "SSH_FROM_HOME",
        # weitere Regeln hier eintragen, z.B.:
        # "HTTPS",
        # "...",
    ],
}


# API-Konstanten
API_BASE   = "https://www.servercontrolpanel.de/scp-core/api/v1"
TOKEN_URL  = "https://www.servercontrolpanel.de/realms/scp/protocol/openid-connect/token"
DEVICE_URL = "https://www.servercontrolpanel.de/realms/scp/protocol/openid-connect/auth/device"
CLIENT_ID  = "scp"


# Hilfsfunktionen
def log(level: str, message: str):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    colors = {
        "ERROR":   "\033[0;31m",
        "SUCCESS": "\033[0;32m",
        "WARNING": "\033[1;33m",
        "INFO":    "\033[0;34m",
    }
    reset = "\033[0m"
    print(f"{colors.get(level, '')}[{ts}] [{level}] {message}{reset}")
    try:
        with open(LOGFILE, "a") as f:
            f.write(f"[{ts}] [{level}] {message}\n")
    except Exception:
        pass


def get_access_token() -> str:
    if not REFRESH_TOKEN_FILE.exists():
        log("ERROR", f"Kein Refresh-Token! Bitte zuerst: {sys.argv[0]} --setup")
        sys.exit(1)
    rt = REFRESH_TOKEN_FILE.read_text().strip()
    resp = requests.post(TOKEN_URL, data={
        "client_id": CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": rt,
    }, timeout=10)
    if resp.status_code != 200 or not resp.text.strip():
        log("ERROR", f"Token-Refresh fehlgeschlagen (HTTP {resp.status_code}). Neu einloggen: {sys.argv[0]} --setup")
        sys.exit(1)
    data = resp.json()
    at = data.get("access_token")
    if not at:
        log("ERROR", f"Kein Access-Token. Neu einloggen: {sys.argv[0]} --setup")
        sys.exit(1)
    nr = data.get("refresh_token")
    if nr:
        REFRESH_TOKEN_FILE.write_text(nr)
        REFRESH_TOKEN_FILE.chmod(0o600)
    return at


def get_public_ip() -> str:
    for url in ["https://api.ipy.ch", "https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"]:
        try:
            ip = requests.get(url, timeout=5).text.strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                return ip
        except Exception:
            continue
    log("ERROR", "Konnte oeffentliche IP nicht ermitteln!")
    sys.exit(1)


def get_policy(token: str, policy_id: str) -> dict:
    url = f"{API_BASE}/users/{USER_ID}/firewall-policies/{policy_id}"
    resp = requests.get(url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=30)
    if resp.status_code == 200:
        return resp.json()
    log("ERROR", f"Policy {policy_id} abrufen fehlgeschlagen: HTTP {resp.status_code}: {resp.text[:150]}")
    return {}


def put_policy(token: str, policy_id: str, payload: dict) -> bool:
    url = f"{API_BASE}/users/{USER_ID}/firewall-policies/{policy_id}"
    resp = requests.put(url,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        json=payload,
        timeout=30)

    if resp.status_code in (200, 204):
        return True

    if resp.status_code == 202:
        data = resp.json()
        uuid = data.get("uuid")
        if not uuid and "taskInfo" in data:
            uuid = data["taskInfo"].get("uuid")
        if uuid:
            return poll_task(token, uuid)
        return True

    log("ERROR", f"PUT Policy {policy_id} fehlgeschlagen: HTTP {resp.status_code}: {resp.text[:150]}")
    return False


def poll_task(token: str, uuid: str) -> bool:
    log("INFO", f"Task gestartet ({uuid[:8]}...), warte auf Abschluss...")
    url = f"{API_BASE}/tasks/{uuid}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    for _ in range(20):
        time.sleep(3)
        r = requests.get(url, headers=headers, timeout=10)
        if r.status_code != 200:
            continue
        state = r.json().get("state", "")
        log("INFO", f"Task-Status: {state}")
        if state in ("FINISHED", "SUCCESS", "DONE"):
            return True
        if state in ("FAILED", "ERROR", "CANCELLED"):
            log("ERROR", f"Task fehlgeschlagen: {r.json().get('message', '')}")
            return False
    log("WARNING", "Task-Timeout — bitte im SCP pruefen.")
    return True


def setup_auth():
    log("INFO", "=== Einmaliges Authentifizierungs-Setup ===")
    resp = requests.post(DEVICE_URL, data={
        "client_id": CLIENT_ID,
        "scope": "offline_access openid",
    }, timeout=10)
    if resp.status_code != 200 or not resp.text.strip():
        log("ERROR", f"SCP nicht erreichbar (HTTP {resp.status_code}).")
        sys.exit(1)
    data = resp.json()
    device_code = data.get("device_code")
    user_code   = data.get("user_code")
    verify_url  = data.get("verification_uri_complete")
    if not device_code:
        log("ERROR", f"Unerwartete Antwort: {data}")
        sys.exit(1)

    print()
    print("━" * 70)
    print("  Bitte oeffne diese URL im Browser und melde dich an:\n")
    print(f"\033[0;32m  {verify_url}\033[0m\n")
    print(f"  Code: \033[0;32m{user_code}\033[0m")
    print("━" * 70)
    print()
    input("Nach der Browser-Freigabe ENTER druecken...")

    tr = requests.post(TOKEN_URL, data={
        "client_id": CLIENT_ID,
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "device_code": device_code,
    }, timeout=10)
    rt = tr.json().get("refresh_token")
    if not rt:
        log("ERROR", f"Kein Refresh-Token: {tr.text}")
        sys.exit(1)

    REFRESH_TOKEN_FILE.write_text(rt)
    REFRESH_TOKEN_FILE.chmod(0o600)
    log("SUCCESS", f"Token gespeichert: {REFRESH_TOKEN_FILE}")
    print()
    whoami(get_access_token())


def whoami(token: str):
    """Interne User-ID anzeigen"""
    r = requests.get(f"{API_BASE}/users/{USER_ID}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=10)
    if r.status_code == 200:
        d = r.json()
        log("INFO", f"Eingeloggt als: {d.get('firstname')} {d.get('lastname')} "
                    f"(Login: {d.get('username')}, interne ID: {d.get('id')})")
    else:
        # stattdessen aus dem Token lesen
        import base64
        try:
            part = token.split(".")[1]
            part += "=" * (4 - len(part) % 4)
            payload = json.loads(base64.urlsafe_b64decode(part))
            sub = payload.get("sub", "")
            log("INFO", f"Token-Subject: {sub}")
            log("WARNING", f"USER_ID={USER_ID} gibt 403 — bitte anpassen!")
        except Exception:
            log("ERROR", "Konnte User-Info nicht abrufen")


def show_rules(token: str):
    """Alle konfigurierten Regeln mit aktuellem Status anzeigen"""
    print()
    log("INFO", "=== Konfigurierte Regeln ===")
    print()
    for policy_id, rule_descriptions in RULES.items():
        policy = get_policy(token, policy_id)
        if not policy:
            log("ERROR", f"  Policy {policy_id}: nicht abrufbar")
            continue

        print(f"  Policy: {policy.get('name', '?')}  (ID: {policy_id})")
        all_rules = {r.get("description"): r for r in policy.get("rules", [])}

        for desc in rule_descriptions:
            rule = all_rules.get(desc)
            if rule:
                sources = rule.get("sources", [])
                src_str = ", ".join(sources) if sources else "(alle IPs — noch nicht gesetzt)"
                print(f"     ✓ {desc:<25}  Port {rule.get('destinationPorts','*'):<6}  von {src_str}")
            else:
                print(f"     ✗ {desc:<25}  ← NICHT GEFUNDEN in Policy!")
        print()

    print()
    log("INFO", "Alle vorhandenen Regeln (zum Hinzufuegen in RULES):")
    shown = set()
    for policy_id in RULES:
        if policy_id in shown:
            continue
        shown.add(policy_id)
        policy = get_policy(token, policy_id)
        if not policy:
            continue
        print(f"\n  Policy '{policy.get('name')}' (ID: {policy_id}):")
        for r in policy.get("rules", []):
            sources = r.get("sources", [])
            src_str = ", ".join(sources) if sources else "(alle IPs)"
            print(f"    • \"{r.get('description', '?')}\"  "
                  f"Port {r.get('destinationPorts','*')}  von {src_str}")


def list_policies(token: str):
    """Alle verfuegbaren Policies anzeigen"""
    r = requests.get(f"{API_BASE}/users/{USER_ID}/firewall-policies",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=30)
    if r.status_code != 200:
        log("ERROR", f"HTTP {r.status_code}: {r.text[:200]}")
        return
    print()
    log("INFO", "Verfuegbare Firewall-Policies:")
    print()
    for p in r.json():
        print(f"  ID: {str(p.get('id')):<8}  Name: {p.get('name')}")
    print()
    log("INFO", "Regeln einer Policy anzeigen:")
    print(f"  python3 {sys.argv[0]} --rules")


def main(force: bool = False):
    log("INFO", "=== Netcup Firewall IP-Update ===")
    token  = get_access_token()
    new_ip = get_public_ip()
    log("INFO", f"Aktuelle oeffentliche IP: {new_ip}")

    total_updated = 0
    total_skipped = 0
    total_failed  = 0
    total_missing = 0

    for policy_id, rule_descriptions in RULES.items():
        policy = get_policy(token, policy_id)
        if not policy:
            log("ERROR", f"Policy {policy_id} konnte nicht abgerufen werden — ueberspringe")
            total_failed += len(rule_descriptions)
            continue

        policy_name = policy.get("name", policy_id)
        changed     = False

        for desc in rule_descriptions:
            # Regel in der Policy suchen
            rule = next((r for r in policy.get("rules", []) if r.get("description") == desc), None)

            if not rule:
                log("WARNING", f"[{policy_name}] Regel '{desc}' nicht gefunden — ueberspringe")
                total_missing += 1
                continue

            current_sources = rule.get("sources", [])
            current_ip      = current_sources[0] if current_sources else ""

            if not force and current_ip == f"{new_ip}/32":
                log("INFO", f"[{policy_name}] '{desc}': bereits aktuell ({new_ip})")
                total_skipped += 1
                continue

            log("INFO", f"[{policy_name}] '{desc}': {current_ip or '(keine IP)'} → {new_ip}/32")
            rule["sources"] = [f"{new_ip}/32"]
            changed = True

        # Policy nur einmal schreiben, auch wenn mehrere Regeln geaendert wurden
        if changed:
            if put_policy(token, policy_id, policy):
                updated_count = sum(
                    1 for desc in rule_descriptions
                    if any(r.get("description") == desc for r in policy.get("rules", []))
                    and not (
                        next((r for r in policy.get("rules", [])
                              if r.get("description") == desc), {})
                        .get("sources", []) == [f"{new_ip}/32"]  # war schon korrekt
                    )
                )

                changed_rules = [
                    desc for desc in rule_descriptions
                    if any(r.get("description") == desc and r.get("sources") == [f"{new_ip}/32"]
                           for r in policy.get("rules", []))
                ]
                log("SUCCESS", f"[{policy_name}] ✓ {len(changed_rules)} Regel(n) aktualisiert")
                total_updated += len(changed_rules)
            else:
                log("ERROR", f"[{policy_name}] ✗ Update fehlgeschlagen")
                total_failed += 1

    # Zusammenfassung
    print()
    log("INFO", f"Fertig — aktualisiert: {total_updated}, "
                f"bereits aktuell: {total_skipped}, "
                f"nicht gefunden: {total_missing}, "
                f"fehler: {total_failed}")

    if total_failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Netcup SCP Firewall IP-Updater",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Verwendung:
  %(prog)s               IP-Update (nur bei Aenderung)
  %(prog)s --force       Immer alle Regeln aktualisieren
  %(prog)s --setup       Einmaliges OAuth2-Login
  %(prog)s --rules       Konfigurierte Regeln + Status anzeigen
  %(prog)s --policies    Alle verfuegbaren Policies auflisten
  %(prog)s --whoami      Eingeloggten User anzeigen

Konfiguration (oben im Script):
  USER_ID  Interne numerische User-ID (nicht der Login-Name!)
  RULES    Dict: {"policy_id": ["Regel1", "Regel2", ...]}
        """
    )
    parser.add_argument("--setup",    action="store_true", help="Einmaliges OAuth2-Login")
    parser.add_argument("--rules",    action="store_true", help="Konfigurierte Regeln anzeigen")
    parser.add_argument("--policies", action="store_true", help="Alle Policies auflisten")
    parser.add_argument("--whoami",   action="store_true", help="Eingeloggten User anzeigen")
    parser.add_argument("--force",    action="store_true", help="Immer aktualisieren")
    args = parser.parse_args()

    try:
        if args.setup:
            setup_auth()
        elif args.rules:
            show_rules(get_access_token())
        elif args.policies:
            list_policies(get_access_token())
        elif args.whoami:
            whoami(get_access_token())
        else:
            main(force=args.force)
    except KeyboardInterrupt:
        print("\nAbgebrochen.")
        sys.exit(130)
