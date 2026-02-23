#!/usr/bin/env python3
"""
Netcup SCP Firewall IP-Updater
Aktualisiert Firewall-Regeln mit der aktuellen Home-IP (IPv4 und/oder IPv6).

Konfiguration: config.yaml im gleichen Verzeichnis wie das Script
"""

import requests
import json
import sys
import re
import time
import argparse
import datetime
from pathlib import Path
from typing import Optional

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML nicht installiert.")
    print("Installation: pip install PyYAML --break-system-packages")
    sys.exit(1)


API_BASE   = "https://www.servercontrolpanel.de/scp-core/api/v1"
TOKEN_URL  = "https://www.servercontrolpanel.de/realms/scp/protocol/openid-connect/token"
DEVICE_URL = "https://www.servercontrolpanel.de/realms/scp/protocol/openid-connect/auth/device"
CLIENT_ID  = "scp"


def load_config(config_path: Optional[Path] = None) -> dict:
    """Config-Datei laden"""
    if config_path is None:
        # Im gleichen Verzeichnis wie das Script
        config_path = Path(__file__).parent / "config.yaml"

    if not config_path.exists():
        print(f"ERROR: Config-Datei nicht gefunden: {config_path}")
        print(f"\nBitte erstelle eine config.yaml - siehe README.md")
        sys.exit(1)

    with open(config_path) as f:
        config = yaml.safe_load(f)

    # Pfade expandieren (~ zu Home-Verzeichnis)
    if "refresh_token_file" in config:
        config["refresh_token_file"] = Path(config["refresh_token_file"]).expanduser()
    if "logfile" in config:
        config["logfile"] = Path(config["logfile"]).expanduser()

    return config


CONFIG = load_config()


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

    logfile = CONFIG.get("logfile")
    if logfile:
        try:
            with open(logfile, "a") as f:
                f.write(f"[{ts}] [{level}] {message}\n")
        except Exception:
            pass


def get_access_token() -> str:
    token_file = CONFIG["refresh_token_file"]
    if not token_file.exists():
        log("ERROR", f"Kein Refresh-Token! Bitte zuerst: {sys.argv[0]} --setup")
        sys.exit(1)

    rt = token_file.read_text().strip()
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
        token_file.write_text(nr)
        token_file.chmod(0o600)

    return at


def get_public_ip(ip_type: str = "ipv4") -> Optional[str]:
    """
    Oeffentliche IP ermitteln
    ip_type: 'ipv4' oder 'ipv6'
    """
    services = CONFIG.get("ip_services", {}).get(ip_type, [])

    if not services:
        log("ERROR", f"Keine IP-Services fuer {ip_type} konfiguriert!")
        return None

    for url in services:
        try:
            resp = requests.get(url, timeout=5)
            ip = resp.text.strip()

            # Validierung
            if ip_type == "ipv4" and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                return ip
            elif ip_type == "ipv6" and ":" in ip:
                # Einfache IPv6-Validierung
                return ip
        except Exception:
            continue

    log("ERROR", f"Konnte {ip_type.upper()} nicht ermitteln!")
    return None


def get_policy(token: str, policy_id: str) -> dict:
    user_id = CONFIG["user_id"]
    url = f"{API_BASE}/users/{user_id}/firewall-policies/{policy_id}"
    resp = requests.get(url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=30)
    if resp.status_code == 200:
        return resp.json()
    log("ERROR", f"Policy {policy_id} abrufen fehlgeschlagen: HTTP {resp.status_code}: {resp.text[:150]}")
    return {}


def put_policy(token: str, policy_id: str, payload: dict) -> bool:
    user_id = CONFIG["user_id"]
    url = f"{API_BASE}/users/{user_id}/firewall-policies/{policy_id}"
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

    token_file = CONFIG["refresh_token_file"]
    token_file.write_text(rt)
    token_file.chmod(0o600)
    log("SUCCESS", f"Token gespeichert: {token_file}")
    print()
    whoami(get_access_token())


def whoami(token: str):
    """Interne User-ID anzeigen - ermittelt aus eigenen Tasks"""
    print()
    log("INFO", "=== Ermittle deine interne User-ID ===")
    
    # Tasks abrufen - dort steht executingUser.id
    r = requests.get(f"{API_BASE}/tasks",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=10)
    
    if r.status_code != 200:
        log("ERROR", f"Tasks abrufen fehlgeschlagen: HTTP {r.status_code}")
        log("INFO", "Bitte schaue im SCP nach deiner User-ID (oben rechts im Menue)")
        return
    
    tasks = r.json()
    if not tasks:
        log("WARNING", "Noch keine Tasks vorhanden")
        log("INFO", "Fuehre einmal ein Update aus, dann nochmal --whoami")
        log("INFO", "Oder schaue im SCP nach der User-ID (oben rechts im Menue)")
        return
    
    # Erste Task nehmen und executingUser.id extrahieren
    first_task = tasks[0]
    user_info = first_task.get("executingUser", {})
    user_id = user_info.get("id")
    
    if not user_id:
        log("ERROR", "Konnte User-ID nicht aus Tasks extrahieren")
        log("INFO", "Task-Response:")
        print(json.dumps(first_task, indent=2)[:500])
        return
    
    print()
    log("SUCCESS", f"Deine interne User-ID: {user_id}")
    log("INFO", f"Name: {user_info.get('firstname')} {user_info.get('lastname')}")
    log("INFO", f"Login: {user_info.get('username')}")
    print()
    log("INFO", "Trage diese ID in config.yaml ein:")
    print(f"  user_id: \"{user_id}\"")
    print()


def show_rules(token: str):
    """Alle konfigurierten Regeln mit aktuellem Status anzeigen"""
    rules_config = CONFIG.get("rules", {})
    print()
    log("INFO", "=== Konfigurierte Regeln ===")
    print()
    for policy_id, rules in rules_config.items():
        policy = get_policy(token, policy_id)
        if not policy:
            log("ERROR", f"  Policy {policy_id}: nicht abrufbar")
            continue

        print(f"  Policy: {policy.get('name', '?')}  (ID: {policy_id})")
        all_rules = {r.get("description"): r for r in policy.get("rules", [])}

        for rule_entry in rules:
            if isinstance(rule_entry, dict):
                rule_desc = list(rule_entry.keys())[0]
                ip_type = rule_entry[rule_desc]
            else:
                rule_desc = rule_entry
                ip_type = "ipv4"

            rule = all_rules.get(rule_desc)
            if rule:
                sources = rule.get("sources", [])
                src_str = ", ".join(sources) if sources else "(keine IP gesetzt)"
                print(f"     ✓ {rule_desc:<25}  [{ip_type.upper():<4}]  "
                      f"Port {rule.get('destinationPorts','*'):<6}  von {src_str}")
            else:
                print(f"     ✗ {rule_desc:<25}  ← NICHT GEFUNDEN in Policy!")
        print()
    print()
    log("INFO", "=== Alle vorhandenen Regeln ===")
    print()
    
    shown_policies = set()
    for policy_id in rules_config:
        if policy_id in shown_policies:
            continue
        shown_policies.add(policy_id)
        
        policy = get_policy(token, policy_id)
        if not policy:
            continue
        
        print(f"  Policy '{policy.get('name')}' (ID: {policy_id}):")
        for r in policy.get("rules", []):
            desc = r.get('description', '?')
            sources = r.get("sources", [])
            src_str = ", ".join(sources) if sources else "(alle IPs)"
            ports = r.get('destinationPorts', '*')
            print(f"    • \"{desc}\"  Port {ports}  von {src_str}")
        print()


def list_policies(token: str):
    """Alle verfuegbaren Policies anzeigen"""
    user_id = CONFIG["user_id"]
    r = requests.get(f"{API_BASE}/users/{user_id}/firewall-policies",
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
    log("INFO", "In config.yaml unter 'rules:' eintragen")


def main(force: bool = False):
    log("INFO", "=== Netcup Firewall IP-Update ===")
    token = get_access_token()

    # Pruefen welche IP-Typen benoetigt werden
    rules_config = CONFIG.get("rules", {})
    needs_ipv4 = False
    needs_ipv6 = False

    for policy_id, rules in rules_config.items():
        for rule_entry in rules:
            if isinstance(rule_entry, dict):
                ip_type = list(rule_entry.values())[0]
            else:
                ip_type = "ipv4"

            if ip_type in ("ipv4", "both"):
                needs_ipv4 = True
            if ip_type in ("ipv6", "both"):
                needs_ipv6 = True

    # Nur benoetigte IPs ermitteln
    ipv4 = get_public_ip("ipv4") if needs_ipv4 else None
    ipv6 = get_public_ip("ipv6") if needs_ipv6 else None

    if ipv4:
        log("INFO", f"IPv4: {ipv4}")
    if ipv6:
        log("INFO", f"IPv6: {ipv6}")

    if not ipv4 and not ipv6:
        log("ERROR", "Konnte keine benoetigte IP ermitteln!")
        sys.exit(1)

    total_updated = 0
    total_skipped = 0
    total_failed  = 0
    total_missing = 0

    for policy_id, rules in rules_config.items():
        policy = get_policy(token, policy_id)
        if not policy:
            log("ERROR", f"Policy {policy_id} konnte nicht abgerufen werden")
            total_failed += len(rules)
            continue

        policy_name = policy.get("name", policy_id)
        changed = False

        for rule_entry in rules:
            # Parse Regel-Config (kann String oder Dict sein)
            if isinstance(rule_entry, dict):
                rule_desc = list(rule_entry.keys())[0]
                ip_type = rule_entry[rule_desc]
            else:
                rule_desc = rule_entry
                ip_type = "ipv4"  # Default

            # Regel in Policy finden
            rule = next((r for r in policy.get("rules", [])
                        if r.get("description") == rule_desc), None)

            if not rule:
                log("WARNING", f"[{policy_name}] Regel '{rule_desc}' nicht gefunden")
                total_missing += 1
                continue

            # Neue IP(s) zusammenstellen
            new_sources = []
            if ip_type in ("ipv4", "both") and ipv4:
                new_sources.append(f"{ipv4}/32")
            if ip_type in ("ipv6", "both") and ipv6:
                new_sources.append(f"{ipv6}/128")

            if not new_sources:
                log("WARNING", f"[{policy_name}] '{rule_desc}': Keine IP fuer Typ '{ip_type}' verfuegbar")
                continue

            current_sources = rule.get("sources", [])

            # Vergleich
            if not force and set(current_sources) == set(new_sources):
                log("INFO", f"[{policy_name}] '{rule_desc}': bereits aktuell")
                total_skipped += 1
                continue

            log("INFO", f"[{policy_name}] '{rule_desc}': {current_sources or '(leer)'} → {new_sources}")
            rule["sources"] = new_sources
            changed = True
            total_updated += 1

        # Policy nur einmal schreiben
        if changed:
            if not put_policy(token, policy_id, policy):
                log("ERROR", f"[{policy_name}] ✗ Update fehlgeschlagen")
                total_failed += 1
            else:
                log("SUCCESS", f"[{policy_name}] ✓ Aktualisiert")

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
  %(prog)s --config FILE Alternative Config-Datei verwenden

Konfiguration: config.yaml im gleichen Verzeichnis
        """
    )
    parser.add_argument("--setup",    action="store_true", help="Einmaliges OAuth2-Login")
    parser.add_argument("--rules",    action="store_true", help="Konfigurierte Regeln anzeigen")
    parser.add_argument("--policies", action="store_true", help="Alle Policies auflisten")
    parser.add_argument("--whoami",   action="store_true", help="Eingeloggten User anzeigen")
    parser.add_argument("--force",    action="store_true", help="Immer aktualisieren")
    parser.add_argument("--config",   type=Path, help="Alternative Config-Datei")
    args = parser.parse_args()

    # Config neu laden falls --config angegeben
    if args.config:
        CONFIG = load_config(args.config)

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
