import argparse
import getpass
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import winreg
from pathlib import Path


def load_rules():
    base_dir = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent))
    rules_path = base_dir / 'rules.json'
    if rules_path.exists():
        with open(rules_path, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {
        "suspicious_keywords": ["eulen", "redengine", "skript", "hxcheat", "cheat", "injector", "spoofer", "bypass"],
        "suspicious_domains": ["keyauth.win", "keyauth.cc", "eulencheats.com", "redengine.eu"],
        "suspicious_hashes": []
    }


def run_cmd(cmd):
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        )
        return res.stdout.strip()
    except Exception:
        return ""


def add_finding(findings, category, severity, title, detail):
    findings.append({
        "category": category,
        "severity": severity,
        "title": title,
        "detail": detail
    })


def check_services(findings):
    services = {
        "SysMain": "CRITICAL",
        "DPS": "CRITICAL",
        "EventLog": "CRITICAL",
        "PcaSvc": "WARNING",
        "DiagTrack": "INFO"
    }
    for svc, sev in services.items():
        out = run_cmd(["sc", "query", svc])
        if "RUNNING" not in out:
            add_finding(
                findings,
                "Servicios",
                sev,
                f"Servicio {svc} no está en ejecución",
                f"Estado reportado: {out.splitlines()[3].strip() if len(out.splitlines()) > 3 else 'Desconocido / Detenido'}"
            )


def check_usn_journal(findings):
    out = run_cmd(["fsutil", "usn", "queryjournal", "C:"])
    if not out or "Error" in out or "error" in out:
        add_finding(
            findings,
            "Sistema",
            "WARNING",
            "No se pudo consultar el USN Journal (C:)",
            out or "Requiere permisos de Administrador o el journal fue eliminado."
        )
    else:
        add_finding(findings, "Sistema", "INFO", "USN Journal activo en C:", "Journal íntegro y consultable.")


def check_bam(findings, rules):
    keywords = [k.lower() for k in rules.get("suspicious_keywords", [])]
    bam_paths = [
        r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        r"SYSTEM\CurrentControlSet\Services\bam\UserSettings"
    ]
    found_any = False
    for base_path in bam_paths:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path) as key:
                i = 0
                while True:
                    try:
                        sid = winreg.EnumKey(key, i)
                        i += 1
                        with winreg.OpenKey(key, sid) as subkey:
                            j = 0
                            while True:
                                try:
                                    name, _, _ = winreg.EnumValue(subkey, j)
                                    j += 1
                                    if "\\" in name or ".exe" in name.lower():
                                        found_any = True
                                        low = name.lower()
                                        if any(kw in low for kw in keywords):
                                            add_finding(
                                                findings,
                                                "BAM",
                                                "CRITICAL",
                                                "Ejecución sospechosa en BAM",
                                                name
                                            )
                                except OSError:
                                    break
                    except OSError:
                        break
        except OSError:
            continue
    if not found_any:
        add_finding(findings, "BAM", "INFO", "BAM sin entradas o requiere Admin", "No se leyeron rutas de ejecución en BAM.")


def check_prefetch(findings, rules):
    keywords = [k.lower() for k in rules.get("suspicious_keywords", [])]
    pf_dir = Path(r"C:\Windows\Prefetch")
    if not pf_dir.exists():
        add_finding(findings, "Prefetch", "WARNING", "Carpeta Prefetch no encontrada", str(pf_dir))
        return
    try:
        files = list(pf_dir.glob("*.pf"))
        for f in files:
            low = f.name.lower()
            if any(kw in low for kw in keywords):
                add_finding(findings, "Prefetch", "CRITICAL", "Archivo Prefetch sospechoso", f.name)
        add_finding(findings, "Prefetch", "INFO", f"Prefetch analizado ({len(files)} archivos)", str(pf_dir))
    except PermissionError:
        add_finding(findings, "Prefetch", "WARNING", "Sin permisos para leer Prefetch", "Ejecuta como Administrador para lectura completa.")


def check_recent_files(findings, rules):
    keywords = [k.lower() for k in rules.get("suspicious_keywords", [])]
    recent_dir = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Recent"
    if not recent_dir.exists():
        return
    for f in recent_dir.iterdir():
        low = f.name.lower()
        if any(kw in low for kw in keywords):
            add_finding(findings, "Recent", "WARNING", "Acceso reciente sospechoso", f.name)


def check_fivem(findings, rules):
    keywords = [k.lower() for k in rules.get("suspicious_keywords", [])]
    local_app = Path(os.environ.get("LOCALAPPDATA", ""))
    fivem_app = local_app / "FiveM" / "FiveM.app"
    if not fivem_app.exists():
        add_finding(findings, "FiveM", "INFO", "Carpeta FiveM.app no encontrada", str(fivem_app))
        return

    for sub in ["plugins", "mods", "citizen"]:
        target = fivem_app / sub
        if target.exists():
            for root, _, files in os.walk(target):
                for file in files:
                    low = file.lower()
                    full_path = os.path.join(root, file)
                    if low.endswith((".asi", ".dll")) and sub == "plugins":
                        add_finding(findings, "FiveM", "WARNING", f"Plugin detectado en FiveM ({sub})", full_path)
                    if any(kw in low for kw in keywords):
                        add_finding(findings, "FiveM", "CRITICAL", "Archivo sospechoso en FiveM", full_path)


def check_dns_cache(findings, rules):
    domains = [d.lower() for d in rules.get("suspicious_domains", [])]
    out = run_cmd(["ipconfig", "/displaydns"])
    low_out = out.lower()
    for dom in domains:
        if dom in low_out:
            add_finding(findings, "Red / DNS", "CRITICAL", "Dominio sospechoso en caché DNS", dom)


def sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest().upper()
    except Exception:
        return None


def check_hashes(findings, rules):
    target_hashes = {h.upper() for h in rules.get("suspicious_hashes", [])}
    if not target_hashes:
        return
    scan_dirs = [
        Path.home() / "Desktop",
        Path.home() / "OneDrive" / "Desktop",
        Path.home() / "Downloads",
        Path(os.environ.get("TEMP", "")),
    ]
    checked = 0
    for d in scan_dirs:
        if not d.exists():
            continue
        for root, _, files in os.walk(d):
            for file in files:
                if file.lower().endswith((".exe", ".dll", ".asi")):
                    full_path = os.path.join(root, file)
                    file_hash = sha256_file(full_path)
                    checked += 1
                    if file_hash and file_hash in target_hashes:
                        add_finding(
                            findings,
                            "Hashes",
                            "CRITICAL",
                            f"Hash SHA256 de loader/cheat detectado: {file}",
                            f"{full_path} (SHA256: {file_hash})"
                        )
    add_finding(findings, "Hashes", "INFO", f"Escaneo de hashes completado ({checked} binarios)", "Desktop, Downloads y Temp")


def check_processes(findings, rules):
    keywords = [k.lower() for k in rules.get("suspicious_keywords", [])]
    ps_cmd = (
        "Get-CimInstance Win32_Process | "
        "Where-Object { $_.ExecutablePath } | "
        "Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress"
    )
    out = run_cmd(["powershell", "-NoProfile", "-Command", ps_cmd])
    if not out:
        return
    try:
        procs = json.loads(out)
        if isinstance(procs, dict):
            procs = [procs]
        for p in procs:
            name = (p.get("Name") or "").lower()
            path = (p.get("ExecutablePath") or "")
            low_path = path.lower()
            if any(kw in name or kw in low_path for kw in keywords):
                add_finding(findings, "Procesos", "CRITICAL", f"Proceso sospechoso activo: {p.get('Name')}", path)
            elif "\\temp\\" in low_path or "\\appdata\\local\\temp\\" in low_path:
                add_finding(findings, "Procesos", "WARNING", f"Proceso ejecutándose desde Temp: {p.get('Name')}", path)
    except Exception:
        pass


def api_post(url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="PC Check Forensic Scanner (FiveM)")
    parser.add_argument("--server", default="http://localhost:3000", help="URL del servidor")
    parser.add_argument("--pin", default="", help="PIN de 6 dígitos")
    args = parser.parse_args()

    print("=" * 55)
    print("   PC CHECK FORENSIC SCANNER - FIVEM / WINDOWS")
    print("=" * 55)
    print("Aviso: Este escáner analiza artefactos locales de Windows")
    print("(servicios, BAM, Prefetch, FiveM, procesos y DNS) y envía")
    print("el reporte al panel del staff usando tu PIN.\n")

    pin = args.pin.strip() or input("Ingresa el PIN de 6 dígitos: ").strip()
    server = args.server.rstrip("/")

    try:
        start_res = api_post(f"{server}/api/scan/{pin}/start", {})
        print(f"[+] PIN válido. Jugador: {start_res.get('targetPlayer', 'Unknown')}")
    except urllib.error.HTTPError as e:
        print(f"[!] Error al validar PIN: HTTP {e.code}")
        sys.exit(1)
    except Exception as e:
        print(f"[!] No se pudo conectar al servidor ({server}): {e}")
        sys.exit(1)

    t0 = time.time()
    rules = load_rules()
    findings = []

    steps = [
        ("Verificando servicios de Windows...", check_services, (findings,)),
        ("Verificando USN Journal...", check_usn_journal, (findings,)),
        ("Analizando BAM (historial de ejecución)...", check_bam, (findings, rules)),
        ("Analizando Prefetch...", check_prefetch, (findings, rules)),
        ("Analizando archivos recientes...", check_recent_files, (findings, rules)),
        ("Analizando directorios de FiveM...", check_fivem, (findings, rules)),
        ("Analizando caché DNS...", check_dns_cache, (findings, rules)),
        ("Analizando procesos activos...", check_processes, (findings, rules)),
        ("Verificando hashes SHA256 conocidos...", check_hashes, (findings, rules)),
    ]

    for label, fn, fn_args in steps:
        print(f"[*] {label}")
        fn(*fn_args)

    duration = round(time.time() - t0, 2)
    report = {
        "system": {
            "hostname": socket.gethostname(),
            "username": getpass.getuser(),
            "os": f"{platform.system()} {platform.release()} ({platform.version()})"
        },
        "durationSeconds": duration,
        "findings": findings
    }

    try:
        api_post(f"{server}/api/scan/{pin}/submit", report)
        print(f"\n[✓] Escaneo completado en {duration}s. Reporte enviado al panel.")
    except Exception as e:
        print(f"\n[!] Error enviando reporte: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
