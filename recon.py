#!/usr/bin/env python3
"""
kagura-recon — reconnaissance de failles d'élévation de privilèges
pour Sony Xperia XZ (kagura / F8331 / F8332) et appareils Android proches.

Ce programme NE CONTIENT AUCUN EXPLOIT et ne déverrouille rien.
Il lit l'état réel de l'appareil (via adb ou un dump de propriétés) et dit :
  - quel est le niveau de correctif de sécurité,
  - quelles failles connues de la base sont encore ouvertes sur ce build,
  - quel PoC public existe, et ce qu'il faut adapter pour l'appareil,
  - dans quel ordre procéder.

Usage :
    python recon.py                 # appareil branché en USB (adb requis)
    python recon.py --demo          # exemple Xperia XZ / Android 8.0
    python recon.py --props dump.txt
    python recon.py --json out.json --md rapport.md

Licence : usage personnel sur un appareil que tu possèdes.
"""

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG = os.path.join(HERE, "cves.json")

DEMO_PROPS = """[ro.product.model]: [F8331]
[ro.product.manufacturer]: [Sony]
[ro.product.device]: [kagura]
[ro.product.board]: [msm8996]
[ro.product.cpu.abi]: [arm64-v8a]
[ro.build.version.release]: [8.0.0]
[ro.build.version.sdk]: [26]
[ro.build.id]: [41.3.A.2.192]
[ro.build.display.id]: [41.3.A.2.192]
[ro.build.version.security_patch]: [2018-10-01]
[ro.build.fingerprint]: [Sony/F8331/F8331:8.0.0/41.3.A.2.192/1206104820:user/release-keys]
[ro.boot.verifiedbootstate]: [green]
[ro.boot.flash.locked]: [1]
[ro.secure]: [1]
[ro.debuggable]: [0]
KERNEL: 4.4.78-perf+
"""

# ─────────────────────────── couleurs (désactivées hors terminal) ───────────
def _colors():
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return {k: "" for k in ("R", "G", "Y", "B", "D", "X")}
    return {"R": "\033[31m", "G": "\033[32m", "Y": "\033[33m",
            "B": "\033[36m", "D": "\033[90m", "X": "\033[0m"}

C = _colors()


def hr(char="─", n=68):
    return char * n


def head(title):
    print()
    print(C["B"] + "╭" + hr("─", 66) + "╮" + C["X"])
    print(C["B"] + "│ " + C["X"] + title.ljust(65) + C["B"] + "│" + C["X"])
    print(C["B"] + "╰" + hr("─", 66) + "╯" + C["X"])


# ─────────────────────────── adb ───────────────────────────
def find_adb(explicit=None):
    if explicit:
        return explicit if os.path.exists(explicit) else None
    found = shutil.which("adb")
    if found:
        return found
    candidates = []
    if platform.system() == "Windows":
        local = os.environ.get("LOCALAPPDATA", "")
        candidates += [
            os.path.join(local, "Android", "Sdk", "platform-tools", "adb.exe"),
            r"C:\platform-tools\adb.exe",
            r"C:\adb\adb.exe",
        ]
    else:
        candidates += ["/usr/bin/adb", "/usr/local/bin/adb",
                       os.path.expanduser("~/platform-tools/adb")]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    return None


def run(cmd, timeout=25):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace")
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", "commande introuvable"
    except subprocess.TimeoutExpired:
        return 124, "", "délai dépassé"


def adb_devices(adb):
    code, out, err = run([adb, "devices", "-l"])
    if code != 0:
        return [], err
    devices = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        serial, state = parts[0], (parts[1] if len(parts) > 1 else "?")
        model = ""
        for p in parts:
            if p.startswith("model:"):
                model = p.split("model:", 1)[1]
        devices.append({"serial": serial, "state": state, "model": model})
    return devices, ""


def live_props(adb, serial):
    args = [adb] + (["-s", serial] if serial else [])
    code, out, err = run(args + ["shell", "getprop"])
    if code != 0:
        raise RuntimeError("getprop a échoué : %s" % (err or "erreur inconnue"))
    props = parse_getprop(out)
    code, kern, _ = run(args + ["shell", "uname", "-r"])
    if code == 0 and kern:
        props["KERNEL"] = kern
    return props


def parse_getprop(text):
    props = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("KERNEL:"):
            props["KERNEL"] = line.split(":", 1)[1].strip()
            continue
        m = re.match(r"^\[([^\]]+)\]:\s*\[(.*)\]$", line)
        if m:
            props[m.group(1)] = m.group(2)
    return props


# ─────────────────────────── analyse ───────────────────────────
def month_key(value):
    """'2018-10-01' | '2018-10' -> 201810 ; None si illisible."""
    if not value:
        return None
    m = re.match(r"^(\d{4})-(\d{2})", str(value).strip())
    if not m:
        return None
    return int(m.group(1)) * 100 + int(m.group(2))


def pretty_month(key):
    if not key:
        return "inconnu"
    return "%04d-%02d" % (key // 100, key % 100)


def device_summary(props):
    return {
        "model": props.get("ro.product.model", "?"),
        "manufacturer": props.get("ro.product.manufacturer", "?"),
        "device": props.get("ro.product.device", "?"),
        "board": props.get("ro.product.board", "?"),
        "abi": props.get("ro.product.cpu.abi", "?"),
        "android": props.get("ro.build.version.release", "?"),
        "sdk": props.get("ro.build.version.sdk", "?"),
        "build": props.get("ro.build.display.id") or props.get("ro.build.id", "?"),
        "patch": props.get("ro.build.version.security_patch", ""),
        "kernel": props.get("KERNEL", ""),
        "fingerprint": props.get("ro.build.fingerprint", "?"),
        "verified_boot": props.get("ro.boot.verifiedbootstate", "?"),
        "flash_locked": props.get("ro.boot.flash.locked", "?"),
        "secure": props.get("ro.secure", "?"),
        "debuggable": props.get("ro.debuggable", "?"),
    }


def kernel_matches(device_kernel, prefixes):
    if not device_kernel or not prefixes:
        return True
    for p in prefixes:
        if p.endswith(".x"):
            if device_kernel.startswith(p[:-2]):
                return True
        elif device_kernel.startswith(p):
            return True
    return False


def evaluate(dev, catalog):
    dev_patch = month_key(dev["patch"])
    results = []
    for cve in catalog["cves"]:
        fixed = month_key(cve["fixed_patch"])
        kern_ok = kernel_matches(dev["kernel"], cve.get("kernels", []))
        arch_ok = (not cve.get("arch")) or (dev["abi"] in cve["arch"])

        if dev_patch is None:
            verdict, why = "INCONNU", "niveau de correctif illisible"
        elif not kern_ok:
            verdict, why = "NON APPLICABLE", "noyau %s attendu, appareil : %s" % (
                ", ".join(cve.get("kernels", [])), dev["kernel"] or "?")
        elif not arch_ok:
            verdict, why = "NON APPLICABLE", "architecture %s attendue, appareil : %s" % (
                ", ".join(cve["arch"]), dev["abi"])
        elif fixed is None:
            verdict, why = "INCONNU", "date de correctif absente du catalogue"
        elif dev_patch < fixed:
            verdict, why = "EXPOSÉ", "correctif %s < %s (faille fermée en %s)" % (
                pretty_month(dev_patch), pretty_month(fixed), pretty_month(fixed))
        else:
            verdict, why = "CORRIGÉ", "correctif %s ≥ %s" % (
                pretty_month(dev_patch), pretty_month(fixed))

        results.append({"cve": cve, "verdict": verdict, "why": why})
    return results


# ─────────────────────────── affichage ───────────────────────────
def print_device(dev):
    head("APPAREIL")
    rows = [
        ("Modèle", "%s %s (%s)" % (dev["manufacturer"], dev["model"], dev["device"])),
        ("Puce", dev["board"]),
        ("Android", "%s (SDK %s)" % (dev["android"], dev["sdk"])),
        ("Build", dev["build"]),
        ("Correctif de sécurité", dev["patch"] or "inconnu"),
        ("Noyau", dev["kernel"] or "inconnu"),
        ("Architecture", dev["abi"]),
        ("Bootloader", "verifiedBoot=%s · flash.locked=%s" % (dev["verified_boot"], dev["flash_locked"])),
        ("Système", "ro.secure=%s · ro.debuggable=%s" % (dev["secure"], dev["debuggable"])),
    ]
    for k, v in rows:
        print("  %-22s %s" % (k + " :", v))
    print("  %-22s %s" % ("Fingerprint :", C["D"] + str(dev["fingerprint"]) + C["X"]))


def print_verdicts(results):
    head("FAILLES CONNUES FACE À CE BUILD")
    if not results:
        print("  catalogue vide")
        return
    exposed = 0
    for r in results:
        cve, verdict, why = r["cve"], r["verdict"], r["why"]
        if verdict == "EXPOSÉ":
            exposed += 1
            tag = C["R"] + "✗ EXPOSÉ     " + C["X"]
        elif verdict == "CORRIGÉ":
            tag = C["G"] + "✓ corrigé    " + C["X"]
        elif verdict == "NON APPLICABLE":
            tag = C["D"] + "– inapplicable" + C["X"]
        else:
            tag = C["Y"] + "? inconnu    " + C["X"]
        print("  %s  %-16s %s" % (tag, cve["id"], cve["name"]))
        print("        %s%s%s" % (C["D"], why, C["X"]))
        if verdict == "EXPOSÉ":
            print("        %s→ %s%s" % (C["D"], cve["effect"], C["X"]))
            print("        %s  PoC : %s%s" % (C["D"], ", ".join(cve.get("sources", [])[:2]), C["X"]))
    print()
    if exposed:
        print("  %s%d faille(s) encore ouverte(s) sur ce build.%s" % (C["R"], exposed, C["X"]))
    else:
        print("  %sRien d'ouvert dans le catalogue pour ce build.%s" % (C["G"], C["X"]))
        print("  %sCela ne prouve pas l'absence de faille : seulement l'absence dans cette base.%s"
              % (C["D"], C["X"]))


def print_checklist(catalog):
    head("ORDRE DES OPÉRATIONS")
    for i, step in enumerate(catalog.get("checklist", []), 1):
        print("  %d. %s%s%s" % (i, C["B"], step["step"], C["X"]))
        print("     %s%s%s" % (C["D"], step["detail"], C["X"]))
        if step.get("cmd"):
            print("     " + C["Y"] + "$ " + step["cmd"] + C["X"])


def print_limits(dev, results):
    head("CE QU'IL FAUT SAVOIR AVANT")
    print("  • Le root obtenu par exploitation du noyau est TEMPORAIRE.")
    print("    Il disparaît au redémarrage. Magisk et le root persistant exigent")
    print("    un bootloader déverrouillé — vérifie le statut dans le menu service")
    print("    (*#*#7378423#*#* > Service info > Configuration > Rooting Status).")
    print("  • Les offsets d'un PoC sont propres à un noyau. Sur cet appareil il faut")
    print("    les recalculer à partir des sources du noyau du constructeur.")
    print("  • Un crash du noyau = redémarrage forcé, et parfois données perdues.")
    print("    Sauvegarde avant, et pas sur l'appareil lui-même.")
    if dev.get("flash_locked") in ("1", "true"):
        print("  • flash.locked=%s : le bootloader est verrouillé, aucun flash possible."
              % dev.get("flash_locked"))
    print()


# ─────────────────────────── rapports ───────────────────────────
def to_json(dev, results, catalog, path):
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "device": dev,
        "results": [
            {"id": r["cve"]["id"], "name": r["cve"]["name"], "verdict": r["verdict"],
             "why": r["why"], "effect": r["cve"]["effect"],
             "sources": r["cve"].get("sources", [])}
            for r in results
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    print("  %s→ JSON écrit : %s%s" % (C["D"], path, C["X"]))


def to_markdown(dev, results, catalog, path):
    lines = []
    lines.append("# Rapport de reconnaissance — %s %s" % (dev["manufacturer"], dev["model"]))
    lines.append("")
    lines.append("Généré le %s (UTC)" % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"))
    lines.append("")
    lines.append("## Appareil")
    lines.append("")
    lines.append("| Champ | Valeur |")
    lines.append("|---|---|")
    for label, key in [("Modèle", "model"), ("Nom de code", "device"), ("Puce", "board"),
                       ("Android", "android"), ("Build", "build"),
                       ("Correctif de sécurité", "patch"), ("Noyau", "kernel"),
                       ("Architecture", "abi"), ("verifiedBoot", "verified_boot"),
                       ("flash.locked", "flash_locked")]:
        lines.append("| %s | `%s` |" % (label, dev.get(key, "?")))
    lines.append("")
    lines.append("## Failles")
    lines.append("")
    lines.append("| Verdict | CVE | Nom | Raison |")
    lines.append("|---|---|---|---|")
    for r in results:
        lines.append("| %s | %s | %s | %s |" % (r["verdict"], r["cve"]["id"],
                                                r["cve"]["name"], r["why"]))
    lines.append("")
    lines.append("## Procédure")
    lines.append("")
    for i, step in enumerate(catalog.get("checklist", []), 1):
        lines.append("%d. **%s** — %s" % (i, step["step"], step["detail"]))
        if step.get("cmd"):
            lines.append("   ```\n   %s\n   ```" % step["cmd"])
    lines.append("")
    lines.append("> Root par exploitation du noyau = **temporaire**. Le root persistant")
    lines.append("> exige un bootloader déverrouillé.")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("  %s→ Markdown écrit : %s%s" % (C["D"], path, C["X"]))


# ─────────────────────────── main ───────────────────────────
def main():
    ap = argparse.ArgumentParser(
        description="Reconnaissance de failles root pour Xperia XZ (kagura) et Android proches.")
    ap.add_argument("--demo", action="store_true", help="exemple Xperia XZ Android 8.0")
    ap.add_argument("--props", help="fichier de propriétés déjà collecté")
    ap.add_argument("--adb", help="chemin vers adb")
    ap.add_argument("--serial", help="numéro de série si plusieurs appareils")
    ap.add_argument("--json", help="écrire un rapport JSON")
    ap.add_argument("--md", help="écrire un rapport Markdown")
    ap.add_argument("--catalog", default=CATALOG, help="catalogue de failles (JSON)")
    args = ap.parse_args()

    with open(args.catalog, encoding="utf-8") as f:
        catalog = json.load(f)

    print()
    print(C["B"] + "  kagura-recon" + C["X"] + C["D"] +
          "  ·  reconnaissance de failles root  ·  aucun exploit inclus" + C["X"])

    if args.demo:
        props = parse_getprop(DEMO_PROPS)
        print(C["D"] + "  mode démo : Xperia XZ F8331 / Android 8.0 / build 41.3.A.2.192" + C["X"])
    elif args.props:
        with open(args.props, encoding="utf-8") as f:
            props = parse_getprop(f.read())
        print(C["D"] + "  source : %s" % args.props + C["X"])
    else:
        adb = find_adb(args.adb)
        if not adb:
            print(C["R"] + "\n  adb introuvable." + C["X"])
            print("  Installe les Platform Tools Android, ou passe --adb <chemin>.")
            print("  Sans appareil, tu peux essayer : python recon.py --demo")
            return 2
        devices, err = adb_devices(adb)
        if err:
            print(C["R"] + "\n  adb a répondu une erreur : " + err + C["X"])
            return 2
        ready = [d for d in devices if d["state"] == "device"]
        if not ready:
            print(C["Y"] + "\n  Aucun appareil autorisé." + C["X"])
            if devices:
                for d in devices:
                    print("   - %s : %s" % (d["serial"], d["state"]))
                print(C["D"] + "  Si l'état est 'unauthorized', accepte la fenêtre sur le téléphone." + C["X"])
            else:
                print("  Branche le téléphone en USB, débogage USB activé.")
            return 2
        serial = args.serial or ready[0]["serial"]
        print(C["D"] + "  appareil : %s" % serial + C["X"])
        try:
            props = live_props(adb, serial)
        except RuntimeError as e:
            print(C["R"] + "\n  " + str(e) + C["X"])
            return 2

    if not props:
        print(C["R"] + "\n  Aucune propriété lue." + C["X"])
        return 2

    dev = device_summary(props)
    results = evaluate(dev, catalog)

    print_device(dev)
    print_verdicts(results)
    print_checklist(catalog)
    print_limits(dev, results)

    if args.json:
        to_json(dev, results, catalog, args.json)
    if args.md:
        to_markdown(dev, results, catalog, args.md)
    if args.json or args.md:
        print()

    exposed = sum(1 for r in results if r["verdict"] == "EXPOSÉ")
    return 0 if exposed else 0


if __name__ == "__main__":
    sys.exit(main())
