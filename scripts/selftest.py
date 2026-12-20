#!/usr/bin/env python3
"""selftest — controles d'anonymat et de dependances du pack osint-anon.

Controles :
  1. dependances : uniquement la bibliotheque standard Python (analyse AST)
  2. modules charges : aucun module tiers (site-packages / dist-packages)
  3. garde fail-closed : une connexion directe (hors proxy) leve BlockedByPolicy
  4. sortie Tor : check.torproject.org -> IsTor=true
  5. DNS : resolution DoH fonctionnelle derriere le proxy
  6. aucune resolution locale : getaddrinfo n'est jamais appele sur un nom distant
  7. absence de proxy : refus net (ProxyError), aucun repli direct
"""
from __future__ import annotations

import ast
import json
import os
import socket
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from osintlib import anonsocks, sources   # noqa: E402

LOCAL_MODULES = {"osintlib", "selftest", "osint"}


def _py_files():
    for root, _dirs, files in os.walk(HERE):
        for name in sorted(files):
            if name.endswith(".py"):
                yield os.path.join(root, name)


def check_stdlib_imports():
    externes = {}
    nb = 0
    for path in _py_files():
        nb += 1
        try:
            tree = ast.parse(open(path, encoding="utf-8").read(), path)
        except (SyntaxError, UnicodeDecodeError) as e:
            externes.setdefault("ILLISIBLE:%s" % os.path.basename(path), []).append(str(e))
            continue
        for node in ast.walk(tree):
            noms = []
            if isinstance(node, ast.Import):
                noms = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    noms = [node.module.split(".")[0]]
            for m in noms:
                if m in LOCAL_MODULES or m in sys.stdlib_module_names:
                    continue
                externes.setdefault(m, []).append(os.path.basename(path))
    ok = not externes
    detail = "%d fichier(s), imports externes: %s" % (
        nb, ", ".join("%s (%s)" % (k, ",".join(sorted(set(v)))) for k, v in externes.items())
        or "aucun")
    return ok, detail


def check_loaded_modules():
    """Verifie dans un interpreteur NEUF que l'import du pack ne charge que
    la stdlib (les modules deja charges au demarrage par `site` sont ignores)."""
    code = (
        "import sys, sysconfig, json, os\n"
        "base = set(sys.modules)\n"
        "sys.path.insert(0, %r)\n"
        "import osintlib.anonsocks, osintlib.modules, osintlib.sources, osintlib.exif\n"
        "import osintlib.etats, osintlib.journal, osintlib.fiabilite, osintlib.chrono\n"
        "import osintlib.analyse, osintlib.rapports, osintlib.metriques\n"
        "std = [p for p in (sysconfig.get_paths().get('stdlib'),\n"
        "                   sysconfig.get_paths().get('platstdlib')) if p]\n"
        "here = %r\n"
        "tiers = []\n"
        "for n, m in list(sys.modules.items()):\n"
        "    if n in base:\n        continue\n"
        "    f = getattr(m, '__file__', None)\n"
        "    if not f:\n        continue\n"
        "    ap = os.path.abspath(f)\n"
        "    if ap.startswith(here):\n        continue\n"
        "    if any(ap.startswith(os.path.abspath(s)) for s in std):\n        continue\n"
        "    tiers.append(n + ' -> ' + ap)\n"
        "print(json.dumps(tiers[:10]))\n"
    ) % (HERE, HERE)
    try:
        p = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, timeout=40)
    except subprocess.TimeoutExpired:
        return False, "sous-processus bloque (timeout)"
    if p.returncode != 0:
        return False, "import du pack impossible: %s" % (p.stderr or "").strip()[:200]
    try:
        tiers = json.loads((p.stdout or "[]").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return False, "sortie illisible: %r" % (p.stdout or "")[:120]
    return not tiers, ("aucun module tiers charge" if not tiers else ", ".join(tiers))


def check_briques_v2():
    """Briques v2 hors reseau : etats, journal, analyse, chrono, rendus, metriques."""
    test = os.path.join(os.path.dirname(HERE), "dev", "test-v2-offline.py")
    if not os.path.isfile(test):
        return False, "dev/test-v2-offline.py absent"
    try:
        p = subprocess.run([sys.executable, test], capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        return False, "test-v2-offline.py bloque (timeout)"
    lignes = (p.stdout or "").strip().splitlines()
    dernier = lignes[-1] if lignes else ""
    return p.returncode == 0, "test-v2-offline.py rc=%d (%s)" % (p.returncode, dernier[:90])


def check_guard_direct():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect(("1.1.1.1", 443))
        return False, "connexion directe 1.1.1.1:443 ACCEPTEE (garde inactive)"
    except anonsocks.BlockedByPolicy:
        return True, "connexion directe 1.1.1.1:443 refusee par la garde"
    except OSError as e:
        return False, "erreur inattendue: %s" % e
    finally:
        s.close()


def check_proxy_tor():
    try:
        r = anonsocks.request(sources.ENDPOINTS["tor_check"],
                              headers={"Accept": "application/json"}, timeout=20.0)
        j = r.json() if isinstance(r.json(), dict) else {}
        if j.get("IsTor"):
            return True, "IsTor=true, IP de sortie %s" % j.get("IP")
        return False, "IsTor=%r (sortie NON Tor)" % j.get("IsTor")
    except (anonsocks.ProxyError, OSError) as e:
        return False, str(e)


def check_doh():
    vals = anonsocks.doh_records("example.com", "A")
    if vals:
        return True, "example.com A -> %s" % ", ".join(vals[:4])
    if vals == []:
        return False, "reponse DoH vide"
    return False, "DoH injoignable"


def check_no_local_resolution():
    orig = socket.getaddrinfo
    vus = []

    def espion(host, *a, **k):
        vus.append(str(host))
        if str(host) not in ("127.0.0.1", "::1", "localhost"):
            raise anonsocks.BlockedByPolicy("resolution locale interdite: %s" % host)
        return orig(host, *a, **k)

    socket.getaddrinfo = espion
    try:
        r = anonsocks.request(
            "https://cloudflare-dns.com/dns-query?name=example.com&type=A",
            headers={"Accept": "application/dns-json"}, timeout=20.0)
        ok = r.status == 200
        return ok, "requete distante OK (HTTP %d), getaddrinfo appeles: %s" % (
            r.status, ", ".join(sorted(set(vus))) or "aucun")
    except Exception as e:                      # noqa: BLE001
        return False, "echec: %s" % e
    finally:
        socket.getaddrinfo = orig


def check_fail_closed_without_proxy():
    code = (
        "import sys\n"
        "sys.path.insert(0, %r)\n"
        "from osintlib import anonsocks\n"
        "anonsocks.enable_guard()\n"
        "try:\n"
        "    anonsocks.request('https://example.com/', timeout=4)\n"
        "    print('LEAK')\n"
        "except anonsocks.ProxyError:\n"
        "    print('REFUS')\n"
        "except OSError as e:\n"
        "    print('OSERROR:' + str(e))\n"
    ) % HERE
    env = dict(os.environ, OSINT_SOCKS="127.0.0.1:9")
    try:
        p = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, timeout=40, env=env)
    except subprocess.TimeoutExpired:
        return False, "sous-processus bloque (timeout)"
    out = (p.stdout or "").strip()
    if out == "REFUS":
        return True, "sans SOCKS joignable: ProxyError, aucun repli direct"
    return False, "comportement inattendu: %r %r" % (out, (p.stderr or "").strip()[:200])


def run():
    anonsocks.enable_guard()
    checks = [
        ("dependances (stdlib uniquement)", check_stdlib_imports),
        ("modules charges (aucun tiers)", check_loaded_modules),
        ("briques v2 hors reseau (etats, analyse, rendus, metriques)", check_briques_v2),
        ("garde loopback (connexion directe refusee)", check_guard_direct),
        ("sortie Tor verifiee", check_proxy_tor),
        ("DNS via DoH derriere le proxy", check_doh),
        ("aucune resolution DNS locale", check_no_local_resolution),
        ("fail-closed sans proxy", check_fail_closed_without_proxy),
    ]
    fails = 0
    print("# Auto-test osint-anon — anonymat et dependances")
    print("")
    for label, fn in checks:
        try:
            ok, detail = fn()
        except Exception as e:                  # noqa: BLE001
            ok, detail = False, "exception: %r" % e
        print("[%s] %s — %s" % ("OK" if ok else "KO", label, detail))
        if not ok:
            fails += 1
    print("")
    print("Resultat : %s (%d/%d)" % ("CONFORME" if fails == 0 else "NON CONFORME",
                                     len(checks) - fails, len(checks)))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(run())
