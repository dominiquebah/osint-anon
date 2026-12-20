#!/usr/bin/env python3
"""osint — pack OSINT anonyme (skill osint-anon), version 2.

Toutes les requetes sortent par le proxy SOCKS5 local (Tor local,
127.0.0.1:9052). Aucun nom n'est resolu localement (socks5h) ; le DNS
passe par DoH derriere le meme proxy. Fail-closed : sans proxy joignable
ou sans sortie Tor verifiee (check.torproject.org IsTor=true), aucun
module reseau ne s'execute.

Usage :
  osint.py verifier
  osint.py sources
  osint.py etats
  osint.py username <pseudo> --finalite "..." [--out DIR] [--format md,html,csv] [--compact]
  osint.py email <adresse> --finalite "..."
  osint.py domaine <domaine> --finalite "..." [--http]
  osint.py ip <adresse> --finalite "..."
  osint.py nom "<nom>" --finalite "..."
  osint.py exif <fichier.jpg|png>
  osint.py bilan <dossier>
  osint.py evaluer [--cas ID] [--repetition 2] [--out DIR]
  osint.py comparer <dossierA> <dossierB>
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from osintlib import (analyse, anonsocks, etats, journal, metriques,  # noqa: E402
                      modules, rapports, sources)
from osintlib.anonsocks import ProxyError                            # noqa: E402
from osintlib.exif import analyze as exif_analyze                   # noqa: E402

VERSION = modules.VERSION
FORMATS_DEFAUT = ("md", "html", "csv")


def tor_check(timeout=20.0):
    """Verifie la sortie Tor ; renvoie (ok, details). Aucun repli direct."""
    url = sources.ENDPOINTS["tor_check"]
    try:
        r = anonsocks.request(url, headers={"Accept": "application/json"}, timeout=timeout)
        j = r.json() if isinstance(r.json(), dict) else {}
        is_tor = bool(j.get("IsTor"))
        return is_tor, {"url": url, "http": r.status, "is_tor": j.get("IsTor"),
                        "ip_sortie": j.get("IP")}
    except (ProxyError, OSError) as e:
        return False, {"url": url, "erreur": str(e)}


def _short(v, maxlen=300):
    return rapports._short(v, maxlen)


def _slug(txt):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", txt).strip("_")[:40] or "cible"


def _formats(args):
    raw = getattr(args, "format", None) or ",".join(FORMATS_DEFAUT)
    return tuple(x.strip() for x in re.split(r"[,\s]+", raw) if x.strip())


def _charger(dossier):
    """Relit donnees.json d'un dossier de rapport (ou le dossier lui-meme)."""
    path = dossier if dossier.endswith(".json") else os.path.join(dossier, "donnees.json")
    if not os.path.isfile(path):
        sys.stderr.write("donnees.json introuvable: %s\n" % path)
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as e:
        sys.stderr.write("donnees.json illisible: %s\n" % e)
        return None


def _meta(args, module, cible, tor, ph, pp):
    return {
        "outil": "osint-anon", "version": VERSION, "module": module, "cible": cible,
        "horodatage": modules.utcnow(), "finalite": args.finalite,
        "mandat": getattr(args, "mandat", "") or "",
        "anonymat": {"is_tor": tor.get("is_tor"), "ip_sortie": tor.get("ip_sortie"),
                     "proxy_host": ph, "proxy_port": pp,
                     "dns": "DoH via le proxy (cloudflare-dns.com, repli dns.google)",
                     "resolution_locale": False, "garde": "fail-closed loopback"},
    }


# --- collecteurs (dispatch commun aux commandes et a l'evaluation) ---------
FONCTIONS = {
    "username": lambda a, c: modules.module_username(c, a.timeout, getattr(a, "workers", 4)),
    "email": lambda a, c: modules.module_email(c, a.timeout),
    "domaine": lambda a, c: modules.module_domaine(c, a.timeout, getattr(a, "http", False)),
    "ip": lambda a, c: modules.module_ip(c, a.timeout),
    "nom": lambda a, c: modules.module_nom(c, a.timeout),
}


def _write_and_print(doc, args):
    stamp = re.sub(r"[^0-9TZ]", "", (doc.get("meta") or {}).get("horodatage", "")) or "sansdate"
    out = getattr(args, "out", None) or ("osint-%s-%s-%s" % (doc["module"], _slug(doc["cible"]), stamp))
    faits = rapports.ecrire(doc, out, _formats(args))
    if getattr(args, "json", False):
        print(json.dumps(doc, ensure_ascii=False, indent=2))
    elif getattr(args, "compact", False):
        print(rapports.compact(doc))
    else:
        print(rapports.markdown(doc))
    print("\n[dossier: %s — fichiers: %s]" % (out, ", ".join(faits)))
    return 0


def _network_run(args, module, cible):
    """Execute un module reseau, enrichit le document et ecrit les rendus."""
    anonsocks.enable_guard()
    ph, pp = anonsocks.proxy_addr()
    anonsocks.trace_clear()
    ok, tor = tor_check(args.timeout)
    if not ok:
        sys.stderr.write("ANONYMAT NON VERIFIE — arret fail-closed : %s\n"
                         % json.dumps(tor, ensure_ascii=False))
        return 2
    doc = FONCTIONS[module](args, cible)
    doc["meta"] = _meta(args, module, cible, tor, ph, pp)
    analyse.enrichir(doc, list(anonsocks.TRACE))
    return _write_and_print(doc, args)


def cmd_username(args):
    return _network_run(args, "username", args.cible)


def cmd_email(args):
    return _network_run(args, "email", args.cible)


def cmd_domaine(args):
    return _network_run(args, "domaine", args.cible)


def cmd_ip(args):
    return _network_run(args, "ip", args.cible)


def cmd_nom(args):
    return _network_run(args, "nom", args.cible)


def cmd_exif(args):
    path = args.fichier
    if not os.path.isfile(path):
        sys.stderr.write("fichier introuvable: %s\n" % path)
        return 1
    info = exif_analyze(path)
    info["fichier"] = os.path.abspath(path)
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2, default=str))
        return 0
    print("# Metadonnees image — %s" % info["fichier"])
    print("")
    print("- Format : %s (%d octets)" % (info["format"], info["taille_octets"]))
    if info["note"]:
        print("- Note : %s" % info["note"])
    if info["alerte_gps"]:
        print("- **Alerte** : coordonnees GPS presentes dans le fichier "
              "(%s)" % info["gps"].get("Decimal"))
    for k, v in info["champs"].items():
        print("- %s : %s" % (k, _short(v, 200)))
    for k, v in info["gps"].items():
        print("- GPS.%s : %s" % (k, _short(v, 200)))
    return 0


def cmd_verifier(args):
    import selftest
    return selftest.run()


def cmd_sources(args):
    print("# Sources du pack osint-anon %s" % VERSION)
    print("")
    print("## Pseudo — %d sites verifies sous Tor" % len(sources.USER_SITES))
    for s in sources.USER_SITES:
        print("- %-14s %s" % (s["id"], s["url"]))
    print("")
    print("## Infrastructure")
    for k, v in sources.ENDPOINTS.items():
        if isinstance(v, list):
            for x in v:
                print("- %-14s %s" % (k, x))
        else:
            print("- %-14s %s" % (k, v))
    print("")
    print("## Sources ecartees (mesure du 20/12/2026)")
    for k, v in sources.ECARTEES.items():
        print("- %-28s %s" % (k, v))
    return 0


def cmd_etats(args):
    print("# Etats normalises du pack osint-anon %s" % VERSION)
    print("")
    print("| Code | Libellé | Famille | Signification |")
    print("|---|---|---|---|")
    for code, (lib, fam, defn) in etats.ETATS.items():
        print("| `%s` | %s | %s | %s |" % (code, lib, etats.FAMILLES.get(fam, fam), defn))
    print("")
    print("Règle : `aucun_resultat` n'est jamais l'inexistence ; un échec de recherche "
          "(inaccessible, acces_refuse, limite_debit, vide, erreur_technique) n'est pas une absence.")
    return 0


def cmd_bilan(args):
    doc = _charger(args.dossier)
    if doc is None:
        return 1
    res = doc.get("resultats") or []
    ev = doc.get("etats") or etats.resumer(res)
    print("# Bilan — %s %s — %s" % (doc.get("module"), doc.get("cible"),
                                    (doc.get("meta") or {}).get("horodatage", "")))
    print("")
    print("États : " + ", ".join("%s %d" % (etats.libelle(k), v)
                                  for k, v in (ev.get("par_etat") or {}).items()))
    print("")
    bt = doc.get("bilan_tor") or journal.bilan(doc.get("journal_reseau") or [], res)
    for l in journal.markdown(bt):
        print(l)
    print("")
    print(rapports.synthese_publique(doc))
    if doc.get("constats"):
        print("")
        print("## Constats")
        for c in doc["constats"]:
            print("- %s [%s / %s] %s" % (c["id"], c["niveau"], etats.libelle(c["etat"]),
                                         c["enonce"]))
    ind = metriques.indicateurs(doc)
    print("")
    print("## Indicateurs")
    for k, v in ind.items():
        print("- %s : %s" % (k, v))
    return 0


def _ref_path():
    for cand in (os.environ.get("OSINT_REFERENCE"),
                 os.path.join(HERE, "..", "reference", "jeu-reference.json")):
        if cand and os.path.isfile(cand):
            return cand
    return None


def cmd_evaluer(args):
    chemin = _ref_path()
    if not chemin:
        sys.stderr.write("jeu de reference introuvable (reference/jeu-reference.json)\n")
        return 1
    with open(chemin, encoding="utf-8") as fh:
        jeu = json.load(fh)
    cas = [c for c in jeu.get("cas", []) if not args.cas or c["id"] == args.cas]
    if not cas:
        sys.stderr.write("aucun cas pour id %r\n" % args.cas)
        return 1
    anonsocks.enable_guard()
    ph, pp = anonsocks.proxy_addr()
    ok, tor = tor_check(args.timeout)
    if not ok:
        sys.stderr.write("ANONYMAT NON VERIFIE — arret fail-closed : %s\n"
                         % json.dumps(tor, ensure_ascii=False))
        return 2
    scores = []
    for c in cas:
        anonsocks.trace_clear()
        doc = FONCTIONS[c["module"]](args, c["cible"])
        doc["meta"] = _meta(args, c["module"], c["cible"], tor, ph, pp)
        analyse.enrichir(doc, list(anonsocks.TRACE))
        s = metriques.score_cas(doc, c["attendus"])
        s.update({"id": c["id"], "module": c["module"], "cible": c["cible"],
                  "indicateurs": metriques.indicateurs(doc)})
        if args.repetition > 1:
            anonsocks.trace_clear()
            doc_b = FONCTIONS[c["module"]](args, c["cible"])
            analyse.enrichir(doc_b, list(anonsocks.TRACE))
            s["reproductibilite"] = metriques.reproductibilite(doc, doc_b)
        scores.append(s)
        if args.out:
            rapports.ecrire(doc, os.path.join(args.out, c["id"]), ("md", "csv"))
    agg = metriques.agreger(scores)
    res = {"horodatage": modules.utcnow(), "version": VERSION, "agrege": agg, "cas": scores}
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "evaluation.json"), "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=2)
        with open(os.path.join(args.out, "evaluation.md"), "w", encoding="utf-8") as fh:
            fh.write(metriques.markdown(agg, scores))
    print(metriques.markdown(agg, scores))
    return 0


def cmd_comparer(args):
    a, b = _charger(args.a), _charger(args.b)
    if a is None or b is None:
        return 1
    r = metriques.reproductibilite(a, b)
    print("# Reproductibilité — %s vs %s" % (args.a, args.b))
    print("")
    print("- lignes comparées : %d ; accord : %d (%.1f %%)"
          % (r["lignes"], r["accord"], 100 * (r["taux"] or 0)))
    for d in r["differences"]:
        print("- écart : %s — A=%s, B=%s" % (d["cle"], d["a"], d["b"]))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="osint.py", description="Pack OSINT anonyme")
    sub = p.add_subparsers(dest="cmd", required=True)

    commun = argparse.ArgumentParser(add_help=False)
    commun.add_argument("--finalite", required=True,
                        help="but licite de la recherche (enregistre dans le rapport)")
    commun.add_argument("--mandat", default="", help="mandat / autorisation (facultatif)")
    commun.add_argument("--out", help="dossier de sortie")
    commun.add_argument("--timeout", type=float, default=20.0, help="timeout par requete (s)")
    commun.add_argument("--json", action="store_true", help="afficher le JSON complet")
    commun.add_argument("--compact", action="store_true",
                        help="sortie courte (agent) : etats, constats, bilan")
    commun.add_argument("--format", default="md,html,csv",
                        help="formats de rendu : md,html,csv (defaut md,html,csv)")

    for nom, aide, fn in (("verifier", "auto-test anonymat + dependances", cmd_verifier),
                          ("sources", "lister les sources et endpoints", cmd_sources),
                          ("etats", "taxonomie des etats normalises", cmd_etats)):
        sp = sub.add_parser(nom, help=aide)
        sp.set_defaults(func=fn)

    sp = sub.add_parser("username", parents=[commun], help="enumeration d'un pseudo")
    sp.add_argument("cible")
    sp.add_argument("--workers", type=int, default=4)
    sp.set_defaults(func=cmd_username)

    sp = sub.add_parser("email", parents=[commun], help="e-mail (gravatar + DNS)")
    sp.add_argument("cible")
    sp.set_defaults(func=cmd_email)

    sp = sub.add_parser("domaine", parents=[commun], help="domaine (DNS, RDAP, CT, archive)")
    sp.add_argument("cible")
    sp.add_argument("--http", action="store_true",
                    help="contact HTTP du site (actif, non passif)")
    sp.set_defaults(func=cmd_domaine)

    sp = sub.add_parser("ip", parents=[commun], help="adresse IP (RDAP, PTR, ASN, geo)")
    sp.add_argument("cible")
    sp.set_defaults(func=cmd_ip)

    sp = sub.add_parser("nom", parents=[commun], help="nom (Wikidata, Wikipedia)")
    sp.add_argument("cible")
    sp.set_defaults(func=cmd_nom)

    sp = sub.add_parser("exif", help="metadonnees d'une image locale")
    sp.add_argument("fichier")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_exif)

    sp = sub.add_parser("bilan", help="bilan d'un rapport (donnees.json d'un dossier)")
    sp.add_argument("dossier")
    sp.set_defaults(func=cmd_bilan)

    sp = sub.add_parser("evaluer", help="jeu de reference : precision, rappel, couverture")
    sp.add_argument("--cas", help="n'evaluer qu'un cas (id)")
    sp.add_argument("--repetition", type=int, default=1,
                    help="repetitions par cas (2 = mesure de reproductibilite)")
    sp.add_argument("--out", help="dossier de sortie")
    sp.add_argument("--timeout", type=float, default=20.0)
    sp.add_argument("--workers", type=int, default=4)
    sp.add_argument("--finalite", default="jeu de reference du pack osint-anon")
    sp.add_argument("--mandat", default="")
    sp.set_defaults(func=cmd_evaluer)

    sp = sub.add_parser("comparer", help="reproductibilite entre deux rapports")
    sp.add_argument("a")
    sp.add_argument("b")
    sp.set_defaults(func=cmd_comparer)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ValueError as e:
        sys.stderr.write("erreur: %s\n" % e)
        return 1
    except ProxyError as e:
        sys.stderr.write("proxy/Tor: %s\n" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main())




