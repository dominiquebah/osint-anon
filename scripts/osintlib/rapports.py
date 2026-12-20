"""rapports — rendus du document OSINT : Markdown, HTML imprimable, CSV, JSON,
sortie compacte pour l'agent, synthese « en clair ».

Un document de module est un dictionnaire produit par osintlib.modules puis
enrichi par osintlib.analyse.enrichir() (etats, constats, evaluation des
sources, chronologie, bilan Tor). Les rendus tolerent l'absence des blocs v2
(rapports v1 restent lisibles).
"""
from __future__ import annotations

import csv
import html as _html
import io
import json

from . import chrono, etats

VERSION = "2.0.0"


def _short(v, maxlen=300):
    if isinstance(v, list):
        parts = []
        for x in v[:20]:
            if isinstance(x, dict):
                parts.append("; ".join("%s=%s" % (k, _short(val, 80))
                                       for k, val in x.items() if val not in (None, "")))
            else:
                parts.append(str(x))
        s = " | ".join(parts)
        if len(v) > 20:
            s += " | … (+%d)" % (len(v) - 20)
    elif isinstance(v, dict):
        s = "; ".join("%s=%s" % (k, _short(val, 80)) for k, val in v.items()
                      if val not in (None, ""))
    elif isinstance(v, bool):
        s = "oui" if v else "non"
    else:
        s = str(v)
    s = " ".join(s.split())
    return s[:maxlen] + ("…" if len(s) > maxlen else "")


def _cell(txt, maxlen=160):
    s = (txt or "").replace("|", "\\|").replace("\n", " ")
    return s[:maxlen] + ("…" if len(s) > maxlen else "")


def markdown(doc: dict) -> str:
    """Rapport complet en Markdown (section par section)."""
    meta = doc.get("meta") or {}
    res = doc.get("resultats") or []
    anon = meta.get("anonymat") or {}
    L = []
    L.append("# OSINT anonyme — %s — %s" % (doc.get("module"), doc.get("cible")))
    L.append("")
    L.append("- **Date (UTC)** : %s" % meta.get("horodatage", ""))
    L.append("- **Outil** : osint-anon %s (skill `osint-anon`)" % (meta.get("version") or VERSION))
    L.append("- **Finalité déclarée** : %s" % meta.get("finalite", ""))
    L.append("- **Mandat / autorisation** : %s" % (meta.get("mandat") or "non précisé"))
    L.append("- **Anonymat** : sortie Tor vérifiée (IsTor=%s, IP de sortie %s) ; proxy SOCKS5 %s:%s ; "
             "DNS par DoH derrière le proxy ; aucune résolution locale ; garde fail-closed active."
             % (anon.get("is_tor"), anon.get("ip_sortie"), anon.get("proxy_host"), anon.get("proxy_port")))
    L.append("")
    L.append("## Synthèse")
    L.append("")
    L.append(doc.get("synthese") or "")
    ev = etats.resumer(res)
    if ev.get("total"):
        L.append("")
        L.append("États : " + ", ".join("%s %d" % (etats.libelle(k), v)
                                         for k, v in ev["par_etat"].items()) + ".")
    L.append("")
    constats = doc.get("constats") or []
    if constats:
        L.append("## Constats")
        L.append("")
        L.append("| Id | Niveau | État | Confiance | Énoncé |")
        L.append("|---|---|---|---|---|")
        for c in constats:
            L.append("| %s | %s | %s | %s | %s |" % (
                c["id"], c["niveau"], etats.libelle(c["etat"]), c["confiance"],
                _cell(c["enonce"], 220)))
        L.append("")
        for c in constats:
            L.append("- **%s** (%s / %s) — justification : %s ; réfutation : %s." % (
                c["id"], c["niveau"], etats.libelle(c["etat"]), c["justification"], c["refutation"]))
        L.append("")
    L.append("## Résultats")
    L.append("")
    L.append("| Source | État | Confiance | Résumé |")
    L.append("|---|---|---|---|")
    for f in res:
        src = f["source"]
        if len(src) > 95:
            src = src[:92] + "…"
        resume = (f.get("resume") or f.get("note") or "").replace("|", "\\|")
        et = f.get("etat") or etats.depuis_verdict(f.get("verdict", ""),
                                                   f.get("confiance", ""), f.get("http"))
        L.append("| %s | %s | %s | %s |" % (src.replace("|", "\\|"), etats.libelle(et),
                                            f.get("confiance", ""), resume[:160]))
    L.append("")
    details = [f for f in res if f.get("etat") in ("confirme", "corrobore", "probable")
               and f.get("champs")]
    if details:
        L.append("## Détail des champs publics")
        L.append("")
        for f in details:
            L.append("### %s" % f["source"])
            L.append("")
            for k, v in f["champs"].items():
                L.append("- **%s** : %s" % (k, _short(v, 400)))
            if f.get("provenance") and f["provenance"] != f["source"]:
                L.append("- **provenance** : %s" % f["provenance"])
            L.append("")
    contraires = doc.get("elements_contraires") or []
    if contraires:
        L.append("## Éléments contraires (garde-fou de confirmation)")
        L.append("")
        for c in contraires[:30]:
            L.append("- %s — %s : %s" % (c.get("categorie"), c.get("source"),
                                         (c.get("note") or "")[:120]))
        L.append("")
    a_verif = doc.get("a_verifier") or []
    L.append("## Ce qui reste à vérifier")
    L.append("")
    if a_verif:
        for a in a_verif:
            L.append("- %s — **%s**%s" % (a["source"], a["libelle"],
                                          (" (" + a["note"][:140] + ")") if a.get("note") else ""))
    else:
        L.append("- Aucune ligne non concluante dans cette passe.")
    if doc.get("biais_confirmation"):
        L.append("")
        for b in doc["biais_confirmation"]:
            L.append("- %s" % b)
    L.append("")
    bt = doc.get("bilan_tor")
    if bt:
        from . import journal
        L.append("## Bilan réseau et Tor")
        L.append("")
        L.extend(journal.markdown(bt))
        L.append("")
    chrono_ev = doc.get("chronologie") or []
    if chrono_ev:
        L.append("## Chronologie")
        L.append("")
        L.extend(chrono.markdown(chrono_ev))
        L.append("")
        inc = doc.get("chronologie_incoherences") or []
        if inc:
            L.append("Incohérences temporelles : " + " ; ".join(inc))
            L.append("")
    ev_src = doc.get("evaluation_sources") or {}
    if ev_src:
        L.append("## Évaluation des sources")
        L.append("")
        L.append("| Source | Nature | Caractère | Groupe | Publication | Consultation | Obsolescence |")
        L.append("|---|---|---|---|---|---|---|")
        for sid, f2 in ev_src.items():
            L.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                sid, _cell(f2.get("nature"), 50), f2.get("caractere"),
                f2.get("groupe_independance"), f2.get("date_publication") or "—",
                f2.get("date_consultation") or "—", f2.get("risque_obsolete")))
        L.append("")
    L.append("## Provenance et méthode")
    L.append("")
    L.append("- Chaque ligne du tableau correspond à une requête HTTP unique vers la source "
             "indiquée, horodatée à l'exécution (%s), via Tor." % meta.get("horodatage", ""))
    L.append("- États : voir `osint.py etats`. `aucun_resultat` n'implique jamais l'inexistence ; "
             "`inaccessible`, `acces_refuse`, `limite_debit` ne sont pas des absences.")
    L.append("- Un élément n'est `corroboré` que par au moins deux groupes d'indépendance distincts.")
    L.append("- Données brutes : `donnees.json` (même dossier).")
    L.append("")
    return "\n".join(L)


def csv_resultats(doc: dict) -> str:
    """Resultats au format CSV (une ligne par requete/source)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["source", "source_id", "categorie", "etat", "libelle_etat", "confiance",
                "http", "groupe_independance", "resume", "note", "provenance", "horodatage"])
    for f in doc.get("resultats") or []:
        w.writerow([f.get("source", ""), f.get("source_id", ""), f.get("categorie", ""),
                    f.get("etat", ""), etats.libelle(f.get("etat", "")), f.get("confiance", ""),
                    f.get("http") or "", f.get("groupe_independance", ""),
                    (f.get("resume") or "").replace("\n", " "),
                    (f.get("note") or "").replace("\n", " "),
                    f.get("provenance", ""), f.get("horodatage", "")])
    return buf.getvalue()


def csv_chronologie(evs: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["date", "precision", "type", "titre", "source_id", "source",
                "valeur_brute", "incertitude"])
    for e in evs or []:
        w.writerow([e.get("date", ""), e.get("precision", ""), e.get("type", ""),
                    (e.get("titre") or "").replace("\n", " "), e.get("source_id", ""),
                    e.get("source", ""), e.get("valeur_brute", ""), e.get("incertitude", "")])
    return buf.getvalue()


def compact(doc: dict) -> str:
    """Sortie courte pour un agent : etats, constats, bilan, limites (<= ~1500 car.)."""
    meta = doc.get("meta") or {}
    ev = doc.get("etats") or etats.resumer(doc.get("resultats") or [])
    L = ["osint-anon %s | %s | %s | %s" % (meta.get("version") or VERSION, doc.get("module"),
                                           doc.get("cible"), meta.get("horodatage", ""))]
    L.append("Etats: " + ", ".join("%s=%d" % (etats.libelle(k), v)
                                   for k, v in (ev.get("par_etat") or {}).items()))
    for c in (doc.get("constats") or []):
        L.append("%s [%s/%s] %s" % (c["id"], c["niveau"], etats.libelle(c["etat"]),
                                    _short(c["enonce"], 160)))
    bt = doc.get("bilan_tor")
    if bt:
        L.append("Bilan Tor: %d requetes, %d echec(s) — %s" % (bt["requetes"], bt["echecs"],
                                                               bt["verdict"]))
    av = doc.get("a_verifier") or []
    if av:
        L.append("A verifier: " + ", ".join("%s(%s)" % (a.get("source_id") or a.get("source"),
                                                        a.get("libelle")) for a in av[:8]))
    L.append("Rapport complet: rapport.md / rapport.html / resultats.csv / donnees.json")
    return "\n".join(L)


def synthese_publique(doc: dict) -> str:
    """Bloc « en clair, pour tout public » : phrases simples, sans jargon."""
    L = ["En clair, pour tout public", ""]
    for c in (doc.get("constats") or []):
        lib = c.get("categorie") or "general"
        e = c.get("etat")
        if e in ("confirme", "corrobore"):
            L.append("- %s : information trouvée et vérifiable dans la source indiquée." % lib)
        elif e == "probable":
            L.append("- %s : indice concordant, à confirmer par une autre source." % lib)
        elif e == "aucun_resultat":
            L.append("- %s : aucune trace trouvée dans les sources consultées à cette date." % lib)
        else:
            L.append("- %s : recherche incomplète (source inaccessible ou réponse inexploitable)." % lib)
    L.append("")
    L.append("« Aucun résultat » signifie que la source n'a rien renvoyé à cette date, "
             "et non que l'information n'existe pas.")
    return "\n".join(L)


def _inline(t: str) -> str:
    import re
    t = _html.escape(t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"`(.+?)`", r"<code>\1</code>", t)
    return t


def _md_vers_html(md: str) -> tuple[str, list]:
    """Rend un Markdown restreint (titres, tableaux, listes) et son sommaire."""
    lines = md.splitlines()
    out, toc, i, n = [], [], 0, 0
    while i < len(lines):
        s = lines[i].strip()
        if not s:
            i += 1
            continue
        if s.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(lines[i].strip())
                i += 1
            cells = [[c.strip() for c in r.strip("|").split(" | ")] for r in rows]
            head, body = cells[0], (cells[2:] if len(cells) > 2 else [])
            out.append("<table><thead><tr>" + "".join("<th>%s</th>" % _inline(c)
                                                      for c in head) + "</tr></thead><tbody>")
            for r in body:
                out.append("<tr>" + "".join("<td>%s</td>" % _inline(c) for c in r) + "</tr>")
            out.append("</tbody></table>")
            continue
        if s.startswith("### "):
            out.append("<h3>%s</h3>" % _inline(s[4:]))
        elif s.startswith("## "):
            n += 1
            anc = "s%d" % n
            toc.append((anc, s[3:]))
            out.append('<h2 id="%s">%s</h2>' % (anc, _inline(s[3:])))
        elif s.startswith("# "):
            out.append("<h1>%s</h1>" % _inline(s[2:]))
        elif s.startswith("- "):
            items = []
            while i < len(lines) and lines[i].strip().startswith("- "):
                items.append(lines[i].strip()[2:])
                i += 1
            out.append("<ul>" + "".join("<li>%s</li>" % _inline(x) for x in items) + "</ul>")
            continue
        else:
            out.append("<p>%s</p>" % _inline(s))
        i += 1
    return "\n".join(out), toc


_CSS = """
body { font-family: Georgia, "Times New Roman", serif; max-width: 58rem; margin: 1.5rem auto;
       padding: 0 1rem; color: #1a1a1a; line-height: 1.45; }
h1 { font-size: 1.55rem; border-bottom: 2px solid #333; padding-bottom: .3rem; }
h2 { font-size: 1.15rem; margin-top: 1.8rem; border-bottom: 1px solid #bbb; }
h3 { font-size: 0.95rem; margin-top: 1.1rem; }
table { border-collapse: collapse; width: 100%; margin: .5rem 0; font-size: .8rem; }
th, td { border: 1px solid #bbb; padding: .25rem .35rem; text-align: left; vertical-align: top; }
th { background: #f0f0f0; }
code { font-family: monospace; font-size: .85em; background: #f4f4f4; }
nav#sommaire { background: #f7f7f7; border: 1px solid #ccc; padding: .5rem 1rem; margin: 1rem 0;
               font-size: .9rem; }
@media print { body { margin: 0; max-width: none; } nav#sommaire { display: none; }
               h2 { page-break-after: avoid; } tr { page-break-inside: avoid; } }
"""


def html(doc: dict) -> str:
    """Page HTML autonome et imprimable (WeasyPrint ou navigateur)."""
    corps, toc = _md_vers_html(markdown(doc))
    nav = "".join('<li><a href="#%s">%s</a></li>' % (a, _html.escape(t)) for a, t in toc)
    titre = "OSINT — %s — %s" % (doc.get("module", ""), doc.get("cible", ""))
    return ("<!DOCTYPE html>\n<html lang=\"fr\"><head><meta charset=\"utf-8\">"
            "<title>%s</title><style>%s</style></head><body>"
            "<nav id=\"sommaire\"><strong>Sommaire</strong><ul>%s</ul></nav>"
            "%s</body></html>\n") % (_html.escape(titre), _CSS, nav, corps)


def ecrire(doc: dict, dossier: str, formats=("md", "html", "csv")) -> list:
    """Ecrit donnees.json + les formats demandes ; renvoie la liste des fichiers."""
    import os
    os.makedirs(dossier, exist_ok=True)
    faits = []
    with open(os.path.join(dossier, "donnees.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
    faits.append("donnees.json")
    if "md" in formats:
        with open(os.path.join(dossier, "rapport.md"), "w", encoding="utf-8") as fh:
            fh.write(markdown(doc))
        faits.append("rapport.md")
    if "html" in formats:
        with open(os.path.join(dossier, "rapport.html"), "w", encoding="utf-8") as fh:
            fh.write(html(doc))
        faits.append("rapport.html")
    if "csv" in formats:
        with open(os.path.join(dossier, "resultats.csv"), "w", encoding="utf-8") as fh:
            fh.write(csv_resultats(doc))
        faits.append("resultats.csv")
        evs = doc.get("chronologie") or []
        if evs:
            with open(os.path.join(dossier, "chronologie.csv"), "w", encoding="utf-8") as fh:
                fh.write(csv_chronologie(evs))
            faits.append("chronologie.csv")
    return faits




