"""modules — collecteurs OSINT (pseudo, e-mail, domaine, IP, nom).

Tout passe par anonsocks (SOCKS5h Tor, DoH derriere le proxy). Aucune
source n'est interrogee en direct. Chaque resultat porte sa provenance
(URL demandee), son horodatage et un niveau de confiance.
"""
from __future__ import annotations

import concurrent.futures as cf
import datetime
import hashlib
import ipaddress
import re
import threading
import time
from urllib.parse import quote

from . import anonsocks, etats, fiabilite
from .anonsocks import ProxyError, doh, doh_records, request
from .sources import EXTRACTORS, USER_SITES

VERSION = "2.0.0"
_PACE_LOCK = threading.Lock()
_LAST_HIT: dict[str, float] = {}
PACE_SECONDS = 0.35


def utcnow() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pace(host: str) -> None:
    """Espacement minimal entre deux requetes vers le meme hote."""
    with _PACE_LOCK:
        last = _LAST_HIT.get(host, 0.0)
        now = time.monotonic()
        wait = PACE_SECONDS - (now - last)
        if wait > 0:
            time.sleep(wait)
        _LAST_HIT[host] = time.monotonic()


def _host_of(url: str) -> str:
    m = re.match(r"https?://([^/:]+)", url)
    return m.group(1) if m else url


def _cause_implicite(cause, note):
    """Devine la cause d'echec depuis la note si l'appelant ne l'a pas fournie."""
    if cause:
        return cause
    n = (note or "").lower()
    if "proxy" in n or "socks" in n:
        return "proxy"
    if "timed out" in n or "timeout" in n:
        return "timeout"
    if "ssl" in n or "certificate" in n:
        return "tls"
    if "name or service" in n or "nodename" in n or "gaierror" in n:
        return "resolution"
    if n.startswith("reseau") or n.startswith("réseau") or "connection" in n or "refused" in n:
        return "reseau"
    return None


def finding(source, categorie, verdict, confiance, resume="", champs=None,
            http=None, provenance=None, note=None, cause=None):
    """Ligne de resultat. `etat` (v2) est derive du verdict, de la confiance,
    du code HTTP et de la cause d'exception (voir osintlib.etats)."""
    etat = etats.depuis_verdict(verdict, confiance, http, _cause_implicite(cause, note))
    return {
        "categorie": categorie,
        "source": source,
        "source_id": fiabilite.source_id_depuis(source),
        "provenance": provenance or source,
        "verdict": verdict,
        "etat": etat,
        "confiance": confiance,
        "resume": resume,
        "http": http,
        "champs": champs or {},
        "note": note,
        "horodatage": utcnow(),
    }


def _get(url, headers=None, timeout=20.0, max_bytes=2_000_000):
    """GET via Tor + espacement par hote."""
    _pace(_host_of(url))
    return request(url, headers=headers, timeout=timeout, max_bytes=max_bytes)


# ==========================================================================
# 1. PSEUDO — enumeration sur sites publics (liste verifiee sous Tor)
# ==========================================================================
def _user_url(site, username):
    return site["url"].replace("{u}", quote(username, safe=""))


def _profile_url(site, username):
    tpl = site.get("profil")
    return tpl.replace("{u}", quote(username, safe="")) if tpl else None


def check_user_site(site, username, timeout=20.0):
    url = _user_url(site, username)
    cat = "pseudo"
    try:
        r = _get(url, headers=site.get("headers"), timeout=timeout)
    except ProxyError as e:
        return finding(url, cat, "indetermine", "faible", note="proxy: %s" % e)
    except OSError as e:
        return finding(url, cat, "indetermine", "faible", note="reseau: %s" % e)
    probe = site["probe"]
    conf = site.get("confiance", "moyenne")
    prof = _profile_url(site, username)
    extract = EXTRACTORS.get(site.get("extract", ""))
    j = r.json()
    if probe == "status":
        if r.status == 200:
            champs = extract(j, r.body, username) if extract else {}
            if prof:
                champs.setdefault("profil", prof)
            return finding(url, cat, "trouve", conf,
                           resume="compte existant (HTTP 200)", champs=champs, http=r.status,
                           provenance=prof or url)
        if r.status in site.get("absent", [404]):
            return finding(url, cat, "absent", conf, resume="HTTP %d" % r.status, http=r.status)
        return finding(url, cat, "indetermine", "faible", http=r.status,
                       note="HTTP %d (blocage ou limite probable)" % r.status)
    if probe == "json_list":
        items = j
        wrap = site.get("wrapper")
        if wrap:
            items = j.get(wrap) if isinstance(j, dict) else None
        if not isinstance(items, list):
            return finding(url, cat, "indetermine", "faible", http=r.status,
                           note="reponse non-JSON ou inattendue")
        field = site["match"]
        for item in items:
            if isinstance(item, dict) and str(item.get(field, "")).lower() == username.lower():
                champs = extract(item, r.body, username) if extract else {}
                if prof:
                    champs.setdefault("profil", prof)
                return finding(url, cat, "trouve", conf, resume="correspondance exacte du pseudonyme",
                               champs=champs, http=r.status, provenance=prof or url)
        return finding(url, cat, "absent", conf, resume="aucune correspondance exacte",
                       http=r.status)
    if probe == "keybase":
        if not isinstance(j, dict):
            return finding(url, cat, "indetermine", "faible", http=r.status, note="JSON absent")
        st = (j.get("status") or {}).get("code")
        if st != 0:
            return finding(url, cat, "indetermine", "faible", http=r.status,
                           note="lookup keybase: %s" % (j.get("status") or {}).get("desc"))
        them = j.get("them") or []
        if them and them[0]:
            champs = extract(j, r.body, username) if extract else {}
            if prof:
                champs.setdefault("profil", prof)
            return finding(url, cat, "trouve", conf, resume="compte keybase + preuves publiques",
                           champs=champs, http=r.status, provenance=prof or url)
        return finding(url, cat, "absent", conf, resume="pseudonyme inconnu de keybase",
                       http=r.status)
    if probe == "body":
        text = r.text()
        if site["marker"] in text:
            champs = extract(j, r.body, username) if extract else {}
            if prof:
                champs.setdefault("profil", prof)
            return finding(url, cat, "trouve", conf, resume="marqueur de profil present",
                           champs=champs, http=r.status, provenance=prof or url)
        if r.status == 200:
            return finding(url, cat, "absent", conf,
                           resume="page servie sans marqueur de profil", http=r.status)
        return finding(url, cat, "indetermine", "faible", http=r.status,
                       note="HTTP %d" % r.status)
    return finding(url, cat, "indetermine", "faible", note="sonde inconnue")


def module_username(username, timeout=20.0, workers=4):
    username = username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", username):
        raise ValueError("pseudo invalide (attendu: 1-64 caracteres [A-Za-z0-9._-])")
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(check_user_site, s, username, timeout) for s in USER_SITES]
        res = [f.result() for f in futs]
    order = {"trouve": 0, "indetermine": 1, "absent": 2}
    res.sort(key=lambda x: (order.get(x["verdict"], 3), x["source"]))
    counts = {}
    for x in res:
        k = x.get("etat") or x["verdict"]
        counts[k] = counts.get(k, 0) + 1
    return {"module": "username", "cible": username, "resultats": res,
            "synthese": "%d source(s) : %s" % (len(USER_SITES), ", ".join(
                "%s %d" % (etats.libelle(k), v) for k, v in sorted(counts.items())))}


# ==========================================================================
# 2. E-MAIL — gravatar + infrastructure DNS du domaine
# ==========================================================================
_MX_PROVIDERS = [
    ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365/Outlook"), ("protection.outlook.com", "Microsoft 365"),
    ("ovh.net", "OVH"), ("ovh.com", "OVH"), ("protonmail.ch", "Proton"),
    ("proton.me", "Proton"), ("zoho.com", "Zoho"), ("zoho.eu", "Zoho"),
    ("mailgun.org", "Mailgun"), ("gandi.net", "Gandi"), ("mxroute.com", "MXroute"),
    ("ionos.com", "IONOS"), ("kimsufi.com", "OVH"), ("infomaniak.ch", "Infomaniak"),
    ("scaleway.com", "Scaleway"), ("tutanota.de", "Tutanota"), ("mailbox.org", "mailbox.org"),
    ("yahoo.com", "Yahoo"), ("icloud.com", "Apple iCloud"), ("fastmail.com", "Fastmail"),
]


def _mx_provider(mx_hosts):
    for host in mx_hosts:
        h = host.lower().rstrip(".")
        for suffix, name in _MX_PROVIDERS:
            if h == suffix or h.endswith("." + suffix):
                return "%s (%s)" % (name, suffix)
    return None


def _strip_txt(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1].replace('" "', "")
    return v


def _dns_block(domain, timeout=15.0):
    out = []
    for rtype, cat in (("A", "dns"), ("AAAA", "dns"), ("MX", "dns"), ("NS", "dns"),
                       ("TXT", "dns"), ("CAA", "dns")):
        vals = doh_records(domain, rtype)
        if vals is None:
            out.append(finding("DoH %s %s" % (rtype, domain), cat, "indetermine", "faible",
                               note="DoH injoignable"))
            continue
        vals = [v.rstrip(".") if rtype in ("MX", "NS", "CNAME", "PTR") else v for v in vals]
        if rtype == "TXT":
            vals = [_strip_txt(v) for v in vals]
        out.append(finding("DoH %s %s" % (rtype, domain), cat,
                           "trouve" if vals else "absent",
                           "haute" if vals else "moyenne",
                           resume="%d enregistrement(s)" % len(vals),
                           champs={rtype: vals[:40]}))
    return out


def module_email(addr, timeout=20.0):
    addr = addr.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,63}", addr):
        raise ValueError("adresse e-mail invalide")
    local, domain = addr.rsplit("@", 1)
    md5 = hashlib.md5(addr.encode()).hexdigest()
    res = []
    # --- Gravatar (profil public declare par le titulaire) ---
    url = "https://gravatar.com/%s.json" % md5
    try:
        r = _get(url, headers={"Accept": "application/json"}, timeout=timeout)
        j = r.json()
        if r.status == 200 and isinstance(j, dict) and j.get("entry"):
            e = j["entry"][0]
            champs = {}
            for k in ("profileUrl", "displayName", "preferredUsername",
                      "currentLocation", "aboutMe", "jobTitle", "company",
                      "pronunciation", "pronouns"):
                if e.get(k):
                    champs[k] = e[k]
            acc = e.get("accounts") or []
            if acc:
                champs["comptes"] = [
                    {"service": a.get("shortname"), "pseudo": a.get("username"),
                     "url": a.get("url")} for a in acc[:25] if isinstance(a, dict)]
            links = e.get("urls") or []
            if links:
                champs["liens"] = [{"titre": u.get("title"), "url": u.get("value")}
                                   for u in links[:25] if isinstance(u, dict)]
            res.append(finding(url, "email", "trouve", "haute",
                               resume="profil Gravatar public associe a cette adresse",
                               champs=champs, http=r.status, provenance=champs.get("profileUrl")))
        elif r.status == 404:
            res.append(finding(url, "email", "absent", "haute",
                               resume="aucun profil Gravatar pour ce hachage", http=r.status))
        else:
            res.append(finding(url, "email", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "email", "indetermine", "faible", note="%s" % e))
    # --- Avatar (controle secondaire) ---
    url = "https://secure.gravatar.com/avatar/%s?d=404" % md5
    try:
        r = _get(url, timeout=timeout, max_bytes=100_000)
        verdict = "trouve" if r.status == 200 else ("absent" if r.status == 404 else "indetermine")
        res.append(finding(url, "email", verdict, "moyenne" if verdict != "indetermine" else "faible",
                           resume="avatar Gravatar %s" % ("present" if r.status == 200 else "absent"),
                           http=r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "email", "indetermine", "faible", note="%s" % e))
    # --- Infrastructure du domaine ---
    res.extend(_dns_block(domain, timeout))
    mx = None
    for f in res:
        if f["source"].startswith("DoH MX"):
            mx = f["champs"].get("MX") or []
    hosts = []
    for v in mx or []:
        parts = v.split()
        if len(parts) == 2:
            hosts.append(parts[1].rstrip("."))
    if hosts:
        prov = _mx_provider(hosts)
        res.append(finding("analyse MX", "email", "trouve", "haute",
                           resume="fournisseur probable: %s" % (prov or "inconnu"),
                           champs={"mx": hosts[:10], "fournisseur": prov}))
    # SPF / DMARC
    spf = []
    dmarc = []
    for f in res:
        if f["source"].startswith("DoH TXT"):
            spf = [t for t in (f["champs"].get("TXT") or []) if t.lower().startswith("v=spf1")]
    dm = doh_records("_dmarc." + domain, "TXT")
    if dm is not None:
        dmarc = [_strip_txt(t) for t in dm if "dmarc" in t.lower()]
    res.append(finding("DoH TXT _dmarc.%s" % domain, "email",
                       "trouve" if dmarc else "absent", "moyenne",
                       resume="politique DMARC %s" % ("presente" if dmarc else "absente"),
                       champs={"SPF": spf[:3], "DMARC": dmarc[:3]}))
    return {"module": "email", "cible": addr, "resultats": res,
            "synthese": "adresse %s, domaine %s" % (local, domain)}


# ==========================================================================
# 3. DOMAINE — DNS (DoH), RDAP, journaux de certificats, archive
# ==========================================================================
_DOMAIN_RE = re.compile(
    r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def _rdap_entities(d, roles_wanted):
    out = []

    def fn_of(e):
        vc = e.get("vcardArray")
        if isinstance(vc, list) and len(vc) > 1 and isinstance(vc[1], list):
            for item in vc[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    return item[3]
        return None

    def walk(ents):
        for e in ents or []:
            if not isinstance(e, dict):
                continue
            roles = e.get("roles") or []
            if any(r in roles for r in roles_wanted):
                name = fn_of(e) or e.get("handle")
                if name:
                    out.append(("%s: %s" % ("+".join(roles), name)))
            walk(e.get("entities"))
    walk(d.get("entities"))
    return out[:10]


def _rdap_get(url, timeout):
    _pace(_host_of(url))
    return request(url, headers={"Accept": "application/rdap+json, application/json"},
                   timeout=timeout)


def module_domaine(domain, timeout=20.0, with_http=False):
    domain = domain.strip().lower()
    domain = re.sub(r"^[a-z][a-z0-9+.-]*://", "", domain).split("/")[0].rstrip(".")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("domaine non convertible en punycode")
    if not _DOMAIN_RE.match(domain):
        raise ValueError("domaine invalide: %s" % domain)
    res = _dns_block(domain, timeout)
    soa = doh_records(domain, "SOA")
    if soa is not None:
        res.append(finding("DoH SOA %s" % domain, "dns", "trouve" if soa else "absent",
                           "moyenne", resume="autorite de zone", champs={"SOA": soa[:3]}))
    # --- RDAP ---
    url = "https://rdap.org/domain/%s" % domain
    try:
        r = _rdap_get(url, timeout)
        j = r.json()
        if r.status == 200 and isinstance(j, dict):
            events = {e.get("eventAction"): e.get("eventDate")
                      for e in (j.get("events") or []) if isinstance(e, dict)}
            champs = {
                "handle": j.get("handle"),
                "ldhName": j.get("ldhName"),
                "statuts": j.get("status"),
                "evenements": events,
                "serveurs_noms": [n.get("ldhName") for n in (j.get("nameservers") or [])
                                  if isinstance(n, dict)],
                "entites": _rdap_entities(j, ("registrar", "registrant", "administrative",
                                              "technical", "abuse")),
            }
            sec = j.get("secureDNS")
            if isinstance(sec, dict):
                champs["dnssec"] = sec.get("delegationSigned")
            res.append(finding(url, "domaine", "trouve", "haute",
                               resume="enregistrement %s (registraire: %s)" % (
                                   domain, (champs["entites"] or ["?"])[0]),
                               champs=champs, http=r.status, provenance=r.url))
        elif r.status == 404:
            res.append(finding(url, "domaine", "absent", "moyenne",
                               resume="aucun enregistrement RDAP", http=r.status))
        else:
            res.append(finding(url, "domaine", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "domaine", "indetermine", "faible", note="%s" % e))
    # --- Journaux de certificats (Certificate Transparency) ---
    url = ("https://api.certspotter.com/v1/issuances?domain=%s"
           "&include_subdomains=true&expand=dns_names" % domain)
    try:
        r = _get(url, headers={"Accept": "application/json"}, timeout=timeout)
        j = r.json()
        if r.status == 200 and isinstance(j, list):
            names = set()
            not_before = []
            for cert in j:
                if not isinstance(cert, dict):
                    continue
                if cert.get("not_before"):
                    not_before.append(cert["not_before"])
                for n in cert.get("dns_names") or []:
                    n = n.lower().lstrip("*.").rstrip(".")
                    if n == domain or n.endswith("." + domain):
                        names.add(n)
            lst = sorted(names)
            champs = {"nombre_certificats": len(j), "sous_domaines": lst[:200],
                      "plus_ancien": min(not_before) if not_before else None,
                      "plus_recent": max(not_before) if not_before else None}
            res.append(finding(url, "domaine", "trouve" if lst else "absent", "haute",
                               resume="%d nom(s) distinct(s) sur %d certificat(s)" % (
                                   len(lst), len(j)), champs=champs, http=r.status))
        else:
            res.append(finding(url, "domaine", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "domaine", "indetermine", "faible", note="%s" % e))
    # --- Archive web ---
    url = "https://archive.org/wayback/available?url=%s" % domain
    try:
        r = _get(url, headers={"Accept": "application/json"}, timeout=timeout)
        j = r.json()
        closest = ((j or {}).get("archived_snapshots") or {}).get("closest") if isinstance(j, dict) else None
        if r.status == 200 and closest:
            res.append(finding(url, "domaine", "trouve", "haute",
                               resume="instantane archive le %s" % closest.get("timestamp"),
                               champs={"dernier_instantane": closest}, http=r.status))
        elif r.status == 200:
            res.append(finding(url, "domaine", "absent", "moyenne",
                               resume="aucun instantane connu", http=r.status))
        else:
            res.append(finding(url, "domaine", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "domaine", "indetermine", "faible", note="%s" % e))
    # --- Optionnel : contact HTTP direct avec le site (actif, non passif) ---
    if with_http:
        url = "https://%s/" % domain
        try:
            r = _get(url, timeout=timeout, max_bytes=600_000)
            m = re.search(r"<title[^>]*>(.*?)</title>", r.text(), re.S | re.I)
            titre = " ".join(m.group(1).split())[:200] if m else None
            champs = {"http": r.status, "serveur": r.headers.get("server"),
                      "type_contenu": r.headers.get("content-type"),
                      "titre": titre}
            res.append(finding(url, "domaine", "information", "moyenne",
                               resume="page d'accueil: HTTP %d%s" % (
                                   r.status, " — " + titre if titre else ""),
                               champs=champs, http=r.status))
            sec_url = "https://%s/.well-known/security.txt" % domain
            r2 = _get(sec_url, timeout=timeout, max_bytes=200_000)
            if r2.status == 200:
                contacts = [l.strip() for l in r2.text().splitlines()
                            if l.lower().startswith("contact:")][:5]
                res.append(finding(sec_url, "domaine", "trouve", "haute",
                                   resume="security.txt publie", champs={"contacts": contacts},
                                   http=r2.status))
            else:
                res.append(finding(sec_url, "domaine", "absent", "moyenne",
                                   resume="pas de security.txt", http=r2.status))
        except (ProxyError, OSError) as e:
            res.append(finding(url, "domaine", "indetermine", "faible", note="%s" % e))
    return {"module": "domaine", "cible": domain, "resultats": res,
            "synthese": "domaine %s (%d sources)" % (domain, len(res))}


# ==========================================================================
# 4. IP — RDAP, PTR, prefixe/ASN, geolocalisation publique
# ==========================================================================
def module_ip(ip, timeout=20.0):
    a = ipaddress.ip_address(ip.strip())
    ip_s = str(a)
    res = []
    url = "https://rdap.org/ip/%s" % ip_s
    try:
        r = _rdap_get(url, timeout)
        j = r.json()
        if r.status == 200 and isinstance(j, dict):
            champs = {
                "handle": j.get("handle"), "reseau": j.get("name"),
                "pays": j.get("country"), "type": j.get("type"),
                "debut": j.get("startAddress"), "fin": j.get("endAddress"),
                "entites": _rdap_entities(j, ("registrant", "administrative", "abuse")),
            }
            res.append(finding(url, "ip", "trouve", "haute",
                               resume="bloc %s (%s)" % (j.get("name"), j.get("country")),
                               champs=champs, http=r.status, provenance=r.url))
        elif r.status == 404:
            res.append(finding(url, "ip", "absent", "moyenne",
                               resume="aucun enregistrement RDAP", http=r.status))
        else:
            res.append(finding(url, "ip", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "ip", "indetermine", "faible", note="%s" % e))
    ptr = doh_records(a.reverse_pointer, "PTR")
    if ptr is not None:
        res.append(finding("DoH PTR %s" % a.reverse_pointer, "dns",
                           "trouve" if ptr else "absent", "haute" if ptr else "moyenne",
                           resume="nom inverse: %s" % (ptr[0].rstrip(".") if ptr else "aucun"),
                           champs={"PTR": [p.rstrip(".") for p in ptr[:5]]}))
    url = "https://stat.ripe.net/data/prefix-overview/data.json?resource=%s" % ip_s
    try:
        r = _get(url, headers={"Accept": "application/json"}, timeout=timeout)
        j = r.json()
        data = (j or {}).get("data") if isinstance(j, dict) else None
        if r.status == 200 and isinstance(data, dict):
            asns = [{"asn": x.get("asn"), "titulaire": x.get("holder")}
                    for x in (data.get("asns") or []) if isinstance(x, dict)]
            res.append(finding(url, "ip", "trouve" if asns else "absent", "haute",
                               resume="prefixe %s, AS %s" % (
                                   data.get("resource"),
                                   ", ".join("AS%s %s" % (x["asn"], x["titulaire"]) for x in asns)),
                               champs={"prefixe": data.get("resource"), "asns": asns,
                                       "longueurs_prefixe": data.get("prefix_lengths")},
                               http=r.status))
        else:
            res.append(finding(url, "ip", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "ip", "indetermine", "faible", note="%s" % e))
    url = "https://ipinfo.io/%s/json" % ip_s
    try:
        r = _get(url, headers={"Accept": "application/json"}, timeout=timeout)
        j = r.json()
        if r.status == 200 and isinstance(j, dict) and j.get("ip"):
            champs = {k: j.get(k) for k in ("hostname", "city", "region", "country",
                                            "org", "loc", "timezone", "anycast") if j.get(k)}
            res.append(finding(url, "ip", "trouve", "moyenne",
                               resume="%s, %s (%s)" % (j.get("city"), j.get("region"),
                                                      j.get("org")),
                               champs=champs, http=r.status))
        elif r.status == 429:
            res.append(finding(url, "ip", "indetermine", "faible", http=r.status,
                               note="quota ipinfo (429) depuis cette sortie Tor"))
        else:
            res.append(finding(url, "ip", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "ip", "indetermine", "faible", note="%s" % e))
    if all(f["verdict"] != "trouve" for f in res if "ipinfo" in f["source"]):
        url = "https://api.iplocation.net/?ip=%s" % ip_s
        try:
            r = _get(url, headers={"Accept": "application/json"}, timeout=timeout)
            j = r.json()
            if r.status == 200 and isinstance(j, dict) and j.get("ip"):
                res.append(finding(url, "ip", "trouve", "faible",
                                   resume="%s / %s" % (j.get("country_name"), j.get("isp")),
                                   champs=_pick_json(j, "country_code2", "country_name", "isp"),
                                   http=r.status))
        except (ProxyError, OSError):
            pass
    return {"module": "ip", "cible": ip_s, "resultats": res,
            "synthese": "adresse %s (%d sources)" % (ip_s, len(res))}


def _pick_json(j, *keys):
    return {k: j[k] for k in keys if isinstance(j, dict) and j.get(k)}


# ==========================================================================
# 5. NOM — entites publiques (Wikidata, Wikipedia) ; pas d'identification
# ==========================================================================
# En-tetes « outil declare » : Wikimedia (Wikidata) repond 429 a un User-Agent
# de navigateur ; sa politique exige un User-Agent identifiable.
_UA_API = {"Accept": "application/json", "User-Agent": "osint-anon/2.0 (OSINT pack; local)"}


def module_nom(nom, timeout=20.0):
    q = " ".join(nom.split())
    if len(q) < 2:
        raise ValueError("nom trop court")
    res = []
    url = ("https://www.wikidata.org/w/api.php?action=wbsearchentities&search=%s"
           "&language=fr&uselang=fr&limit=8&format=json" % quote(q))
    try:
        r = _get(url, headers=_UA_API, timeout=timeout)
        j = r.json()
        hits = (j or {}).get("search") if isinstance(j, dict) else None
        if r.status == 200 and isinstance(hits, list):
            cand = [{"id": h.get("id"), "libelle": h.get("label"),
                     "description": h.get("description"),
                     "url": h.get("concepturi")} for h in hits if isinstance(h, dict)]
            res.append(finding(url, "nom", "trouve" if cand else "absent", "moyenne",
                               resume="%d entite(s) publique(s) candidate(s)" % len(cand),
                               champs={"candidats": cand}, http=r.status,
                               note="homonymie possible: recouper avant toute conclusion"))
        else:
            res.append(finding(url, "nom", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "nom", "indetermine", "faible", note="%s" % e))
    url = ("https://fr.wikipedia.org/w/api.php?action=opensearch&search=%s"
           "&limit=8&format=json" % quote(q))
    try:
        r = _get(url, headers=_UA_API, timeout=timeout)
        j = r.json()
        if r.status == 200 and isinstance(j, list) and len(j) >= 4:
            champs = {"pages": [{"titre": t, "url": u} for t, u in zip(j[1], j[3])]}
            res.append(finding(url, "nom", "trouve" if j[1] else "absent", "moyenne",
                               resume="%d page(s) Wikipedia FR" % len(j[1]),
                               champs=champs, http=r.status))
        else:
            res.append(finding(url, "nom", "indetermine", "faible", http=r.status,
                               note="HTTP %d" % r.status))
    except (ProxyError, OSError) as e:
        res.append(finding(url, "nom", "indetermine", "faible", note="%s" % e))
    return {"module": "nom", "cible": q, "resultats": res,
            "synthese": "candidats publics pour « %s »" % q}
