"""sources — declarations des sources publiques et de leurs analyseurs.

Chaque entree a ete verifiee le 20/12/2026 via Tor (socks5h
127.0.0.1:9052) : un nom EXISTANT et un nom ABSENT ont ete testes pour
distinguer une source exploitable (200/404, JSON, marqueur) d'une source
bloquee par Tor (403/429 -> verdict "indetermine").

Pour ajouter une source : ajouter une ligne dans USER_SITES (et, si besoin,
un analyseur ci-dessous) puis relancer `osint.py verifier`.
"""
from __future__ import annotations

# --------------------------------------------------------------------------
# Analyseurs d'extraction (champs publics utiles, rien d'inventé)
# --------------------------------------------------------------------------

def _clean(v):
    if isinstance(v, str):
        v = " ".join(v.split())
        return v[:300] if v else None
    return v


def _pick(d, *keys):
    out = {}
    if not isinstance(d, dict):
        return out
    for k in keys:
        v = d.get(k)
        if v not in (None, "", [], {}):
            out[k] = _clean(v) if isinstance(v, str) else v
    return out


def extract_github(j, body, u):
    if not isinstance(j, dict):
        return {}
    out = _pick(j, "login", "name", "company", "blog", "location", "email",
                "twitter_username", "bio", "created_at", "updated_at",
                "public_repos", "public_gists", "followers", "following",
                "avatar_url", "html_url", "hireable")
    return out


def extract_gitlab(j, body, u):
    return _pick(j, "username", "name", "state", "web_url", "avatar_url",
                 "created_at", "bio", "location", "public_email", "organization")


def extract_codeberg(j, body, u):
    return _pick(j, "login", "full_name", "email", "website", "location",
                 "description", "created", "restricted", "active")


def extract_keybase(j, body, u):
    if not isinstance(j, dict):
        return {}
    them = j.get("them") or []
    if not them or not isinstance(them, list) or not them[0]:
        return {}
    t = them[0]
    out = {}
    basics = t.get("basics") or {}
    profile = t.get("profile") or {}
    out.update(_pick(basics, "username_cased", "ctime"))
    out.update(_pick(profile, "full_name", "location", "bio", "guessed_location"))
    proofs = []
    for p in (t.get("proofs_summary") or {}).get("all", []) or []:
        nm = p.get("nametag")
        pt = p.get("proof_type")
        if nm and pt:
            proofs.append("%s:%s" % (pt, nm))
    if proofs:
        out["preuves_externes"] = proofs[:25]
    dev = t.get("devices") or {}
    if isinstance(dev, dict) and dev.get("device_names"):
        out["appareils"] = [d.get("name") for d in dev["device_names"] if d.get("name")][:10]
    if isinstance(dev, dict) and dev.get("revoked_names"):
        pass
    return out


def extract_launchpad(j, body, u):
    return _pick(j, "name", "displayname", "is_team", "mugshot",
                 "date_created", "date_last_updated", "description",
                 "homepage_url", "web_service_url", "wiki_url", "self_link")


def extract_mastodon(j, body, u):
    return _pick(j, "username", "acct", "display_name", "note", "url",
                 "created_at", "followers_count", "following_count",
                 "statuses_count", "bot", "locked")


def extract_dockerhub(j, body, u):
    return _pick(j, "username", "full_name", "location", "company", "profile_url",
                 "date_joined", "gravatar_url", "type")


def extract_huggingface(j, body, u):
    if not isinstance(j, dict):
        return {}
    out = _pick(j, "user", "name", "fullname", "isPro", "avatarUrl")
    out.update(_pick(j, "numModels", "numDatasets", "numSpaces", "numLikes"))
    d = j.get("details") or {}
    out.update(_pick(d, "email", "location", "website"))
    if isinstance(d.get("social"), list) and d["social"]:
        out["reseaux"] = [(_pick(s, "type") or {}).get("type") or s.get("type")
                          for s in d["social"] if isinstance(s, dict)][:10]
    return out


def extract_crates(j, body, u):
    out = _pick(j, "login", "name", "url", "avatar")
    return out


def extract_bluesky(j, body, u):
    return _pick(j, "did", "handle", "displayName", "description", "avatar",
                 "createdAt", "indexedAt")


def extract_stackexchange(j, body, u):
    return _pick(j, "display_name", "reputation", "user_type", "link",
                 "website_url", "location", "creation_date", "account_id")


def _regex1(pattern, text):
    import re
    m = re.search(pattern, text or "", re.S)
    if not m:
        return None
    return _clean(m.group(1)) if m.groups() else _clean(m.group(0))


def extract_telegram(j, body, u):
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else (body or "")
    out = {}
    t = _regex1(r'tgme_page_title"[^>]*>\s*<span[^>]*>([^<]{1,120})<', text) \
        or _regex1(r'tgme_page_title"[^>]*>([^<]{1,120})<', text)
    if t:
        out["titre"] = t
    extra = _regex1(r'tgme_page_extra"[^>]*>([^<]{1,120})<', text)
    if extra:
        out["detail"] = extra
    desc = _regex1(r'tgme_page_description"[^>]*>(.{1,300}?)</div>', text)
    if desc:
        out["description"] = desc
    return out


def extract_steam(j, body, u):
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else (body or "")
    out = {}
    for tag, key in (("steamID64", "steamID64"), ("steamID", "steamID"),
                     ("stateMessage", "etat"), ("privacyState", "confidentialite"),
                     ("visibilityState", "visibilite"), ("realname", "nom_reel"),
                     ("summary", "resume"), ("location", "localisation")):
        v = _regex1(r"<%s>(?:<!\[CDATA\[)?(.{0,300}?)(?:\]\]>)?</%s>" % (tag, tag), text)
        if v:
            out[key] = v
    return out


def extract_youtube(j, body, u):
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else ""
    out = {}
    t = _regex1(r'"channelMetadataRenderer":\{"title":"([^"]{1,120})"', text) \
        or _regex1(r'<meta property="og:title" content="([^"]{1,120})"', text)
    if t:
        out["titre"] = t
    return out


EXTRACTORS = {
    "github": extract_github, "gitlab": extract_gitlab, "codeberg": extract_codeberg,
    "keybase": extract_keybase, "launchpad": extract_launchpad,
    "mastodon": extract_mastodon, "dockerhub": extract_dockerhub,
    "huggingface": extract_huggingface, "crates": extract_crates,
    "bluesky": extract_bluesky, "stackexchange": extract_stackexchange,
    "telegram": extract_telegram, "steam": extract_steam, "youtube": extract_youtube,
}

# --------------------------------------------------------------------------
# Sites d'enumeration de pseudo (verifies le 20/12/2026 sous Tor)
#   probe: "status"     -> found si 200 ; absent si [absent] ; autre = indetermine
#          "json_list"  -> liste JSON ; found si un element correspond a `match`
#          "keybase"    -> JSON lookup keybase (status.code + them[0])
#          "body"       -> found si `marker` present dans le corps
# --------------------------------------------------------------------------
USER_SITES = [
    {"id": "github", "label": "GitHub",
     "url": "https://api.github.com/users/{u}",
     "headers": {"Accept": "application/vnd.github+json"},
     "probe": "status", "absent": [404], "extract": "github",
     "profil": "https://github.com/{u}", "confiance": "haute"},
    {"id": "gitlab", "label": "GitLab.com",
     "url": "https://gitlab.com/api/v4/users?username={u}",
     "probe": "json_list", "match": "username", "extract": "gitlab",
     "profil": "https://gitlab.com/{u}", "confiance": "haute"},
    {"id": "codeberg", "label": "Codeberg",
     "url": "https://codeberg.org/api/v1/users/{u}",
     "probe": "status", "absent": [404], "extract": "codeberg",
     "profil": "https://codeberg.org/{u}", "confiance": "haute"},
    {"id": "keybase", "label": "Keybase",
     "url": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}",
     "probe": "keybase", "extract": "keybase",
     "profil": "https://keybase.io/{u}", "confiance": "haute"},
    {"id": "launchpad", "label": "Launchpad",
     "url": "https://api.launchpad.net/1.0/~{u}",
     "probe": "status", "absent": [404], "extract": "launchpad",
     "profil": "https://launchpad.net/~{u}", "confiance": "haute"},
    {"id": "mastodon", "label": "Mastodon (mastodon.social)",
     "url": "https://mastodon.social/api/v1/accounts/lookup?acct={u}",
     "probe": "status", "absent": [404], "extract": "mastodon",
     "profil": "https://mastodon.social/@{u}", "confiance": "haute"},
    {"id": "dockerhub", "label": "Docker Hub",
     "url": "https://hub.docker.com/v2/users/{u}/",
     "probe": "status", "absent": [404], "extract": "dockerhub",
     "profil": "https://hub.docker.com/u/{u}", "confiance": "moyenne"},
    {"id": "huggingface", "label": "Hugging Face",
     "url": "https://huggingface.co/api/users/{u}/overview",
     "probe": "status", "absent": [404], "extract": "huggingface",
     "profil": "https://huggingface.co/{u}", "confiance": "haute"},
    {"id": "crates", "label": "crates.io",
     "url": "https://crates.io/api/v1/users/{u}",
     "probe": "status", "absent": [404], "extract": "crates",
     "profil": "https://crates.io/users/{u}", "confiance": "haute"},
    {"id": "bluesky", "label": "Bluesky",
     "url": "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}",
     "probe": "status", "absent": [400], "extract": "bluesky",
     "profil": "https://bsky.app/profile/{u}", "confiance": "moyenne"},
    {"id": "stackexchange", "label": "Stack Overflow",
     "url": "https://api.stackexchange.com/2.3/users?inname={u}&site=stackoverflow",
     "probe": "json_list", "wrapper": "items", "match": "display_name",
     "extract": "stackexchange",
     "profil": None, "confiance": "moyenne"},
    {"id": "telegram", "label": "Telegram",
     "url": "https://t.me/{u}",
     "probe": "body", "marker": "tgme_page_title", "extract": "telegram",
     "profil": "https://t.me/{u}", "confiance": "moyenne"},
    {"id": "steam", "label": "Steam",
     "url": "https://steamcommunity.com/id/{u}/?xml=1",
     "probe": "body", "marker": "<profile>", "extract": "steam",
     "profil": "https://steamcommunity.com/id/{u}", "confiance": "moyenne"},
    {"id": "youtube", "label": "YouTube",
     "url": "https://www.youtube.com/@{u}",
     "probe": "status", "absent": [404], "extract": "youtube",
     "profil": "https://www.youtube.com/@{u}", "confiance": "moyenne"},
]

# --------------------------------------------------------------------------
# Services d'infrastructure (domaine / IP / e-mail) — tous verifies sous Tor
# --------------------------------------------------------------------------
ENDPOINTS = {
    "tor_check": "https://check.torproject.org/api/ip",
    "doh": ["https://cloudflare-dns.com/dns-query (Accept: application/dns-json)",
            "https://dns.google/resolve (repli)"],
    "rdap_domaine": "https://rdap.org/domain/{d}  (redirection suivie vers le registre)",
    "rdap_ip": "https://rdap.org/ip/{ip}",
    "ct": "https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names",
    "wayback": "https://archive.org/wayback/available?url={d}",
    "prefix_asn": "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}",
    "geo_ip": "https://ipinfo.io/{ip}/json",
    "geo_ip2": "https://api.iplocation.net/?ip={ip}",
    "gravatar": "https://gravatar.com/{md5}.json",
    "gravatar_avatar": "https://secure.gravatar.com/avatar/{md5}?d=404",
    "wikidata": "https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}&language=fr&uselang=fr&limit=8&format=json",
    "wikipedia": "https://fr.wikipedia.org/w/api.php?action=opensearch&search={q}&limit=8&format=json",
}

# Sources volontairement ECARTEES (bloquees par Tor ou inexploitables, mesure du 20/12/2026)
ECARTEES = {
    "crt.sh": "timeout (>20 s) sous Tor -> remplace par certspotter",
    "reddit": "403 (blocage Tor)",
    "medium": "403 (blocage Tor)",
    "npmjs": "403/401 (blocage Tor)",
    "hn.algolia.com": "403 (Cloudflare)",
    "hacker-news.firebaseio.com": "connexion refusee sous Tor",
    "pypi.org/user": "faux positif (200 pour un pseudo inexistant)",
    "about.me": "faux positif (404 pour tous)",
    "keyoxide.org": "page identique pour existant/absent",
    "habr.com": "403 (blocage Tor)",
    "ipwho.is": "429 (quota par sortie Tor) -> remplace par ipinfo/iplocation",
    "bitbucket.org": "405 sur l'API utilisateur",
    "rubygems.org": "404 constant (pseudo non teste valide)",
}
