# ============================================================
#  Audit de sécurité de site web
#  Étape 1 : vérifier le HTTPS
#  Étape 2 : lire le certificat SSL
#  Étape 3 : contrôler les en-têtes de sécurité
#  Étape 4 : inspecter les cookies
#  Étape 5 : calculer une note de A à F
# ============================================================

import http.client  # module intégré à Python pour parler aux sites web
import sys          # module intégré pour lire ce qu'on tape après "python audit.py"
import socket       # module intégré pour ouvrir une connexion réseau "brute"
import ssl          # module intégré pour le chiffrement et les certificats
from datetime import datetime, timezone  # pour manipuler les dates


def verifier_https(domaine):
    """Vérifie si le site répond en HTTPS et si sa version HTTP redirige vers HTTPS."""
    resultat = {"https_ok": False, "redirection": False}

    # --- 1. Le site répond-il en HTTPS (connexion chiffrée) ? ---
    try:
        connexion = http.client.HTTPSConnection(domaine, timeout=10)
        connexion.request("GET", "/")
        reponse = connexion.getresponse()
        resultat["https_ok"] = True
        resultat["code"] = reponse.status  # 200 = OK, 404 = page introuvable...
        connexion.close()
    except ssl.SSLCertVerificationError as erreur:
        resultat["erreur_https"] = erreur.verify_message  # message court et lisible
    except Exception as erreur:
        resultat["erreur_https"] = str(erreur)

    # --- 2. La version HTTP (non chiffrée) finit-elle par renvoyer vers HTTPS ? ---
    # Certains sites redirigent en plusieurs fois (ex : http://site.fr -> http://www.site.fr -> https://www.site.fr)
    # On suit donc la chaîne, 5 redirections maximum.
    try:
        hote, chemin = domaine, "/"
        for _ in range(5):
            connexion = http.client.HTTPConnection(hote, timeout=10)
            connexion.request("GET", chemin)
            reponse = connexion.getresponse()
            destination = reponse.getheader("Location", "")
            connexion.close()

            if reponse.status not in (301, 302, 307, 308) or not destination:
                break  # plus de redirection : on n'est jamais passé en HTTPS
            if destination.startswith("https://"):
                resultat["redirection"] = True
                break
            # Redirection vers une autre adresse encore en http:// : on la suit
            if destination.startswith("http://"):
                reste = destination[len("http://"):]
                hote = reste.split("/")[0]
                chemin = "/" + reste.split("/", 1)[1] if "/" in reste else "/"
            else:
                chemin = destination
    except Exception as erreur:
        resultat["erreur_http"] = str(erreur)

    return resultat


def verifier_certificat(domaine):
    """Lit le certificat SSL du site : émetteur, date d'expiration, version TLS."""
    resultat = {"valide": False}
    contexte = ssl.create_default_context()  # réglages de sécurité recommandés par Python

    try:
        # On ouvre une connexion sur le port 443 (celui du HTTPS)...
        with socket.create_connection((domaine, 443), timeout=10) as sock:
            # ... puis on la "chiffre" : c'est ici que le certificat est vérifié
            with contexte.wrap_socket(sock, server_hostname=domaine) as connexion_ssl:
                certificat = connexion_ssl.getpeercert()
                resultat["protocole"] = connexion_ssl.version()  # ex : "TLSv1.3"

        # Date d'expiration : on la convertit en vraie date, puis on compte les jours restants
        expiration = datetime.fromtimestamp(ssl.cert_time_to_seconds(certificat["notAfter"]), timezone.utc)
        resultat["expiration"] = expiration
        resultat["jours_restants"] = (expiration - datetime.now(timezone.utc)).days

        # Émetteur : le certificat le range sous forme de liste, on le transforme en dictionnaire
        emetteur = dict(element[0] for element in certificat["issuer"])
        resultat["emetteur"] = emetteur.get("organizationName", emetteur.get("commonName", "inconnu"))

        resultat["valide"] = True

    except ssl.SSLCertVerificationError as erreur:
        resultat["erreur"] = erreur.verify_message  # message court, ex : "certificate has expired"
    except Exception as erreur:
        resultat["erreur"] = str(erreur)

    return resultat


# Les en-têtes de sécurité à vérifier : nom, importance, explication simple
ENTETES_SECURITE = [
    ("Strict-Transport-Security", "haute",   "Oblige le navigateur à toujours utiliser HTTPS (HSTS)"),
    ("Content-Security-Policy",   "haute",   "Limite les scripts autorisés : bloque les injections de code (XSS)"),
    ("X-Frame-Options",           "moyenne", "Empêche d'afficher le site dans une autre page (clickjacking)"),
    ("X-Content-Type-Options",    "moyenne", "Empêche le navigateur de deviner le type des fichiers"),
    ("Referrer-Policy",           "faible",  "Limite les informations envoyées aux autres sites"),
    ("Permissions-Policy",        "faible",  "Contrôle l'accès à la caméra, au micro, à la position..."),
]

# Les en-têtes qui révèlent la technologie utilisée (utile à un pirate pour cibler une faille)
ENTETES_BAVARDS = ["Server", "X-Powered-By", "X-AspNet-Version"]


def recuperer_entetes(domaine):
    """Charge la page d'accueil en HTTPS (en suivant les redirections).
    Renvoie le domaine final, ses en-têtes et la liste de tous les cookies reçus en chemin."""
    chemin = "/"
    cookies = []
    for _ in range(5):  # 5 redirections maximum, pour éviter de tourner en rond
        connexion = http.client.HTTPSConnection(domaine, timeout=10)
        connexion.request("GET", chemin, headers={"User-Agent": "AuditSecurite/1.0"})
        reponse = connexion.getresponse()
        entetes = dict(reponse.getheaders())
        # get_all récupère TOUS les en-têtes Set-Cookie, pas seulement le dernier
        cookies += reponse.msg.get_all("Set-Cookie") or []
        connexion.close()

        destination = reponse.getheader("Location")
        if reponse.status in (301, 302, 307, 308) and destination:
            # La redirection peut viser un autre domaine (ex : www.) ou une autre page
            if destination.startswith("https://"):
                reste = destination[len("https://"):]
                domaine = reste.split("/")[0]
                chemin = "/" + reste.split("/", 1)[1] if "/" in reste else "/"
            else:
                chemin = destination
            continue
        return domaine, entetes, cookies

    return domaine, entetes, cookies


def verifier_entetes(domaine):
    """Indique quels en-têtes de sécurité sont présents, absents, et lesquels en disent trop."""
    resultat = {"presents": [], "absents": [], "fuites": []}
    try:
        domaine_final, entetes, _ = recuperer_entetes(domaine)  # _ : les cookies ne servent pas ici
    except Exception as erreur:
        resultat["erreur"] = str(erreur)
        return resultat

    # Les noms d'en-têtes ne tiennent pas compte des majuscules : on met tout en minuscules
    entetes = {nom.lower(): valeur for nom, valeur in entetes.items()}
    resultat["domaine_final"] = domaine_final

    for nom, importance, explication in ENTETES_SECURITE:
        if nom.lower() in entetes:
            resultat["presents"].append((nom, entetes[nom.lower()]))
        else:
            resultat["absents"].append((nom, importance, explication))

    for nom in ENTETES_BAVARDS:
        valeur = entetes.get(nom.lower())
        # Un numéro de version (un chiffre) dans la valeur, c'est une vraie fuite d'information
        if valeur and any(caractere.isdigit() for caractere in valeur):
            resultat["fuites"].append((nom, valeur))

    return resultat


def analyser_cookie(ligne):
    """Découpe un en-tête Set-Cookie et vérifie ses 3 protections."""
    # Exemple : "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"
    morceaux = [m.strip() for m in ligne.split(";")]
    nom = morceaux[0].split("=")[0]
    options = [m.lower() for m in morceaux[1:]]  # tout ce qui suit le nom et la valeur

    samesite = "absent"
    for option in options:
        if option.startswith("samesite="):
            samesite = option.split("=")[1]  # "strict", "lax" ou "none"

    secure = "secure" in options
    return {
        "nom": nom,
        "secure": secure,
        "httponly": "httponly" in options,
        "samesite": samesite,
        # SameSite=None sans Secure est refusé par les navigateurs modernes : c'est une erreur
        "samesite_ok": samesite in ("strict", "lax") or (samesite == "none" and secure),
    }


def verifier_cookies(domaine):
    """Récupère tous les cookies déposés par le site et analyse chacun d'eux."""
    try:
        _, _, cookies = recuperer_entetes(domaine)
    except Exception as erreur:
        return {"erreur": str(erreur), "cookies": []}
    return {"cookies": [analyser_cookie(ligne) for ligne in cookies]}


# Points accordés à chaque en-tête selon son importance
POINTS_IMPORTANCE = {"haute": 12, "moyenne": 6, "faible": 3}

# Seuils des notes : il faut au moins ce score pour obtenir la lettre
BAREME_LETTRES = [(90, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E"), (0, "F")]


def calculer_note(https, certificat, entetes, cookies):
    """Transforme les résultats des 4 étapes en un score sur 100 et une lettre de A à F."""
    details = []  # chaque ligne : (catégorie, points obtenus, points maximum)

    # --- HTTPS : 30 points ---
    pts = (20 if https["https_ok"] else 0) + (10 if https["redirection"] else 0)
    details.append(("HTTPS", pts, 30))

    # --- Certificat : 20 points ---
    pts = 0
    if certificat["valide"]:
        pts += 12
        if certificat["jours_restants"] >= 30:
            pts += 3
        pts += {"TLSv1.3": 5, "TLSv1.2": 3}.get(certificat["protocole"], 0)
    details.append(("Certificat", pts, 20))

    # --- En-têtes : 42 points ---
    pts = 0
    if "erreur" not in entetes:
        pts = 42 - sum(POINTS_IMPORTANCE[importance] for _, importance, _ in entetes["absents"])
    details.append(("En-têtes de sécurité", pts, 42))

    # --- Cookies : 8 points, moins 2 par protection manquante ---
    # "Pas pu vérifier" ne veut pas dire "tout va bien" : en cas d'erreur, 0 point
    if "erreur" in cookies:
        details.append(("Cookies", 0, 8))
    else:
        manquants = sum(
            (not ck["secure"]) + (not ck["httponly"]) + (not ck["samesite_ok"])
            for ck in cookies["cookies"]
        )
        details.append(("Cookies", max(0, 8 - 2 * manquants), 8))

    # --- Malus : -5 par version de logiciel révélée ---
    malus = 5 * len(entetes.get("fuites", []))
    if malus:
        details.append(("Fuites d'information", -malus, 0))

    score = max(0, sum(points for _, points, _ in details))

    # La première lettre dont le seuil est atteint est la bonne
    lettre = next(l for seuil, l in BAREME_LETTRES if score >= seuil)

    # Règles éliminatoires : une connexion non sûre, c'est F quoi qu'il arrive
    raison_f = None
    if not https["https_ok"]:
        raison_f = "le site ne répond pas correctement en HTTPS"
    elif not certificat["valide"]:
        raison_f = "le certificat SSL n'est pas valide"
    if raison_f:
        lettre = "F"

    return {"score": score, "lettre": lettre, "details": details, "raison_f": raison_f}


# Ce bloc ne s'exécute que si on lance directement ce fichier
if __name__ == "__main__":
    if len(sys.argv) > 1:
        domaine = sys.argv[1]
    else:
        domaine = input("Site à auditer (ex : badssl.com) : ")

    # On nettoie ce que l'utilisateur a tapé : "https://site.fr/" devient "site.fr"
    domaine = domaine.strip().replace("https://", "").replace("http://", "").split("/")[0]

    print(f"\nAudit de {domaine}")
    print("-" * 40)

    r = verifier_https(domaine)

    if r["https_ok"]:
        print(f"✅ Le site répond en HTTPS (code {r['code']})")
    else:
        print("❌ Le site ne répond pas en HTTPS :", r.get("erreur_https"))

    if r["redirection"]:
        print("✅ La version HTTP redirige vers HTTPS")
    else:
        print("❌ La version HTTP ne redirige pas vers HTTPS")

    # --- Étape 2 : le certificat ---
    print("\nCertificat SSL")
    print("-" * 40)
    c = verifier_certificat(domaine)

    if not c["valide"]:
        print("❌ Certificat refusé :", c.get("erreur"))
    else:
        print(f"✅ Certificat valide, délivré par {c['emetteur']}")

        date = c["expiration"].strftime("%d/%m/%Y")
        jours = c["jours_restants"]
        if jours < 0:
            print(f"❌ Expiré depuis le {date}")
        elif jours < 30:
            print(f"⚠️  Expire bientôt : le {date} (dans {jours} jours)")
        else:
            print(f"✅ Expire le {date} (dans {jours} jours)")

        protocole = c["protocole"]
        if protocole == "TLSv1.3":
            print(f"✅ Chiffrement {protocole} (le plus récent)")
        elif protocole == "TLSv1.2":
            print(f"✅ Chiffrement {protocole} (correct)")
        else:
            print(f"❌ Chiffrement {protocole} (obsolète et dangereux)")

    # --- Étape 3 : les en-têtes de sécurité ---
    print("\nEn-têtes de sécurité")
    print("-" * 40)
    e = verifier_entetes(domaine)

    if "erreur" in e:
        print("❌ Impossible de lire les en-têtes :", e["erreur"])
    else:
        if e["domaine_final"] != domaine:
            print(f"(redirigé vers {e['domaine_final']})")
        for nom, valeur in e["presents"]:
            apercu = valeur if len(valeur) <= 50 else valeur[:47] + "..."
            print(f"✅ {nom} : {apercu}")
        for nom, importance, explication in e["absents"]:
            symbole = "❌" if importance == "haute" else "⚠️ "
            print(f"{symbole} {nom} absent (importance {importance})")
            print(f"     → {explication}")
        for nom, valeur in e["fuites"]:
            print(f"⚠️  {nom} révèle la technologie : « {valeur} »")
        if not e["fuites"]:
            print("✅ Aucune version de logiciel révélée")

    # --- Étape 4 : les cookies ---
    print("\nCookies")
    print("-" * 40)
    k = verifier_cookies(domaine)

    if "erreur" in k:
        print("❌ Impossible de lire les cookies :", k["erreur"])
    elif not k["cookies"]:
        print("✅ Aucun cookie déposé à l'arrivée sur le site")
    else:
        for ck in k["cookies"]:
            ok = ck["secure"] and ck["httponly"] and ck["samesite_ok"]
            symbole = "✅" if ok else "⚠️ "
            details = (
                f"Secure {'✓' if ck['secure'] else '✗'} · "
                f"HttpOnly {'✓' if ck['httponly'] else '✗'} · "
                f"SameSite {ck['samesite'] if ck['samesite_ok'] else ck['samesite'] + ' ✗'}"
            )
            print(f"{symbole} {ck['nom']} : {details}")

    # --- Étape 5 : la note finale ---
    n = calculer_note(r, c, e, k)
    print("\n" + "=" * 40)
    print(f"   NOTE FINALE : {n['lettre']}   ({n['score']}/100)")
    print("=" * 40)
    for categorie, points, maximum in n["details"]:
        if maximum:
            barre = "█" * round(10 * max(points, 0) / maximum) + "░" * (10 - round(10 * max(points, 0) / maximum))
            print(f"{categorie:<22} {barre} {points:>3}/{maximum}")
        else:
            print(f"{categorie:<22} {'':10} {points:>3}")
    if n["raison_f"]:
        print(f"\n⛔ Note F d'office : {n['raison_f']}.")

    # --- Étape 6 : le rapport HTML ---
    from rapport import generer_rapport  # notre deuxième fichier, rapport.py
    chemin = generer_rapport(domaine, r, c, e, k, n)
    print(f"\n📄 Rapport enregistré : {chemin}")
