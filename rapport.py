# ============================================================
#  Audit de sécurité de site web
#  Étape 6 : générer un rapport HTML
# ============================================================

import html          # module intégré : sécurise le texte avant de l'insérer dans une page
import os            # module intégré : manipuler les dossiers et fichiers
import webbrowser    # module intégré : ouvrir une page dans le navigateur
from datetime import datetime

# Couleur de chaque note
COULEURS = {"A": "#16a34a", "B": "#65a30d", "C": "#ca8a04", "D": "#ea580c", "E": "#dc2626", "F": "#991b1b"}

# Conseil de correction pour chaque problème, en langage simple
CONSEILS = {
    "https": "Installer un certificat SSL gratuit (Let's Encrypt), proposé par la plupart des hébergeurs en un clic.",
    "redirection": "Rediriger automatiquement toutes les adresses http:// vers https:// (réglage de l'hébergeur ou fichier .htaccess).",
    "expiration": "Activer le renouvellement automatique du certificat chez l'hébergeur.",
    "tls": "Désactiver les anciennes versions TLS 1.0 et 1.1 dans la configuration du serveur.",
    "Strict-Transport-Security": "Ajouter : Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "Définir une politique listant les sources autorisées, par exemple : Content-Security-Policy: default-src 'self'",
    "X-Frame-Options": "Ajouter : X-Frame-Options: DENY (ou SAMEORIGIN si le site s'affiche lui-même dans une iframe).",
    "X-Content-Type-Options": "Ajouter : X-Content-Type-Options: nosniff",
    "Referrer-Policy": "Ajouter : Referrer-Policy: strict-origin-when-cross-origin",
    "Permissions-Policy": "Ajouter : Permissions-Policy: camera=(), microphone=(), geolocation=()",
    "fuite": "Masquer le numéro de version du serveur (ex : server_tokens off sur Nginx, ServerTokens Prod sur Apache).",
    "cookie": "Ajouter les options Secure, HttpOnly et SameSite=Lax aux cookies, en priorité aux cookies de session.",
}


def ligne(ok, titre, detail="", conseil=""):
    """Fabrique une ligne de contrôle : icône, titre, détail et éventuel conseil."""
    icone = "✓" if ok else "✗"
    classe = "ok" if ok else "ko"
    bloc_conseil = f'<p class="conseil"><b>Comment corriger :</b> {html.escape(conseil)}</p>' if conseil and not ok else ""
    return f"""
      <div class="ligne {classe}">
        <span class="icone">{icone}</span>
        <div><p class="titre">{html.escape(titre)}</p>
        {f'<p class="detail">{html.escape(detail)}</p>' if detail else ''}
        {bloc_conseil}</div>
      </div>"""


def generer_rapport(domaine, https, certificat, entetes, cookies, note, dossier="rapports"):
    """Crée le fichier HTML du rapport, l'ouvre dans le navigateur et renvoie son chemin."""
    lettre, score = note["lettre"], note["score"]
    couleur = COULEURS[lettre]
    maintenant = datetime.now()

    # --- Barres du résumé ---
    barres = ""
    for categorie, points, maximum in note["details"]:
        if maximum:
            pourcentage = round(100 * max(points, 0) / maximum)
            barres += f"""
          <div class="barre"><span>{html.escape(categorie)}</span>
            <div class="piste"><i style="width:{pourcentage}%"></i></div><b>{points}/{maximum}</b></div>"""
        else:
            barres += f'<div class="barre malus"><span>{html.escape(categorie)}</span><div></div><b>{points}</b></div>'

    # --- Section HTTPS ---
    s_https = ligne(https["https_ok"], "Le site répond en HTTPS", https.get("erreur_https", ""), CONSEILS["https"])
    s_https += ligne(https["redirection"], "Les visiteurs en http:// sont redirigés vers https://", "", CONSEILS["redirection"])

    # --- Section certificat ---
    if certificat["valide"]:
        jours = certificat["jours_restants"]
        date = certificat["expiration"].strftime("%d/%m/%Y")
        s_cert = ligne(True, "Certificat valide", f"Délivré par {certificat['emetteur']}")
        s_cert += ligne(jours >= 30, f"Expire le {date}", f"Dans {jours} jours", CONSEILS["expiration"])
        s_cert += ligne(certificat["protocole"] in ("TLSv1.3", "TLSv1.2"), f"Chiffrement {certificat['protocole']}", "", CONSEILS["tls"])
    else:
        s_cert = ligne(False, "Certificat refusé", certificat.get("erreur", ""), CONSEILS["https"])

    # --- Section en-têtes ---
    if "erreur" in entetes:
        s_entetes = ligne(False, "En-têtes illisibles", entetes["erreur"])
    else:
        s_entetes = "".join(ligne(True, nom, valeur[:90]) for nom, valeur in entetes["presents"])
        s_entetes += "".join(
            ligne(False, f"{nom} absent (importance {importance})", explication, CONSEILS[nom])
            for nom, importance, explication in entetes["absents"]
        )
        s_entetes += "".join(
            ligne(False, f"{nom} révèle la technologie", valeur, CONSEILS["fuite"])
            for nom, valeur in entetes["fuites"]
        )

    # --- Section cookies ---
    liste = cookies.get("cookies", [])
    if "erreur" in cookies:
        s_cookies = ligne(False, "Cookies illisibles", cookies["erreur"])
    elif not liste:
        s_cookies = ligne(True, "Aucun cookie déposé à l'arrivée sur le site")
    else:
        s_cookies = "".join(
            ligne(
                ck["secure"] and ck["httponly"] and ck["samesite_ok"],
                f"Cookie « {ck['nom']} »",
                f"Secure {'oui' if ck['secure'] else 'non'} · HttpOnly {'oui' if ck['httponly'] else 'non'} · SameSite {ck['samesite']}",
                CONSEILS["cookie"],
            )
            for ck in liste
        )

    alerte_f = f'<p class="alerte">Note F d\'office : {html.escape(note["raison_f"])}.</p>' if note["raison_f"] else ""

    page = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Audit de sécurité · {html.escape(domaine)}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: "Segoe UI", system-ui, sans-serif; background: #f1f3f7; color: #1e2433; line-height: 1.55; padding: 40px 16px; }}
  .page {{ max-width: 860px; margin: 0 auto; }}
  header {{ background: #111827; color: #fff; border-radius: 18px 18px 0 0; padding: 32px 36px; display: flex; justify-content: space-between; gap: 24px; align-items: center; flex-wrap: wrap; }}
  header small {{ color: #9ca3af; letter-spacing: .12em; text-transform: uppercase; font-size: 12px; }}
  header h1 {{ font-size: 28px; margin: 4px 0; word-break: break-all; }}
  header p {{ color: #9ca3af; font-size: 14px; }}
  .note {{ width: 120px; height: 120px; border-radius: 24px; background: {couleur}; display: grid; place-items: center; text-align: center; box-shadow: 0 12px 30px {couleur}66; }}
  .note b {{ font-size: 60px; line-height: 1; }}
  .note span {{ font-size: 14px; opacity: .9; }}
  .resume {{ background: #fff; padding: 28px 36px; border-bottom: 1px solid #e5e7eb; }}
  .resume h2, section h2 {{ font-size: 18px; margin-bottom: 16px; }}
  .barre {{ display: grid; grid-template-columns: 190px 1fr 60px; align-items: center; gap: 14px; margin-bottom: 10px; font-size: 14px; }}
  .barre b {{ text-align: right; }}
  .piste {{ height: 10px; background: #e5e7eb; border-radius: 10px; overflow: hidden; }}
  .piste i {{ display: block; height: 100%; background: {couleur}; border-radius: 10px; }}
  .malus b {{ color: #dc2626; }}
  .alerte {{ margin-top: 16px; background: #fef2f2; color: #991b1b; border-left: 4px solid #dc2626; padding: 12px 16px; border-radius: 8px; font-weight: 600; }}
  section {{ background: #fff; padding: 28px 36px; border-bottom: 1px solid #e5e7eb; }}
  .ligne {{ display: flex; gap: 14px; padding: 12px 0; border-top: 1px solid #f1f3f7; }}
  .icone {{ flex-shrink: 0; width: 26px; height: 26px; border-radius: 50%; display: grid; place-items: center; font-weight: 700; color: #fff; font-size: 14px; }}
  .ok .icone {{ background: #16a34a; }}
  .ko .icone {{ background: #dc2626; }}
  .titre {{ font-weight: 600; }}
  .detail {{ color: #6b7280; font-size: 14px; word-break: break-word; }}
  .conseil {{ margin-top: 6px; background: #f8fafc; border-left: 3px solid #3b82f6; padding: 8px 12px; font-size: 14px; border-radius: 6px; }}
  footer {{ background: #fff; border-radius: 0 0 18px 18px; padding: 22px 36px; color: #6b7280; font-size: 13px; }}
  @media print {{ body {{ background: #fff; padding: 0; }} }}
</style>
</head>
<body>
<div class="page">
  <header>
    <div>
      <small>Rapport d'audit de sécurité</small>
      <h1>{html.escape(domaine)}</h1>
      <p>Analyse du {maintenant.strftime("%d/%m/%Y à %H:%M")}</p>
    </div>
    <div class="note"><div><b>{lettre}</b><br><span>{score}/100</span></div></div>
  </header>

  <div class="resume">
    <h2>Résumé</h2>
    {barres}
    {alerte_f}
  </div>

  <section><h2>1. Connexion HTTPS</h2>{s_https}</section>
  <section><h2>2. Certificat SSL</h2>{s_cert}</section>
  <section><h2>3. En-têtes de sécurité</h2>{s_entetes}</section>
  <section><h2>4. Cookies</h2>{s_cookies}</section>

  <footer>
    Analyse passive : l'outil lit uniquement ce que n'importe quel navigateur reçoit en visitant la page d'accueil.
    Elle ne remplace pas un test d'intrusion complet. Rapport généré par un outil développé en Python par Léo Robin.
  </footer>
</div>
</body>
</html>"""

    # On range les rapports dans un dossier à part, avec la date dans le nom du fichier
    os.makedirs(dossier, exist_ok=True)
    nom_fichier = f"rapport-{domaine.replace('.', '-')}-{maintenant.strftime('%Y%m%d-%H%M')}.html"
    chemin = os.path.abspath(os.path.join(dossier, nom_fichier))
    with open(chemin, "w", encoding="utf-8") as fichier:
        fichier.write(page)

    webbrowser.open("file://" + chemin)
    return chemin
