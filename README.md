# Audit de sécurité de site web

Outil en Python qui analyse la configuration de sécurité d'un site web et attribue une **note de A à F**, avec un **rapport HTML** détaillé et des conseils de correction.

Projet réalisé en 1ʳᵉ année d'informatique, **sans aucune bibliothèque externe** : uniquement les modules intégrés à Python (`http.client`, `ssl`, `socket`, `html`...), pour comprendre ce qui se passe réellement sous le capot.

## Ce que l'outil vérifie

| Catégorie | Contrôles | Points |
|---|---|---|
| **HTTPS** | Le site répond en HTTPS · la version HTTP redirige vers HTTPS (en suivant toute la chaîne de redirections) | 30 |
| **Certificat SSL** | Validité (expiré, auto-signé, mauvais nom de domaine) · date d'expiration · version TLS | 20 |
| **En-têtes de sécurité** | HSTS · Content-Security-Policy · X-Frame-Options · X-Content-Type-Options · Referrer-Policy · Permissions-Policy | 42 |
| **Cookies** | Options `Secure`, `HttpOnly` et `SameSite` de chaque cookie | 8 |
| **Fuites d'information** | En-têtes qui révèlent la version du serveur (`Server: nginx/1.10.3`) | malus de 5 par fuite |

**Règles éliminatoires** : pas de HTTPS ou certificat invalide entraînent la note **F**, quel que soit le reste.

| Note | A | B | C | D | E | F |
|---|---|---|---|---|---|---|
| Score minimum | 90 | 75 | 60 | 45 | 30 | 0 |

## Utilisation

Aucune installation nécessaire, seulement Python 3.

```bash
python audit.py exemple.fr
```

Ou sans argument, le programme demande le site à analyser :

```bash
python audit.py
```

L'outil affiche le résultat dans le terminal, puis crée un rapport HTML dans le dossier `rapports/` et l'ouvre dans le navigateur. Le rapport peut être enregistré en PDF avec `Ctrl+P`.

### Exemple de résultat

```
========================================
   NOTE FINALE : D   (51/100)
========================================
HTTPS                  ██████████  30/30
Certificat             █████████░  18/20
En-têtes de sécurité   ░░░░░░░░░░   0/42
Cookies                ██████████   8/8
Fuites d'information               -5
```

## Organisation du code

```
audit.py     Analyse : HTTPS, certificat, en-têtes, cookies, calcul de la note
rapport.py   Présentation : génération du rapport HTML
```

## Points techniques

- **Vérification du certificat** avec `ssl.create_default_context()` : on récupère l'émetteur, la date d'expiration et la version TLS négociée.
- **Suivi des redirections** limité à 5 étapes pour ne jamais boucler à l'infini.
- **Récupération de tous les cookies** avec `get_all("Set-Cookie")`, car un dictionnaire d'en-têtes n'en garde qu'un.
- **Protection contre le XSS dans le rapport** : tout texte provenant du site analysé passe par `html.escape()` avant d'être inséré dans la page. Un outil de sécurité ne doit pas devenir lui-même une faille.
- **Barème séparé du code** (constantes en majuscules) : on peut le modifier sans toucher à la logique.

## Limites connues

- L'analyse est **passive** : elle lit uniquement ce qu'un navigateur reçoit en visitant la page d'accueil. Elle ne remplace pas un test d'intrusion.
- Certains grands sites (Google par exemple) ne redirigent pas HTTP vers HTTPS et comptent sur la **liste de préchargement HSTS** intégrée aux navigateurs. L'outil ne consulte pas cette liste et signale donc l'absence de redirection.
- Un cookie sans `HttpOnly` n'est pas toujours une faille : les cookies de statistiques doivent parfois être lus en JavaScript. `HttpOnly` est surtout indispensable pour les cookies de session.

## Usage responsable

N'analysez que **vos propres sites** ou ceux dont le propriétaire vous a donné son accord. Pour tester l'outil, le site [badssl.com](https://badssl.com) propose des pages volontairement mal configurées.

## Auteur

**Léo Robin**, étudiant en informatique et cybersécurité · [GitHub](https://github.com/LeoRo22)
