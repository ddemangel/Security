# Verified Scanner

Scanner de sécurité web **actif mais non destructif**, utilisable **uniquement après preuve de propriété** du site par son propriétaire (même principe que Google Search Console ou les scanners commerciaux).

```bash
python3 vscan.py token  mon-site.fr     # 1. génère un jeton aléatoire (valable 24 h)
# 2. le propriétaire publie le jeton : fichier /.well-known/vscan-verification.txt  OU  balise <meta name="vscan-verification" content="...">
python3 vscan.py verify mon-site.fr     # 3. vérifie que le jeton est bien en ligne
python3 vscan.py scan   mon-site.fr --out-dir reports   # 4. scan actif, refusé tant que le site n'est pas vérifié
python3 -m unittest discover -s tests -v                # 15 tests
```

Exemple de rapport : [`reports/demo_report.md`](reports/demo_report.md) (serveur de test local volontairement vulnérable).

## Vérification de propriété

- Jeton cryptographiquement aléatoire (`secrets`), comparaison en temps constant, expiration 24 h
- Deux méthodes : fichier `/.well-known/` ou balise `<meta>`
- Redirections **jamais suivies** : le jeton doit être sur l'hôte exact
- Vérification valable 7 jours, par hôte exact (un sous-domaine se vérifie séparément)

## Contrôles actifs (non destructifs)

| Contrôle | Principe |
|----------|----------|
| Fichiers sensibles | `/.git/HEAD`, `/.env`, sauvegardes, `phpinfo`, `server-status`... validés par **signature de contenu** (peu de faux positifs) |
| Directory listing | Pages d'index automatiques |
| CORS | Origine arbitraire réfléchie, avec ou sans credentials |
| Méthodes HTTP | `OPTIONS` annonçant TRACE/PUT/DELETE |
| Fuite d'erreurs | Page 404 qui affiche une stack trace |

## Garde-fous

- **Garde anti-SSRF** : refuse les hôtes résolvant vers des adresses privées, loopback ou réservées
- **Budget de requêtes** (40 par défaut), **délai** entre requêtes, **coupe-circuit** après 3 erreurs/429/5xx consécutives
- **Journal d'audit** (`audit.log`) : qui, quand, quoi
- **Aucun secret stocké** : les contenus de réponses ne sont jamais conservés, seul le fait que le fichier existe est rapporté
- **Aucun payload d'exploitation** : pas d'injection SQL, pas de XSS, pas de brute force

## Limites assumées

- Prouver qu'on contrôle un site ne prouve pas qu'on contrôle son hébergeur : sur un hébergement mutualisé ou un CDN, un scan peut impacter des tiers
- Une version hébergée (site web) demanderait en plus : authentification des utilisateurs, quotas, protection contre le DNS rebinding (épinglage d'IP), vérification par enregistrement DNS TXT, file d'attente de scans
- Pour des tests d'injection (SQLi, XSS), orchestrer un outil établi comme **OWASP ZAP** plutôt que réinventer, avec consentement explicite supplémentaire
