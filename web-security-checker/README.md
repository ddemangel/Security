# Web Security Checker

Audit **passif** de la posture de sécurité d'un site web, en Python (bibliothèque standard uniquement).
Il fait ce que ferait un navigateur : quelques requêtes GET et une négociation TLS. Aucun payload, aucun fuzzing, aucune exploitation.

> **Usage légal :** n'analysez que des sites qui vous appartiennent ou pour lesquels vous avez une autorisation explicite. L'outil refuse de s'exécuter sans le flag `--authorized`.

## Utilisation

```bash
python3 checker.py https://mon-site.fr --authorized --out-dir reports
python3 -m unittest discover -s tests -v      # 11 tests
```

Sortie : une note (A à F), le détail de chaque contrôle, les correctifs recommandés (`report.md` et `report.json`).
Exemple de rapport : [`reports/demo_report.md`](reports/demo_report.md) (généré contre un serveur local volontairement faible).

## Contrôles effectués

| Domaine | Contrôle |
|---------|----------|
| TLS | Validité du certificat, jours avant expiration, version du protocole (TLS 1.2+) |
| Transport | Redirection HTTP vers HTTPS, HSTS (présence et durée) |
| En-têtes | Content-Security-Policy (dont `unsafe-inline`), anti-clickjacking, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` |
| Cookies | Flags `Secure`, `HttpOnly`, `SameSite` |
| Fuite d'information | Version dans `Server`, en-tête `X-Powered-By` |
| Divulgation | Présence de `/.well-known/security.txt` (RFC 9116) |

Score : 100 points moins une pénalité par échec selon la sévérité (HIGH 15, MEDIUM 8, LOW 3, moitié pour un avertissement).

## Choix de conception

- Fonctions de contrôle **pures** (entrée : réponse HTTP, sortie : constats), donc testables sans réseau
- Tests d'intégration contre de vrais serveurs HTTP locaux (un faible, un durci)
- Garde-fou d'autorisation, `User-Agent` explicite, timeouts, redirections non suivies

## Limites et évolutions

- Un seul point d'entrée analysé (pas de crawl), pas de test de chiffrements TLS individuels
- Pistes : analyse de plusieurs sous-domaines, export SARIF/CI (GitHub Actions), comparaison dans le temps, vérification DNS (SPF, DKIM, DMARC, CAA)
