# CRYPT Enterprise

Service maître d'identité de l'écosystème CRYPT. Il gère les comptes CRYPT, les INK ID, le rattachement vérifié des comptes applicatifs et l'authentification fédérée.

## Architecture retenue

- Un compte CRYPT représente l'identité maîtresse d'une personne.
- Chaque produit conserve ses propres comptes locaux, données, rôles et règles métier.
- Un compte applicatif local ne peut être rattaché qu'à un seul compte CRYPT (contrainte unique en base sur `client_id + external_account_id`).
- Un INK ID est généré côté serveur au format `INK_` + 15 caractères alphanumériques majuscules. L'INK ID identifie un compte mais n'est jamais un moyen d'authentification à lui seul.
- Les comptes Think existants devront être migrés de façon contrôlée afin de conserver les INK ID déjà attribués et d'éviter de dupliquer une personne.

## Accéder au portail hébergé

En production, ouvrir directement `https://crypt-entreprise.onrender.com/` pour le portail d'identité, ou `https://crypt-entreprise.onrender.com/console/` pour le CRYPT Command Center. La console est servie par le même service Render et appelle le backend ClassInk via son API sécurisée. Le portail et l'API d'identité restent sur leur origine afin que le cookie de session HTTPOnly soit conservé. GitHub Pages est un miroir statique du code, pas l'origine de connexion ; toute ouverture depuis `*.github.io` est redirigée vers le portail Render.

## Lancer localement

```bash
python -m venv .venv
# Windows : .venv\\Scripts\\activate
# Linux/macOS : source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env  # Windows ; sur Linux/macOS, cp .env.example .env
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

Sans `CRYPT_DATABASE_URL`, le serveur utilise une base SQLite locale `crypt_enterprise.db` pour le développement. En production, configurez une base PostgreSQL dédiée.

## Configuration Render

- **Runtime** : Python
- **Build command** : `pip install -r requirements.txt`
- **Start command** : `uvicorn main:app --host 0.0.0.0 --port $PORT`
- **Health check** : `/api/health`
- **Root directory** : laisser vide (racine du dépôt)

Variables obligatoires en production :

- `APP_ENV=production`
- `CRYPT_DATABASE_URL` : URL PostgreSQL interne du service CRYPT Enterprise (le serveur convertit automatiquement `postgresql://` en driver Psycopg 3)
- `CRYPT_JWT_SECRET` : secret aléatoire d'au moins 32 caractères
- `CRYPT_ADMIN_TOKEN` : secret administrateur distinct d'au moins 32 caractères
- `CRYPT_ISSUER` : URL publique exacte du service, par exemple `https://crypt-enterprise.onrender.com`
- `CRYPT_COOKIE_SECURE=true`
- `CRYPT_OTP_PEPPER` : secret aléatoire distinct d’au moins 32 caractères

Pour activer la vérification par e-mail, configurez `CRYPT_SMTP_HOST`, `CRYPT_SMTP_PORT`, `CRYPT_SMTP_USER`, `CRYPT_SMTP_PASSWORD` et `CRYPT_SMTP_FROM`. Ne mettez jamais les valeurs réelles dans GitHub. Le service refuse de démarrer en production si la base PostgreSQL, les secrets JWT/admin/OTP ou l’URL HTTPS de l’émetteur ne sont pas configurés.

## Migration des identités Think existantes

Après sauvegarde et configuration des deux bases, exécutez une seule fois (le script est idempotent) :

```bash
THINK_DATABASE_URL="postgresql://..." CRYPT_DATABASE_URL="postgresql://..." python scripts/migrate_think_accounts.py
```

Le script conserve les INK ID et les empreintes de mot de passe existantes, reporte le Think ID historique et exige une nouvelle vérification e-mail avant la première connexion CRYPT. Les collisions d’e-mail ou d’identifiant sont signalées et ne sont pas fusionnées automatiquement. Les numéros absents ou en doublon restent à compléter par les utilisateurs.

## Premier enregistrement des applications

Un administrateur enregistre chaque produit une fois auprès de `POST /api/v1/admin/apps`, avec l'en-tête `X-CRYPT-ADMIN-TOKEN`. La réponse contient le `client_secret` affiché une seule fois. Placez-le dans les variables secrètes du serveur du produit concerné.

Exemple de corps :

```json
{
  "client_id": "manageink",
  "name": "ManageInk",
  "redirect_uris": ["https://manageink.onrender.com/auth/crypt/callback"],
  "confidential": true,
  "allow_auto_provision": false
}
```

Enregistrez également Think et Llink avec leurs vraies URL de retour. N'activez le provisionnement automatique qu'après vérification de l'intégration et des règles métier du produit.

## Rattachement d'un compte déjà existant

1. L'utilisateur s'authentifie normalement dans son compte local.
2. Le backend du produit appelle `POST /api/v1/integrations/link-challenges` avec `X-CRYPT-APP-ID`, `X-CRYPT-APP-SECRET` et l'identifiant local stable.
3. Le serveur CRYPT renvoie un code de liaison court et à usage unique. Le produit l'affiche à l'utilisateur connecté.
4. L'utilisateur ouvre son espace CRYPT et saisit ce code.
5. CRYPT vérifie le code, son expiration et l'unicité du rattachement, puis associe le compte local au compte CRYPT connecté.

Le backend du produit ne doit jamais créer un code pour un compte local dont la session n'a pas été vérifiée.

## Connexion universelle

Le service expose un parcours OAuth Authorization Code + PKCE S256 :

- `/oauth/authorize`
- `/oauth/token`
- `/oauth/userinfo`
- `/oauth/introspect`

Chaque produit doit enregistrer ses redirect URI exactes, vérifier `state`, `nonce`, PKCE et audience, et traiter l'INK ID comme identifiant stable. En cas d'absence de compte local, seul un produit ayant explicitement activé `allow_auto_provision` peut créer un profil local après authentification CRYPT. Après création, son backend rattache le nouveau profil via `POST /api/v1/integrations/auto-link`, avec le jeton d'accès de ce client, son secret serveur et l'INK ID du jeton. L'opération est idempotente pour le même couple identité/compte applicatif.

## API principale

- `POST /api/v1/auth/register`
- `POST /api/v1/auth/verify-email`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/logout`
- `GET /api/v1/me`
- `GET /api/v1/apps`
- `GET /api/v1/links`
- `POST /api/v1/links/claim`
- `DELETE /api/v1/links/{link_id}`
- `POST /api/v1/integrations/link-challenges`
- `POST /api/v1/integrations/auto-link`
- `POST /api/v1/admin/apps`

## Limites de cette première version

- Le serveur et le portail de compte sont préparés ; la base PostgreSQL et les variables Render seront configurées au moment de créer le service.
- La vérification e-mail est prête via SMTP. Le branchement d'un fournisseur SMS reste à choisir pour vérifier les numéros de téléphone ; jusque-là, le téléphone n'est pas accepté comme identifiant de connexion.
- Les produits doivent encore implémenter leur côté intégration (création des codes de liaison, callbacks OAuth, vérification de jetons et provisionnement local). CRYPT ne peut pas vérifier un compte applicatif sans coopération de son serveur.
- La migration des comptes Think existants doit être exécutée après sauvegarde et audit de la base Think, pas en copiant ou en fusionnant aveuglément les utilisateurs.
- Cette version est un socle d'identité en ligne ; elle ne prétend pas rendre l'inscription ou la connexion initiale disponibles sans réseau. L'Offline First de ManageInk reste une étape distincte.
