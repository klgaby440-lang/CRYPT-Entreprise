# Feuille de route CRYPT Enterprise et ManageInk

1. **Identité CRYPT** : inscription, vérification e-mail, téléphone, INK ID, connexion par e-mail/téléphone/INK ID, sessions, récupération, migration Think.
2. **Rattachement vérifié** : clients applicatifs enregistrés, codes courts à usage unique, preuve d'authentification locale, contrainte garantissant un seul compte CRYPT par compte applicatif.
3. **Connexion universelle** : OAuth 2.0 / OpenID Connect, Authorization Code + PKCE, SSO, userinfo/introspection, provisionnement local optionnel.
4. **ManageInk Offline First** : PWA, Service Worker, IndexedDB, migration localStorage, outbox, synchronisation différée et gestion des conflits.
5. **Sécurité et lancement** : rôles par boutique, migrations PostgreSQL, sauvegardes/restauration, audit, tests en mode avion et tests multi-appareils.

## Principe directeur

CRYPT Enterprise est la source centrale de l'identité. Chaque application reste propriétaire de ses comptes opérationnels, données, paiements, rôles et autorisations. L'identité commune permet de relier et authentifier ; elle ne fusionne pas les bases de données.
