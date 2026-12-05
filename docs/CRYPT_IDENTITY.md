# Contrat d'identité CRYPT

## Compte maître

Le compte CRYPT est le compte de référence d'une personne dans l'écosystème CRYPT. Il porte l'identité et les moyens de récupération (nom, e-mail, téléphone, pays, devise, mot de passe et INK ID). Il ne remplace pas les comptes locaux des produits.

## Identifiant

`INK_` suivi de exactement 15 caractères alphanumériques majuscules tirés de l'alphabet `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`. Identifiant permanent et unique. Il est public et ne doit jamais être traité comme un secret.

## Règle de liaison

Une liaison porte sur le couple `application + identifiant du compte local`. Une contrainte unique de base garantit que ce compte local ne peut appartenir qu'à un seul compte CRYPT. La vérification est initiée par le serveur de l'application après authentification du compte local ; le serveur CRYPT délivre un code temporaire, haché en base, à usage unique. Le titulaire se connecte à CRYPT et consomme le code. Aucune liaison par correspondance d'e-mail seule.

## Connexion fédérée

OAuth Authorization Code + PKCE S256, redirect URI stricte, state, nonce, code à usage unique et échange serveur-à-serveur. Les jetons sont limités à l'audience du client. L'application locale retrouve le compte local associé à l'INK ID. Si aucun compte local n'existe, une création JIT est possible seulement lorsque `allow_auto_provision` est activé dans le client applicatif ; son backend rattache ensuite le profil créé via `/api/v1/integrations/auto-link`, en présentant le jeton d'accès de cette application et son secret de service.

## Séparation des produits

Think conserve les paiements et portefeuilles. Llink conserve son environnement de gestion des applications. ManageInk conserve les boutiques et les données commerciales. CRYPT centralise uniquement l'identité, les sessions et les liens vérifiés. Les rôles et permissions restent propres à chaque produit.

## Sécurité

- Mot de passe haché avec Argon2id.
- Cookie de session HttpOnly, SameSite=Lax et Secure en production.
- Secret JWT et secret administrateur hors du dépôt.
- Code de liaison à durée limitée et consommation unique.
- Contraintes uniques côté base pour l'INK ID, l'e-mail, le téléphone et le compte applicatif rattaché.
- L'INK ID seul ne donne jamais accès à un compte.
- La connexion par téléphone reste désactivée tant que le numéro n'a pas été vérifié via le fournisseur SMS.
- Les applications doivent garder leurs clés de service côté serveur.

## Compatibilité Think

Think contient déjà des identifiants `crypt_id` de format `INK_...` et une documentation CRYPT Identity. Avant activation générale, CRYPT Enterprise doit importer ces identifiants existants après sauvegarde, rapprocher les comptes par preuves de possession et traiter les doublons manuellement. Il ne faut pas régénérer les identifiants Think valides.
