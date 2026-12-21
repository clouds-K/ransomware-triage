# Modèle de menaces: Ransomware Triage Platform

Version 0.1 (à réviser à chaque changement d'architecture)

## 1. Ce que l'on protège (actifs)

| Actif | Pourquoi c'est critique |
|---|---|
| Preuves des clients (dumps mémoire, fichiers chiffrés, logs) | Données sensibles d'une victime d'attaque, valeur légale |
| Données des clients (comptes, cas, rapports) | Confidentialité, isolation entre clients |
| Base de connaissances (familles, faiblesses, modèles ML) | Avantage concurrentiel du produit |
| Intégrité des résultats | Un faux "récupérable" ou "non récupérable" fait perdre du temps ou de l'argent |
| Infrastructure et secrets (clés, mots de passe, tokens) | Compromission totale si volés |

## 2. Qui peut nous attaquer (acteurs)

1. **Opérateurs de ransomware:** peuvent vouloir saboter l'outil ou voler des informations sur leurs victimes.
2. **Client malveillant ou curieux:** tente d'accéder aux données d'un autre client.
3. **Attaquant externe:** exploite une faille de l'API, de l'authentification ou d'une dépendance.
4. **Initié (employé, contributeur):** abus d'accès.
5. **Soumetteur de fichiers piégés:** envoie des fichiers conçus pour exploiter nos outils d'analyse.

## 3. Frontières de confiance

- Internet vers API (non fiable vers fiable)
- API vers workers d'analyse (les entrées utilisateur sont **toujours non fiables**)
- Workers vers échantillon analysé (le contenu est **hostile par définition**)
- Un client vers un autre client (isolation stricte)

## 4. Menaces principales et réponses prévues

| # | Menace | Impact | Mesures prévues |
|---|---|---|---|
| T1 | Évasion du sandbox par un échantillon | Compromission des workers puis du reste | Workers jetables, sans réseau, système de fichiers en lecture seule, limites CPU/mémoire/temps, utilisateur non privilégié, isolation renforcée (gVisor/Firecracker) |
| T2 | Fichier piégé exploitant un parseur (PE, YARA, Volatility, archives) | Exécution de code dans le worker | Parsing uniquement dans le sandbox, limites de taille, protection contre les archives bombes, dépendances à jour, fuzzing plus tard |
| T3 | Accès d'un client aux données d'un autre | Fuite de données sensibles | Multi-locataire strict, contrôle d'accès vérifié côté serveur à chaque requête, chiffrement avec clés par client, tests d'autorisation (IDOR) |
| T4 | Vol de comptes (hameçonnage, mots de passe faibles) | Accès aux dossiers d'incident | MFA obligatoire, SSO, mots de passe hachés (Argon2), limitation des tentatives, sessions courtes |
| T5 | Empoisonnement des données ML | Résultats faussés | Données d'entraînement séparées des soumissions clients, validation humaine avant intégration, versionnage des modèles |
| T6 | Fuite de secrets (Git, logs, conteneurs) | Compromission de l'infrastructure | `.gitignore`, `gitleaks` avant chaque commit, gestionnaire de secrets, aucun secret dans les logs |
| T7 | Dépendance compromise (supply chain) | Code malveillant dans le produit | Versions verrouillées, `pip-audit` et `npm audit`, images Docker minimales, mises à jour revues |
| T8 | Manipulation ou perte des preuves | Perte de valeur légale | Hash SHA-256 à l'envoi, stockage immuable, journal d'audit en ajout seul |
| T9 | Déni de service (gros fichiers, files d'attente saturées) | Plateforme indisponible en pleine crise | Quotas par client, taille maximale, files par priorité, limitation de débit |
| T10 | Résultat erroné présenté avec trop de confiance | Mauvaise décision de l'équipe d'incident | Scores avec incertitude, preuves affichées, jamais de verdict absolu |

## 5. Règles de conception qui en découlent

1. **Aucune exécution de code d'échantillon sur l'hôte.** L'analyse est statique par défaut. L'exécution dynamique n'a lieu que dans des environnements dédiés, sans réseau.
2. **Tout est non fiable à l'entrée:** fichiers, noms de fichiers, métadonnées, contenu des notes de rançon.
3. **Moindre privilège** partout: workers sans droits, base avec comptes séparés.
4. **Jamais d'opération destructive sur les originaux.** Toujours une copie.
5. **Tout est tracé:** qui, quoi, quand, avec hash.
6. **La sécurité fait partie des critères d'acceptation** de chaque fonctionnalité.

## 6. Hors périmètre (pour l'instant)

- Déchiffrement automatique des données clients
- Négociation avec les attaquants
- Exécution dynamique de malwares en production

## 7. Hypothèses à valider

- Les clients accepteront de téléverser des preuves dans un service hébergé (sinon: version déployable sur site).
- La conformité aux lois sur les données (Maroc, RGPD pour des clients européens) sera étudiée avant le premier client réel.
