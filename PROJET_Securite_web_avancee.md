# PROJET - Sécurité web avancée



## Page 1

évaluation
Application vulnérable,
sécurisation et pipeline
DevSecOps
Travail : Individuel



## Page 2

Objectif général
L’objectif du projet est de concevoir une application web volontairement vulnérable, puis de
produire une version corrigée et sécurisée de cette même application.

Le projet doit montrer votre capacité à :
comprendre les vulnérabilités web et API modernes ;
les intégrer volontairement dans une version vulnérable ;
les exploiter de manière contrôlée ;
les documenter clairement ;
corriger les causes profondes ;
sécuriser l’application ;
automatiser des contrôles de sécurité dans une pipeline CI/CD.



## Page 3

Principe du projet
Vous devez développer une application web avec deux versions
distinctes dans le même dépôt Git :
vulnerable
secure

Branche vulnerable
Cette branche contient la version volontairement vulnérable de l’application.
Elle doit contenir plusieurs failles web/API exploitables, documentées et démontrables.

Branche secure
Cette branche contient la version corrigée et sécurisée.
Elle doit montrer les corrections apportées aux failles de la branche vulnerable.
Elle doit aussi intégrer une pipeline de sécurité automatisée.



## Page 4

Contraintes techniques
Application attendue

L’application doit être une application web simple mais complète.
Elle doit contenir au minimum :
une authentification ;
des utilisateurs ;
au moins deux rôles, par exemple user et admin ;
une API REST ;
une ou plusieurs ressources métier ;
des actions CRUD ;
une interface web ou un client minimal pour interagir avec l’API.



## Page 5

Contraintes techniques
Exemples de thèmes possibles

Vous pouvez choisir librement le thème de l’application.
Exemples :
gestion de commandes ;
plateforme de réservation ;
mini e-commerce ;
gestion de tickets ;
gestion de véhicules ;
espace de documents ;
application de tâches ;
plateforme de commentaires ;
espace étudiant / cours ;
gestion d’événements.L’important n’est pas la
complexité fonctionnelle,
mais la qualité de la logique
de sécurité.



## Page 6

Vulnérabilités attendues dans
la version vulnerable
La version vulnérable doit contenir au minimum 6 vulnérabilités différentes.
Vulnérabilités obligatoires

Vous devez intégrer au minimum : (voir slide suivante)



## Page 7

Vulnérabilités attendues dans
la version vulnerable
Type de vulnérabilité
Broken Access Control /
IDOR / BOLA
Injection
XSS
Authentification faible
Mass Assignment
Security Misconfiguration /
Information DisclosureExemple attendu
un utilisateur accède à une ressource qui ne lui appartient pas
SQLi, NoSQLi ou Command Injection
Reflected, Stored ou DOM XSS
erreur login, token faible, session mal gérée, brute force possible
modification d’un champ sensible comme role, price, status
debug, stack trace, headers absents, données trop exposées



## Page 8

Vulnérabilités attendues dans
la version vulnerable
Vulnérabilités optionnelles

Vous pouvez ajouter :

SSRF ;
mauvaise configuration CORS ;
JWT mal sécurisé ;
fichier .env exposé volontairement dans une
version de démonstration locale ;
absence de rate limiting ;
stockage token dans localStorage ;
endpoints admin accessibles ;
logs contenant des données sensibles.Important

Les vulnérabilités doivent être :

volontaires ;
exploitables localement ;
documentées ;
non destructives ;
compréhensibles dans le rapport.



## Page 9

Version sécurisée attendue
La branche secure doit corriger toutes les vulnérabilités documentées dans la branche vulnerable.

Corrections attendues
Selon les failles choisies, la version sécurisée doit intégrer :
Faille
IDOR / BOLA
Broken Access Control
Injection
XSSCorrection attendue
contrôle ownership côté backend
vérification du rôle sur les routes sensibles
requêtes paramétrées, ORM sécurisé, validation stricte
encodage, sanitization, suppression innerHTML, CSP



## Page 10

Version sécurisée attendue
Faille
Auth faible
Mass Assignment
Information Disclosure
Security Headers
CORS faible
Données sensibles exposéesCorrection attendue
rate limiting, messages génériques,
expiration token
whitelist des champs autorisés
erreurs génériques, pas de stack trace en
production
Helmet, CSP, HSTS, X-Frame-Options, etc.
origine autorisée explicitement
limitation des champs retournés par l’APILa version
sécurisée ne doit
pas simplement
bloquer un payload
précis. Elle doit
corriger la cause
profonde de la
vulnérabilité.



## Page 11

Pipeline sécurité attendue
La branche secure doit contenir une pipeline CI/CD avec des contrôles sécurité automatisés.
La pipeline peut être réalisée avec GitHub Actions ou GitLab CI.

Contrôles minimum attendus
Contrôle
SAST
SCA
Secret scanning
DAST
Tests applicatifsOutil possible
Semgrep
npm audit, Snyk ou équivalent
Gitleaks
OWASP ZAP baseline
npm test ou équivalentObjectif
analyser le code source
analyser les dépendances
détecter les secrets exposés
tester l’application en fonctionnement
vérifier que l’application fonctionne



## Page 12

Pipeline sécurité attendue
Exemple de structure GitHub Actions
.github/workflows/security.yml
Règles attendues
La pipeline doit :
s’exécuter automatiquement sur push ou pull_request ;
installer les dépendances ;
lancer les tests ;
lancer au moins un scan SAST ;
lancer un audit des dépendances ;
lancer un secret scanning ;
lancer un scan DAST si possible ;
échouer en cas de faille critique ou secret détecté.



## Page 13

Audit de votre propre application
Vous devez réaliser un audit de votre propre version vulnérable. L’objectif est de prouver que vous
comprenez les failles que vous avez intégrées.

Pour chaque vulnérabilité
Vous devez documenter :
Élément
Nom
Type
Endpoint ou zone concernée
DescriptionContenu attendu
nom clair de la vulnérabilité
OWASP / API Top 10
route, page, composant ou API
explication claire de la faille



## Page 14

Audit de votre propre application
Élément
Cause
Exploitation
Preuve
Impact
Criticité
Correction
ValidationContenu attendu
pourquoi la faille existe dans le code
comment l’attaquant l’exploite
capture, requête HTTP, payload, réponse
risque technique et métier
faible, moyenne, élevée ou critique
correction appliquée dans la branche
secure
preuve que la faille est corrigée



## Page 15

Captures obligatoires
Votre rapport doit contenir des captures ou preuves pour illustrer les
vulnérabilités de la version vulnerable.

Captures attendues
Pour chaque vulnérabilité importante :

capture Burp Suite ou navigateur ;
requête HTTP vulnérable ;
payload utilisé ;
réponse serveur ;
résultat visible côté application ;
extrait de code vulnérable si pertinent ;
extrait de code corrigé si pertinent.



## Page 16

Captures obligatoires
Explication attendue :
L’utilisateur user1 accède à une commande
appartenant à user2.
 Le backend récupère la
commande uniquement par son ID sans
vérifier le propriétaire.Exemple
Pour une faille IDOR :
Réponse vulnérable :Correction attendue :



## Page 17

Rapport Markdown attendu
Le rapport doit être rédigé en Markdown.

Nom conseillé : “SECURITY_AUDIT.md” ou “README_SECURITY.md”
Structure obligatoire du rapport
Rapport d’audit sécurité
1. Présentation du projet
2. Architecture de l’application
3. Installation et lancement
4. Organisation Git
5. Liste des vulnérabilités intégrées
6. Audit détaillé des vulnérabilitésVULN-01 — Nom de la faille
Type, Endpoint / zone concernée, Description, Cause
technique, Exploitation, Preuve, Impact, Criticité,
Correction appliquée, Validation après correction
7. Pipeline sécurité
8. Résultats des scans
9. Limites du projet
10. Conclusion



## Page 18

Exemple de fiche
vulnérabilité attendue
VULN-01 — IDOR sur consultation de commande

Type
Broken Access Control / IDOR / BOLA

Endpoint concerné
GET /api/orders/:id

Description
L’endpoint permet à un utilisateur authentifié de
consulter une commande à partir de son identifiant.
Cependant, le backend ne vérifie pas que la commande
appartient bien à l’utilisateur connecté.Cause technique
La version vulnérable récupère la
commande uniquement avec son ID :
Order.findByPk(req.params.id)
Aucun contrôle ownership
n’est effectué.



## Page 19

Exemple de fiche
vulnérabilité attendue
Exploitation
Un utilisateur connecté avec le compte user1
modifie l’identifiant dans l’URL :
La commande 102 appartient à user2.

Preuve
Insérer ici une capture Burp Suite ou navigateur montrant :
la requête ;
le token user1 ;
la réponse contenant les données de user2.



## Page 20

Exemple de fiche
vulnérabilité attendue
Impact
Cette faille permet à un utilisateur d’accéder aux
commandes d’autres utilisateurs.
Impact possible :
fuite de données personnelles ;
exposition d’historique d’achat ;
risque RGPD ;
perte de confiance utilisateur.

Criticité: Élevée

Correction appliquée
La version sécurisée vérifie que la commande
appartient à l’utilisateur connecté :



## Page 21

Exemple de fiche
vulnérabilité attendue
Validation après correction
Après correction, la même requête retourne :
HTTP/1.1 404 Not Found ou HTTP/1.1 403 Forbidden
L’utilisateur user1 ne peut plus accéder à la commande de user2.



## Page 22

Exemple de fiche
vulnérabilité attendue
Branches attendues: vulnerable et secure

Conseils Git
Créer des commits explicites.

Exemples :
feat(app): add vulnerable order API
feat(vuln): add intentional IDOR on order endpoint
fix(authz): enforce ownership on order endpoint
fix(xss): sanitize comments before rendering
fix(api): prevent mass assignment on user update
chore(ci): add security pipeline11. Organisation du dépôt Git
Votre dépôt doit contenir :



## Page 23

Livrables attendus
Livrable
Code branche vulnerable
Code branche secure
Rapport Markdown
Captures
Pipeline sécurité
README
Commits GitAttendu
application fonctionnelle avec vulnérabilités
application corrigée et sécurisée
audit complet des vulnérabilités
preuves des exploitations
workflow CI/CD fonctionnel
installation, lancement, comptes de test
historique clair des correctionsL’évaluation se fera à
partir :

du dépôt Git ;
du rapport Markdown ;
des captures ;
de la cohérence des
corrections ;
de la pipeline sécurité.



## Page 24

Critères d’évaluation
Critère
Application fonctionnelle
Version vulnérable avec failles cohérentes
Audit personnel et explications des failles
Captures et preuves d’exploitation
Version sécurisée et corrections efficaces
Pipeline sécurité DevSecOps
Qualité du dépôt Git, README et organisation
Qualité globale du rapport MarkdownPoints
2
4
4
2
4
2
1
1



## Page 25

Détail du barème
Application fonctionnelle — 2 points

Attendus :
application installable ;
fonctionnalités de base opérationnelles ;
comptes de test fournis ;
API testable ;
README clair.Version vulnérable — 4 points

Attendus :
au moins 6 vulnérabilités différentes ;
failles réellement exploitables ;
failles cohérentes avec l’application ;
vulnérabilités non destructives ;
présence d’une logique métier suffisante.



## Page 26

Détail du barème
Audit personnel — 4 points

Attendus :
explication claire de chaque faille ;
cause technique identifiée ;
exploitation expliquée ;
impact métier et technique ;
criticité justifiée ;
correction proposée.Captures et preuves — 2 points

Attendus :
captures lisibles ;
payloads visibles ;
requêtes/réponses documentées ;
preuves associées à chaque faille importante.



## Page 27

Détail du barème
Version sécurisée — 4 points

Attendus :
corrections effectives ;
contrôles backend ;
validation des entrées ;
protection auth/session ;
headers et configuration ;
corrections testées et expliquées.Pipeline sécurité — 2 points

Attendus :
workflow fonctionnel ;
SAST ;
SCA ;
secret scanning ;
DAST si possible ;
règles bloquantes sur risques critiques.



## Page 28

Détail du barème
Organisation Git & rapport — 2 points

Attendus :
branches claires ;
commits explicites ;
README utilisable ;
rapport Markdown structuré ;
captures rangées ;
projet facile à tester.



## Page 29

Recommandations importantes
Ne cherchez pas une application trop complexe

Une application simple mais bien pensée vaut mieux qu’une application ambitieuse mal terminée.

Priorité
La priorité est de montrer :
votre compréhension des vulnérabilités ;
votre capacité à les exploiter ;
votre capacité à les corriger ;
votre capacité à automatiser des contrôles sécurité.



## Page 30

Recommandations importantes
Bon projet
Un bon projet montre clairement :
FailleExploitationImpactCorrectionValidation
Mauvais projet
Un mauvais projet contient :
des failles non exploitables ;
des corrections superficielles ;
aucun contrôle backend ;un rapport vague ;
aucune capture ;
une pipeline non fonctionnelle ;
un README insuffisant.Pipeline



## Page 31

Conclusion
Ce projet vise à reproduire un cycle complet de sécurité applicative :
Développement vulnérable
Audit personnel
Exploitation contrôlée
Documentation
Correction
Sécurisation
Pipeline DevSecOps

L’objectif n’est pas de produire une application parfaite, mais de démontrer une vraie
compréhension offensive et défensive de la sécurité web moderne.
