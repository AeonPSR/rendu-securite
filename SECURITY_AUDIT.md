# Audit sécurité — NoteFrais

Projet : **NoteFrais**, une petite application de gestion de notes de frais.
Deux branches : `vulnerable` (les failles) et `secure` (les corrections + la pipeline).

---

## 1. Présentation

Les employés soumettent des notes de frais, les administrateurs les approuvent ou les rejettent. Il y a deux rôles : `employee` et `admin`.

Le but de l'exercice est d'intégrer 6 failles dans la version `vulnerable`, de les exploiter, puis de les corriger dans la version `secure` avec une pipeline de sécurité automatisée.

## 2. Architecture

- **Backend** : Node.js + Express + TypeScript, base SQLite via Prisma.
- **Frontend** : HTML/CSS/JS vanilla.
- **Auth** : JWT. **Ressources** : `User` et `Expense` (CRUD).
- **Routes** : `/api/auth`, `/api/expenses`, `/api/users`, `/api/debug`.

## 3. Installation et lancement

```bash
cd backend
npm install
cp .env.example .env      # sur secure : renseigner JWT_SECRET
npx prisma db push
npm run seed
npm run dev               # http://localhost:3000
```

Comptes de test :

- `alice@corp.local` / `password123` (employee)
- `bob@corp.local` / `password123` (employee)
- `admin@corp.local` / `admin123` (admin)

## 4. Organisation Git

- `vulnerable` : l'application avec les 6 failles.
- `secure` : les corrections (sur la cause, pas juste un patch de payload), les tests et la pipeline CI/CD (`.github/workflows/security.yml`).

## 5. Les vulnérabilités

| # | Faille | Type OWASP | Criticité | État sur `secure` |
|---|---|---|---|---|
| VULN-01 | IDOR sur les notes de frais | API1:2023 | Haute | Corrigée |
| VULN-02 | Injection SQL sur la recherche | A03:2021 | Critique | Corrigée |
| VULN-03 | XSS stocké dans la description | A03:2021 | Haute | Corrigée |
| VULN-04 | Authentification faible | A07:2021 | Haute | Corrigée |
| VULN-05 | Mass assignment (escalade de rôle) | API3:2023 | Critique | Corrigée |
| VULN-06 | Mauvaise configuration / fuite d'infos | A05:2021 | Haute | Corrigée |

---

## 6. Détail des vulnérabilités

### VULN-01 — IDOR sur les notes de frais

**Type** : Broken Access Control / IDOR (API1:2023) · **Où** : `GET/PUT/DELETE /api/expenses/:id` · **Criticité** : Haute

Le backend récupère une note uniquement par son id, sans vérifier qu'elle appartient à l'utilisateur connecté. N'importe qui peut donc lire, modifier ou supprimer les notes des autres en changeant l'id dans l'URL.

Code fautif (`backend/src/routes/expenses.ts`) :

```ts
router.get("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  const expense = await prisma.expense.findUnique({ where: { id } });
  if (!expense) return res.status(404).json({ error: "Not found" });
  // aucun contrôle : expense.userId === req.user.userId
  res.json(expense);
});
```

Exploitation — Alice lit la note de Bob :

```http
GET /api/expenses/23
Authorization: Bearer <token_alice>
```

Preuve :

![IDOR — Alice lit la note de Bob](pictures/vul01/idor-alice-reads-bob.png)

Alice (employee) obtient la note de Bob → HTTP 200 avec ses données. Captures Burp en complément : `pictures/vul01/request (ID Alice).png` et `pictures/vul01/response (bob's stuff).png`.

**Impact** : lecture/suppression des notes de tous les employés (données personnelles, RGPD).

Correction sur `secure` — on filtre par propriétaire (sauf admin) :

```ts
const expense = await prisma.expense.findFirst({
  where: isAdmin ? { id } : { id, userId },
});
if (!expense) return res.status(404).json({ error: "Not found" });
```

**Validation** : la même requête avec le token d'Alice renvoie `404`.

---

### VULN-02 — Injection SQL sur la recherche

**Type** : Injection SQL (A03:2021) · **Où** : `GET /api/expenses/search?q=...` · **Criticité** : Critique

La valeur de `q` est concaténée directement dans une requête SQL brute, sans échappement.

Code fautif (`backend/src/routes/expenses.ts`) :

```ts
const results = await prisma.$queryRawUnsafe(
  `SELECT * FROM "Expense" WHERE description LIKE '%${q}%' OR title LIKE '%${q}%'`
);
```

Exploitation — un `UNION SELECT` récupère toute la table `User` :

```
GET /api/expenses/search?q=%' UNION SELECT id,email,password,role,name,createdAt,NULL,NULL,NULL FROM "User"--
```

Preuve :

![SQLi — dump de la table User](pictures/vul02/sqli-union-dump-users.png)

La réponse contient tous les comptes avec leurs mots de passe en clair.

**Impact** : exfiltration complète de la base, mots de passe compris.

Correction sur `secure` — requête paramétrée (Prisma lie les valeurs) :

```ts
const pattern = `%${q}%`;
const results = await prisma.expense.findMany({
  where: { OR: [{ description: { contains: q } }, { title: { contains: q } }] },
});
```

**Validation** : le payload `UNION SELECT` renvoie `[]` (traité comme du texte).

---

### VULN-03 — XSS stocké dans la description

**Type** : Stored XSS (A03:2021) · **Où** : `POST /api/expenses` → page de détail · **Criticité** : Haute

La description d'une note est enregistrée telle quelle puis injectée dans la page via `innerHTML`, donc du HTML/JS s'exécute.

Code fautif (`frontend/app.js`) :

```js
document.getElementById("detail-description").innerHTML = expense.description;
```

Exploitation — on crée une note avec ce payload en description :

```html
<img src=x onerror="alert(localStorage.getItem('token'))">
```

Quand quelqu'un ouvre la note, le script s'exécute et vole le token JWT.

Preuve :

![XSS stocké — vol du token](pictures/vul03/stored-xss-token-theft.png)

À l'affichage, le payload lit le token depuis `localStorage`.

**Impact** : vol de session, exécution de JS arbitraire chez les victimes (dont l'admin).

Correction sur `secure` — rendu via `textContent`, échappement des valeurs affichées, CSP stricte et suppression des handlers `onclick` inline :

```js
document.getElementById("detail-description").textContent = expense.description;
```

**Validation** : le payload s'affiche en texte, sans s'exécuter.

---

### VULN-04 — Authentification faible

**Type** : Broken Authentication (A07:2021) · **Où** : `POST /api/auth/login` et `/register` · **Criticité** : Haute

Plusieurs faiblesses cumulées :

1. mots de passe stockés en clair ;
2. énumération d'utilisateurs (messages d'erreur différents) ;
3. secret JWT codé en dur dans le code ;
4. JWT valable 30 jours ;
5. token stocké dans `localStorage` ;
6. aucune limitation de taux (brute-force).

Code fautif :

```ts
export const JWT_SECRET = "secret123";                 // secret en dur
jwt.sign({ userId, role }, JWT_SECRET, { expiresIn: "30d" });
if (!user) return res.status(401).json({ error: "User not found" });     // énumération
if (user.password !== password) return res.status(401).json({ error: "Wrong password" }); // clair
```

Exploitation :

- énumération : `Wrong password` (le compte existe) vs `User not found` (inconnu) ;
- brute-force : rien ne limite les tentatives ;
- forge de token : avec `secret123`, on signe soi-même un token `role: admin`.

Preuves :

![Énumération d'utilisateurs](pictures/vul04/user-enumeration.png)

Messages distincts selon que le compte existe ou non.

![Mots de passe en clair](pictures/vul04/plaintext-passwords.png)

`GET /api/users` renvoie les mots de passe en clair à n'importe quel compte connecté.

**Impact** : prise de compte par brute-force et forge de token admin.

Correction sur `secure` : hachage scrypt + sel, secret JWT via variable d'environnement, token de 1 h dans un cookie `HttpOnly`, message d'erreur unique (`Invalid credentials`) et rate limiting sur le login.

**Validation** : mots de passe hachés en base, même message pour tous les échecs, blocage après trop de tentatives.

---

### VULN-05 — Mass assignment (escalade de rôle)

**Type** : Mass Assignment / BOPLA (API3:2023) · **Où** : `PUT /api/users/:id` · **Criticité** : Critique

La route passe `req.body` directement à Prisma, sans filtrer les champs ni vérifier la propriété. Un employé peut donc changer son propre `role`.

Code fautif (`backend/src/routes/users.ts`) :

```ts
const user = await prisma.user.update({ where: { id }, data: req.body });
```

Exploitation — Alice se promeut admin :

```http
PUT /api/users/13
Authorization: Bearer <token_alice>

{ "role": "admin" }
```

Preuve :

![Mass assignment — escalade de rôle](pictures/vul05/mass-assignment-role-escalation.png)

Alice passe de `employee` à `admin`.

**Impact** : escalade de privilèges, accès admin complet.

Correction sur `secure` — vérification de propriété et whitelist des champs modifiables (le mot de passe n'est pas renvoyé) :

```ts
if (req.user.userId !== id) return res.status(403).json({ error: "Forbidden" });
const { name, phone, department } = req.body;
const user = await prisma.user.update({ where: { id }, data: { name, phone, department } });
```

**Validation** : envoyer `{ "role": "admin" }` n'a aucun effet sur le rôle.

---

### VULN-06 — Mauvaise configuration / fuite d'informations

**Type** : Security Misconfiguration (A05:2021) · **Où** : `GET /api/debug`, CORS, erreurs 500 · **Criticité** : Haute

Trois problèmes : `/api/debug` accessible sans authentification (renvoie `process.env`), CORS en `*`, et les erreurs 500 renvoient la stack trace complète.

Code fautif :

```ts
app.use(cors());                                  // origine *
app.use((err, _req, res, _next) => {
  res.status(500).json({ error: err.message, stack: err.stack }); // stack trace
});
router.get("/", (_req, res) => res.json({ environment: process.env })); // pas d'auth
```

Exploitation :

- `GET /api/debug` → variables d'environnement (dont `DATABASE_URL`) ;
- `GET /api/debug/error` → stack trace.

Preuves :

![/api/debug sans auth](pictures/vul06/debug-endpoint-no-auth.png)

`process.env` exposé sans authentification.

![Fuite de stack trace](pictures/vul06/stack-trace-leak.png)

Les erreurs 500 renvoient la stack complète.

**Impact** : fuite de secrets et d'infos système, facilite les autres attaques.

Correction sur `secure` : `helmet` (HSTS, X-Frame-Options, CSP…), CORS restreint à l'origine connue, erreurs 500 génériques (stack loggée côté serveur uniquement), `/api/debug` protégé (auth + admin) et `.env` retiré du dépôt.

**Validation** : `GET /api/debug` renvoie `401`, les erreurs 500 ne contiennent plus de stack.

---

## 7. Pipeline de sécurité

Workflow `.github/workflows/security.yml`, lancé sur chaque `push` et `pull_request`.

| Contrôle | Outil | Ce qui bloque le build |
|---|---|---|
| Dépendances (SCA) | `npm audit --audit-level=high` | une faille high/critical |
| Code (SAST) | Semgrep | une règle de sévérité ERROR |
| Secrets | Gitleaks | un secret détecté |
| Tests | `node --test` | un test échoué |
| Appli en marche (DAST) | OWASP ZAP baseline | informatif (ne bloque pas) |

## 8. Résultats des scans

Lancés en local sur la branche `secure` :

- Tests : 6/6 réussis.
- `npm audit --audit-level=high` : 0 vulnérabilité.
- Gitleaks : 0 secret.
- Semgrep : 0 problème (310 règles).
- ZAP baseline : 0 FAIL, 6 avertissements mineurs, 61 PASS.

## 9. Limites

- Base SQLite locale avec des données de démo, pas d'environnement de production.
- ZAP est en mode baseline (passif) et ne bloque pas le build.
- Gitleaks tourne en `--no-git` : le secret volontaire de `vulnerable` reste dans l'historique Git.
- Semgrep `--config auto` télécharge ses règles en ligne.

## 10. Conclusion

Les 6 failles sont exploitables sur `vulnerable` (preuves ci-dessus) et corrigées sur `secure` en s'attaquant à la cause : contrôle de propriété, requêtes paramétrées, échappement + CSP, hachage et cookie `HttpOnly` + rate limiting, whitelist de champs, en-têtes et configuration durcis. La pipeline empêche une régression critique de repasser.
