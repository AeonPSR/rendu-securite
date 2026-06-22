# SECURITY_AUDIT.md — NoteFrais

**Application** : NoteFrais — Système de gestion de notes de frais  
**Version auditée** : 1.0.0 (branche `vulnerable`)  
**Auditeur** : <!-- Ton nom -->  
**Date** : <!-- Date -->  
**Scope** : API REST (Express/Node.js) + Frontend HTML/JS vanilla  

---

## Résumé exécutif

| ID | Vulnérabilité | Type OWASP | Criticité | Statut |
|---|---|---|---|---|
| VULN-01 | IDOR — Accès aux notes d'autres utilisateurs | API1:2023 | **Haute** | ⚠️ Vulnérable |
| VULN-02 | Injection SQL — Endpoint de recherche | A03:2021 | **Critique** | ⚠️ Vulnérable |
| VULN-03 | XSS Stocké — Rendu de description | A03:2021 | **Haute** | ⚠️ Vulnérable |
| VULN-04 | Authentification faible | A07:2021 | **Haute** | ⚠️ Vulnérable |
| VULN-05 | Mass Assignment — Escalade de privilèges | API3:2023 | **Critique** | ⚠️ Vulnérable |
| VULN-06 | Mauvaise configuration / Info Disclosure | A05:2021 | **Haute** | ⚠️ Vulnérable |

---

## VULN-01 — IDOR (Broken Object Level Authorization)

| Champ | Détail |
|---|---|
| **Nom** | IDOR — Accès non autorisé aux notes de frais |
| **Type** | IDOR / BOLA (OWASP API1:2023) |
| **Endpoints** | `GET /api/expenses/:id`, `DELETE /api/expenses/:id`, `PUT /api/expenses/:id` |
| **Criticité** | Haute |

### Description

Tout utilisateur authentifié peut accéder, modifier ou supprimer la note de frais de n'importe quel autre utilisateur en connaissant son identifiant numérique. Aucune vérification de propriété n'est effectuée côté serveur.

### Cause technique

Dans `backend/src/routes/expenses.ts` :

```typescript
router.get("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  const expense = await prisma.expense.findUnique({ where: { id } });
  if (!expense) return res.status(404).json({ error: "Not found" });
  // ❌ Pas de vérification : expense.userId === req.user.userId
  res.json(expense);
});
```

### Exploitation

Alice (ID=1) accède à la note de frais de Bob (ID=3) :

```http
GET /api/expenses/3
Authorization: Bearer <token_alice>
```

En itérant sur les IDs (1, 2, 3, …), l'attaquant peut extraire toutes les notes de frais de l'application.

### Preuve

> 📸 [Capture Burp Suite — requête avec token Alice, réponse avec données Bob]

### Impact

- Violation de la confidentialité des données financières de tous les employés
- Suppression ou modification arbitraire des notes d'autrui
- Non-conformité RGPD

### Correction

```typescript
router.get("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  if (!Number.isInteger(id) || id <= 0)
    return res.status(400).json({ error: "Invalid ID" });

  const expense = await prisma.expense.findFirst({
    where: {
      id,
      // Vérification de propriété — sauf si admin
      ...((req as any).user.role !== "admin"
        ? { userId: (req as any).user.userId }
        : {}),
    },
  });
  if (!expense) return res.status(404).json({ error: "Not found" });
  res.json(expense);
});
```

### Validation

`GET /api/expenses/3` avec le token d'Alice retourne `404 Not Found`. La note de Bob est inaccessible.

---

## VULN-02 — Injection SQL

| Champ | Détail |
|---|---|
| **Nom** | Injection SQL — Endpoint de recherche |
| **Type** | SQL Injection (OWASP A03:2021) |
| **Endpoint** | `GET /api/expenses/search?q=...` |
| **Criticité** | Critique |

### Description

L'endpoint de recherche construit une requête SQL en concaténant directement la valeur du paramètre `q` sans échappement ni paramétrisation.

### Cause technique

Dans `backend/src/routes/expenses.ts` :

```typescript
router.get("/search", requireAuth, async (req, res) => {
  const q = (req.query.q as string) || "";
  // ❌ Injection SQL par concaténation de chaîne
  const results = await prisma.$queryRawUnsafe(
    `SELECT * FROM "Expense" WHERE description LIKE '%${q}%' OR title LIKE '%${q}%'`
  );
  res.json(results);
});
```

### Exploitation

**Exfiltration de tous les utilisateurs avec leurs mots de passe en clair :**

```
GET /api/expenses/search?q=%25' UNION SELECT id,email,password,role,name,createdAt,NULL,NULL FROM "User"--
Authorization: Bearer <token>
```

**Réponse** : retourne les enregistrements de la table `User` avec les emails et mots de passe.

### Preuve

> 📸 [Capture Burp Suite — payload UNION SELECT et réponse avec données User]

### Impact

- Exfiltration complète de la base de données
- Accès aux mots de passe en clair de tous les utilisateurs
- Compromission totale du système

### Correction

```typescript
router.get("/search", requireAuth, async (req, res) => {
  const q = (req.query.q as string) || "";
  const pattern = `%${q}%`;
  // ✅ Requête paramétrée — le template literal de Prisma crée des paramètres liés
  const results = await prisma.$queryRaw`
    SELECT * FROM "Expense"
    WHERE description LIKE ${pattern} OR title LIKE ${pattern}
  `;
  res.json(results);
});
```

### Validation

Le payload UNION SELECT retourne `[]`. La chaîne est traitée comme une valeur littérale.

---

## VULN-03 — XSS Stocké (Cross-Site Scripting)

| Champ | Détail |
|---|---|
| **Nom** | XSS Stocké — Rendu de la description d'une note |
| **Type** | Stored XSS (OWASP A03:2021) |
| **Endpoints** | `POST /api/expenses` (stockage) → page de détail (exécution) |
| **Criticité** | Haute |

### Description

Le champ `description` d'une note de frais accepte du contenu HTML arbitraire, stocké en base de données, puis rendu via `innerHTML` dans le frontend sans sanitisation.

### Cause technique

Dans `frontend/app.js` :

```javascript
async function showExpenseDetail(id) {
  const expense = await api("/expenses/" + id);
  // ...
  // ❌ XSS — innerHTML sans sanitisation
  document.getElementById("detail-description").innerHTML = expense.description;
}
```

### Exploitation

L'attaquant crée une note avec un payload dans la description :

```json
POST /api/expenses
{
  "title": "Note test",
  "amount": 1,
  "category": "autre",
  "description": "<img src=x onerror=\"alert(localStorage.getItem('token'))\">"
}
```

Quand un autre utilisateur (ou un admin) consulte cette note, le payload s'exécute et exfiltre le token JWT.

### Preuve

> 📸 [Capture navigateur — alerte JavaScript affichant le token JWT]

### Impact

- Vol du token JWT de l'administrateur
- Exécution de code arbitraire dans le navigateur des victimes
- Propagation vers d'autres comptes (worm XSS)

### Correction

```javascript
// ✅ textContent échappe automatiquement le HTML
document.getElementById("detail-description").textContent = expense.description;
```

### Validation

Le payload `<img src=x onerror=alert(1)>` s'affiche comme texte littéral, sans exécution.

---

## VULN-04 — Authentification Faible

| Champ | Détail |
|---|---|
| **Nom** | Authentification faible — multiples faiblesses |
| **Type** | Broken Authentication (OWASP A07:2021) |
| **Endpoints** | `POST /api/auth/login`, `POST /api/auth/register` |
| **Criticité** | Haute |

### Description

Six faiblesses d'authentification sont présentes simultanément :

1. **Mots de passe en clair** dans la base de données
2. **Énumération d'utilisateurs** via messages d'erreur distincts
3. **Secret JWT codé en dur** dans le code source
4. **JWT longue durée de vie** (30 jours)
5. **Token stocké dans localStorage** (accessible par JavaScript)
6. **Aucune limitation de taux** (brute-force possible)

### Cause technique

```typescript
// lib/auth.ts
export const JWT_SECRET = "secret123"; // ❌ secret codé en dur

export function createToken(userId: number, role: string): string {
  return jwt.sign({ userId, role }, JWT_SECRET, { expiresIn: "30d" }); // ❌ 30 jours
}

// routes/auth.ts
if (!user) return res.status(401).json({ error: "User not found" });    // ❌ énumération
if (user.password !== password) return res.status(401).json({ error: "Wrong password" }); // ❌ en clair
```

```javascript
// app.js
localStorage.setItem("token", data.token); // ❌ localStorage
```

### Exploitation

**Énumération d'utilisateurs :**
```
POST /api/auth/login {"email":"alice@corp.local","password":"x"}
→ 401 "Wrong password"   ← alice EXISTE

POST /api/auth/login {"email":"unknown@corp.local","password":"x"}
→ 401 "User not found"   ← cet email N'EXISTE PAS
```

**Brute-force** : aucune limitation de taux (10 000 requêtes possibles en quelques secondes).

**Forgery de JWT** : connaissant le secret `"secret123"`, n'importe qui peut forger un token admin :
```javascript
jwt.sign({ userId: 999, role: "admin" }, "secret123", { expiresIn: "30d" })
```

### Preuve

> 📸 [Capture — différents messages d'erreur + token JWT forgé sur jwt.io]

### Impact

- Compromission de compte par brute-force
- Forge de tokens admin → accès complet à l'application
- Vol de session via XSS (token en localStorage)

### Correction

```typescript
// Hachage des mots de passe
import { scryptSync, randomBytes, timingSafeEqual } from "crypto";

export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, hash] = stored.split(":");
  const derived = scryptSync(password, salt, 64);
  return timingSafeEqual(Buffer.from(hash, "hex"), derived);
}

// Secret depuis variable d'environnement
export const JWT_SECRET = process.env.JWT_SECRET || (() => {
  throw new Error("JWT_SECRET not set");
})();

// JWT 1 heure, HttpOnly cookie
```

### Validation

Mots de passe hachés en base. Messages d'erreur identiques ("Invalid credentials"). Brute-force bloqué après 10 tentatives.

---

## VULN-05 — Mass Assignment

| Champ | Détail |
|---|---|
| **Nom** | Mass Assignment — Escalade de privilèges via modification de rôle |
| **Type** | BOPLA (OWASP API3:2023) |
| **Endpoint** | `PUT /api/users/:id` |
| **Criticité** | Critique |

### Description

L'endpoint de mise à jour d'utilisateur passe `req.body` directement à Prisma sans filtrer les champs. Un utilisateur peut ainsi modifier son propre `role` en `"admin"`.

### Cause technique

```typescript
// routes/users.ts
router.put("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  // ❌ req.body non filtré — peut contenir { role: "admin", password: "hacked" }
  // ❌ Pas de vérification de propriété
  const user = await prisma.user.update({
    where: { id },
    data: req.body,
  });
  res.json(user);
});
```

### Exploitation

Alice s'auto-promeut administratrice :

```http
PUT /api/users/1
Authorization: Bearer <token_alice>
Content-Type: application/json

{ "role": "admin" }
```

**Réponse** : `{ "id": 1, "email": "alice@corp.local", "role": "admin", ... }`

Alice a maintenant accès au panneau d'administration.

### Preuve

> 📸 [Capture — avant/après : réponse avec role:"employee" → role:"admin"]

### Impact

- Escalade de privilèges complète
- Accès admin à toutes les fonctionnalités de l'application
- Approbation frauduleuse de notes de frais

### Correction

```typescript
router.put("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  if ((req as any).user.userId !== id)
    return res.status(403).json({ error: "Forbidden" });

  // ✅ Whitelist explicite des champs modifiables
  const { name, phone, department } = req.body;
  const user = await prisma.user.update({
    where: { id },
    data: { name, phone, department },
  });
  // ✅ Ne pas retourner le mot de passe
  res.json({ id: user.id, name: user.name, email: user.email, role: user.role });
});
```

### Validation

La requête `PUT /api/users/1` avec `{ "role": "admin" }` n'a aucun effet sur le rôle.

---

## VULN-06 — Mauvaise Configuration / Divulgation d'Informations

| Champ | Détail |
|---|---|
| **Nom** | Mauvaise configuration — debug endpoint, CORS wildcard, stack traces |
| **Type** | Security Misconfiguration (OWASP A05:2021) |
| **Endpoints** | `GET /api/debug`, toutes les routes (headers CORS, erreurs 500) |
| **Criticité** | Haute |

### Description

Trois mauvaises configurations exposent des informations sensibles :

1. **`GET /api/debug` non authentifié** : retourne `process.env` (variables d'environnement, `DATABASE_URL`, `JWT_SECRET`), le répertoire de travail et la version Node.js
2. **CORS wildcard** : `Access-Control-Allow-Origin: *` autorise les requêtes depuis n'importe quelle origine
3. **Stack traces dans les erreurs 500** : le handler global retourne `err.stack` dans les réponses

### Cause technique

```typescript
// app.ts
app.use(cors()); // ❌ wildcard

app.use((err, _req, res, _next) => {
  res.status(500).json({ error: err.message, stack: err.stack }); // ❌ stack trace
});

// routes/debug.ts
router.get("/", (_req, res) => { // ❌ pas d'auth
  res.json({ environment: process.env, cwd: process.cwd(), nodeVersion: process.version });
});
```

### Exploitation

**Sans authentification :**
```http
GET /api/debug
→ 200 OK
{
  "environment": {
    "DATABASE_URL": "file:./dev.db",
    ...
  },
  "cwd": "C:\\Users\\...",
  "nodeVersion": "v20.x.x"
}
```

**Stack trace via erreur :**
```http
GET /api/expenses/abc
→ 500 { "error": "...", "stack": "Error at ...\n    at ..." }
```

### Preuve

> 📸 [Capture — réponse /api/debug avec variables d'environnement]

### Impact

- Fuite des variables d'environnement sensibles
- Reconnaissance facilitée (chemins, version Node.js → CVEs ciblées)
- CORS wildcard : requêtes cross-origin depuis n'importe quel site

### Correction

```typescript
// CORS restreint à l'origine connue
app.use(cors({ origin: process.env.FRONTEND_URL || "http://localhost:3000" }));

// Erreurs génériques côté client, log complet côté serveur
app.use((err, _req, res, _next) => {
  console.error(err); // log serveur uniquement
  res.status(500).json({ error: "An internal error occurred" });
});

// /api/debug supprimé (ou protégé requireAuth + requireAdmin)
```

### Validation

`GET /api/debug` retourne `401 Unauthorized`. Les erreurs 500 ne contiennent plus de stack trace.

---

## Annexes

### Environnement de test

- Node.js v20.x
- SQLite via Prisma ORM 5.x
- Outils : Burp Suite Community, curl, jwt.io, navigateur

### Références

- [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [OWASP Top 10 2021](https://owasp.org/www-project-top-ten/)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [CWE-79: Cross-site Scripting](https://cwe.mitre.org/data/definitions/79.html)
- [CWE-284: Improper Access Control](https://cwe.mitre.org/data/definitions/284.html)
- [CWE-312: Cleartext Storage of Sensitive Information](https://cwe.mitre.org/data/definitions/312.html)
