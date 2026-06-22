# NoteFrais

Système de gestion de notes de frais. Les employés soumettent leurs dépenses professionnelles, les administrateurs les approuvent ou les rejettent.

> ⚠️ **Ce dépôt contient des vulnérabilités intentionnelles à des fins pédagogiques.** Ne pas déployer en production.

## Stack

- **Backend** : Node.js + Express + TypeScript
- **Base de données** : SQLite via Prisma ORM
- **Frontend** : HTML/CSS/JavaScript (vanilla)

## Installation et lancement

```bash
cd backend
npm install
npx prisma db push
npm run seed
npm run dev
```

L'application est accessible sur **http://localhost:3000**.

## Comptes de test

| Email | Mot de passe | Rôle |
|---|---|---|
| alice@corp.local | password123 | employee |
| bob@corp.local | password123 | employee |
| admin@corp.local | admin123 | admin |

## Structure du projet

```
backend/
  src/
    app.ts              # Express app, CORS, error handler
    index.ts            # Point d'entrée
    lib/auth.ts         # Utilitaires JWT
    middleware/auth.ts  # Middleware d'authentification
    routes/
      auth.ts           # POST /api/auth/login|register
      expenses.ts       # CRUD /api/expenses
      users.ts          # CRUD /api/users
      debug.ts          # GET /api/debug
  prisma/
    schema.prisma       # Schéma de base de données
    seed.ts             # Données initiales
frontend/
  index.html            # Page principale (SPA)
  app.js                # Logique frontend
```

## Branches

| Branche | Description |
|---|---|
| `vulnerable` | Version avec vulnérabilités intentionnelles |
| `secure` | Version corrigée et sécurisée |
