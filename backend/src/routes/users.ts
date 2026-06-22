import { Router } from "express";
import { PrismaClient } from "@prisma/client";
import { requireAuth } from "../middleware/auth";

const router = Router();
const prisma = new PrismaClient();

// Vuln: aucune vérification admin — tout utilisateur authentifié voit tous les comptes
// Vuln: retourne les mots de passe en clair
router.get("/", requireAuth, async (req, res) => {
  const users = await prisma.user.findMany();
  res.json(users);
});

// Vuln: IDOR — pas de vérification de propriété, retourne le mot de passe
router.get("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  const user = await prisma.user.findUnique({ where: { id } });
  if (!user) return res.status(404).json({ error: "Not found" });
  res.json(user); // inclut le champ password
});

// Vuln: Mass Assignment — req.body passé directement à Prisma
// Permet de modifier { role: "admin" } ou { password: "hacked" }
// Vuln: IDOR — pas de vérification que l'utilisateur modifie son propre profil
router.put("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  const user = await prisma.user.update({
    where: { id },
    data: req.body,
  });
  res.json(user);
});

export default router;
