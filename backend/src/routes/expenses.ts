import { Router } from "express";
import { PrismaClient } from "@prisma/client";
import { requireAuth, requireAdmin } from "../middleware/auth";

const router = Router();
const prisma = new PrismaClient();

// Vuln: SQL Injection — le paramètre q est concaténé directement dans la requête
// Doit être AVANT /:id pour ne pas être capturé par ce handler
router.get("/search", requireAuth, async (req, res) => {
  const q = (req.query.q as string) || "";
  try {
    const results = await prisma.$queryRawUnsafe(
      `SELECT * FROM "Expense" WHERE description LIKE '%${q}%' OR title LIKE '%${q}%'`
    );
    res.json(results);
  } catch (err: any) {
    // Vuln: révèle la structure de la requête dans l'erreur
    res.status(500).json({ error: err.message, query: `...LIKE '%${q}%'` });
  }
});

// Vuln: retourne TOUTES les notes de frais sans filtre par utilisateur
router.get("/", requireAuth, async (req, res) => {
  const expenses = await prisma.expense.findMany({
    include: { user: { select: { name: true, email: true } } },
  });
  res.json(expenses);
});

// Vuln: IDOR — aucune vérification de propriété
router.get("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  const expense = await prisma.expense.findUnique({
    where: { id },
    include: { user: { select: { name: true, email: true } } },
  });
  if (!expense) return res.status(404).json({ error: "Not found" });
  // Pas de vérification : expense.userId === req.user.userId
  res.json(expense);
});

// Création d'une note de frais
router.post("/", requireAuth, async (req, res) => {
  const userId = (req as any).user.userId;
  // Vuln: mass assignment partiel — req.body peut inclure { status: "approved", userId: X }
  const expense = await prisma.expense.create({
    data: {
      ...req.body,
      userId,
    },
  });
  res.status(201).json(expense);
});

// Vuln: IDOR + mass assignment — pas de vérif de propriété, pas de whitelist
router.put("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  const expense = await prisma.expense.update({
    where: { id },
    data: req.body,
  });
  res.json(expense);
});

// Vuln: IDOR — n'importe quel utilisateur peut supprimer n'importe quelle note
router.delete("/:id", requireAuth, async (req, res) => {
  const id = parseInt(req.params.id);
  await prisma.expense.delete({ where: { id } });
  res.json({ message: "Deleted" });
});

// Admin: changer le statut (approve/reject) — seule route correctement protégée
router.patch("/:id/status", requireAuth, requireAdmin, async (req, res) => {
  const id = parseInt(req.params.id);
  const { status } = req.body;
  const expense = await prisma.expense.update({
    where: { id },
    data: { status },
  });
  res.json(expense);
});

export default router;
