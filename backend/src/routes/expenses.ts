import { Router } from "express";
import { PrismaClient } from "@prisma/client";
import { requireAuth, requireAdmin } from "../middleware/auth";

const router = Router();
const prisma = new PrismaClient();

// Champs autorisés à la création / modification (Fix VULN-05: whitelist).
const ALLOWED_CATEGORIES = ["transport", "repas", "hébergement", "matériel", "autre"];

function parseId(raw: string): number | null {
  const id = Number(raw);
  return Number.isInteger(id) && id > 0 ? id : null;
}

// Fix VULN-02: recherche via requête paramétrée (Prisma lie les valeurs).
router.get("/search", requireAuth, async (req, res) => {
  const q = (req.query.q as string) || "";
  const pattern = `%${q}%`;
  const userId = (req as any).user.userId;
  const isAdmin = (req as any).user.role === "admin";
  // Fix VULN-01: un non-admin ne cherche que dans ses propres notes.
  const results = isAdmin
    ? await prisma.expense.findMany({
        where: {
          OR: [{ description: { contains: q } }, { title: { contains: q } }],
        },
        include: { user: { select: { name: true, email: true } } },
      })
    : await prisma.expense.findMany({
        where: {
          userId,
          OR: [{ description: { contains: q } }, { title: { contains: q } }],
        },
      });
  res.json(results);
});

// Fix VULN-01: un non-admin ne voit que ses propres notes.
router.get("/", requireAuth, async (req, res) => {
  const userId = (req as any).user.userId;
  const isAdmin = (req as any).user.role === "admin";
  const expenses = await prisma.expense.findMany({
    where: isAdmin ? {} : { userId },
    include: { user: { select: { name: true, email: true } } },
  });
  res.json(expenses);
});

// Fix VULN-01: vérification de propriété (sauf admin).
router.get("/:id", requireAuth, async (req, res) => {
  const id = parseId(req.params.id);
  if (id === null) return res.status(400).json({ error: "Invalid ID" });
  const userId = (req as any).user.userId;
  const isAdmin = (req as any).user.role === "admin";
  const expense = await prisma.expense.findFirst({
    where: isAdmin ? { id } : { id, userId },
    include: { user: { select: { name: true, email: true } } },
  });
  if (!expense) return res.status(404).json({ error: "Not found" });
  res.json(expense);
});

// Création — Fix VULN-05: whitelist des champs, userId forcé, statut forcé.
router.post("/", requireAuth, async (req, res) => {
  const userId = (req as any).user.userId;
  const { title, amount, category, description } = req.body;

  if (!title || typeof title !== "string") {
    return res.status(400).json({ error: "title is required" });
  }
  const numericAmount = Number(amount);
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    return res.status(400).json({ error: "amount must be a positive number" });
  }
  if (!ALLOWED_CATEGORIES.includes(category)) {
    return res.status(400).json({ error: "invalid category" });
  }

  const expense = await prisma.expense.create({
    data: {
      title,
      amount: numericAmount,
      category,
      description: typeof description === "string" ? description : "",
      status: "pending",
      userId,
    },
  });
  res.status(201).json(expense);
});

// Modification — Fix VULN-01 (propriété) + Fix VULN-05 (whitelist, pas de status/userId).
router.put("/:id", requireAuth, async (req, res) => {
  const id = parseId(req.params.id);
  if (id === null) return res.status(400).json({ error: "Invalid ID" });
  const userId = (req as any).user.userId;
  const isAdmin = (req as any).user.role === "admin";

  const existing = await prisma.expense.findFirst({
    where: isAdmin ? { id } : { id, userId },
  });
  if (!existing) return res.status(404).json({ error: "Not found" });

  const { title, amount, category, description } = req.body;
  const data: Record<string, unknown> = {};
  if (typeof title === "string") data.title = title;
  if (amount !== undefined) {
    const numericAmount = Number(amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      return res.status(400).json({ error: "amount must be a positive number" });
    }
    data.amount = numericAmount;
  }
  if (category !== undefined) {
    if (!ALLOWED_CATEGORIES.includes(category)) {
      return res.status(400).json({ error: "invalid category" });
    }
    data.category = category;
  }
  if (typeof description === "string") data.description = description;

  const expense = await prisma.expense.update({ where: { id }, data });
  res.json(expense);
});

// Suppression — Fix VULN-01: vérification de propriété (sauf admin).
router.delete("/:id", requireAuth, async (req, res) => {
  const id = parseId(req.params.id);
  if (id === null) return res.status(400).json({ error: "Invalid ID" });
  const userId = (req as any).user.userId;
  const isAdmin = (req as any).user.role === "admin";

  const existing = await prisma.expense.findFirst({
    where: isAdmin ? { id } : { id, userId },
  });
  if (!existing) return res.status(404).json({ error: "Not found" });

  await prisma.expense.delete({ where: { id } });
  res.json({ message: "Deleted" });
});

// Admin: changer le statut (approve/reject).
router.patch("/:id/status", requireAuth, requireAdmin, async (req, res) => {
  const id = parseId(req.params.id);
  if (id === null) return res.status(400).json({ error: "Invalid ID" });
  const { status } = req.body;
  if (!["pending", "approved", "rejected"].includes(status)) {
    return res.status(400).json({ error: "invalid status" });
  }
  const existing = await prisma.expense.findUnique({ where: { id } });
  if (!existing) return res.status(404).json({ error: "Not found" });
  const expense = await prisma.expense.update({ where: { id }, data: { status } });
  res.json(expense);
});

export default router;
