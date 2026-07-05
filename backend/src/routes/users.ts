import { Router } from "express";
import { PrismaClient } from "@prisma/client";
import { requireAuth, requireAdmin } from "../middleware/auth";

const router = Router();
const prisma = new PrismaClient();

// Fix VULN-06: sélection explicite — le mot de passe n'est jamais renvoyé.
const publicSelect = {
  id: true,
  email: true,
  name: true,
  role: true,
  department: true,
  phone: true,
  createdAt: true,
};

// Fix VULN-06 / VULN-01: réservé aux admins, sans mot de passe.
router.get("/", requireAuth, requireAdmin, async (_req, res) => {
  const users = await prisma.user.findMany({ select: publicSelect });
  res.json(users);
});

// Fix VULN-01: propriété (ou admin), sans mot de passe.
router.get("/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0)
    return res.status(400).json({ error: "Invalid ID" });
  const isAdmin = (req as any).user.role === "admin";
  if (!isAdmin && (req as any).user.userId !== id)
    return res.status(403).json({ error: "Forbidden" });

  const user = await prisma.user.findUnique({ where: { id }, select: publicSelect });
  if (!user) return res.status(404).json({ error: "Not found" });
  res.json(user);
});

// Fix VULN-01: propriété obligatoire.
// Fix VULN-05: whitelist stricte — role/password/email ne sont pas modifiables ici.
router.put("/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0)
    return res.status(400).json({ error: "Invalid ID" });
  if ((req as any).user.userId !== id)
    return res.status(403).json({ error: "Forbidden" });

  const { name, phone, department } = req.body;
  const data: Record<string, unknown> = {};
  if (typeof name === "string") data.name = name;
  if (typeof phone === "string") data.phone = phone;
  if (typeof department === "string") data.department = department;

  const user = await prisma.user.update({
    where: { id },
    data,
    select: publicSelect,
  });
  res.json(user);
});

export default router;
