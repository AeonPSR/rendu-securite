import { Router } from "express";
import { PrismaClient } from "@prisma/client";
import { createToken } from "../lib/auth";

const router = Router();
const prisma = new PrismaClient();

router.post("/register", async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password || !name) {
      return res.status(400).json({ error: "Email, password and name are required" });
    }
    // Vuln: mot de passe stocké en clair
    const user = await prisma.user.create({
      data: { email, password, name },
    });
    const token = createToken(user.id, user.role);
    res.status(201).json({ token, user });
  } catch (err: any) {
    if (err.code === "P2002") {
      return res.status(409).json({ error: "Email already in use" });
    }
    throw err;
  }
});

router.post("/login", async (req, res) => {
  const { email, password } = req.body;

  const user = await prisma.user.findUnique({ where: { email } });

  // Vuln: messages d'erreur distincts → énumération d'utilisateurs
  if (!user) {
    return res.status(401).json({ error: "User not found" });
  }

  // Vuln: comparaison en clair
  if (user.password !== password) {
    return res.status(401).json({ error: "Wrong password" });
  }

  // Vuln: aucune limitation de taux
  const token = createToken(user.id, user.role);
  res.json({ token, user });
});

export default router;
