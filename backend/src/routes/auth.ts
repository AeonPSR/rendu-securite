import { Router } from "express";
import { PrismaClient } from "@prisma/client";
import rateLimit from "express-rate-limit";
import { createToken, hashPassword, verifyPassword } from "../lib/auth";
import { requireAuth } from "../middleware/auth";

const router = Router();
const prisma = new PrismaClient();

// Fix VULN-04: le token est posé dans un cookie HttpOnly (inaccessible au JS),
// avec SameSite=strict pour limiter le CSRF, et Secure en production.
const COOKIE_NAME = "token";
const cookieOptions = {
  httpOnly: true,
  sameSite: "strict" as const,
  secure: process.env.NODE_ENV === "production",
  maxAge: 60 * 60 * 1000, // 1 heure
};

// Fix VULN-04: limitation de taux sur l'authentification (anti brute-force).
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 tentatives par IP
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many attempts, please try again later" },
});

// Fix VULN-05 (partiel) / VULN-06: ne jamais renvoyer le hash du mot de passe.
function publicUser(user: any) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    department: user.department ?? null,
  };
}

router.post("/register", authLimiter, async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password || !name) {
      return res.status(400).json({ error: "Email, password and name are required" });
    }
    if (typeof password !== "string" || password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters" });
    }
    // Fix VULN-04: mot de passe haché avant stockage.
    // Fix VULN-05: role forcé à "employee", jamais issu du body.
    const user = await prisma.user.create({
      data: { email, password: hashPassword(password), name, role: "employee" },
    });
    const token = createToken(user.id, user.role);
    res.cookie(COOKIE_NAME, token, cookieOptions);
    res.status(201).json({ user: publicUser(user) });
  } catch (err: any) {
    if (err.code === "P2002") {
      return res.status(409).json({ error: "Email already in use" });
    }
    throw err;
  }
});

router.post("/login", authLimiter, async (req, res) => {
  const { email, password } = req.body;

  const user = email
    ? await prisma.user.findUnique({ where: { email } })
    : null;

  // Fix VULN-04: message générique unique — pas d'énumération d'utilisateurs.
  // On vérifie toujours le mot de passe (même sur un hash factice) pour éviter
  // une différence de timing révélant l'existence du compte.
  const dummyHash =
    "0000000000000000000000000000000000000000000000000000000000000000:00";
  const ok = verifyPassword(
    typeof password === "string" ? password : "",
    user ? user.password : dummyHash
  );

  if (!user || !ok) {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const token = createToken(user.id, user.role);
  res.cookie(COOKIE_NAME, token, cookieOptions);
  res.json({ user: publicUser(user) });
});

// Fix VULN-04: le frontend n'a plus le token en localStorage; il récupère
// l'utilisateur courant via ce endpoint authentifié par cookie.
router.get("/me", requireAuth, async (req, res) => {
  const userId = (req as any).user.userId;
  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user) return res.status(401).json({ error: "Invalid credentials" });
  res.json({ user: publicUser(user) });
});

router.post("/logout", (_req, res) => {
  res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: undefined });
  res.json({ message: "Logged out" });
});

export default router;
