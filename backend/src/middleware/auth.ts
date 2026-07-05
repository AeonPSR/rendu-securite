import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { getJwtSecret } from "../lib/auth";

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  // Fix VULN-04: le token est lu depuis le cookie HttpOnly.
  // Un en-tête Authorization: Bearer reste accepté en secours (clients API/tests).
  const cookieToken = (req as any).cookies?.token as string | undefined;
  const authHeader = req.headers.authorization;
  const headerToken =
    authHeader && authHeader.startsWith("Bearer ")
      ? authHeader.split(" ")[1]
      : undefined;
  const token = cookieToken || headerToken;

  if (!token) {
    return res.status(401).json({ error: "Authentication required" });
  }

  try {
    const payload = jwt.verify(token, getJwtSecret()) as any;
    (req as any).user = payload;
    next();
  } catch {
    // Fix VULN-06: message générique, aucun détail sur l'erreur JWT.
    return res.status(401).json({ error: "Authentication required" });
  }
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  if ((req as any).user?.role !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
}
