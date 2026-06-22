import jwt from "jsonwebtoken";

// Vuln: secret JWT codé en dur dans le code source (détectable par Gitleaks)
export const JWT_SECRET = "secret123";

export function createToken(userId: number, role: string): string {
  // Vuln: durée de vie excessive (30 jours)
  return jwt.sign({ userId, role }, JWT_SECRET, { expiresIn: "30d" });
}
