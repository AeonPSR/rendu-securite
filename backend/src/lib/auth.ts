import jwt from "jsonwebtoken";
import { scryptSync, randomBytes, timingSafeEqual } from "crypto";

// Fix VULN-04: le secret provient d'une variable d'environnement, jamais du code source.
// Évalué à l'usage (pas à l'import) afin que les utilitaires de hachage restent
// utilisables (ex. seed) sans exiger le secret.
export function getJwtSecret(): string {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 16) {
    throw new Error(
      "JWT_SECRET must be set (min 16 chars). Define it in the environment before starting the server."
    );
  }
  return secret;
}

// Fix VULN-04: durée de vie courte du token (1 heure au lieu de 30 jours).
const TOKEN_TTL = "1h";

export function createToken(userId: number, role: string): string {
  return jwt.sign({ userId, role }, getJwtSecret(), { expiresIn: TOKEN_TTL });
}

// Fix VULN-04: hachage des mots de passe avec scrypt + sel aléatoire.
export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

// Fix VULN-04: comparaison à temps constant pour éviter les timing attacks.
export function verifyPassword(password: string, stored: string): boolean {
  const [salt, hash] = stored.split(":");
  if (!salt || !hash) return false;
  const derived = scryptSync(password, salt, 64);
  const hashBuffer = Buffer.from(hash, "hex");
  if (hashBuffer.length !== derived.length) return false;
  return timingSafeEqual(hashBuffer, derived);
}
