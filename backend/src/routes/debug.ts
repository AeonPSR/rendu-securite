import { Router } from "express";

const router = Router();

// Vuln: endpoint de debug sans authentification — expose process.env, chemins, version Node
router.get("/", (_req, res) => {
  res.json({
    environment: process.env,
    cwd: process.cwd(),
    nodeVersion: process.version,
    platform: process.platform,
    uptime: process.uptime(),
    memoryUsage: process.memoryUsage(),
  });
});

// Vuln: déclenche une erreur non gérée qui expose la stack trace via le handler global
router.get("/error", (_req, _res) => {
  throw new Error("Debug error: stack trace test from NoteFrais backend");
});

export default router;
