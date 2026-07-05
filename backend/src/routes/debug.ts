import { Router } from "express";
import { requireAuth, requireAdmin } from "../middleware/auth";

const router = Router();

// Fix VULN-06: endpoint protégé (auth + admin) et ne renvoyant plus aucune
// donnée sensible (ni process.env, ni chemins, ni version). Simple health check.
router.get("/", requireAuth, requireAdmin, (_req, res) => {
  res.json({ status: "ok" });
});

export default router;
