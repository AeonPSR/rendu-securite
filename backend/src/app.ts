import express from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import path from "path";

import authRoutes from "./routes/auth";
import expenseRoutes from "./routes/expenses";
import userRoutes from "./routes/users";
import debugRoutes from "./routes/debug";

const app = express();

// Fix VULN-06: en-têtes de sécurité (HSTS, X-Frame-Options, X-Content-Type-Options...)
// + Content-Security-Policy stricte qui bloque le JS inline (mitige le XSS).
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", "data:"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  })
);

// Fix VULN-06: CORS restreint à l'origine autorisée + credentials pour le cookie.
const FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:3000";
app.use(cors({ origin: FRONTEND_URL, credentials: true }));

app.use(express.json());
app.use(cookieParser());

// Serve frontend
app.use(express.static(path.join(__dirname, "../../frontend")));

app.use("/api/auth", authRoutes);
app.use("/api/expenses", expenseRoutes);
app.use("/api/users", userRoutes);
app.use("/api/debug", debugRoutes);

// Route racine
app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "../../frontend/index.html"));
});

// Fix VULN-06: handler d'erreur générique — la stack trace est journalisée
// côté serveur uniquement, jamais renvoyée au client.
app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error(err);
  res.status(500).json({ error: "An internal error occurred" });
});

export default app;
