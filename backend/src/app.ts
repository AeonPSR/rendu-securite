import express from "express";
import cors from "cors";
import path from "path";

import authRoutes from "./routes/auth";
import expenseRoutes from "./routes/expenses";
import userRoutes from "./routes/users";
import debugRoutes from "./routes/debug";

const app = express();

// Vuln: CORS wildcard — autorise toutes les origines
app.use(cors());

app.use(express.json());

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

// Vuln: global error handler expose la stack trace
app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  res.status(500).json({
    error: err.message,
    stack: err.stack,
  });
});

export default app;
