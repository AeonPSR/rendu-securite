import "dotenv/config";
import app from "./app";

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`NoteFrais backend running on http://localhost:${PORT}`);
  console.log(`Frontend:  http://localhost:${PORT}`);
  console.log(`API:       http://localhost:${PORT}/api`);
});
