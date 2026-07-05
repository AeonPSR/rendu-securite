import "dotenv/config";
import test from "node:test";
import assert from "node:assert";
import request from "supertest";
import app from "../src/app";

// Utilitaire: crée un agent (conserve le cookie de session) et se connecte.
async function loginAgent(email: string, password: string) {
  const agent = request.agent(app);
  const res = await agent.post("/api/auth/login").send({ email, password });
  return { agent, res };
}

test("VULN-06: /api/debug requires authentication", async () => {
  const res = await request(app).get("/api/debug");
  assert.strictEqual(res.status, 401);
});

test("VULN-04: login returns a generic error (no user enumeration)", async () => {
  const wrongPass = await request(app)
    .post("/api/auth/login")
    .send({ email: "alice@corp.local", password: "wrong" });
  const unknown = await request(app)
    .post("/api/auth/login")
    .send({ email: "ghost@corp.local", password: "wrong" });

  assert.strictEqual(wrongPass.status, 401);
  assert.strictEqual(unknown.status, 401);
  assert.strictEqual(wrongPass.body.error, unknown.body.error);
});

test("VULN-04: successful login sets an HttpOnly cookie and no token in body", async () => {
  const { res } = await loginAgent("alice@corp.local", "password123");
  assert.strictEqual(res.status, 200);
  const rawCookie = res.headers["set-cookie"] as unknown as string | string[] | undefined;
  const setCookie = ([] as string[]).concat(rawCookie || []).join(";");
  assert.match(setCookie, /HttpOnly/i);
  assert.strictEqual(res.body.token, undefined);
});

test("VULN-01: a user cannot read another user's expense (IDOR)", async () => {
  const { agent: bob } = await loginAgent("bob@corp.local", "password123");
  const created = await bob
    .post("/api/expenses")
    .send({ title: "Bob confidentiel", amount: 5, category: "autre", description: "x" });
  assert.strictEqual(created.status, 201);
  const bobExpenseId = created.body.id;

  const { agent: alice } = await loginAgent("alice@corp.local", "password123");
  const res = await alice.get(`/api/expenses/${bobExpenseId}`);
  assert.strictEqual(res.status, 404);
});

test("VULN-05: role cannot be escalated via user update (mass assignment)", async () => {
  const { agent: alice, res: login } = await loginAgent("alice@corp.local", "password123");
  const aliceId = login.body.user.id;
  const res = await alice
    .put(`/api/users/${aliceId}`)
    .send({ role: "admin", name: "Alice" });
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.role, "employee");
});

test("VULN-02: SQL injection payload does not leak user data", async () => {
  const { agent: alice } = await loginAgent("alice@corp.local", "password123");
  const res = await alice
    .get("/api/expenses/search")
    .query({ q: `%' UNION SELECT id,email,password,role,name,createdAt,NULL,NULL FROM "User"--` });
  assert.strictEqual(res.status, 200);
  assert.ok(Array.isArray(res.body));
  assert.ok(!JSON.stringify(res.body).includes("@corp.local"));
});
