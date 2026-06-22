// ============================================================
// NoteFrais — Frontend Application
// VULN-04: Token JWT stocké dans localStorage (accessible via JS)
//          Toutes les requêtes envoient le token dans le header Authorization
// ============================================================

let currentUser = null;
let currentToken = null;
let currentExpenseId = null;

// --- Initialisation ---
(function init() {
  // Vuln: lecture depuis localStorage — un XSS peut voler ce token
  const token = localStorage.getItem("token");
  const userStr = localStorage.getItem("user");
  const user = userStr ? JSON.parse(userStr) : null;

  if (token && user) {
    currentToken = token;
    currentUser = user;
    setupNav();
    showDashboard();
  } else {
    showLogin();
  }
})();

// --- API helper ---
function api(path, options = {}) {
  return fetch("/api" + path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      // Vuln: token JWT dans le header — lisible par tout JS malveillant
      ...(currentToken ? { Authorization: "Bearer " + currentToken } : {}),
      ...(options.headers || {}),
    },
  }).then((r) => r.json());
}

// --- Navigation entre pages ---
function showPage(id) {
  ["login", "register", "dashboard", "new-expense", "expense-detail", "admin"].forEach((p) => {
    document.getElementById("page-" + p).classList.add("hidden");
  });
  document.getElementById("page-" + id).classList.remove("hidden");
}

function showLogin() {
  document.getElementById("navbar").classList.add("hidden");
  showPage("login");
}

function showRegister() {
  document.getElementById("navbar").classList.add("hidden");
  showPage("register");
}

function setupNav() {
  document.getElementById("navbar").classList.remove("hidden");
  document.getElementById("nav-user-name").textContent = currentUser.name;
  if (currentUser.role === "admin") {
    document.getElementById("nav-admin-link").classList.remove("hidden");
  } else {
    document.getElementById("nav-admin-link").classList.add("hidden");
  }
}

// --- Auth ---
async function login() {
  document.getElementById("login-error").textContent = "";
  const email = document.getElementById("login-email").value;
  const password = document.getElementById("login-password").value;

  const data = await api("/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });

  if (data.error) {
    // Vuln: le message d'erreur du serveur est affiché tel quel
    // ("User not found" vs "Wrong password" révèle si l'email existe)
    document.getElementById("login-error").textContent = data.error;
    return;
  }

  // Vuln: stockage en localStorage
  localStorage.setItem("token", data.token);
  localStorage.setItem("user", JSON.stringify(data.user));
  currentToken = data.token;
  currentUser = data.user;
  setupNav();
  showDashboard();
}

async function register() {
  document.getElementById("register-error").textContent = "";
  const name = document.getElementById("register-name").value;
  const email = document.getElementById("register-email").value;
  const password = document.getElementById("register-password").value;

  const data = await api("/auth/register", {
    method: "POST",
    body: JSON.stringify({ name, email, password }),
  });

  if (data.error) {
    document.getElementById("register-error").textContent = data.error;
    return;
  }

  localStorage.setItem("token", data.token);
  localStorage.setItem("user", JSON.stringify(data.user));
  currentToken = data.token;
  currentUser = data.user;
  setupNav();
  showDashboard();
}

function logout() {
  localStorage.removeItem("token");
  localStorage.removeItem("user");
  currentToken = null;
  currentUser = null;
  showLogin();
}

// --- Dashboard ---
async function showDashboard() {
  showPage("dashboard");
  document.getElementById("navbar").classList.remove("hidden");

  // Vuln: l'API retourne TOUTES les notes — le filtre est côté client
  // Un attaquant peut appeler GET /api/expenses directement pour tout voir
  const expenses = await api("/expenses");

  // Filtre côté client (contournable)
  const myExpenses = Array.isArray(expenses)
    ? expenses.filter((e) => e.userId === currentUser.id)
    : [];

  const tbody = document.getElementById("expenses-tbody");
  tbody.innerHTML = "";

  if (!myExpenses.length) {
    tbody.innerHTML =
      '<tr><td colspan="6" style="text-align:center; color:#9ca3af; padding:24px;">Aucune note de frais. <a href="#" onclick="showNewExpense()" style="color:#2563eb;">Créer la première</a></td></tr>';
    return;
  }

  myExpenses.forEach((e) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${e.title}</td>
      <td class="amount">${Number(e.amount).toFixed(2)} €</td>
      <td>${e.category}</td>
      <td class="status-${e.status}">${e.status}</td>
      <td>${new Date(e.createdAt).toLocaleDateString("fr-FR")}</td>
      <td><button class="btn btn-primary btn-sm" onclick="showExpenseDetail(${e.id})">Voir</button></td>
    `;
    tbody.appendChild(tr);
  });
}

function showNewExpense() {
  showPage("new-expense");
  document.getElementById("expense-error").textContent = "";
}

async function createExpense() {
  document.getElementById("expense-error").textContent = "";
  const data = await api("/expenses", {
    method: "POST",
    body: JSON.stringify({
      title: document.getElementById("expense-title").value,
      amount: parseFloat(document.getElementById("expense-amount").value),
      category: document.getElementById("expense-category").value,
      description: document.getElementById("expense-description").value,
    }),
  });
  if (data.error) {
    document.getElementById("expense-error").textContent = data.error;
    return;
  }
  showDashboard();
}

// --- Expense detail ---
async function showExpenseDetail(id) {
  currentExpenseId = id;
  // Vuln: IDOR — n'importe quel id peut être passé ici
  const expense = await api("/expenses/" + id);

  if (expense.error) {
    alert("Erreur : " + expense.error);
    return;
  }

  showPage("expense-detail");

  document.getElementById("detail-title").textContent = expense.title;
  document.getElementById("detail-amount").textContent =
    Number(expense.amount).toFixed(2) + " €";
  document.getElementById("detail-category").textContent = expense.category;
  document.getElementById("detail-date").textContent = new Date(
    expense.createdAt
  ).toLocaleDateString("fr-FR");

  const statusEl = document.getElementById("detail-status");
  statusEl.textContent = expense.status;
  statusEl.className = "status-" + expense.status;

  // VULN-03: XSS Stocké — innerHTML sans sanitisation
  // Payload : <img src=x onerror="alert(localStorage.getItem('token'))">
  document.getElementById("detail-description").innerHTML = expense.description;
}

async function deleteCurrentExpense() {
  if (!confirm("Supprimer cette note de frais ?")) return;
  // Vuln: IDOR — peut supprimer n'importe quelle note
  await api("/expenses/" + currentExpenseId, { method: "DELETE" });
  showDashboard();
}

// --- Admin ---
async function showAdmin() {
  showPage("admin");
  loadAdminExpenses();
}

async function loadAdminExpenses() {
  const expenses = await api("/expenses");
  renderAdminTable(expenses);
}

function renderAdminTable(expenses) {
  const tbody = document.getElementById("admin-tbody");
  tbody.innerHTML = "";

  if (!Array.isArray(expenses) || !expenses.length) {
    tbody.innerHTML =
      '<tr><td colspan="5" style="text-align:center; color:#9ca3af; padding:24px;">Aucun résultat</td></tr>';
    return;
  }

  expenses.forEach((e) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${e.user?.name || "ID " + e.userId}</td>
      <td><a href="#" onclick="showExpenseDetail(${e.id})" style="color:#2563eb;">${e.title}</a></td>
      <td class="amount">${Number(e.amount).toFixed(2)} €</td>
      <td class="status-${e.status}">${e.status}</td>
      <td style="display:flex; gap:6px;">
        ${
          e.status === "pending"
            ? `<button class="btn btn-success btn-sm" onclick="updateStatus(${e.id}, 'approved')">Approuver</button>
               <button class="btn btn-danger btn-sm" onclick="updateStatus(${e.id}, 'rejected')">Rejeter</button>`
            : `<span style="color:#9ca3af; font-size:12px;">${e.status}</span>`
        }
      </td>
    `;
    tbody.appendChild(tr);
  });
}

async function updateStatus(id, status) {
  await api("/expenses/" + id + "/status", {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
  loadAdminExpenses();
}

async function searchExpenses() {
  const q = document.getElementById("search-input").value;
  // Vuln: SQL Injection — la valeur de q est concaténée côté serveur
  const results = await api("/expenses/search?q=" + encodeURIComponent(q));
  if (!Array.isArray(results)) {
    document.getElementById("admin-tbody").innerHTML = `
      <tr><td colspan="5" style="font-family:monospace; font-size:12px; color:#dc2626;">
        ${JSON.stringify(results)}
      </td></tr>`;
    return;
  }
  renderAdminTable(results);
}
