// ============================================================
// NoteFrais — Frontend Application
// Fix VULN-04: plus de token en localStorage. La session repose sur un cookie
//              HttpOnly géré par le serveur; le JS n'a jamais accès au token.
// ============================================================

let currentUser = null;
let currentExpenseId = null;

// Fix VULN-03: échappement HTML pour toute donnée injectée dans du innerHTML.
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

// --- Initialisation ---
(async function init() {
  // Fix VULN-04: on interroge le serveur via le cookie de session.
  try {
    const data = await api("/auth/me");
    if (data && data.user) {
      currentUser = data.user;
      setupNav();
      showDashboard();
      return;
    }
  } catch {
    /* pas de session valide */
  }
  showLogin();
})();

// --- API helper ---
function api(path, options = {}) {
  return fetch("/api" + path, {
    ...options,
    // Fix VULN-04: envoie le cookie HttpOnly; aucun token manipulé en JS.
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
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
    // Le serveur renvoie désormais un message générique ("Invalid credentials").
    document.getElementById("login-error").textContent = data.error;
    return;
  }

  // Fix VULN-04: aucune donnée sensible stockée côté client; la session est un cookie.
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

  // Fix VULN-04: session via cookie HttpOnly, rien de stocké côté client.
  currentUser = data.user;
  setupNav();
  showDashboard();
}

async function logout() {
  // Fix VULN-04: le serveur efface le cookie de session.
  try {
    await api("/auth/logout", { method: "POST" });
  } catch {
    /* ignore */
  }
  currentUser = null;
  showLogin();
}

// --- Dashboard ---
async function showDashboard() {
  showPage("dashboard");
  document.getElementById("navbar").classList.remove("hidden");

  // Fix VULN-01: l'API ne renvoie que les notes de l'utilisateur; le filtrage
  // d'autorisation est fait côté serveur (ce filtre client est purement cosmétique).
  const expenses = await api("/expenses");

  // Filtre côté client (contournable)
  const myExpenses = Array.isArray(expenses)
    ? expenses.filter((e) => e.userId === currentUser.id)
    : [];

  const tbody = document.getElementById("expenses-tbody");
  tbody.innerHTML = "";

  if (!myExpenses.length) {
    tbody.innerHTML =
      '<tr><td colspan="6" style="text-align:center; color:#9ca3af; padding:24px;">Aucune note de frais. <a href="#" data-action="new-expense" style="color:#2563eb;">Créer la première</a></td></tr>';
    return;
  }

  myExpenses.forEach((e) => {
    const tr = document.createElement("tr");
    // Fix VULN-03: échappement des valeurs contrôlées par l'utilisateur.
    tr.innerHTML = `
      <td>${escapeHtml(e.title)}</td>
      <td class="amount">${Number(e.amount).toFixed(2)} €</td>
      <td>${escapeHtml(e.category)}</td>
      <td class="status-${escapeHtml(e.status)}">${escapeHtml(e.status)}</td>
      <td>${new Date(e.createdAt).toLocaleDateString("fr-FR")}</td>
      <td><button class="btn btn-primary btn-sm" data-action="detail" data-id="${e.id}">Voir</button></td>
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
  // Fix VULN-01: le serveur vérifie la propriété; un id d'autrui renvoie 404.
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

  // Fix VULN-03: textContent échappe automatiquement le HTML (pas d'exécution).
  document.getElementById("detail-description").textContent = expense.description;
}

async function deleteCurrentExpense() {
  if (!confirm("Supprimer cette note de frais ?")) return;
  // Fix VULN-01: le serveur refuse la suppression d'une note qui n'appartient
  // pas à l'utilisateur (404).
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
    // Fix VULN-03: échappement des valeurs contrôlées par l'utilisateur.
    tr.innerHTML = `
      <td>${escapeHtml(e.user?.name || "ID " + e.userId)}</td>
      <td><a href="#" data-action="detail" data-id="${e.id}" style="color:#2563eb;">${escapeHtml(e.title)}</a></td>
      <td class="amount">${Number(e.amount).toFixed(2)} €</td>
      <td class="status-${escapeHtml(e.status)}">${escapeHtml(e.status)}</td>
      <td style="display:flex; gap:6px;">
        ${
          e.status === "pending"
            ? `<button class="btn btn-success btn-sm" data-action="approve" data-id="${e.id}">Approuver</button>
               <button class="btn btn-danger btn-sm" data-action="reject" data-id="${e.id}">Rejeter</button>`
            : `<span style="color:#9ca3af; font-size:12px;">${escapeHtml(e.status)}</span>`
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
  // La recherche est désormais paramétrée côté serveur (Fix VULN-02).
  const results = await api("/expenses/search?q=" + encodeURIComponent(q));
  if (!Array.isArray(results)) {
    document.getElementById("admin-tbody").innerHTML = `
      <tr><td colspan="5" style="font-family:monospace; font-size:12px; color:#dc2626;">
        ${escapeHtml(JSON.stringify(results))}
      </td></tr>`;
    return;
  }
  renderAdminTable(results);
}

// --- Câblage des événements (Fix VULN-03/CSP: aucun handler inline) ---
// Une CSP stricte bloque les attributs onclick; on utilise la délégation
// d'événements sur des attributs data-action.
const ACTIONS = {
  login,
  register,
  logout,
  dashboard: showDashboard,
  admin: showAdmin,
  "admin-reset": loadAdminExpenses,
  "new-expense": showNewExpense,
  "create-expense": createExpense,
  "show-login": showLogin,
  "show-register": showRegister,
  "delete-expense": deleteCurrentExpense,
  search: searchExpenses,
  detail: (el) => showExpenseDetail(Number(el.dataset.id)),
  approve: (el) => updateStatus(Number(el.dataset.id), "approved"),
  reject: (el) => updateStatus(Number(el.dataset.id), "rejected"),
};

document.addEventListener("click", (event) => {
  const target = event.target.closest("[data-action]");
  if (!target) return;
  const handler = ACTIONS[target.dataset.action];
  if (!handler) return;
  event.preventDefault();
  handler(target);
});
