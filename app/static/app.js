"use strict";

function escapeHtml(value) {
  const str = String(value === null || value === undefined ? "" : value);
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getApiKey() {
  return document.getElementById("apiKeyInput").value.trim();
}

function showBanner(message, isError = false) {
  const banner = document.getElementById("statusBanner");
  banner.textContent = message;
  banner.classList.remove("hidden", "error");
  if (isError) {
    banner.classList.add("error");
  }
}

function createBadge(text) {
  const span = document.createElement("span");
  const normalized = String(text || "").toLowerCase().replace(/[^a-z0-9_]/g, "");
  span.className = "badge " + normalized;
  span.textContent = String(text || "");
  return span;
}

function createTextCell(text) {
  const td = document.createElement("td");
  td.textContent = String(text === null || text === undefined ? "" : text);
  return td;
}

async function apiFetch(path, options = {}) {
  const headers = Object.assign(
    { "X-API-Key": getApiKey() },
    options.headers || {}
  );
  const res = await fetch(path, Object.assign({}, options, { headers }));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data;
}

async function decideApproval(approvalId, decision) {
  try {
    await apiFetch(`/api/v1/approvals/${encodeURIComponent(approvalId)}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision, reason: `Dashboard ${decision}` }),
    });
    showBanner(`Approval ${approvalId} marked as ${decision}.`);
    await loadDashboard();
  } catch (err) {
    showBanner(`Approval action failed: ${err.message}`, true);
  }
}

async function executeApproval(approvalId) {
  try {
    const result = await apiFetch(`/api/v1/approvals/${encodeURIComponent(approvalId)}/execute`, {
      method: "POST",
    });
    document.getElementById("playgroundOutput").textContent = JSON.stringify(result, null, 2);
    showBanner(`Executed approval ${approvalId} (status: ${result.status}).`);
    await loadDashboard();
  } catch (err) {
    showBanner(`Execution failed: ${err.message}`, true);
  }
}

function renderApprovals(approvals) {
  const tbody = document.getElementById("approvalsBody");
  tbody.innerHTML = "";
  if (!approvals.length) {
    const tr = document.createElement("tr");
    const td = createTextCell("No approval records yet.");
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const item of approvals) {
    const tr = document.createElement("tr");
    tr.appendChild(createTextCell(item.approval_id));
    tr.appendChild(createTextCell(item.tool_name));
    tr.appendChild(createTextCell(item.arguments_summary));

    const statusTd = document.createElement("td");
    statusTd.appendChild(createBadge(item.status));
    tr.appendChild(statusTd);

    const actionsTd = document.createElement("td");
    if (item.status === "pending") {
      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn-small btn-ok";
      approveBtn.textContent = "Approve";
      approveBtn.addEventListener("click", () => decideApproval(item.approval_id, "approve"));

      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "btn-small btn-danger";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", () => decideApproval(item.approval_id, "reject"));

      actionsTd.appendChild(approveBtn);
      actionsTd.appendChild(rejectBtn);
    } else if (item.status === "approved") {
      const execBtn = document.createElement("button");
      execBtn.type = "button";
      execBtn.className = "btn-small";
      execBtn.textContent = "Execute";
      execBtn.addEventListener("click", () => executeApproval(item.approval_id));
      actionsTd.appendChild(execBtn);
    } else {
      actionsTd.textContent = item.approved_by ? `By ${item.approved_by}` : "-";
    }
    tr.appendChild(actionsTd);
    tbody.appendChild(tr);
  }
}

function renderToolActivity(activity) {
  const tbody = document.getElementById("toolActivityBody");
  tbody.innerHTML = "";
  if (!activity.length) {
    const tr = document.createElement("tr");
    const td = createTextCell("No tool activity yet.");
    td.colSpan = 3;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const row of activity) {
    const tr = document.createElement("tr");
    tr.appendChild(createTextCell(row.action));
    const decTd = document.createElement("td");
    decTd.appendChild(createBadge(row.decision));
    tr.appendChild(decTd);
    tr.appendChild(createTextCell(row.count));
    tbody.appendChild(tr);
  }
}

function renderRequests(requests) {
  const tbody = document.getElementById("requestsBody");
  tbody.innerHTML = "";
  if (!requests.length) {
    const tr = document.createElement("tr");
    const td = createTextCell("No requests recorded yet.");
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const req of requests) {
    const tr = document.createElement("tr");
    tr.appendChild(createTextCell(req.request_id));
    tr.appendChild(createTextCell(`${req.username} (${req.user_role})`));
    tr.appendChild(createTextCell(req.sanitized_prompt));
    const statusTd = document.createElement("td");
    statusTd.appendChild(createBadge(req.status));
    tr.appendChild(statusTd);
    tr.appendChild(createTextCell(Number(req.risk_score || 0).toFixed(2)));
    tr.appendChild(createTextCell(req.redactions_count || 0));
    tr.appendChild(createTextCell(req.blocked_reason || "-"));
    tbody.appendChild(tr);
  }
}

function renderAuditLogs(logs) {
  const tbody = document.getElementById("auditBody");
  tbody.innerHTML = "";
  if (!logs.length) {
    const tr = document.createElement("tr");
    const td = createTextCell("No audit events yet.");
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const ev of logs) {
    const tr = document.createElement("tr");
    tr.appendChild(createTextCell((ev.created_at || "").slice(0, 19).replace("T", " ")));
    tr.appendChild(createTextCell(ev.request_id));
    tr.appendChild(createTextCell(ev.step));
    tr.appendChild(createTextCell(ev.actor));
    tr.appendChild(createTextCell(ev.action));
    const decTd = document.createElement("td");
    decTd.appendChild(createBadge(ev.decision));
    tr.appendChild(decTd);
    tr.appendChild(createTextCell(Number(ev.risk_score || 0).toFixed(2)));
    tr.appendChild(createTextCell(escapeHtml(JSON.stringify(ev.details || {}))));
    tbody.appendChild(tr);
  }
}

async function loadDashboard() {
  try {
    const data = await apiFetch("/api/v1/dashboard/summary");
    document.getElementById("kpiRequests").textContent = data.total_requests;
    document.getElementById("kpiBlocked").textContent = data.blocked_requests;
    document.getElementById("kpiThreats").textContent = data.threats_detected;
    document.getElementById("kpiRedactions").textContent = data.total_redactions;
    document.getElementById("kpiTools").textContent = data.tool_calls;
    document.getElementById("kpiApprovals").textContent = data.pending_approvals;

    renderApprovals(data.approvals || []);
    renderToolActivity(data.tool_activity || []);
    renderRequests(data.recent_requests || []);
    renderAuditLogs(data.audit_logs || []);
  } catch (err) {
    showBanner(`Failed to load dashboard: ${err.message}`, true);
  }
}

async function sendPrompt() {
  const input = document.getElementById("promptInput");
  const prompt = input.value.trim();
  if (!prompt) return;
  try {
    const res = await apiFetch("/api/v1/agent/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt }),
    });
    document.getElementById("playgroundOutput").textContent = JSON.stringify(res, null, 2);
    showBanner(`Request ${res.request_id} finished with status: ${res.status}`);
    await loadDashboard();
  } catch (err) {
    showBanner(`Request failed: ${err.message}`, true);
  }
}

document.getElementById("refreshBtn").addEventListener("click", loadDashboard);
document.getElementById("sendPromptBtn").addEventListener("click", sendPrompt);
document.getElementById("promptInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter") sendPrompt();
});

loadDashboard();
