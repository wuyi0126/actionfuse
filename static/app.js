/* ActionFuse Mission Control Frontend — zero dependencies */

const state = {
  dashboard: null,
  examples: {},
  lastPatchedYaml: "",
  lastDiffText: "",
  runFilter: "all",
  runSearch: "",
  lang: localStorage.getItem("actionfuse_lang") || "en",
  activeTab: "overview",
};

const I18N = {
  en: {
    langBtn: "中文",
    refresh: "Refresh",
    clearDemo: "Clear Demo Data",
    tabs: {
      overview: ["Mission Control", "Real-time GitHub Actions runaway spend guard & AI coding agent loop interceptor"],
      auditor: ["YAML Risk Auditor & Auto-Patcher", "Detect missing concurrency, 6-hour default timeouts, hidden matrix.os macOS runners, PAT loops & unbounded AI actions"],
      policies: ["Surgical Breaker Policies", "Configure per-workflow velocity caps, burn limits, and protected production allowlists"],
      incidents: ["Incidents & Forensic Audit Log", "Complete record of tripped breakers, GitHub API cancellations, and prevented runaway spend"],
      connect: ["GitHub App & PLG Action", "1-click GitHub App installation, PR comments, and open-source actionfuse-scan CI wedge"],
      billing: ["Billing, Subscriptions & Compliance Export", "Stripe Checkout, real-time plan entitlements, repo quotas, and FinOps audit exports"],
    },
  },
  zh: {
    langBtn: "EN",
    refresh: "刷新数据",
    clearDemo: "清空演示数据",
    tabs: {
      overview: ["实时熔断控制台", "GitHub Actions 失控账单护盾 · AI 编程 Agent 死循环精准拦截"],
      auditor: ["YAML 风险体检与自动修补", "9 项高危配置扫描（AF001–AF009）：并发取消、6 小时默认超时、隐藏 macOS 矩阵、PAT 递归与无界 AI Action"],
      policies: ["外科手术式熔断策略", "按仓库与工作流配置频次上限、费用硬帽与生产发布保护白名单"],
      incidents: ["拦截事件与审计日志", "完整追踪每次熔断触发、GitHub API 自动取消动作与预计挽回损失"],
      connect: ["GitHub App 与引流 Action", "一键注册 GitHub App、PR 自动解释评论与开源 actionfuse-scan 工作流"],
      billing: ["订阅计费与合规导出", "Stripe 结账、套餐权益门控、仓库配额与 CSV/JSON 审计报告导出"],
    },
  },
};

function applyLanguage() {
  const dict = I18N[state.lang] || I18N.en;
  const btn = document.getElementById("btn-lang-toggle");
  if (btn) btn.textContent = dict.langBtn;
  const rBtn = document.getElementById("btn-refresh");
  if (rBtn) rBtn.textContent = dict.refresh;
  const cBtn = document.getElementById("btn-reset-demo");
  if (cBtn) cBtn.textContent = dict.clearDemo;
  const meta = dict.tabs[state.activeTab] || dict.tabs.overview;
  document.getElementById("page-title").textContent = meta[0];
  document.getElementById("page-subtitle").textContent = meta[1];
}

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtUsd(n) {
  const num = Number(n || 0);
  return "$" + num.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

function fmtTime(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  } catch {
    return iso;
  }
}

function showToast(msg, type = "info") {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(body.error || `HTTP ${res.status}`);
  }
  return body;
}

function switchTab(tabId) {
  state.activeTab = tabId;
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabId));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabId}`));
  applyLanguage();
}

function renderRunsTable() {
  const runs = (state.dashboard && state.dashboard.runs) || [];
  const q = state.runSearch.trim().toLowerCase();
  const filtered = runs.filter((r) => {
    if (state.runFilter === "blocked" && r.breaker_action === "ALLOW") return false;
    if (state.runFilter === "ai" && !r.is_ai_agent) return false;
    if (state.runFilter === "protected" && !r.is_protected) return false;
    if (q) {
      const hay = `${r.repo} ${r.workflow_name} ${r.workflow_path} ${r.branch} ${r.actor} ${r.agent_name} ${r.runner_label}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  document.getElementById("runs-count-tag").textContent = `${filtered.length} / ${runs.length} event(s)`;
  const tbody = document.getElementById("runs-tbody");
  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No matching workflow_run events.</td></tr>`;
    return;
  }
  tbody.innerHTML = filtered
    .map((r) => {
      const blocked = r.breaker_action !== "ALLOW";
      const aiBadge = r.is_ai_agent ? `<span class="tag tag-ai">${esc(r.agent_name || "AI Agent")}</span>` : "";
      const protBadge = r.is_protected ? `<span class="tag tag-safe">PROTECTED</span>` : "";
      const actionBadge = blocked
        ? `<span class="tag tag-critical">${esc(r.breaker_action)}</span>`
        : `<span class="tag tag-safe">ALLOW</span>`;
      return `
        <tr>
          <td><code>${esc(fmtTime(r.created_at))}</code></td>
          <td>
            <div><strong>${esc(r.workflow_name)}</strong> ${protBadge}</div>
            <div class="item-meta">${esc(r.repo)} · <code>${esc(r.workflow_path.split("/").pop())}</code></div>
          </td>
          <td>
            <div><code>${esc(r.branch)}</code></div>
            <div class="item-meta">${esc(r.actor)} ${aiBadge}</div>
          </td>
          <td>
            <div><code>${esc(r.runner_label)}</code></div>
            <div class="item-meta">${r.job_count} job(s) · ${Math.round(r.duration_seconds / 60)}m</div>
          </td>
          <td><strong>${fmtUsd(r.estimated_cost_usd)}</strong></td>
          <td>${actionBadge}</td>
        </tr>
      `;
    })
    .join("");
}

function renderDiffView(diffText) {
  const el = document.getElementById("audit-diff-view");
  if (!el) return;
  if (!diffText || !diffText.trim()) {
    el.innerHTML = `<div class="diff-line diff-ctx">No changes needed — workflow is already hardened.</div>`;
    return;
  }
  el.innerHTML = diffText
    .split("\n")
    .map((line) => {
      let cls = "diff-ctx";
      if (line.startsWith("@@")) cls = "diff-hunk";
      else if (line.startsWith("+") && !line.startsWith("+++")) cls = "diff-add";
      else if (line.startsWith("-") && !line.startsWith("---")) cls = "diff-del";
      return `<div class="diff-line ${cls}">${esc(line)}</div>`;
    })
    .join("");
}

function renderDashboard(data) {
  state.dashboard = data;
  const { stats, breakers, runs, incidents, policies, installations, billing, config } = data;

  // Runtime mode badge
  const modeText = config.live_github_mode ? "LIVE GitHub API Active" : "Sandbox Mode (Local Ready)";
  document.getElementById("runtime-mode-text").textContent = modeText;

  // Webhook display URLs
  const whUrl = `${window.location.origin}/api/webhooks/github`;
  const whEl = document.getElementById("webhook-url-display");
  if (whEl) whEl.textContent = whUrl;
  const stWhEl = document.getElementById("stripe-webhook-url");
  if (stWhEl) stWhEl.textContent = `${window.location.origin}/api/webhooks/stripe`;

  // GitHub App status & installations
  const ghTag = document.getElementById("gh-app-status-tag");
  if (ghTag) {
    ghTag.textContent = config.github_app_configured ? "GitHub App Live" : "Manifest Ready (Sandbox)";
    ghTag.className = `tag ${config.github_app_configured ? "tag-safe" : "tag-neutral"}`;
  }
  const instList = document.getElementById("installations-list");
  if (instList) {
    if (!installations || !installations.length) {
      instList.innerHTML = `<div class="empty-state">No GitHub App installations connected yet. Click "Simulate Org Install" or "Register GitHub App".</div>`;
    } else {
      instList.innerHTML = installations
        .map(
          (inst) => `
          <div class="item-box">
            <div class="item-top">
              <div class="item-title">@${esc(inst.account_login)} <span class="muted-text">(${esc(inst.account_type)})</span></div>
              <span class="tag ${inst.status === "active" ? "tag-safe" : "tag-high"}">${esc(inst.status)}</span>
            </div>
            <div class="item-meta">Installation ID: <code>${esc(inst.installation_id)}</code> · Repos: ${(inst.repos || []).length ? inst.repos.map((r) => `<code>${esc(r)}</code>`).join(", ") : esc(inst.repo_selection)}</div>
            <div><button class="btn btn-danger-outline btn-sm" onclick="disconnectInstallation('${esc(inst.installation_id)}')">Disconnect</button></div>
          </div>
        `
        )
        .join("");
    }
  }

  // Billing & Plans
  if (billing) {
    const plan = billing.plan;
    const sub = billing.subscription;
    const navPlan = document.getElementById("nav-plan-badge");
    if (navPlan) navPlan.textContent = plan.tier.toUpperCase();
    const sumEl = document.getElementById("billing-status-summary");
    if (sumEl) {
      sumEl.textContent = `Current Plan: ${plan.name} ($${plan.price_monthly_usd}/mo) · Status: ${sub.status.toUpperCase()}${sub.current_period_end ? " · Renews " + sub.current_period_end.slice(0, 10) : ""}`;
    }
    const qLabel = document.getElementById("quota-label");
    if (qLabel) {
      const limitStr = plan.repo_limit >= 9999 ? "Unlimited" : String(plan.repo_limit);
      qLabel.textContent = `Monitored Repositories: ${billing.monitored_repos} / ${limitStr}`;
    }
    const qFill = document.getElementById("quota-fill");
    if (qFill) {
      const pct = plan.repo_limit >= 9999 ? Math.min(25, Math.max(4, billing.monitored_repos * 4)) : Math.min(100, Math.round((billing.monitored_repos / Math.max(1, plan.repo_limit)) * 100));
      qFill.style.width = `${pct}%`;
      qFill.className = `bar-fill ${billing.repo_quota_exceeded ? "blocked" : "protected"}`;
    }
    const stTag = document.getElementById("stripe-mode-tag");
    if (stTag) stTag.textContent = billing.live_stripe_mode ? "Stripe Live API" : "Stripe Sandbox Mode";

    const plansGrid = document.getElementById("plans-grid");
    if (plansGrid) {
      plansGrid.innerHTML = (billing.all_plans || [])
        .map((pl) => {
          const isCurrent = pl.tier === plan.tier;
          return `
            <div class="plan-card ${isCurrent ? "current" : ""}">
              <div class="item-top">
                <div class="item-title">${esc(pl.name)}</div>
                ${isCurrent ? `<span class="tag tag-safe">CURRENT</span>` : ""}
              </div>
              <div class="plan-price">$${pl.price_monthly_usd}<span> / month</span></div>
              <div class="item-meta">${esc(pl.description)}</div>
              <ul class="plan-features">${(pl.highlights || []).map((h) => `<li>${esc(h)}</li>`).join("")}</ul>
              <button class="btn ${isCurrent ? "btn-ghost" : "btn-primary"}" ${isCurrent ? "disabled" : ""} onclick="selectPlan('${pl.tier}')">
                ${isCurrent ? "Active Plan" : pl.price_monthly_usd === 0 ? "Switch to Free" : `Upgrade to ${pl.name}`}
              </button>
            </div>
          `;
        })
        .join("");
    }

    const evList = document.getElementById("billing-events-list");
    if (evList) {
      const evs = billing.recent_events || [];
      evList.innerHTML = evs.length
        ? evs
            .map(
              (ev) => `
              <div class="item-box">
                <div class="item-top">
                  <div class="item-title"><code>${esc(ev.event_type)}</code></div>
                  <span class="item-meta">${esc(fmtTime(ev.created_at))}</span>
                </div>
                <div class="item-meta">${esc(ev.summary)} · ID: <code>${esc(ev.event_id)}</code></div>
              </div>
            `
            )
            .join("")
        : `<div class="empty-state">No Stripe billing events yet. Upgrade or switch plans above to trigger a checkout event.</div>`;
    }
  }

  // KPIs
  document.getElementById("kpi-spend").textContent = fmtUsd(stats.spend_24h_usd);
  document.getElementById("kpi-projected").textContent = `Projected: ${fmtUsd(stats.projected_monthly_usd)} / mo`;
  document.getElementById("kpi-saved").textContent = fmtUsd(stats.estimated_saved_usd);
  document.getElementById("kpi-intercepted").textContent = `${stats.intercepted_runs} run(s) auto-cancelled`;
  document.getElementById("kpi-tripped").textContent = String(stats.active_breakers_tripped);
  document.getElementById("kpi-protected").textContent = String(stats.protected_deploys_passed);

  const openIncidents = incidents.filter((i) => i.status === "OPEN").length;
  document.getElementById("nav-incident-count").textContent = String(openIncidents);

  // Breakers panel
  const bList = document.getElementById("breakers-list");
  const openCount = breakers.filter((b) => b.state === "OPEN").length;
  const bTag = document.getElementById("breaker-summary-tag");
  bTag.textContent = openCount > 0 ? `${openCount} Tripped` : "All Clear";
  bTag.className = `tag ${openCount > 0 ? "tag-critical" : "tag-safe"}`;

  if (!breakers.length) {
    bList.innerHTML = `<div class="empty-state">No breakers tripped yet. Click a simulator scenario above to see surgical interception in action.</div>`;
  } else {
    bList.innerHTML = breakers
      .map((b) => {
        const isOpen = b.state === "OPEN";
        return `
          <div class="item-box ${isOpen ? "tripped" : ""}">
            <div class="item-top">
              <div class="item-title">${esc(b.repo)} · <code>${esc(b.workflow_path.split("/").pop())}</code></div>
              <span class="tag ${isOpen ? "tag-open" : "tag-closed"}">${isOpen ? "TRIPPED (OPEN)" : "HEALTHY (CLOSED)"}</span>
            </div>
            <div class="item-meta">Branch: <code>${esc(b.branch)}</code> · Rule: <strong>${esc(b.rule_code)}</strong> · Blocked: ${b.runs_blocked} · Saved: <strong>${fmtUsd(b.estimated_saved_usd)}</strong></div>
            <div class="item-meta">${esc(b.reason)}</div>
            ${
              isOpen
                ? `<div><button class="btn btn-ghost btn-sm" onclick="resetBreaker(${b.id})">Unfreeze / Reset Breaker</button></div>`
                : ""
            }
          </div>
        `;
      })
      .join("");
  }

  // Workflow spend chart
  const chartBox = document.getElementById("workflow-chart");
  const breakdown = stats.workflow_breakdown || [];
  if (!breakdown.length) {
    chartBox.innerHTML = `<div class="empty-state">No workflow telemetry recorded yet.</div>`;
  } else {
    const maxSpend = Math.max(...breakdown.map((w) => Number(w.spend_usd || 0)), 0.01);
    chartBox.innerHTML = breakdown
      .map((w) => {
        const pct = Math.max(6, Math.round((Number(w.spend_usd || 0) / maxSpend) * 100));
        const fillClass = w.is_protected ? "protected" : w.blocked_runs > 0 ? "blocked" : "";
        return `
          <div class="bar-row">
            <div class="bar-labels">
              <span><strong>${esc(w.workflow_path.split("/").pop())}</strong> <span class="muted-text">(${esc(w.repo)})</span></span>
              <span><strong>${fmtUsd(w.spend_usd)}</strong> · ${w.total_runs} runs (${w.blocked_runs} blocked)</span>
            </div>
            <div class="bar-track"><div class="bar-fill ${fillClass}" style="width:${pct}%"></div></div>
          </div>
        `;
      })
      .join("");
  }

  // Live runs table (supports search & filter chips)
  renderRunsTable();

  // Policies list
  const pList = document.getElementById("policies-list");
  pList.innerHTML = policies
    .map(
      (p) => `
      <div class="item-box">
        <div class="item-top">
          <div class="item-title">${esc(p.name)}</div>
          <div style="display:flex;gap:6px;align-items:center;">
            <span class="tag ${p.enabled ? "tag-safe" : "tag-neutral"}">${p.enabled ? "ACTIVE" : "DISABLED"}</span>
            ${p.dry_run ? `<span class="tag tag-high">DRY-RUN</span>` : ""}
          </div>
        </div>
        <div class="item-meta">
          Scope: <code>${esc(p.repo_pattern)}</code> / <code>${esc(p.workflow_pattern)}</code>
        </div>
        <div class="item-meta">
          Velocity: <strong>${p.max_runs_per_window} runs / ${p.window_minutes}m</strong> · Max Fails: <strong>${p.max_consecutive_failures}</strong> · Cap: <strong>${fmtUsd(p.max_hourly_usd)}/hr</strong> (${fmtUsd(p.max_daily_usd)}/day)
        </div>
        <div class="item-meta">Protected Allowlist: <code>${esc(p.protected_workflows)}</code></div>
        <div style="display:flex;gap:8px;margin-top:4px;">
          <button class="btn btn-ghost btn-sm" onclick="togglePolicy(${p.id}, ${p.enabled ? 0 : 1})">${p.enabled ? "Disable" : "Enable"}</button>
          <button class="btn btn-ghost btn-sm" onclick="toggleDryRun(${p.id}, ${p.dry_run ? 0 : 1})">${p.dry_run ? "Switch to Live Cancel" : "Switch to Dry-Run"}</button>
          <button class="btn btn-danger-outline btn-sm" onclick="deletePolicy(${p.id})">Delete</button>
        </div>
      </div>
    `
    )
    .join("");

  // Incidents list
  const iList = document.getElementById("incidents-list");
  if (!incidents.length) {
    iList.innerHTML = `<div class="empty-state">No circuit-breaker incidents recorded yet.</div>`;
  } else {
    iList.innerHTML = incidents
      .map((inc) => {
        const isOpen = inc.status === "OPEN";
        return `
          <div class="item-box ${isOpen ? "tripped" : ""}">
            <div class="item-top">
              <div class="item-title">
                #${inc.id} · ${esc(inc.rule_code)} — ${esc(inc.repo)} (<code>${esc(inc.workflow_path.split("/").pop())}</code>)
              </div>
              <div style="display:flex;gap:6px;">
                ${inc.agent_name ? `<span class="tag tag-ai">${esc(inc.agent_name)}</span>` : ""}
                <span class="tag ${isOpen ? "tag-critical" : "tag-resolved"}">${esc(inc.status)}</span>
              </div>
            </div>
            <div>${esc(inc.summary)}</div>
            <div class="item-meta">
              Branch: <code>${esc(inc.branch)}</code> · Actor: <code>${esc(inc.actor)}</code> · Est. Saved: <strong style="color:#34d399;">${fmtUsd(inc.estimated_saved_usd)}</strong> · Time: ${esc(fmtTime(inc.created_at))}
            </div>
            <div class="item-code">Action: ${esc(inc.api_action_taken)} → ${esc(inc.api_endpoint)}</div>
            ${
              isOpen
                ? `<div><button class="btn btn-ghost btn-sm" onclick="resolveIncident(${inc.id})">Mark Resolved &amp; Unfreeze Workflow</button></div>`
                : ""
            }
          </div>
        `;
      })
      .join("");
  }
}

async function refreshDashboard() {
  try {
    const data = await api("/api/dashboard");
    renderDashboard(data);
  } catch (err) {
    showToast(`Failed to load dashboard: ${err.message}`, "danger");
  }
}

async function loadExamples() {
  try {
    const data = await api("/api/examples");
    state.examples = data.examples || {};
    const bar = document.getElementById("yaml-presets");
    bar.innerHTML = Object.entries(state.examples)
      .map(
        ([key, item]) =>
          `<button class="btn btn-ghost btn-sm" onclick="loadYamlPreset('${key}')">${esc(item.label)}</button>`
      )
      .join("");
    if (state.examples.vulnerable_ai_ci) {
      loadYamlPreset("vulnerable_ai_ci");
    }
  } catch (err) {
    console.error(err);
  }
}

window.loadYamlPreset = function (key) {
  const item = state.examples[key];
  if (!item) return;
  document.getElementById("yaml-filename").value = item.filename;
  document.getElementById("yaml-input").value = item.content;
};

async function runYamlAudit() {
  const yaml = document.getElementById("yaml-input").value;
  const filename = document.getElementById("yaml-filename").value || "workflow.yml";
  if (!yaml.trim()) {
    showToast("Paste a GitHub Actions workflow YAML first.", "danger");
    return;
  }
  try {
    const rep = await api("/api/audit-yaml", {
      method: "POST",
      body: JSON.stringify({ filename, yaml }),
    });
    document.getElementById("audit-results-container").classList.remove("hidden");
    document.getElementById("audit-risk-score").textContent = `${rep.risk_score} / 100`;
    document.getElementById("audit-grade").textContent = rep.grade.replace(/_/g, " ");
    document.getElementById("audit-exposure").textContent = fmtUsd(rep.worst_case_24h_usd);
    document.getElementById("audit-runner-meta").textContent = `Highest runner: ${rep.highest_runner} ($${rep.highest_runner_rate_usd_min}/min · ${rep.total_matrix_jobs} matrix jobs)`;
    document.getElementById("audit-finding-count").textContent = String(rep.findings.length);
    state.lastPatchedYaml = rep.patched_yaml;
    state.lastDiffText = rep.diff_text || "";
    document.getElementById("audit-patched-yaml").textContent = rep.patched_yaml;
    renderDiffView(state.lastDiffText);

    const fList = document.getElementById("audit-findings-list");
    if (!rep.findings.length) {
      fList.innerHTML = `<div class="item-box"><div class="item-title" style="color:#34d399;">✅ Hardened Workflow — 0 Runaway Risks Found</div><div class="item-meta">Concurrency, timeouts, and trigger guards look clean.</div></div>`;
    } else {
      fList.innerHTML = rep.findings
        .map((f) => {
          const tagCls = f.severity === "CRITICAL" ? "tag-critical" : f.severity === "HIGH" ? "tag-high" : "tag-medium";
          return `
            <div class="item-box">
              <div class="item-top">
                <div class="item-title">${esc(f.code)}: ${esc(f.title)}</div>
                <span class="tag ${tagCls}">${esc(f.severity)} · Line ${f.line}</span>
              </div>
              <div class="item-meta">${esc(f.description)}</div>
              <div class="item-meta"><strong>Est. 24h Exposure:</strong> ${fmtUsd(f.estimated_exposure_usd)}</div>
              <div class="item-code">Fix: ${esc(f.remediation)}</div>
            </div>
          `;
        })
        .join("");
    }
    showToast(`Audit complete: Risk Score ${rep.risk_score}/100 (${rep.findings.length} findings)`, rep.risk_score >= 70 ? "danger" : "success");
  } catch (err) {
    showToast(`Audit failed: ${err.message}`, "danger");
  }
}

window.resetBreaker = async function (id) {
  await api(`/api/breakers/${id}/reset`, { method: "POST" });
  showToast("Breaker reset to CLOSED. Workflow unfrozen.", "success");
  refreshDashboard();
};

window.resolveIncident = async function (id) {
  await api(`/api/incidents/${id}/resolve`, { method: "POST" });
  showToast(`Incident #${id} resolved and breaker reset.`, "success");
  refreshDashboard();
};

window.togglePolicy = async function (id, enabled) {
  await api(`/api/policies/${id}`, { method: "PUT", body: JSON.stringify({ enabled: Boolean(enabled) }) });
  showToast(enabled ? "Policy enabled." : "Policy disabled.", "success");
  refreshDashboard();
};

window.toggleDryRun = async function (id, dryRun) {
  await api(`/api/policies/${id}`, { method: "PUT", body: JSON.stringify({ dry_run: Boolean(dryRun) }) });
  showToast(dryRun ? "Switched policy to Dry-Run." : "Switched policy to Active Cancel.", "success");
  refreshDashboard();
};

window.deletePolicy = async function (id) {
  await api(`/api/policies/${id}`, { method: "DELETE" });
  showToast("Policy deleted.", "info");
  refreshDashboard();
};

window.selectPlan = async function (tier) {
  try {
    const res = await api("/api/billing/checkout", {
      method: "POST",
      body: JSON.stringify({ plan_tier: tier }),
    });
    if (res.mode === "live_stripe" && res.checkout_url) {
      window.location.href = res.checkout_url;
      return;
    }
    showToast(res.message || `Switched workspace to ${tier.toUpperCase()} plan.`, "success");
    refreshDashboard();
  } catch (err) {
    showToast(`Billing error: ${err.message}`, "danger");
  }
};

window.disconnectInstallation = async function (instId) {
  await api(`/api/github-app/installations/${encodeURIComponent(instId)}`, { method: "DELETE" });
  showToast("GitHub App installation disconnected.", "info");
  refreshDashboard();
};

async function loadGitHubManifest() {
  try {
    const data = await api(`/api/github-app/manifest?base_url=${encodeURIComponent(window.location.origin)}`);
    const input = document.getElementById("gh-manifest-input");
    if (input) input.value = JSON.stringify(data.manifest);
  } catch (err) {
    console.error(err);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("btn-refresh").addEventListener("click", refreshDashboard);

  document.getElementById("btn-reset-demo").addEventListener("click", async () => {
    await api("/api/simulate/reset", { method: "POST" });
    showToast("Demo telemetry cleared.", "info");
    refreshDashboard();
  });

  document.querySelectorAll("[data-sim]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scenario = btn.dataset.sim;
      btn.disabled = true;
      try {
        const res = await api(`/api/simulate/${scenario}`, { method: "POST" });
        const tone = res.final_decision === "ALLOW" ? "success" : "danger";
        showToast(`${res.title}: ${res.events_processed} webhook(s) → ${res.final_decision}`, tone);
        await refreshDashboard();
      } catch (err) {
        showToast(`Simulation error: ${err.message}`, "danger");
      } finally {
        btn.disabled = false;
      }
    });
  });

  document.getElementById("btn-run-audit").addEventListener("click", runYamlAudit);

  document.getElementById("btn-copy-patched").addEventListener("click", async () => {
    if (!state.lastPatchedYaml) return;
    try {
      await navigator.clipboard.writeText(state.lastPatchedYaml);
      showToast("Auto-patched YAML copied to clipboard!", "success");
    } catch {
      showToast("Copy blocked by browser — select text manually.", "info");
    }
  });

  document.getElementById("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = {
      name: fd.get("name"),
      repo_pattern: fd.get("repo_pattern"),
      workflow_pattern: fd.get("workflow_pattern"),
      max_runs_per_window: Number(fd.get("max_runs_per_window")),
      window_minutes: Number(fd.get("window_minutes")),
      max_consecutive_failures: Number(fd.get("max_consecutive_failures")),
      max_hourly_usd: Number(fd.get("max_hourly_usd")),
      max_daily_usd: Number(fd.get("max_daily_usd")),
      max_run_minutes: Number(fd.get("max_run_minutes")),
      protected_workflows: fd.get("protected_workflows"),
      ai_agent_strict: fd.get("ai_agent_strict") === "on",
      auto_disable_workflow: fd.get("auto_disable_workflow") === "on",
      dry_run: fd.get("dry_run") === "on",
    };
    try {
      await api("/api/policies", { method: "POST", body: JSON.stringify(payload) });
      e.target.reset();
      showToast("Breaker policy created!", "success");
      refreshDashboard();
    } catch (err) {
      showToast(`Failed to create policy: ${err.message}`, "danger");
    }
  });

  document.getElementById("btn-sim-install")?.addEventListener("click", async () => {
    try {
      await api("/api/github-app/installations/simulate", { method: "POST", body: JSON.stringify({ account_login: "acme-ai" }) });
      showToast("Simulated GitHub App installation for @acme-ai!", "success");
      refreshDashboard();
    } catch (err) {
      showToast(err.message, "danger");
    }
  });

  document.getElementById("btn-copy-action-snippet")?.addEventListener("click", async () => {
    const text = document.getElementById("action-snippet")?.textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied actionfuse-scan GitHub Action workflow!", "success");
    } catch {
      showToast("Copy blocked — select workflow snippet manually.", "info");
    }
  });

  document.getElementById("btn-billing-portal")?.addEventListener("click", async () => {
    const res = await api("/api/billing/portal", { method: "POST", body: JSON.stringify({}) });
    if (res.mode === "live_stripe" && res.portal_url) {
      window.open(res.portal_url, "_blank");
    } else {
      showToast(res.message || "Billing portal ready once STRIPE_SECRET_KEY is configured.", "info");
    }
  });

  document.getElementById("btn-export-csv")?.addEventListener("click", async () => {
    const res = await fetch("/api/export/incidents.csv");
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      showToast(err.error || "Upgrade to Team or Growth to export CSV.", "danger");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "actionfuse-incidents.csv";
    a.click();
    URL.revokeObjectURL(url);
    showToast("Downloaded actionfuse-incidents.csv", "success");
  });

  document.getElementById("btn-export-json")?.addEventListener("click", async () => {
    try {
      const data = await api("/api/export/incidents.json");
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "actionfuse-incidents.json";
      a.click();
      URL.revokeObjectURL(url);
      showToast("Downloaded actionfuse-incidents.json", "success");
    } catch (err) {
      showToast(err.message, "danger");
    }
  });

  document.getElementById("btn-lang-toggle")?.addEventListener("click", () => {
    state.lang = state.lang === "en" ? "zh" : "en";
    localStorage.setItem("actionfuse_lang", state.lang);
    applyLanguage();
  });

  document.getElementById("runs-search")?.addEventListener("input", (e) => {
    state.runSearch = e.target.value || "";
    renderRunsTable();
  });

  document.querySelectorAll("[data-filter]").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll("[data-filter]").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      state.runFilter = chip.dataset.filter;
      renderRunsTable();
    });
  });

  document.getElementById("btn-view-diff")?.addEventListener("click", () => {
    document.getElementById("btn-view-diff").classList.add("active");
    document.getElementById("btn-view-patched").classList.remove("active");
    document.getElementById("audit-diff-view").classList.remove("hidden");
    document.getElementById("audit-patched-yaml").classList.add("hidden");
  });

  document.getElementById("btn-view-patched")?.addEventListener("click", () => {
    document.getElementById("btn-view-patched").classList.add("active");
    document.getElementById("btn-view-diff").classList.remove("active");
    document.getElementById("audit-patched-yaml").classList.remove("hidden");
    document.getElementById("audit-diff-view").classList.add("hidden");
  });

  const urlTab = new URLSearchParams(window.location.search).get("tab");
  if (urlTab && I18N.en.tabs[urlTab]) state.activeTab = urlTab;
  switchTab(state.activeTab);

  refreshDashboard();
  loadExamples();
  loadGitHubManifest();
});
