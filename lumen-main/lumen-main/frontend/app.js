/* ============================================================================
   Splunk Detection Builder â€” Frontend Application Controller
   Zero external dependencies; runs cleanly in restricted/air-gapped browsers
============================================================================ */

const AppState = {
  wizardStep: 1,
  maxUnlockedStep: 1,
  apiKeyConfigured: false,
  maskedKey: "",
  apiBase: "https://api.ai.us.lmco.com/api/v1",
  agentId: "2f715717-3eba-4f20-895b-2a98784628da",
  organization: "",
  maxParallelAgents: 6,
  usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, requests: 0 },
  aiDebug: { active: false, events: [], exchange: {} },
  debugPanelOpen: false,
  lastDebugFailureId: null,
  workspace: { id: "ws_default", name: "Primary SOC Workspace" },
  workspaces: [],
  scanReport: {},
  contextMemory: { ready: false, selected_node_ids: [], catalog_count: 0 },
  indexReview: null,
  memorySearchKind: "existing_alert",
  alertView: "detailed",
  expandedCompactAlertId: null,
  alertSearch: "",
  alertGroup: "none",
  alertSort: "priority",
  forceGeneration: false,
  pendingChatDraft: "",
  aiThinking: false,
  contextCollapsed: localStorage.getItem("lumen.contextCollapsed") === "true",
  theme: localStorage.getItem("lumen.theme") || "light",
  nodes: [],
  checklist: { mandatory: [], hints: {}, total_nodes: 0, ready_to_proceed: false },
  environment: {},
  alerts: [],
  canUndo: false,
  undoCount: 0,
  chatHistory: [],
  gapAnalysis: { running: false, completed: false, step: "", progress: 0, coverage_summary: {} },
  gapWizard: { stage: "overview", indexPosition: 0, indexes: [], preferences: {}, selectedMode: "", generationComplete: false, reviewingIndexes: false },
  openAdvancedDrawers: new Set(),
};

let debugPollTimer = null;
let gapProgressPollTimer = null;

// ============================================================================
// Initialization & State Sync
// ============================================================================
document.addEventListener("DOMContentLoaded", async () => {
  applyTheme();
  bindWizardEvents();
  bindWorkspaceEvents();
  bindFeatureEvents();
  bindModalEvents();
  await fetchFullState();
  renderWizard();
  enterWorkspaceView();
  if (localStorage.getItem("lumen.primaryActionsSeen")) {
    document.querySelectorAll(".first-run-attention").forEach((element) => element.classList.remove("first-run-attention"));
  } else {
    document.querySelectorAll(".first-run-attention").forEach((element) => {
      element.addEventListener("click", () => {
        localStorage.setItem("lumen.primaryActionsSeen", "true");
        document.querySelectorAll(".first-run-attention").forEach((item) => item.classList.remove("first-run-attention"));
      }, { once: true });
    });
  }
  if (!localStorage.getItem("splunkDetectionBuilder.firstRunSeen")) {
    document.getElementById("first-run-backdrop").classList.remove("hidden");
  }
});

async function fetchFullState() {
  try {
    const res = await fetch("/api/state");
    if (!res.ok) return;
    const data = await res.json();
    applyServerState(data);
  } catch (err) {
    console.error("Failed to fetch initial state:", err);
  }
}

function applyServerState(data) {
  if (data.config) {
    AppState.apiKeyConfigured = data.config.configured;
    AppState.maskedKey = data.config.masked_key || "";
    AppState.apiBase = data.config.api_base || AppState.apiBase;
    AppState.agentId = data.config.agent_id || AppState.agentId;
    AppState.organization = data.config.organization || AppState.organization;
    AppState.maxParallelAgents = data.config.max_parallel_agents || AppState.maxParallelAgents;
    AppState.usage = data.config.usage || AppState.usage;
    renderConnectionStatus();
  }
  if (data.nodes) AppState.nodes = data.nodes;
  if (data.checklist) AppState.checklist = data.checklist;
  if (data.environment) AppState.environment = data.environment;
  if (data.alerts) AppState.alerts = data.alerts;
  if (typeof data.can_undo === "boolean") AppState.canUndo = data.can_undo;
  if (typeof data.undo_count === "number") AppState.undoCount = data.undo_count;
  if (Array.isArray(data.chat_history)) AppState.chatHistory = data.chat_history;
  if (data.gap_analysis) AppState.gapAnalysis = data.gap_analysis;
  if (data.workspace) AppState.workspace = data.workspace;
  if (data.workspaces) AppState.workspaces = data.workspaces;
  if (data.scan_report) AppState.scanReport = data.scan_report;
  if (data.context_memory) AppState.contextMemory = data.context_memory;
  if (data.usage) AppState.usage = data.usage;
}

function isAIReady() {
  return Boolean(AppState.apiKeyConfigured && AppState.agentId && AppState.organization);
}

function renderConnectionStatus() {
  const badge = document.getElementById("ws-agent-badge");
  if (badge) badge.textContent = isAIReady() ? `LM agent ${AppState.agentId.slice(0, 8)}` : "LM AI not connected";
  const status = document.getElementById("connection-status");
  if (status) {
    status.textContent = isAIReady()
      ? `Connected to agent ${AppState.agentId} for ${AppState.organization}.`
      : "Enter the LM AI token, agent ID, and organization.";
  }
}

// ============================================================================
// 1. TURBINE CASCADE SETUP WIZARD LOGIC
// ============================================================================
function bindWizardEvents() {
  const apiKeyInput = document.getElementById("wiz-api-key");
  const agentIdInput = document.getElementById("wiz-agent-id");
  const organizationInput = document.getElementById("wiz-organization");
  const step1NextBtn = document.getElementById("wiz-step1-next");
  const toggleOverridesBtn = document.getElementById("toggle-api-overrides");
  const overridesDrawer = document.getElementById("api-overrides-drawer");

  const updateConnectionReady = () => {
    step1NextBtn.disabled = !apiKeyInput.value.trim() || !agentIdInput.value.trim() || !organizationInput.value.trim();
  };
  apiKeyInput.addEventListener("input", updateConnectionReady);
  agentIdInput.addEventListener("input", updateConnectionReady);
  organizationInput.addEventListener("input", updateConnectionReady);
  updateConnectionReady();

  apiKeyInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !step1NextBtn.disabled) {
      e.preventDefault();
      submitWizardStep1();
    }
  });

  step1NextBtn.addEventListener("click", submitWizardStep1);

  toggleOverridesBtn.addEventListener("click", () => {
    overridesDrawer.classList.toggle("hidden");
  });
  document.getElementById("btn-context-help").addEventListener("click", () => {
    document.getElementById("context-help-panel").classList.toggle("hidden");
  });

  // Step 2: File & Folder Pickers + Drag-and-Drop + Path Scan + Sample Template
  const dropzone = document.getElementById("wiz-dropzone");
  const pickFilesBtn = document.getElementById("wiz-pick-files-btn");
  const pickFolderBtn = document.getElementById("wiz-pick-folder-btn");
  const hiddenFileInput = document.getElementById("hidden-file-input");
  const hiddenFolderInput = document.getElementById("hidden-folder-input");
  const loadTemplateBtn = document.getElementById("wiz-load-template-btn");
  const clearNodesBtn = document.getElementById("wiz-clear-nodes-btn");
  const step2NextBtn = document.getElementById("wiz-step2-next");

  pickFilesBtn.addEventListener("click", () => hiddenFileInput.click());
  pickFolderBtn.addEventListener("click", () => hiddenFolderInput.click());
  document.getElementById("wiz-add-trigger").addEventListener("click", (event) => {
    event.currentTarget.closest(".context-add-menu").classList.toggle("open");
  });

  hiddenFileInput.addEventListener("change", async (e) => {
    if (e.target.files && e.target.files.length > 0) {
      await handleFileListUpload(e.target.files);
      hiddenFileInput.value = "";
    }
  });

  hiddenFolderInput.addEventListener("change", async (e) => {
    if (e.target.files && e.target.files.length > 0) {
      await handleFileListUpload(e.target.files);
      hiddenFolderInput.value = "";
    }
  });

  setupDropzoneListeners(dropzone);

  loadTemplateBtn.addEventListener("click", async () => {
    loadTemplateBtn.textContent = "loading...";
    try {
      const res = await fetch("/api/context/load-template", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ template: "universal_soc" }),
      });
      const data = await res.json();
      applyServerState(data);
      updateStepLocks();
      renderWizard();
      renderWorkspace();
    } finally {
      loadTemplateBtn.textContent = "load sample splunk context";
    }
  });

  clearNodesBtn.addEventListener("click", async () => {
    const res = await fetch("/api/context/clear", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    const data = await res.json();
    applyServerState(data);
    updateStepLocks();
    renderWizard();
    renderWorkspace();
  });

  step2NextBtn.addEventListener("click", () => {
    if (AppState.nodes.length > 0) {
      AppState.maxUnlockedStep = Math.max(AppState.maxUnlockedStep, 3);
      goToWizardStep(3);
    }
  });

  // Step 3: Launch Mode Buttons
  document.getElementById("btn-begin-gap-analysis").addEventListener("click", () => {
    enterWorkspaceView();
    openGapWizard();
  });

  document.getElementById("btn-open-environment").addEventListener("click", () => {
    enterWorkspaceView();
  });
}

async function submitWizardStep1() {
  const token = document.getElementById("wiz-api-key").value.trim();
  if (!token) return;
  const apiBase = document.getElementById("wiz-api-base").value.trim();
  const agentId = document.getElementById("wiz-agent-id").value.trim();
  const organization = document.getElementById("wiz-organization").value.trim();
  const configPayload = {
    token,
    api_base: apiBase,
    agent_id: agentId,
    organization,
  };
  const res = await fetch("/api/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(configPayload),
  });
  const data = await res.json();
  AppState.apiKeyConfigured = data.configured;
  AppState.maskedKey = data.masked_key;
  AppState.apiBase = data.api_base;
  AppState.agentId = data.agent_id || agentId;
  AppState.organization = data.organization || organization;
  AppState.maxUnlockedStep = Math.max(AppState.maxUnlockedStep, 2);
  renderConnectionStatus();
  if (!data.configured) {
    AppState.maxUnlockedStep = 1;
    document.getElementById("api-overrides-drawer").classList.remove("hidden");
    alert("Token, agent ID, and organization are all required.");
    return;
  }
  goToWizardStep(2);
}

function updateStepLocks() {
  if (AppState.apiKeyConfigured) {
    AppState.maxUnlockedStep = Math.max(AppState.maxUnlockedStep, 2);
  }
  if (AppState.apiKeyConfigured && AppState.nodes.length > 0) {
    AppState.maxUnlockedStep = Math.max(AppState.maxUnlockedStep, 3);
  } else if (AppState.wizardStep === 3 && AppState.nodes.length === 0) {
    AppState.maxUnlockedStep = 2;
    AppState.wizardStep = 2;
  }
}

function goToWizardStep(stepNum) {
  // Users can click any completed previous step to go backward,
  // but cannot advance forward until the current step's required input is satisfied.
  if (stepNum > AppState.maxUnlockedStep) return;
  AppState.wizardStep = stepNum;
  renderWizard();
}

function renderWizard() {
  updateStepLocks();

  // Show active plane
  [1, 2, 3].forEach((s) => {
    const plane = document.getElementById(`wizard-step-${s}`);
    if (plane) {
      plane.classList.toggle("hidden", s !== AppState.wizardStep);
    }
  });

  // Render Top Stack (Completed previous steps â€” clickable to go backward)
  const topStack = document.getElementById("turbine-top-stack");
  topStack.innerHTML = "";
  const stepMeta = {
    1: `LM AI connected - ${AppState.maskedKey || "token configured"}`,
    2: `Context complete - ${AppState.nodes.length} files modeled`,
  };
  for (let s = 1; s < AppState.wizardStep; s++) {
    const btn = document.createElement("button");
    btn.type = "button";
    const depthClass = s === AppState.wizardStep - 1 ? "depth-near" : "depth-far";
    btn.className = `turbine-completed-blade ${depthClass}`;
    btn.innerHTML = `<span>&uarr;</span> <span>${stepMeta[s] || `step ${s}`}</span>`;
    btn.title = "Click to return to this previous step";
    btn.addEventListener("click", () => goToWizardStep(s));
    topStack.appendChild(btn);
  }

  // Render Bottom Faded/Grayed Turbine Blades (Future steps)
  const bottomStack = document.getElementById("turbine-bottom-stack");
  bottomStack.innerHTML = "";
  const futureBlades = [];
  if (AppState.wizardStep === 1) {
    futureBlades.push({ level: 1, label: "" });
    futureBlades.push({ level: 2, label: "" });
    futureBlades.push({ level: 3, label: "" });
  } else if (AppState.wizardStep === 2) {
    futureBlades.push({ level: 1, label: "Next: review and launch" });
    futureBlades.push({ level: 2, label: "" });
  } else if (AppState.wizardStep === 3) {
    futureBlades.push({ level: 3, label: "" });
  }

  futureBlades.forEach((b) => {
    const div = document.createElement("div");
    div.className = `turbine-blade blade-level-${b.level}`;
    if (b.label) {
      const span = document.createElement("span");
      span.className = "blade-hint-label";
      span.textContent = b.label;
      div.appendChild(span);
    }
    bottomStack.appendChild(div);
  });

  // Step 2 Specifics & Nodes rendering
  renderWizardStep2();

  // Step 3 Summary line
  const envSummaryEl = document.getElementById("wiz-env-summary-line");
  if (envSummaryEl) {
    const idxCount = Object.keys(AppState.environment.indexes || {}).length;
    const stypeCount = (AppState.environment.sourcetypes || []).length;
    envSummaryEl.textContent = `${AppState.nodes.length} context files ready / ${idxCount} indexes / ${stypeCount} sourcetypes / ${AppState.environment.app_name || "Splunk_Program_Detections"}`;
  }
}

function renderWizardStep2() {
  const wall = document.getElementById("wiz-nodes-Wall");
  const counter = document.getElementById("wiz-node-counter");
  const clearBtn = document.getElementById("wiz-clear-nodes-btn");
  const nextBtn = document.getElementById("wiz-step2-next");

  if (!wall) return;
  counter.textContent = `${AppState.nodes.length} node${AppState.nodes.length === 1 ? "" : "s"} added`;
  clearBtn.classList.toggle("hidden", AppState.nodes.length === 0);
  nextBtn.disabled = AppState.nodes.length === 0;

  wall.innerHTML = "";
  if (AppState.nodes.length === 0) {
    const empty = document.createElement("div");
    empty.className = "whisper-label";
    empty.style.margin = "auto";
    empty.textContent = "nodes will appear side-by-side here as you drop files or folders";
    wall.appendChild(empty);
  } else {
    AppState.nodes.forEach((node) => {
      const pill = document.createElement("div");
      pill.className = "context-node-pill";
      pill.title = `${node.path}\n${node.summary || ""}`;
      pill.innerHTML = `
        <span class="node-dot cat-${node.category}"></span>
        <span class="node-pill-name">${escapeHtml(node.name)}</span>
        <span class="node-pill-sub">${escapeHtml(node.summary || `${node.lines}L`)}</span>
        <button type="button" class="node-pill-remove" title="Remove node">&times;</button>
      `;
      pill.addEventListener("click", (e) => {
        if (e.target.classList.contains("node-pill-remove")) return;
        openNodePreviewModal(node.id);
      });
      pill.querySelector(".node-pill-remove").addEventListener("click", async (e) => {
        e.stopPropagation();
        await removeContextNode(node.id);
      });
      wall.appendChild(pill);
    });
  }

  // Render Mandatory Splunk Configs Checklist
  const listEl = document.getElementById("wiz-mandatory-list");
  if (listEl) {
    listEl.innerHTML = "";
    const mandatoryItems = (AppState.checklist && AppState.checklist.mandatory) || [];
    mandatoryItems.forEach((item) => {
      const div = document.createElement("div");
      div.className = `spec-item ${item.present ? "present" : ""}`;
      div.title = item.detail;
      div.innerHTML = `
        <span class="spec-indicator">${item.present ? "&#10003;" : "&bull;"}</span>
        <span>${escapeHtml(item.label)}</span>
      `;
      listEl.appendChild(div);
    });
  }

  // Update Suggested Hints Chips
  const hints = (AppState.checklist && AppState.checklist.hints) || {};
  document.querySelectorAll(".hint-chip").forEach((chip) => {
    const key = chip.getAttribute("data-hint");
    chip.classList.toggle("active", Boolean(hints[key]));
  });
}

// ============================================================================
// Drag & Drop + Recursive Folder Reader + File Upload Helpers
// ============================================================================
function setupDropzoneListeners(element) {
  if (!element) return;
  ["dragenter", "dragover"].forEach((evt) => {
    element.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      element.classList.add("drag-over");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    element.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      element.classList.remove("drag-over");
    });
  });
  element.addEventListener("drop", async (e) => {
    const items = e.dataTransfer && e.dataTransfer.items;
    if (items && items.length > 0 && items[0].webkitGetAsEntry) {
      const collectedFiles = [];
      const entries = [];
      for (let i = 0; i < items.length; i++) {
        const entry = items[i].webkitGetAsEntry();
        if (entry) entries.push(entry);
      }
      for (const entry of entries) {
        await traverseFileTree(entry, "", collectedFiles);
      }
      if (collectedFiles.length > 0) {
        await uploadCollectedFileObjects(collectedFiles);
        return;
      }
    }
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      await handleFileListUpload(e.dataTransfer.files);
    }
  });
}

async function traverseFileTree(item, pathPrefix, outList) {
  const skipDirs = new Set(["bin", "lib", "share", "var", ".git", "node_modules", "__pycache__"]);
  if (item.isFile) {
    await new Promise((resolve) => {
      item.file((file) => {
        const relPath = pathPrefix ? `${pathPrefix}/${file.name}` : file.name;
        if (shouldIngestClientFile(file.name, relPath, file.size)) {
          outList.push({ file, relPath });
        }
        resolve();
      }, () => resolve());
    });
  } else if (item.isDirectory) {
    if (skipDirs.has(item.name.toLowerCase())) return;
    const dirReader = item.createReader();
    const readEntriesPage = () =>
      new Promise((resolve) => {
        dirReader.readEntries(async (entries) => {
          if (!entries || entries.length === 0) {
            resolve();
            return;
          }
          for (const child of entries) {
            const nextPrefix = pathPrefix ? `${pathPrefix}/${item.name}` : item.name;
            await traverseFileTree(child, nextPrefix, outList);
          }
          await readEntriesPage();
          resolve();
        }, () => resolve());
      });
    await readEntriesPage();
  }
}

function shouldIngestClientFile(filename, relPath, sizeBytes) {
  if (sizeBytes > 2 * 1024 * 1024) return false;
  const lower = filename.toLowerCase();
  const pathLower = String(relPath || filename).toLowerCase().replace(/\\/g, "/");
  const noiseTerms = [
    "license", "apache-2.0", "readme", "copyright", "notice", "changelog",
    "contributing", "requirements.txt", "/release_notes/", "unreleased.md",
    "private-terms", "public-terms", "anonymizer-time", "/eventgen/",
    "/samples/", "/tests/", "/fixtures/",
    "/etc/system/default/", "/etc/apps/search/default/",
    "/etc/manager-apps/_cluster/default/", "/etc/master-apps/_cluster/default/",
  ];
  if (noiseTerms.some((term) => pathLower.includes(term))) return false;
  const builtInApps = [
    "audit_trail", "appsbrowser", "introspection_generator_addon", "launcher",
    "learned", "legacy", "python_upgrade_readiness_app", "sample_app",
    "splunk-dashboard-studio", "splunkdeploymentserverconfig", "splunklightforwarder",
    "splunk_app_stream", "splunk_httpinput", "splunk_instrumentation",
    "splunk_internal_metrics", "splunk_monitoring_console", "splunk_secure_gateway",
    "splunk_security_essentials",
  ];
  if (builtInApps.some((app) => pathLower.includes(`/etc/apps/${app}/`))) return false;
  const highValueConfs = new Set([
    "inputs.conf", "indexes.conf", "savedsearches.conf", "props.conf",
    "transforms.conf", "macros.conf", "collections.conf", "eventtypes.conf",
    "tags.conf", "alert_actions.conf", "outputs.conf", "serverclass.conf",
  ]);
  if (lower.endsWith(".conf")) return highValueConfs.has(lower);
  if (lower.endsWith(".csv")) {
    return ["asset", "host", "playbook", "seed", "ioc", "allow", "deny", "subnet", "inventory", "cmdb"]
      .some((term) => lower.includes(term));
  }
  if (lower.endsWith(".xml")) return /(architecture|topology|interface|icd)/.test(pathLower);
  if (lower.endsWith(".json") && pathLower.includes("/")) {
    const jsonSignals = ["log", "event", "audit", "firewall", "suricata", "syslog", "config", "asset", "inventory", "topology", "icd"];
    if (!jsonSignals.some((term) => pathLower.includes(term))) return false;
  }
  if (lower.endsWith(".txt") || lower.endsWith(".md")) {
    return /(log|event|audit|firewall|syslog|asset|inventory|topology|architecture|icd|interface|threat|mitre)/.test(pathLower);
  }
  return [".log", ".json", ".icd", ".stash_hec", ".syslog", ".sample", ".yml", ".yaml"]
    .some((ext) => lower.endsWith(ext));
}

function scoreClientFile(filename, relPath) {
  const name = String(filename || "").toLowerCase();
  const path = String(relPath || filename).toLowerCase().replace(/\\/g, "/");
  let score = 0;
  const highValue = [
    "inputs.conf", "indexes.conf", "savedsearches.conf", "props.conf",
    "transforms.conf", "macros.conf", "collections.conf",
  ];
  if (highValue.includes(name)) score += 1000;
  if (path.includes("/local/")) score += 350;
  if (path.includes("/default/")) score += 80;
  if (/(asset|host|inventory|ioc|allowlist|playbook).*\.csv$/.test(name)) score += 500;
  if (/\.(log|syslog|stash_hec|sample)$/.test(name)) score += 300;
  if (/(icd|interface|topology|architecture)/.test(path)) score += 260;
  if (name.endsWith(".conf")) score += 200;
  return score;
}

async function handleFileListUpload(fileList) {
  const collected = [];
  for (let i = 0; i < fileList.length; i++) {
    const f = fileList[i];
    const relPath = f.webkitRelativePath || f.name;
    if (shouldIngestClientFile(f.name, relPath, f.size)) {
      collected.push({ file: f, relPath });
    }
    if (i > 0 && i % 500 === 0) {
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
  }
  collected.sort((left, right) =>
    scoreClientFile(right.file.name, right.relPath) - scoreClientFile(left.file.name, left.relPath)
    || left.relPath.localeCompare(right.relPath)
  );
  await uploadCollectedFileObjects(collected);
}

async function uploadCollectedFileObjects(collected) {
  if (collected.length === 0) return;
  const selected = [...collected].sort((left, right) =>
    scoreClientFile(right.file.name, right.relPath) - scoreClientFile(left.file.name, left.relPath)
    || left.relPath.localeCompare(right.relPath)
  );
  const status = document.getElementById("context-ingest-status");
  const originalStatus = status?.textContent || "";
  for (let offset = 0; offset < selected.length; offset += 30) {
    const uploadPage = selected.slice(offset, offset + 30);
    if (status) status.textContent = `indexing context ${offset + 1}-${Math.min(offset + uploadPage.length, selected.length)} of ${selected.length}...`;
    const payloadFiles = (await Promise.all(uploadPage.map(async (item) => {
      try {
        return {
          name: item.file.name,
          path: item.relPath,
          content: (await item.file.text()).slice(0, 750000),
        };
      } catch (error) {
        console.warn("Skipped unreadable file:", item.relPath);
        return null;
      }
    }))).filter(Boolean);
    if (payloadFiles.length) {
      const res = await fetch("/api/context/upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ files: payloadFiles }),
      });
      applyServerState(await res.json());
    }
    await new Promise((resolve) => requestAnimationFrame(resolve));
  }
  if (status) {
    const skipped = Math.max(0, collected.length - selected.length);
    status.textContent = `${selected.length} context files indexed${skipped ? ` / ${skipped} lower-priority files skipped` : ""}`;
    window.setTimeout(() => {
      if (status.textContent.includes("context files indexed")) status.textContent = originalStatus;
    }, 4500);
  }
  updateStepLocks();
  renderWizard();
  renderWorkspace();
}

async function scanLocalFolderPath(folderPath, buttonEl) {
  const origText = buttonEl ? buttonEl.textContent : "";
  if (buttonEl) buttonEl.textContent = "scanning...";
  try {
    const res = await fetch("/api/context/scan-path", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: folderPath }),
    });
    const data = await res.json();
    if (!res.ok) {
      alert(data.error || "Could not scan path.");
      return;
    }
    applyServerState(data);
    updateStepLocks();
    renderWizard();
    renderWorkspace();
  } finally {
    if (buttonEl) buttonEl.textContent = origText;
  }
}

async function removeContextNode(nodeId) {
  const res = await fetch("/api/context/remove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id: nodeId }),
  });
  const data = await res.json();
  applyServerState(data);
  updateStepLocks();
  renderWizard();
  renderWorkspace();
}

// ============================================================================
// 2. MAIN AGENTIC WORKSPACE (3-PANE IDE)
// ============================================================================
function enterWorkspaceView() {
  document.getElementById("wizard-view").classList.add("hidden");
  document.getElementById("workspace-view").classList.remove("hidden");
  renderWorkspace();
}

function bindWorkspaceEvents() {
  document.getElementById("btn-wizard-back").addEventListener("click", () => {
    document.getElementById("wizard-view").classList.add("hidden");
    document.getElementById("workspace-view").classList.remove("hidden");
    renderWorkspace();
  });

  document.getElementById("ws-add-files-btn").addEventListener("click", () => {
    document.getElementById("hidden-file-input").click();
  });
  document.getElementById("ws-add-folder-btn").addEventListener("click", () => {
    document.getElementById("hidden-folder-input").click();
  });
  document.getElementById("context-add-trigger").addEventListener("click", (event) => {
    event.currentTarget.closest(".context-add-menu").classList.toggle("open");
  });
  document.getElementById("btn-toggle-context-pane").addEventListener("click", toggleContextPane);

  setupDropzoneListeners(document.getElementById("ws-context-dropzone"));

  document.getElementById("btn-run-gap-top").addEventListener("click", openGapWizard);
  document.getElementById("btn-toggle-alert-view").addEventListener("click", () => {
    AppState.alertView = AppState.alertView === "detailed" ? "compact" : "detailed";
    renderAlertsPane();
  });
  document.getElementById("alert-search").addEventListener("input", (event) => {
    AppState.alertSearch = event.target.value;
    renderAlertsPane();
  });
  document.getElementById("alert-group").addEventListener("change", (event) => {
    AppState.alertGroup = event.target.value;
    renderAlertsPane();
  });
  document.getElementById("alert-sort").addEventListener("change", (event) => {
    AppState.alertSort = event.target.value;
    renderAlertsPane();
  });
  const syncForceGeneration = (checked) => {
    AppState.forceGeneration = checked;
    document.getElementById("chat-force-toggle").checked = checked;
  };
  document.getElementById("chat-force-toggle").addEventListener("change", (event) => {
    syncForceGeneration(event.target.checked);
  });

  // Undo Delete Alert buttons
  document.getElementById("btn-undo-alert").addEventListener("click", undoLastDeletedAlert);
  document.getElementById("btn-toast-undo").addEventListener("click", undoLastDeletedAlert);

  // Select All / Deselect All / New Manual Alert
  document.getElementById("btn-select-all-alerts").addEventListener("click", async () => {
    for (const a of AppState.alerts) {
      if (!a.selected) await updateAlertField(a.id, { selected: true }, false);
    }
    await fetchFullState();
    renderWorkspace();
  });

  document.getElementById("btn-deselect-all-alerts").addEventListener("click", async () => {
    for (const a of AppState.alerts) {
      if (a.selected) await updateAlertField(a.id, { selected: false }, false);
    }
    await fetchFullState();
    renderWorkspace();
  });

  document.getElementById("btn-delete-selected-alerts").addEventListener("click", async () => {
    const selected = AppState.alerts.filter((alert) => alert.selected);
    if (!selected.length) return;
    if (!window.confirm(`Delete ${selected.length} selected alert${selected.length === 1 ? "" : "s"}? You can undo deletions afterward.`)) return;
    const res = await fetch("/api/alerts/delete-selected", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids: selected.map((alert) => alert.id) }),
    });
    const data = await res.json();
    applyServerState(data);
    document.getElementById("undo-toast-text").textContent =
      `Deleted ${data.removed?.length || 0} selected alert(s).`;
    renderWorkspace();
  });

  document.getElementById("btn-new-manual-alert").addEventListener("click", () => {
    if (!isAIReady()) {
      document.getElementById("btn-open-settings").click();
      return;
    }
    document.getElementById("ai-alert-description").value = "";
    document.getElementById("ai-alert-backdrop").classList.remove("hidden");
    window.setTimeout(() => document.getElementById("ai-alert-description").focus(), 50);
  });

  // Quick Prompt Chips
  document.querySelectorAll(".quick-prompt-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const prompt = chip.getAttribute("data-prompt");
      const chatInput = document.getElementById("chat-input");
      chatInput.value = prompt;
      chatInput.focus();
    });
  });

  // Chat Form Submit
  const chatForm = document.getElementById("chat-form");
  const chatInput = document.getElementById("chat-input");
  const resizeChatInput = () => {
    chatInput.style.height = "auto";
    const chatArea = document.querySelector(".pane-chat");
    const maxHeight = Math.max(110, (chatArea?.clientHeight || 500) * 0.5);
    chatInput.style.height = `${Math.min(chatInput.scrollHeight, maxHeight)}px`;
    chatInput.style.overflowY = chatInput.scrollHeight > maxHeight ? "auto" : "hidden";
  };
  chatInput.addEventListener("input", resizeChatInput);
  chatInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      chatForm.requestSubmit();
    }
  });

  chatForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = chatInput.value.trim();
    if (!text) return;
    chatInput.value = "";
    AppState.pendingChatDraft = "";
    renderChatDraftBubble();
    resizeChatInput();
    await sendChatMessage(text);
  });

  const draftBubble = document.getElementById("chat-draft-bubble");
  draftBubble.addEventListener("click", (event) => {
    if (event.target.closest("[data-remove-draft]")) {
      AppState.pendingChatDraft = "";
      renderChatDraftBubble();
      return;
    }
    chatInput.value = AppState.pendingChatDraft;
    AppState.pendingChatDraft = "";
    renderChatDraftBubble();
    resizeChatInput();
    chatInput.focus();
  });
}

function bindFeatureEvents() {
  document.getElementById("btn-first-run-skip").addEventListener("click", () => closeFirstRun());
  document.getElementById("btn-first-run-wizard").addEventListener("click", () => {
    closeFirstRun();
    openWizard();
  });
  document.getElementById("btn-close-gap-wizard").addEventListener("click", closeGapWizard);
  document.getElementById("btn-gap-wizard-back").addEventListener("click", gapWizardBack);
  document.getElementById("btn-gap-wizard-next").addEventListener("click", gapWizardNext);
  document.getElementById("btn-gap-skip-index").addEventListener("click", skipCurrentGapIndex);
  document.getElementById("btn-gap-scratch-all").addEventListener("click", startAllIndexes);
  document.getElementById("gap-index-nav").addEventListener("click", (event) => {
    const button = event.target.closest("[data-gap-index-position]");
    if (!button) return;
    AppState.gapWizard.stage = "index";
    AppState.gapWizard.indexPosition = Number(button.dataset.gapIndexPosition);
    renderGapWizard();
  });
  document.querySelectorAll("[data-gap-mode]").forEach((button) => {
    button.addEventListener("click", () => selectGapMode(button.dataset.gapMode));
  });
  document.getElementById("gap-specific-input").addEventListener("input", (event) => {
    const current = AppState.gapWizard.indexes[AppState.gapWizard.indexPosition];
    if (!current) return;
    const preference = AppState.gapWizard.preferences[current.name] || {};
    preference.requested_alerts = event.target.value;
    AppState.gapWizard.preferences[current.name] = preference;
    renderGapWizard();
  });
  const aiAlertBackdrop = document.getElementById("ai-alert-backdrop");
  document.getElementById("btn-close-ai-alert").addEventListener("click", () => {
    aiAlertBackdrop.classList.add("hidden");
  });
  document.getElementById("ai-alert-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const description = document.getElementById("ai-alert-description").value.trim();
    if (!description) return;
    aiAlertBackdrop.classList.add("hidden");
    await sendChatMessage(
      `Create one new Splunk alert for this request: ${description}. Use the loaded environment context, avoid duplicates, and include a practical analyst playbook. Ask only if a critical detail cannot be inferred.`
    );
  });

  const workspaceModal = document.getElementById("workspace-modal-backdrop");
  document.getElementById("btn-workspace-menu").addEventListener("click", () => {
    renderWorkspaceList();
    workspaceModal.classList.remove("hidden");
  });
  document.getElementById("btn-close-workspace-modal").addEventListener("click", () => workspaceModal.classList.add("hidden"));
  document.getElementById("btn-new-workspace").addEventListener("click", async () => {
    const name = `Lumen Workspace ${AppState.workspaces.length + 1}`;
    await selectWorkspace({ name, create_new: true });
    workspaceModal.classList.add("hidden");
    openWizard();
  });
  document.getElementById("btn-workspace-setup").addEventListener("click", () => {
    workspaceModal.classList.add("hidden");
    openWizard();
  });
  document.getElementById("workspace-list").addEventListener("click", async (event) => {
    const button = event.target.closest("[data-workspace-id]");
    if (button) {
      await selectWorkspace({ id: button.dataset.workspaceId });
      workspaceModal.classList.add("hidden");
    }
  });

  const settingsModal = document.getElementById("settings-modal-backdrop");
  document.getElementById("btn-open-settings").addEventListener("click", () => {
    document.getElementById("settings-api-base").value = AppState.apiBase;
    document.getElementById("settings-agent-id").value = AppState.agentId;
    document.getElementById("settings-organization").value = AppState.organization;
    document.getElementById("settings-api-key").value = "";
    renderConnectionStatus();
    settingsModal.classList.remove("hidden");
  });
  document.getElementById("btn-close-settings").addEventListener("click", () => settingsModal.classList.add("hidden"));
  document.getElementById("btn-save-settings").addEventListener("click", saveSettings);
  document.getElementById("btn-test-connection").addEventListener("click", testLMConnection);
  document.getElementById("btn-ai-debug").addEventListener("click", () => setDebugPanel(true));
  document.getElementById("btn-close-debug").addEventListener("click", () => setDebugPanel(false));
  document.getElementById("btn-clear-debug").addEventListener("click", clearAIDebug);
  document.getElementById("btn-copy-debug").addEventListener("click", copyAIDebug);
  document.getElementById("btn-open-alert-library").addEventListener("click", openAlertLibrary);
  document.getElementById("btn-theme-toggle").addEventListener("click", () => {
    AppState.theme = AppState.theme === "dark" ? "light" : "dark";
    localStorage.setItem("lumen.theme", AppState.theme);
    applyTheme();
  });
  document.getElementById("btn-close-alert-library").addEventListener("click", () => {
    document.getElementById("alert-library-backdrop").classList.add("hidden");
  });
  document.getElementById("btn-memory-search").addEventListener("click", searchMemory);
  document.getElementById("memory-search-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter") searchMemory();
  });
  document.querySelectorAll("[data-memory-kind]").forEach((tab) => {
    tab.addEventListener("click", () => {
      AppState.memorySearchKind = tab.dataset.memoryKind;
      document.querySelectorAll("[data-memory-kind]").forEach((item) => {
        item.classList.toggle("active", item === tab);
      });
      searchMemory();
    });
  });
  document.getElementById("memory-results").addEventListener("click", (event) => {
    const button = event.target.closest("[data-memory-copilot]");
    if (!button) return;
    const title = decodeURIComponent(button.dataset.memoryCopilot);
    document.getElementById("alert-library-backdrop").classList.add("hidden");
    const input = document.getElementById("chat-input");
    input.value = `Review the memory-bank alert "${title}". Compare it with current generated alerts and context, then propose only justified improvements or a non-duplicate replacement.`;
    input.focus();
  });
  bindPaneResizers();
}

function bindPaneResizers() {
  const grid = document.getElementById("workspace-panes");
  if (!grid) return;
  const savedContext = Number(localStorage.getItem("splunkDetectionBuilder.contextWidth") || 270);
  const savedChat = Number(localStorage.getItem("splunkDetectionBuilder.chatWidth") || 370);
  setPaneWidths(savedContext, savedChat);
  applyContextPaneState();

  document.querySelectorAll("[data-resize-pane]").forEach((handle) => {
    handle.addEventListener("pointerdown", (event) => {
      if (window.innerWidth <= 760) return;
      event.preventDefault();
      handle.setPointerCapture(event.pointerId);
      document.body.classList.add("resizing-panes");
      const move = (moveEvent) => {
        const rect = grid.getBoundingClientRect();
        const current = getPaneWidths();
        if (handle.dataset.resizePane === "context") {
          setPaneWidths(Math.max(190, Math.min(520, moveEvent.clientX - rect.left)), current.chat);
        } else {
          setPaneWidths(current.context, Math.max(280, Math.min(650, rect.right - moveEvent.clientX)));
        }
      };
      const stop = () => {
        handle.removeEventListener("pointermove", move);
        handle.removeEventListener("pointerup", stop);
        document.body.classList.remove("resizing-panes");
        const widths = getPaneWidths();
        localStorage.setItem("splunkDetectionBuilder.contextWidth", String(widths.context));
        localStorage.setItem("splunkDetectionBuilder.chatWidth", String(widths.chat));
      };
      handle.addEventListener("pointermove", move);
      handle.addEventListener("pointerup", stop);
    });
  });
}

function getPaneWidths() {
  const style = getComputedStyle(document.getElementById("workspace-panes"));
  return {
    context: parseFloat(style.getPropertyValue("--context-pane-width")) || 270,
    chat: parseFloat(style.getPropertyValue("--chat-pane-width")) || 370,
  };
}

function setPaneWidths(contextWidth, chatWidth) {
  const grid = document.getElementById("workspace-panes");
  grid.style.setProperty("--context-pane-width", `${contextWidth}px`);
  grid.style.setProperty("--chat-pane-width", `${chatWidth}px`);
}

function toggleContextPane() {
  AppState.contextCollapsed = !AppState.contextCollapsed;
  localStorage.setItem("lumen.contextCollapsed", String(AppState.contextCollapsed));
  applyContextPaneState();
}

function applyContextPaneState() {
  const grid = document.getElementById("workspace-panes");
  if (!grid) return;
  grid.classList.toggle("context-collapsed", AppState.contextCollapsed);
  const savedContext = Number(localStorage.getItem("splunkDetectionBuilder.contextWidth") || 270);
  grid.style.setProperty("--context-pane-width", AppState.contextCollapsed ? "38px" : `${savedContext}px`);
  const button = document.getElementById("btn-toggle-context-pane");
  if (button) {
    button.innerHTML = AppState.contextCollapsed ? "&rsaquo;" : "&lsaquo;";
    button.title = AppState.contextCollapsed ? "Expand context pane" : "Collapse context pane";
  }
}

function applyTheme() {
  document.documentElement.dataset.theme = AppState.theme;
  const button = document.getElementById("btn-theme-toggle");
  if (button) {
    button.innerHTML = AppState.theme === "dark" ? "&#9788;" : "&#9790;";
    button.title = AppState.theme === "dark" ? "Use light mode" : "Use dark mode";
  }
}

function setDebugPanel(open) {
  AppState.debugPanelOpen = open;
  document.getElementById("ai-debug-panel").classList.toggle("hidden", !open);
  if (open) {
    refreshAIDebug();
    startDebugPolling();
  } else if (!AppState.aiDebug.active) {
    stopDebugPolling();
  }
}

function startDebugPolling() {
  if (debugPollTimer) return;
  refreshAIDebug();
  debugPollTimer = window.setInterval(refreshAIDebug, 650);
}

function stopDebugPolling() {
  if (!debugPollTimer) return;
  window.clearInterval(debugPollTimer);
  debugPollTimer = null;
}

async function refreshAIDebug() {
  try {
    const res = await fetch("/api/debug");
    if (!res.ok) return;
    AppState.aiDebug = await res.json();
    renderAIDebug();
    renderChatThinking();
    if (!AppState.aiDebug.active && !AppState.debugPanelOpen) stopDebugPolling();
  } catch (error) {
    console.warn("AI debug refresh failed:", error);
  }
}

function renderAIDebug() {
  const debug = AppState.aiDebug || { active: false, events: [], exchange: {} };
  const dot = document.getElementById("debug-activity-dot");
  const status = document.getElementById("debug-status-text");
  const list = document.getElementById("debug-event-list");
  const debugButton = document.getElementById("btn-ai-debug");
  const previousScrollTop = list.scrollTop;
  const wasNearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 36;
  const latestEvent = (debug.events || [])[debug.events.length - 1];
  const failed = latestEvent?.type === "error";
  dot.classList.toggle("active", Boolean(debug.active));
  dot.classList.toggle("failed", failed);
  debugButton.classList.toggle("failed", failed);
  if (failed && AppState.lastDebugFailureId !== latestEvent.id) {
    AppState.lastDebugFailureId = latestEvent.id;
    debugButton.classList.remove("failure-flash");
    void debugButton.offsetWidth;
    debugButton.classList.add("failure-flash");
  }
  status.textContent = debug.active ? "Agent is working..." : `${(debug.events || []).length} trace event(s)`;
  list.innerHTML = (debug.events || []).map((event) => {
    const time = new Date((event.timestamp || 0) * 1000).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    const data = event.data && Object.keys(event.data).length
      ? `<code>${escapeHtml(JSON.stringify(event.data))}</code>`
      : "";
    return `
      <div class="debug-event ${escapeHtml(event.type || "")}">
        <div class="debug-event-top">
          <strong>${escapeHtml(event.title || event.type)}</strong>
          <time>${escapeHtml(time)}</time>
        </div>
        ${event.detail ? `<p>${escapeHtml(event.detail)}</p>` : ""}
        ${data}
      </div>
    `;
  }).join("") || `<div class="whisper-label" style="padding:16px 4px;">No AI requests yet.</div>`;
  list.scrollTop = wasNearBottom ? list.scrollHeight : previousScrollTop;
  const exchange = debug.exchange || {};
  document.getElementById("debug-request-preview").textContent =
    JSON.stringify(exchange.request || {}, null, 2);
  document.getElementById("debug-response-preview").textContent =
    JSON.stringify(exchange.response || {}, null, 2);
}

async function clearAIDebug() {
  await fetch("/api/debug/clear", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  await refreshAIDebug();
}

async function copyAIDebug() {
  const debug = AppState.aiDebug || {};
  const lines = (debug.events || []).map((event) => {
    const time = new Date((event.timestamp || 0) * 1000).toISOString();
    const data = event.data && Object.keys(event.data).length
      ? `\n${JSON.stringify(event.data, null, 2)}`
      : "";
    return `[${time}] ${event.type || "event"}: ${event.title || ""}\n${event.detail || ""}${data}`;
  });
  const exchange = debug.exchange || {};
  const text = [
    "LUMEN AI DEBUG",
    "",
    ...lines,
    "",
    "SANITIZED REQUEST",
    JSON.stringify(exchange.request || {}, null, 2),
    "",
    "RESPONSE",
    JSON.stringify(exchange.response || {}, null, 2),
  ].join("\n");
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
  } else {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    document.execCommand("copy");
    textarea.remove();
  }
  const button = document.getElementById("btn-copy-debug");
  button.textContent = "copied";
  window.setTimeout(() => { button.textContent = "copy"; }, 1200);
}

function openAlertLibrary() {
  document.getElementById("alert-library-backdrop").classList.remove("hidden");
  searchMemory();
}

async function searchMemory() {
  const input = document.getElementById("memory-search-input");
  const resultsEl = document.getElementById("memory-results");
  resultsEl.innerHTML = `<div class="whisper-label memory-loading">searching local memory...</div>`;
  const params = new URLSearchParams({
    q: input.value.trim(),
    kind: AppState.memorySearchKind,
    limit: "30",
  });
  try {
    const res = await fetch(`/api/memory/search?${params}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Memory search failed.");
    const stats = data.stats || {};
    document.getElementById("memory-stats").textContent =
      `${stats.context_chunks || 0} context chunks / ${stats.existing_alerts || 0} existing alerts / ${stats.generated_alerts || 0} new alerts`;
    resultsEl.innerHTML = (data.results || []).map((result) => {
      const kindLabel = {
        existing_alert: "EXISTING",
        generated_alert: "NEW",
        context: "CONTEXT",
      }[result.kind] || result.kind;
      const action = result.kind.includes("alert")
        ? `<button type="button" class="text-action" data-memory-copilot="${encodeURIComponent(result.title)}">ask co-pilot</button>`
        : "";
      return `
        <article class="memory-result">
          <div class="memory-result-head">
            <span class="memory-kind">${escapeHtml(kindLabel)}</span>
            <span class="memory-score">score ${escapeHtml(String(result.score))}</span>
          </div>
          <h4>${escapeHtml(result.title)}</h4>
          <p>${escapeHtml(result.summary || result.path || "")}</p>
          ${result.index || result.sourcetype ? `<small>${escapeHtml(result.index || "")}${result.sourcetype ? ` / ${escapeHtml(result.sourcetype)}` : ""}</small>` : ""}
          <pre>${escapeHtml((result.content_excerpt || "").slice(0, 900))}</pre>
          ${action}
        </article>
      `;
    }).join("") || `<div class="whisper-label memory-loading">No memory records matched this search.</div>`;
  } catch (error) {
    resultsEl.innerHTML = `<div class="whisper-label memory-loading">${escapeHtml(error.message)}</div>`;
  }
}

function closeFirstRun() {
  localStorage.setItem("splunkDetectionBuilder.firstRunSeen", "true");
  document.getElementById("first-run-backdrop").classList.add("hidden");
}

function openWizard() {
  document.getElementById("workspace-view").classList.add("hidden");
  document.getElementById("wizard-view").classList.remove("hidden");
  AppState.wizardStep = AppState.apiKeyConfigured ? (AppState.nodes.length ? 3 : 2) : 1;
  renderWizard();
}

async function selectWorkspace(payload) {
  const res = await fetch("/api/workspaces/select", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  applyServerState(await res.json());
  renderWorkspace();
}

async function saveSettings() {
  const button = document.getElementById("btn-save-settings");
  const token = document.getElementById("settings-api-key").value.trim();
  const payload = {
    api_base: document.getElementById("settings-api-base").value.trim(),
    agent_id: document.getElementById("settings-agent-id").value.trim(),
    organization: document.getElementById("settings-organization").value.trim(),
  };
  if (!payload.agent_id || !payload.organization) {
    document.getElementById("connection-status").textContent =
      "Agent ID and organization are required.";
    return false;
  }
  if (token) payload.token = token;
  button.disabled = true;
  button.textContent = "Saving...";
  try {
    const res = await fetch("/api/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    AppState.apiKeyConfigured = data.configured;
    AppState.maskedKey = data.masked_key || "";
    AppState.apiBase = data.api_base || AppState.apiBase;
    AppState.agentId = data.agent_id || AppState.agentId;
    AppState.organization = data.organization || AppState.organization;
    AppState.maxParallelAgents = data.max_parallel_agents || AppState.maxParallelAgents;
    renderConnectionStatus();
    renderWorkspace();
    return Boolean(data.configured);
  } finally {
    button.disabled = false;
    button.textContent = "Save connection";
  }
}

async function testLMConnection() {
  const button = document.getElementById("btn-test-connection");
  const status = document.getElementById("connection-status");
  const saved = await saveSettings();
  if (!saved) return;
  button.disabled = true;
  button.textContent = "Testing...";
  status.textContent = "Waiting for the LM AI agent...";
  startDebugPolling();
  try {
    const res = await fetch("/api/config/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Connection test failed.");
    if (data.usage) AppState.usage = data.usage;
    status.textContent = `Connected: ${data.reply}`;
    renderUsageMeter();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    await refreshAIDebug();
    if (!AppState.debugPanelOpen) stopDebugPolling();
    button.disabled = false;
    button.textContent = "Test connection";
  }
}

function tailorAlertToCopilot(alertId) {
  const alert = AppState.alerts.find((item) => item.id === alertId);
  if (!alert) return;
  AppState.pendingChatDraft = `Tailor the alert "${alert.title}" (${alert.mitre_id}) for my environment. Review its SPL, target index/sourcetype, threshold, schedule, false-positive exclusions, and analyst playbook. Keep the detection broad, follow Splunk best practices, and return an updated playbook with validation, investigation, scoping, containment, and escalation steps.`;
  renderChatDraftBubble();
  document.getElementById("chat-input").focus();
}

function renderChatDraftBubble() {
  const bubble = document.getElementById("chat-draft-bubble");
  if (!bubble) return;
  bubble.classList.toggle("hidden", !AppState.pendingChatDraft);
  bubble.innerHTML = AppState.pendingChatDraft
    ? `<span>${escapeHtml(AppState.pendingChatDraft)}</span><i>Edit</i><button type="button" data-remove-draft aria-label="Remove draft">&times;</button>`
    : "";
}

function getGapWizardIndexes() {
  const environment = AppState.environment || {};
  const byName = new Map();
  const inventory = environment.index_inventory || Object.keys(environment.indexes || {}).map((name) => ({ name }));
  inventory.forEach((record) => {
    byName.set(record.name, {
      name: record.name,
      inputs: 0,
      sourcetypes: new Set(),
      relevant: record.default_relevant !== false,
      category: record.is_internal ? "splunk_internal" : "program_telemetry",
      reason: record.is_internal ? "Splunk internal index pending relevance review." : "Program index pending relevance review.",
    });
  });
  Object.values(environment.inputs || {}).forEach((input) => {
    if (String(input.disabled || "0") === "1") return;
    const name = input.index || "main";
    if (!byName.has(name)) byName.set(name, { name, inputs: 0, sourcetypes: new Set() });
    const item = byName.get(name);
    item.inputs += 1;
    if (input.sourcetype) item.sourcetypes.add(input.sourcetype);
  });
  if (!byName.size) byName.set("main", {
    name: "main",
    inputs: 0,
    sourcetypes: new Set(),
    relevant: true,
    category: "program_telemetry",
    reason: "Fallback index; no explicit indexes.conf evidence was found.",
  });
  return [...byName.values()]
    .map((item) => ({ ...item, sourcetypes: [...item.sourcetypes].sort() }))
    .sort((left, right) => right.inputs - left.inputs || left.name.localeCompare(right.name));
}

async function openGapWizard() {
  if (!isAIReady()) {
    document.getElementById("btn-open-settings").click();
    return;
  }
  if (AppState.gapAnalysis?.running) {
    const scopes = AppState.gapAnalysis.scope_progress || [];
    AppState.gapWizard = {
      stage: "generating",
      indexPosition: 0,
      indexes: scopes.map((scope) => ({ name: scope.index, relevant: true, inputs: 0, sourcetypes: [] })),
      preferences: {},
      selectedMode: "",
      generationComplete: false,
      reviewingIndexes: false,
    };
    document.getElementById("gap-wizard-backdrop").classList.remove("hidden");
    document.getElementById("gap-generated-alerts").innerHTML = scopes.map((scope, index) => `
      <div class="gap-alert-skeleton state-${escapeHtml(scope.state || "queued")}" data-gap-scope="${escapeHtml(scope.index)}" style="--i:${index}">
        <i></i><span>${escapeHtml(scope.index)}</span><b>${escapeHtml(scope.state || "queued")}</b>
      </div>
    `).join("");
    renderGapWizard();
    refreshGapProgress(true);
    return;
  }
  const baseIndexes = getGapWizardIndexes();
  const reviewSignature = JSON.stringify((AppState.environment.index_inventory || []).map((item) => [
    item.name, item.active_input_count, item.savedsearch_count, item.source,
  ]));
  const cachedReview = AppState.indexReview?.signature === reviewSignature
    ? AppState.indexReview.indexes
    : null;
  AppState.gapWizard = {
    stage: "overview",
    indexPosition: 0,
    indexes: cachedReview || baseIndexes,
    preferences: {},
    selectedMode: "",
    generationComplete: false,
    reviewingIndexes: !cachedReview,
  };
  if (cachedReview) {
    AppState.gapWizard.preferences = Object.fromEntries(
      cachedReview.filter((item) => !item.relevant)
        .map((item) => [item.name, { mode: "skip", requested_alerts: "" }])
    );
  }
  document.getElementById("gap-wizard-backdrop").classList.remove("hidden");
  renderGapWizard();
  if (cachedReview) return;
  try {
    const res = await fetch("/api/index-review", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const data = await res.json();
    if (res.ok && Array.isArray(data.indexes)) {
      const verdicts = new Map(data.indexes.map((item) => [item.name, item]));
      AppState.gapWizard.indexes = AppState.gapWizard.indexes.map((item) => ({
        ...item,
        ...(verdicts.get(item.name) || {}),
      })).sort((left, right) =>
        Number(right.relevant) - Number(left.relevant)
        || right.inputs - left.inputs
        || left.name.localeCompare(right.name)
      );
      AppState.gapWizard.preferences = Object.fromEntries(
        AppState.gapWizard.indexes
          .filter((item) => !item.relevant)
          .map((item) => [item.name, { mode: "skip", requested_alerts: "" }])
      );
      AppState.indexReview = {
        signature: reviewSignature,
        indexes: AppState.gapWizard.indexes,
      };
      if (data.usage) AppState.usage = data.usage;
    }
  } catch (error) {
    console.warn("Index relevance review unavailable:", error);
  } finally {
    AppState.gapWizard.reviewingIndexes = false;
    renderGapWizard();
  }
}

function closeGapWizard() {
  document.getElementById("gap-wizard-backdrop").classList.add("hidden");
}

function selectGapMode(mode) {
  const wizard = AppState.gapWizard;
  const current = wizard.indexes[wizard.indexPosition];
  if (!current) return;
  wizard.selectedMode = mode;
  wizard.preferences[current.name] = {
    mode,
    requested_alerts: wizard.preferences[current.name]?.requested_alerts || "",
  };
  renderGapWizard();
  if (mode === "specific") {
    window.setTimeout(() => document.getElementById("gap-specific-input").focus(), 80);
  }
}

function startAllIndexes() {
  const wizard = AppState.gapWizard;
  if (wizard.reviewingIndexes) return;
  wizard.preferences = Object.fromEntries(wizard.indexes.map((item) => [
    item.name,
    { mode: "scratch", requested_alerts: "" },
  ]));
  wizard.stage = "review";
  renderGapWizard();
}

function nextUnskippedIndex(start, direction = 1) {
  const wizard = AppState.gapWizard;
  for (let index = start; index >= 0 && index < wizard.indexes.length; index += direction) {
    if (wizard.preferences[wizard.indexes[index].name]?.mode !== "skip") return index;
  }
  return -1;
}

function skipCurrentGapIndex() {
  const wizard = AppState.gapWizard;
  const current = wizard.indexes[wizard.indexPosition];
  if (!current) return;
  wizard.preferences[current.name] = { mode: "skip", requested_alerts: "" };
  const nextIndex = nextUnskippedIndex(wizard.indexPosition + 1);
  if (nextIndex >= 0) {
    wizard.indexPosition = nextIndex;
  } else {
    wizard.stage = "review";
  }
  renderGapWizard();
}

function renderGapWizard() {
  const wizard = AppState.gapWizard;
  const overview = document.getElementById("gap-wizard-overview");
  const indexSlide = document.getElementById("gap-wizard-index");
  const review = document.getElementById("gap-wizard-review");
  const generating = document.getElementById("gap-wizard-generating");
  overview.classList.toggle("hidden", wizard.stage !== "overview");
  indexSlide.classList.toggle("hidden", wizard.stage !== "index");
  review.classList.toggle("hidden", wizard.stage !== "review");
  generating.classList.toggle("hidden", wizard.stage !== "generating");

  const relevantIndexes = wizard.indexes.filter((item) => item.relevant);
  document.getElementById("gap-overview-index-count").textContent =
    wizard.reviewingIndexes ? "..." : `${relevantIndexes.length}/${wizard.indexes.length}`;
  document.getElementById("gap-overview-alert-count").textContent = String(AppState.alerts.length);
  document.getElementById("gap-index-orbit").innerHTML = wizard.indexes.map((item, index) => `
    <div class="gap-orbit-pill" style="--i:${index}">
      <span>${String(index + 1).padStart(2, "0")}</span>
      <strong>${escapeHtml(item.name)}</strong>
      <small>${item.inputs} input${item.inputs === 1 ? "" : "s"} · ${wizard.reviewingIndexes ? "reviewing" : item.relevant ? "include" : "skip"}</small>
    </div>
  `).join("");
  document.getElementById("btn-gap-scratch-all").disabled = wizard.reviewingIndexes;

  const back = document.getElementById("btn-gap-wizard-back");
  const next = document.getElementById("btn-gap-wizard-next");
  const skipIndex = document.getElementById("btn-gap-skip-index");
  next.classList.remove("hidden");
  skipIndex.classList.toggle("hidden", wizard.stage !== "index");
  back.classList.toggle("hidden", wizard.stage === "overview");
  if (wizard.stage === "overview") {
    document.getElementById("gap-wizard-progress-label").textContent =
      wizard.reviewingIndexes ? "01 — AI REVIEWING INDEXES" : "01 — YOUR INDEX";
    next.textContent = wizard.reviewingIndexes ? "reviewing indexes..." : "next →";
    next.disabled = wizard.reviewingIndexes;
  } else if (wizard.stage === "index") {
    const current = wizard.indexes[wizard.indexPosition];
    const preference = wizard.preferences[current.name] || {};
    wizard.selectedMode = preference.mode || "";
    document.getElementById("gap-wizard-progress-label").textContent =
      `02 — INDEX ${wizard.indexPosition + 1} OF ${wizard.indexes.length}`;
    document.getElementById("gap-index-position").textContent =
      `${wizard.indexPosition + 1} OF ${wizard.indexes.length}`;
    document.getElementById("gap-index-name").textContent = current.name;
    const sourcetypeCopy = current.sourcetypes.length
      ? `${current.sourcetypes.length} sourcetype${current.sourcetypes.length === 1 ? "" : "s"} · ${current.sourcetypes.slice(0, 3).join(" · ")}`
      : "No explicit sourcetype mapping found";
    document.getElementById("gap-index-meta").textContent =
      `${current.inputs} active input${current.inputs === 1 ? "" : "s"} · ${sourcetypeCopy} · ${current.reason || "relevance not reviewed"}`;
    document.querySelectorAll("[data-gap-mode]").forEach((button) => {
      button.classList.toggle("selected", button.dataset.gapMode === wizard.selectedMode);
    });
    const specific = document.getElementById("gap-specific-request");
    specific.classList.toggle("hidden", wizard.selectedMode !== "specific");
    document.getElementById("gap-specific-input").value = preference.requested_alerts || "";
    next.textContent = wizard.indexPosition === wizard.indexes.length - 1 ? "review plan →" : "next index →";
    next.disabled = !wizard.selectedMode ||
      (wizard.selectedMode === "specific" && !(preference.requested_alerts || "").trim());
    const indexNav = document.getElementById("gap-index-nav");
    indexNav.innerHTML = wizard.indexes.map((item, index) => {
      const mode = wizard.preferences[item.name]?.mode;
      return `
        <button type="button" data-gap-index-position="${index}"
          class="${index === wizard.indexPosition ? "active" : ""} ${mode === "skip" ? "skipped" : mode ? "complete" : ""}">
          <span>${String(index + 1).padStart(2, "0")}</span>
          <strong>${escapeHtml(item.name)}</strong>
          <i>${mode === "skip" ? "skip" : mode ? "set" : item.relevant ? "review" : "AI skip"}</i>
        </button>
      `;
    }).join("");
    window.requestAnimationFrame(() => {
      indexNav.querySelector(".active")?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "smooth" });
    });
  } else {
    if (wizard.stage === "generating") {
      document.getElementById("gap-wizard-progress-label").textContent =
        wizard.generationComplete ? "04 — COVERAGE RESULTS" : "04 — GENERATING ALERTS";
      back.classList.add("hidden");
      next.classList.toggle("hidden", !wizard.generationComplete);
      next.textContent = "open alert workbench →";
      next.disabled = false;
      return;
    }
    document.getElementById("gap-wizard-progress-label").textContent = "03 — READY TO RUN";
    const preferences = wizard.indexes.map((item) => ({
      item,
      preference: wizard.preferences[item.name] || { mode: item.relevant ? "scratch" : "skip", requested_alerts: "" },
    }));
    const includedPreferences = preferences.filter(({ preference }) => preference.mode !== "skip");
    document.getElementById("gap-review-summary").textContent =
      `${includedPreferences.length} index${includedPreferences.length === 1 ? "" : "es"} selected; ${preferences.length - includedPreferences.length} skipped after review. Each selected index is handled in one request and checks earlier results before proposing anything.`;
    document.getElementById("gap-plan-request-count").textContent = String(includedPreferences.length);
    document.getElementById("gap-review-list").innerHTML = preferences.map(({ item, preference }) => `
      <div><strong>${escapeHtml(item.name)}</strong><span>${preference.mode === "specific"
        ? escapeHtml(preference.requested_alerts)
        : preference.mode === "skip" ? `Skipped · ${escapeHtml(item.reason || "not relevant")}` : "Build missing coverage from scratch"}</span></div>
    `).join("");
    next.textContent = "Start";
    next.disabled = false;
  }
  document.getElementById("gap-wizard-dots").innerHTML = wizard.indexes.map((_, index) => {
    const active = wizard.stage === "index" && index === wizard.indexPosition;
    const complete = wizard.stage === "review" || index < wizard.indexPosition;
    return `<i class="${active ? "active" : ""} ${complete ? "complete" : ""}"></i>`;
  }).join("");
}

function gapWizardBack() {
  const wizard = AppState.gapWizard;
  if (wizard.stage === "review") {
    wizard.stage = "index";
    const previousIndex = nextUnskippedIndex(wizard.indexes.length - 1, -1);
    wizard.indexPosition = previousIndex >= 0 ? previousIndex : 0;
  } else if (wizard.stage === "index" && wizard.indexPosition > 0) {
    const previousIndex = nextUnskippedIndex(wizard.indexPosition - 1, -1);
    if (previousIndex >= 0) wizard.indexPosition = previousIndex;
    else wizard.stage = "overview";
  } else {
    wizard.stage = "overview";
  }
  renderGapWizard();
}

async function gapWizardNext() {
  const wizard = AppState.gapWizard;
  if (wizard.stage === "overview") {
    const firstIndex = nextUnskippedIndex(0);
    wizard.stage = firstIndex >= 0 ? "index" : "review";
    wizard.indexPosition = Math.max(0, firstIndex);
    renderGapWizard();
    return;
  }
  if (wizard.stage === "generating") {
    if (wizard.generationComplete) closeGapWizard();
    return;
  }
  if (wizard.stage === "index") {
    if (document.getElementById("btn-gap-wizard-next").disabled) return;
    const nextIndex = nextUnskippedIndex(wizard.indexPosition + 1);
    if (nextIndex >= 0) {
      wizard.indexPosition = nextIndex;
    } else {
      wizard.stage = "review";
    }
    renderGapWizard();
    return;
  }
  const preferences = wizard.indexes.map((item) => ({
    index: item.name,
    mode: wizard.preferences[item.name]?.mode || (item.relevant ? "scratch" : "skip"),
    requested_alerts: wizard.preferences[item.name]?.requested_alerts || "",
  }));
  wizard.stage = "generating";
  wizard.generationComplete = false;
  document.getElementById("gap-generation-title").textContent = "Creating your detection program...";
  document.getElementById("gap-generation-copy").textContent =
    "Each index request checks the alerts already created before drafting the next set.";
  document.getElementById("gap-generated-alerts").innerHTML = wizard.indexes
    .filter((item) => (wizard.preferences[item.name]?.mode || (item.relevant ? "scratch" : "skip")) !== "skip")
    .map((item, index) => `
    <div class="gap-alert-skeleton" data-gap-scope="${escapeHtml(item.name)}" style="--i:${index}">
      <i></i><span>Analyzing ${escapeHtml(item.name)}</span><b>queued</b>
    </div>
  `).join("");
  renderGapWizard();
  await triggerGapAnalysis(preferences, true);
}

function stopGapProgressPolling() {
  if (!gapProgressPollTimer) return;
  window.clearInterval(gapProgressPollTimer);
  gapProgressPollTimer = null;
}

async function refreshGapProgress(inWizard = false) {
  try {
    const res = await fetch("/api/gap-status");
    if (!res.ok) return;
    const data = await res.json();
    const status = data.gap_analysis || {};
    AppState.gapAnalysis = status;
    if (data.usage) AppState.usage = data.usage;
    if (Array.isArray(data.alerts) && data.alerts.length) {
      const previousCount = AppState.alerts.length;
      const byId = new Map(AppState.alerts.map((alert) => [alert.id, alert]));
      data.alerts.forEach((alert) => byId.set(alert.id, alert));
      AppState.alerts = [...byId.values()];
      if (AppState.alerts.length !== previousCount) {
        renderAlertsPane();
        renderCostSavings();
      }
    }

    const progress = Number(status.progress || 0);
    document.getElementById("gap-step-text").textContent = status.step || "Analyzing coverage...";
    document.getElementById("gap-pct-text").textContent = `${progress}%`;
    document.getElementById("gap-progress-fill").style.width = `${progress}%`;
    const coveragePills = document.getElementById("gap-coverage-pills");
    coveragePills.innerHTML = `
      <span class="metric-chip">${status.completed_indexes || 0}/${status.total_indexes || 0} indexes</span>
      <span class="metric-chip">${status.candidate_alerts_count || 0} candidates received</span>
      ${status.current_index ? `<span class="metric-chip">current: ${escapeHtml(status.current_index)}</span>` : ""}
    `;

    if (inWizard && AppState.gapWizard.stage === "generating" && !AppState.gapWizard.generationComplete) {
      const scopes = status.scope_progress || [];
      document.getElementById("gap-generation-title").textContent = status.current_index
        ? `Analyzing ${status.current_index}`
        : "Preparing index requests...";
      document.getElementById("gap-generation-copy").textContent =
        `${status.completed_indexes || 0} of ${status.total_indexes || scopes.length} indexes complete · ${status.candidate_alerts_count || 0} non-duplicate candidates received`;
      document.getElementById("gap-live-alerts").textContent = String(status.candidate_alerts_count || 0);
      document.getElementById("gap-live-indexes").textContent =
        `${status.completed_indexes || 0}/${status.total_indexes || scopes.length}`;
      document.getElementById("gap-live-score").textContent = `${progress}%`;
      document.getElementById("gap-score-ring").style.setProperty("--score", `${progress * 3.6}deg`);
      document.querySelector("#gap-score-ring span").textContent = "run progress";
      const list = document.getElementById("gap-generated-alerts");
      scopes.forEach((scope, index) => {
        let row = [...list.querySelectorAll("[data-gap-scope]")]
          .find((element) => element.dataset.gapScope === scope.index);
        if (!row) {
          row = document.createElement("div");
          row.dataset.gapScope = scope.index;
          row.style.setProperty("--i", index);
          row.innerHTML = `<i></i><span></span><b></b>`;
          list.appendChild(row);
        }
        row.className = `gap-alert-skeleton state-${scope.state || "queued"}`;
        row.querySelector("span").textContent = scope.index;
        row.querySelector("b").textContent = scope.state === "received"
          ? `${scope.received}/${scope.target} received`
          : scope.state === "complete"
            ? `${scope.received} alerts added`
            : scope.state === "covered"
              ? "already covered"
              : scope.state || "queued";
      });
    }
  } catch (error) {
    console.warn("Gap progress refresh failed:", error);
  }
}

function startGapProgressPolling(inWizard = false) {
  stopGapProgressPolling();
  refreshGapProgress(inWizard);
  gapProgressPollTimer = window.setInterval(() => refreshGapProgress(inWizard), 800);
}

function renderGapGenerationResults(previousIds) {
  const cov = AppState.gapAnalysis.coverage_summary || {};
  const generated = AppState.alerts.filter((alert) => !previousIds.has(alert.id));
  const score = Number(cov.coverage_score || 0);
  document.getElementById("gap-generation-kicker").textContent =
    String(cov.coverage_status || "COVERAGE RESULTS").toUpperCase();
  document.getElementById("gap-generation-title").textContent =
    `${generated.length} new alerts, ready for review.`;
  document.getElementById("gap-generation-copy").textContent =
    score >= 85
      ? "Your environment has a strong baseline. Validate and tune the drafts before enabling them."
      : "The coverage meter shows remaining program gaps; review the drafts and rerun as telemetry improves.";
  document.getElementById("gap-live-score").textContent = `${score}%`;
  document.getElementById("gap-score-ring").style.setProperty("--score", `${score * 3.6}deg`);
  document.querySelector("#gap-score-ring span").textContent = "baseline coverage";
  document.getElementById("gap-live-alerts").textContent = String(generated.length);
  document.getElementById("gap-live-indexes").textContent =
    `${cov.indexes_meeting_baseline || 0}/${(cov.indexes || []).length}`;
  document.getElementById("gap-live-tactics").textContent = String(cov.covered_tactics_count || 0);
  document.getElementById("gap-generated-alerts").innerHTML = generated.map((alert, index) => `
    <div class="gap-generated-row" style="--i:${index}">
      <span class="sev-${escapeHtml(alert.severity || "medium")}">${escapeHtml(alert.priority || "P2")}</span>
      <strong>${escapeHtml(alert.title)}</strong>
      <small>${escapeHtml(alert.index || "main")} · ${escapeHtml(alert.mitre_id || "unmapped")}</small>
    </div>
  `).join("") || `<div class="gap-generated-empty">No non-duplicate drafts were added. Existing coverage may already satisfy the requested scope.</div>`;
  AppState.gapWizard.generationComplete = true;
  renderGapWizard();
}

async function triggerGapAnalysis(indexPreferences = [], inWizard = false) {
  if (!isAIReady()) {
    document.getElementById("btn-open-settings").click();
    return;
  }
  const banner = document.getElementById("gap-analysis-banner");
  const gapButton = document.getElementById("btn-run-gap-top");
  const stepText = document.getElementById("gap-step-text");
  const pctText = document.getElementById("gap-pct-text");
  const fill = document.getElementById("gap-progress-fill");
  gapButton.disabled = false;
  gapButton.classList.add("is-loading");
  gapButton.textContent = "view progress";
  const previousIds = new Set(AppState.alerts.map((alert) => alert.id));

  banner.classList.remove("hidden");
  stepText.textContent = "Inventorying telemetry and existing searches...";
  pctText.textContent = "18%";
  fill.style.width = "18%";
  await new Promise((resolve) => setTimeout(resolve, 320));
  stepText.textContent = "AI is ranking relevance, coverage confidence, and alert load...";
  pctText.textContent = "42%";
  fill.style.width = "42%";
  startDebugPolling();
  startGapProgressPolling(inWizard);

  try {
    const res = await fetch("/api/gap-analysis", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        force: AppState.forceGeneration,
        index_preferences: indexPreferences,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Gap analysis failed.");
    stepText.textContent = "Applying validated draft changes...";
    pctText.textContent = "88%";
    fill.style.width = "88%";
    await new Promise((resolve) => setTimeout(resolve, 260));
    applyServerState(data);
    renderWorkspace();
    if (inWizard) renderGapGenerationResults(previousIds);
  } catch (error) {
    stepText.textContent = error.message;
    pctText.textContent = "error";
    fill.style.width = "0%";
    if (inWizard) {
      document.getElementById("gap-generation-title").textContent = "The run could not finish.";
      document.getElementById("gap-generation-copy").textContent = error.message;
      AppState.gapWizard.generationComplete = true;
      renderGapWizard();
    }
  } finally {
    stopGapProgressPolling();
    await refreshAIDebug();
    if (!AppState.debugPanelOpen) stopDebugPolling();
    gapButton.classList.remove("is-loading");
    gapButton.textContent = "Begin Analysis";
    gapButton.disabled = !isAIReady();
  }
}

function renderWorkspace() {
  // Topbar App Name & Undo state
  const workspaceName = document.getElementById("workspace-name-label");
  if (workspaceName) workspaceName.textContent = AppState.workspace.name || "SOC Workspace";
  const aiReady = isAIReady();
  document.getElementById("btn-run-gap-top").disabled = !aiReady;
  document.getElementById("chat-send-btn").disabled = !aiReady;
  document.getElementById("chat-input").disabled = !aiReady;
  document.getElementById("chat-input").placeholder = aiReady
    ? "Describe an alert to add or refine, or paste a sample raw log line..."
    : "Connect the LM AI agent in Settings to use the Co-Pilot";

  const undoBtn = document.getElementById("btn-undo-alert");
  const undoLabel = document.getElementById("undo-count-label");
  const undoToast = document.getElementById("undo-toast-bar");
  if (undoBtn && undoLabel) {
    undoBtn.classList.toggle("hidden", !AppState.canUndo);
    undoLabel.textContent = String(AppState.undoCount || 0);
  }
  if (undoToast) {
    undoToast.classList.toggle("hidden", !AppState.canUndo);
  }

  renderContextPane();
  renderAlertsPane();
  renderChatPane();
  renderChatDraftBubble();
  renderFeaturePages();
}

function renderContextPane() {
  const metricsEl = document.getElementById("ws-env-metrics");
  const container = document.getElementById("ws-nodes-container");
  if (!metricsEl || !container) return;

  const env = AppState.environment || {};
  const idxCount = Object.keys(env.indexes || {}).length;
  const stypeCount = (env.sourcetypes || []).length;
  const searchCount = Object.keys(env.savedsearches || {}).length;
  const assetCount = (env.assets || []).length;

  metricsEl.innerHTML = `
    <span class="metric-chip">${idxCount} indexes</span>
    <span class="metric-chip">${stypeCount} active sourcetypes</span>
    <span class="metric-chip">${searchCount} existing detections</span>
    <span class="metric-chip">${assetCount} assets</span>
    <span class="metric-chip" title="${AppState.scanReport.skipped_as_noise || 0} non-signal files ignored">${AppState.nodes.length} detection context files</span>
  `;

  container.innerHTML = "";
  if (AppState.nodes.length === 0) {
    container.innerHTML = `<div class="whisper-label" style="text-align:center;padding:24px 8px;">No context nodes loaded yet. Drop Splunk <code>.conf</code>, <code>.csv</code>, or <code>.log</code> files here.</div>`;
    return;
  }

  AppState.nodes.forEach((node) => {
    const card = document.createElement("div");
    card.className = "ws-node-card";
    card.innerHTML = `
      <div class="ws-node-info">
        <div class="ws-node-title">
          <span class="node-dot cat-${node.category}"></span>
          <span>${escapeHtml(node.name)}</span>
        </div>
        <div class="ws-node-summary" title="${escapeHtml(node.path)}">${escapeHtml(node.summary || node.path)}</div>
      </div>
      <button type="button" class="node-pill-remove" title="Remove node">&times;</button>
    `;
    card.addEventListener("click", (e) => {
      if (e.target.classList.contains("node-pill-remove")) return;
      openNodePreviewModal(node.id);
    });
    card.querySelector(".node-pill-remove").addEventListener("click", async (e) => {
      e.stopPropagation();
      await removeContextNode(node.id);
    });
    container.appendChild(card);
  });
}

function renderFeaturePages() {
  renderWorkspaceList();
  renderUsageMeter();
  renderCostSavings();
}

function renderWorkspaceList() {
  const list = document.getElementById("workspace-list");
  if (!list) return;
  list.innerHTML = (AppState.workspaces || []).map((workspace) => `
    <button type="button" class="workspace-list-item ${workspace.active ? "active" : ""}" data-workspace-id="${escapeHtml(workspace.id)}">
      <span>
        <strong>${escapeHtml(workspace.name)}</strong>
        <small>${workspace.node_count} context files / ${workspace.alert_count} alerts</small>
      </span>
      <span>${workspace.active ? "CURRENT" : "OPEN"}</span>
    </button>
  `).join("");
}

function renderUsageMeter() {
  const usage = AppState.usage || {};
  const total = Number(usage.total_tokens || 0);
  const cost = Number(usage.cost_usd || usage.estimated_cost_usd || 0);
  const costLabel = usage.cost_source === "provider" ? "provider-reported" : "estimated";
  const label = document.getElementById("usage-total");
  const fill = document.getElementById("usage-fill");
  if (!label || !fill) return;
  const tokenLabel = total >= 1000 ? `${(total / 1000).toFixed(1)}k` : `${total}`;
  label.textContent = `${tokenLabel} · $${cost.toFixed(cost < 0.01 ? 4 : 2)}`;
  fill.style.width = `${Math.min(100, total ? (total / 100000) * 100 : (usage.requests || 0) * 5)}%`;
  document.getElementById("usage-meter").title =
    `${usage.requests || 0} LM AI request(s) / ${usage.prompt_tokens || 0} input / ${usage.completion_tokens || 0} output tokens / ${costLabel} cost $${cost.toFixed(6)}${usage.cost_source === "provider" ? "" : ` at $${usage.input_usd_per_million || 0}/M input and $${usage.output_usd_per_million || 0}/M output`}`;
}

function renderCostSavings() {
  const generated = AppState.alerts.filter((alert) =>
    ["ai_gap_specialist", "ai_gap_analysis", "ai_copilot", "chat_co_pilot"].includes(alert.origin)
  );
  const playbooks = generated.filter((alert) => String(alert.playbook_steps || "").trim()).length;
  const alertSavings = generated.length * 400;
  const playbookSavings = playbooks * 200;
  const totalSavings = alertSavings + playbookSavings;
  const hoursSaved = generated.length * 2 + playbooks;
  const format = (value) => value >= 1000 ? `$${(value / 1000).toFixed(value >= 10000 ? 0 : 1)}k` : `$${value}`;
  const total = document.getElementById("savings-total");
  if (!total) return;
  total.textContent = `${format(totalSavings)} · ${hoursSaved}h`;
  document.getElementById("savings-alerts").textContent = `${generated.length} × $400 = ${format(alertSavings)}`;
  document.getElementById("savings-playbooks").textContent = `${playbooks} × $200 = ${format(playbookSavings)}`;
}

function organizedAlerts() {
  const query = AppState.alertSearch.trim().toLowerCase();
  const priorityOrder = { P1: 1, P2: 2, P3: 3, P4: 4 };
  const severityOrder = { critical: 1, high: 2, medium: 3, low: 4 };
  const alerts = AppState.alerts.filter((alert) => {
    if (!query) return true;
    return [
      alert.title, alert.index, alert.sourcetype, alert.mitre_id,
      alert.mitre_tactic, alert.status, alert.spl,
    ].some((value) => String(value || "").toLowerCase().includes(query));
  });
  alerts.sort((left, right) => {
    if (AppState.alertSort === "title") return String(left.title).localeCompare(String(right.title));
    if (AppState.alertSort === "severity") {
      return (severityOrder[left.severity] || 9) - (severityOrder[right.severity] || 9)
        || String(left.title).localeCompare(String(right.title));
    }
    return (priorityOrder[left.priority] || 9) - (priorityOrder[right.priority] || 9)
      || String(left.title).localeCompare(String(right.title));
  });
  if (AppState.alertGroup !== "none") {
    alerts.sort((left, right) =>
      alertGroupValue(left).localeCompare(alertGroupValue(right))
      || String(left.title).localeCompare(String(right.title))
    );
  }
  return alerts;
}

function alertGroupValue(alert) {
  if (AppState.alertGroup === "none") return "";
  return String(alert[AppState.alertGroup] || "Unassigned");
}

function renderAlertsPane() {
  const listEl = document.getElementById("alerts-workbench-list");
  const totalPill = document.getElementById("alerts-total-pill");
  const selectedCountEl = document.getElementById("selected-alerts-count");
  const banner = document.getElementById("gap-analysis-banner");

  if (!listEl) return;

  const selectedCount = AppState.alerts.filter((a) => a.selected).length;
  const displayedAlerts = organizedAlerts();
  if (totalPill) totalPill.textContent =
    displayedAlerts.length === AppState.alerts.length
      ? String(AppState.alerts.length)
      : `${displayedAlerts.length}/${AppState.alerts.length}`;
  if (selectedCountEl) selectedCountEl.textContent = String(selectedCount);
  document.getElementById("btn-toggle-alert-view").textContent =
    AppState.alertView === "detailed" ? "compact" : "detailed";

  if (AppState.gapAnalysis && (AppState.gapAnalysis.running || AppState.gapAnalysis.completed)) {
    banner.classList.remove("hidden");
    document.getElementById("gap-step-text").textContent = AppState.gapAnalysis.step || "Gap analysis complete";
    document.getElementById("gap-pct-text").textContent = `${AppState.gapAnalysis.progress || 100}%`;
    document.getElementById("gap-progress-fill").style.width = `${AppState.gapAnalysis.progress || 100}%`;

    const cov = AppState.gapAnalysis.coverage_summary || {};
    const covEl = document.getElementById("gap-coverage-pills");
    if (covEl && cov.indexes) {
      const missing = cov.missing_telemetry || [];
      covEl.innerHTML = `
        <span class="metric-chip coverage-score-chip">${cov.coverage_score || 0}% baseline · ${escapeHtml(cov.coverage_status || "assessment")}</span>
        <span class="metric-chip">Existing: ${cov.existing_alerts_count || 0}</span>
        <span class="metric-chip">AI drafts: ${cov.generated_alerts_count || 0}</span>
        <span class="metric-chip">Index baseline: ${cov.indexes_meeting_baseline || 0}/${cov.indexes.length}</span>
        <span class="metric-chip">ATT&amp;CK tactics: ${cov.covered_tactics_count || 0}</span>
        ${missing.length ? `
          <span class="context-request-chip">
            context requested: ${missing.length}
            <span>${missing.map((item) => escapeHtml(item)).join("<br />")}</span>
          </span>
        ` : ""}
        ${AppState.forceGeneration ? `<span class="metric-chip">continued with assumptions</span>` : ""}
      `;
    }
  }

  listEl.innerHTML = "";
  if (AppState.alerts.length === 0) {
    listEl.innerHTML = `
      <div class="empty-alerts-state">
        <h4>No detection program assessed yet</h4>
        <p>Gap analysis follows four gates: <strong>inventory telemetry</strong>, rank what is <strong>relevant</strong>, measure <strong>coverage confidence</strong>, then control <strong>alert load</strong>. It generates a reviewable program of broad drafts instead of random niche rules.</p>
      </div>
    `;
    return;
  }
  if (displayedAlerts.length === 0) {
    listEl.innerHTML = `<div class="empty-alerts-state"><h4>No matching alerts</h4><p>Adjust the alert filter or grouping controls.</p></div>`;
    return;
  }

  listEl.classList.toggle("compact-view", AppState.alertView === "compact");
  if (AppState.alertView === "compact") {
    listEl.innerHTML = `
      <div class="compact-alert-header">
        <span></span><span>Name</span><span>Index</span><span>Sourcetype</span><span>MITRE</span>
      </div>
      ${displayedAlerts.map((alert, alertIndex) => `
        ${AppState.alertGroup !== "none" && (alertIndex === 0 || alertGroupValue(displayedAlerts[alertIndex - 1]) !== alertGroupValue(alert))
          ? `<div class="compact-group-row">${escapeHtml(alertGroupValue(alert))}</div>`
          : ""}
        <div class="compact-alert-item ${AppState.expandedCompactAlertId === alert.id ? "expanded" : ""}">
          <div class="compact-alert-row ${alert.selected ? "" : "unselected"}">
            <input type="checkbox" data-compact-check="${escapeHtml(alert.id)}" ${alert.selected ? "checked" : ""} title="Include in build" />
            <button type="button" data-compact-open="${escapeHtml(alert.id)}">${escapeHtml(alert.title)}</button>
            <code>${escapeHtml(alert.index || "main")}</code>
            <code>${escapeHtml(alert.sourcetype || "unknown")}</code>
            <span>${escapeHtml(alert.mitre_id || "unmapped")}</span>
          </div>
          ${AppState.expandedCompactAlertId === alert.id ? `
            <div class="compact-alert-expanded">
              <div>
                <span class="compact-detail-label">Detection</span>
                <p>${escapeHtml(alert.description || alert.gap_rationale || "No description provided.")}</p>
                <pre>${escapeHtml(alert.spl || "")}</pre>
              </div>
              <div>
                <span class="compact-detail-label">Analyst playbook</span>
                <p>${escapeHtml(alert.playbook_steps || "Playbook will be generated when this alert is tailored.")}</p>
                <button type="button" class="text-action" data-compact-tailor="${escapeHtml(alert.id)}">tailor in co-pilot</button>
              </div>
            </div>
          ` : ""}
        </div>
      `).join("")}
    `;
    listEl.querySelectorAll("[data-compact-check]").forEach((checkbox) => {
      checkbox.addEventListener("change", async () => {
        await updateAlertField(checkbox.dataset.compactCheck, { selected: checkbox.checked });
      });
    });
    listEl.querySelectorAll("[data-compact-open]").forEach((button) => {
      button.addEventListener("click", () => {
        AppState.expandedCompactAlertId =
          AppState.expandedCompactAlertId === button.dataset.compactOpen ? null : button.dataset.compactOpen;
        renderAlertsPane();
      });
    });
    listEl.querySelectorAll("[data-compact-tailor]").forEach((button) => {
      button.addEventListener("click", () => tailorAlertToCopilot(button.dataset.compactTailor));
    });
    return;
  }

  let previousGroup = null;
  displayedAlerts.forEach((alert) => {
    const group = alertGroupValue(alert);
    if (AppState.alertGroup !== "none" && group !== previousGroup) {
      const heading = document.createElement("div");
      heading.className = "alert-group-heading";
      heading.textContent = group;
      listEl.appendChild(heading);
      previousGroup = group;
    }
    const isAdvOpen = AppState.openAdvancedDrawers.has(alert.id);
    const card = document.createElement("div");
    card.className = `alert-card ${alert.selected ? "" : "unselected"}`;

    const sevClass = `sev-${(alert.severity || "high").toLowerCase()}`;
    card.innerHTML = `
      <div class="alert-card-top">
        <div class="alert-check-title">
          <input type="checkbox" class="alert-checkbox" ${alert.selected ? "checked" : ""} title="Include in Build package" />
          <input type="text" class="alert-title-input" value="${escapeHtml(alert.title)}" title="Click to edit alert title" />
        </div>
        <div class="alert-card-actions">
          <button type="button" class="pane-mini-btn btn-tailor-alert" title="Send this alert to the co-pilot">
            Tailor in Co-Pilot
          </button>
          <button type="button" class="pane-mini-btn btn-toggle-adv ${isAdvOpen ? "active" : ""}">
            Advanced Settings
          </button>
          <button type="button" class="icon-delete-btn" title="Delete alert suggestion (Undo available)">
            &times;
          </button>
        </div>
      </div>

      <div class="alert-badges-row">
        <span class="status-badge">${escapeHtml(alert.status || "draft")}</span>
        <span class="priority-badge">${escapeHtml(alert.priority || "P2")}</span>
        <span class="sev-badge ${sevClass}">${escapeHtml(alert.severity || "high")}</span>
        <span class="mitre-badge">${escapeHtml(alert.mitre_id || "T1059")} Â· ${escapeHtml(alert.mitre_tactic || "Execution")}</span>
        <span class="target-badge">index="${escapeHtml(alert.index)}" sourcetype="${escapeHtml(alert.sourcetype)}"</span>
      </div>

      ${alert.gap_rationale || alert.description ? `<div class="alert-rationale">${escapeHtml(alert.gap_rationale || alert.description)}</div>` : ""}
      ${alert.relevance_basis ? `<div class="alert-relevance"><strong>Why it belongs:</strong> ${escapeHtml(alert.relevance_basis)}</div>` : ""}

      <div class="alert-spl-box">
        <textarea class="spl-textarea" rows="3" spellcheck="false">${escapeHtml(alert.spl || "")}</textarea>
      </div>

      <div class="advanced-drawer ${isAdvOpen ? "" : "hidden"}">
        <div class="adv-grid">
          <div class="adv-field">
            <label>Stanza Name (savedsearches.conf)</label>
            <input type="text" data-field="stanza_name" value="${escapeHtml(alert.stanza_name || "")}" />
          </div>
          <div class="adv-field">
            <label>Severity</label>
            <select data-field="severity">
              ${["critical", "high", "medium", "low"].map((s) => `<option value="${s}" ${alert.severity === s ? "selected" : ""}>${s.toUpperCase()}</option>`).join("")}
            </select>
          </div>
          <div class="adv-field">
            <label>Lifecycle Status</label>
            <select data-field="status">
              ${["draft", "testing", "validated", "enabled"].map((s) => `<option value="${s}" ${alert.status === s ? "selected" : ""}>${s.toUpperCase()}</option>`).join("")}
            </select>
          </div>
          <div class="adv-field">
            <label>Priority</label>
            <select data-field="priority">
              ${["P1", "P2", "P3", "P4"].map((s) => `<option value="${s}" ${alert.priority === s ? "selected" : ""}>${s}</option>`).join("")}
            </select>
          </div>
          <div class="adv-field">
            <label>MITRE ATT&amp;CK ID &amp; Tactic</label>
            <input type="text" data-field="mitre_id" value="${escapeHtml(alert.mitre_id || "")}" />
          </div>
          <div class="adv-field">
            <label>Target Index</label>
            <input type="text" data-field="index" value="${escapeHtml(alert.index || "")}" />
          </div>
          <div class="adv-field">
            <label>Target Sourcetype</label>
            <input type="text" data-field="sourcetype" value="${escapeHtml(alert.sourcetype || "")}" />
          </div>
          <div class="adv-field">
            <label>Cron Schedule &amp; Window</label>
            <input type="text" data-field="cron_schedule" value="${escapeHtml(alert.cron_schedule || "*/5 * * * *")}" />
          </div>
          <div class="adv-field">
            <label>Lookup Table File (lookups/*.csv)</label>
            <input type="text" data-field="lookup_file" value="${escapeHtml(alert.lookup_file || "host.csv")}" />
          </div>
          <div class="adv-field">
            <label>Lookup Match Clause</label>
            <input type="text" data-field="lookup_match_field" value="${escapeHtml(alert.lookup_match_field || "ip AS src_ip OUTPUT hostname")}" />
          </div>
          <div class="adv-field">
            <label>Correlation Threshold</label>
            <input type="text" data-field="correlation_threshold" value="${escapeHtml(alert.correlation_threshold || "count >= 5")}" />
          </div>
        </div>

        <div class="adv-toggles-row">
          <label>
            <input type="checkbox" data-bool-field="correlation_enabled" ${alert.correlation_enabled ? "checked" : ""} />
            Enable Multi-Event Correlation
          </label>
          <label>
            <input type="checkbox" data-bool-field="suppress_enabled" ${alert.suppress_enabled ? "checked" : ""} />
            Enable Alert Throttling (${escapeHtml(alert.suppress_period || "60s")})
          </label>
          <label>
            <input type="checkbox" data-bool-field="use_normalization_macro" ${alert.use_normalization_macro ? "checked" : ""} />
            Include Normalization Macro
          </label>
          <label>
            <input type="checkbox" data-bool-field="use_write_alert_db" ${alert.use_write_alert_db ? "checked" : ""} />
            Output to KV Store (<code>write_alert_db</code>)
          </label>
        </div>

        <div class="adv-field">
          <label>SOC Analyst Triage Playbook Steps (<code>playbook_look_up.csv</code>)</label>
          <textarea rows="3" data-field="playbook_steps">${escapeHtml(alert.playbook_steps || "")}</textarea>
        </div>

        <div class="adv-field">
          <label>Required Field Extractions (<code>props.conf</code> stanza â€” auto-packaged if populated)</label>
          <textarea rows="2" class="mono" data-field="required_props_stanza" placeholder="[sourcetype]&#10;EXTRACT-fields = ...">${escapeHtml(alert.required_props_stanza || "")}</textarea>
        </div>

        <div class="adv-field">
          <label>Synthetic Test Trigger Log (<code>.stash_hec</code> &amp; Verification Guide payload)</label>
          <textarea rows="2" class="mono" data-field="sample_trigger_log">${escapeHtml(alert.sample_trigger_log || "")}</textarea>
        </div>
      </div>
    `;

    // Bind Checkbox
    card.querySelector(".alert-checkbox").addEventListener("change", async (e) => {
      await updateAlertField(alert.id, { selected: e.target.checked });
    });

    // Bind Title Edit
    card.querySelector(".alert-title-input").addEventListener("change", async (e) => {
      await updateAlertField(alert.id, { title: e.target.value });
    });

    // Bind SPL Edit
    card.querySelector(".spl-textarea").addEventListener("change", async (e) => {
      await updateAlertField(alert.id, { spl: e.target.value });
    });

    // Bind Toggle Advanced Drawer
    card.querySelector(".btn-toggle-adv").addEventListener("click", () => {
      if (AppState.openAdvancedDrawers.has(alert.id)) {
        AppState.openAdvancedDrawers.delete(alert.id);
      } else {
        AppState.openAdvancedDrawers.add(alert.id);
      }
      renderAlertsPane();
    });
    card.querySelector(".btn-tailor-alert").addEventListener("click", () => {
      tailorAlertToCopilot(alert.id);
    });

    // Bind Delete Alert
    card.querySelector(".icon-delete-btn").addEventListener("click", async () => {
      await deleteAlertCard(alert.id);
    });

    // Bind Advanced Drawer inputs
    card.querySelectorAll("[data-field]").forEach((inp) => {
      inp.addEventListener("change", async (e) => {
        const field = inp.getAttribute("data-field");
        await updateAlertField(alert.id, { [field]: e.target.value });
      });
    });

    card.querySelectorAll("[data-bool-field]").forEach((chk) => {
      chk.addEventListener("change", async (e) => {
        const field = chk.getAttribute("data-bool-field");
        await updateAlertField(alert.id, { [field]: e.target.checked });
      });
    });

    listEl.appendChild(card);
  });
}

async function updateAlertField(alertId, patch, reRender = true) {
  const res = await fetch("/api/alerts/upsert", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ alert: { id: alertId, ...patch } }),
  });
  const data = await res.json();
  applyServerState(data);
  if (reRender) renderAlertsPane();
}

async function deleteAlertCard(alertId) {
  const res = await fetch("/api/alerts/delete", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id: alertId }),
  });
  const data = await res.json();
  applyServerState(data);
  if (data.removed) {
    document.getElementById("undo-toast-text").textContent = `Deleted "${data.removed.title}".`;
  }
  renderWorkspace();
}

async function undoLastDeletedAlert() {
  const res = await fetch("/api/alerts/undo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  const data = await res.json();
  applyServerState(data);
  renderWorkspace();
}

// ============================================================================
// 3. CO-PILOT CHAT WINDOW
// ============================================================================
function renderChatPane() {
  const listEl = document.getElementById("chat-messages-list");
  if (!listEl) return;

  listEl.innerHTML = "";
  if (AppState.chatHistory.length === 0) {
    const welcome = document.createElement("div");
    welcome.className = "chat-bubble assistant";
    welcome.innerHTML = isAIReady()
      ? `<strong>Lumen Co-Pilot is ready</strong>\nConnected to LM AI agent <code>${escapeHtml(AppState.agentId)}</code>.\n\nCreate or tailor a detection, analyze a sample log, or review existing coverage. New and tailored alerts include analyst playbooks by default.`
      : `<strong>Connect LM AI to begin</strong>\nOpen <strong>Settings</strong> and enter the bearer token, agent ID, and organization.`;
    listEl.appendChild(welcome);
    renderChatThinking();
    return;
  }

  AppState.chatHistory.forEach((msg) => {
    const bubble = document.createElement("div");
    bubble.className = `chat-bubble ${msg.role}`;

    let toolsHtml = "";
    if (msg.tool_calls && msg.tool_calls.length > 0) {
      const pills = msg.tool_calls
        .map((tc) => `<span class="tool-call-pill" title="${escapeHtml(tc.result_summary || "")}">&#9881; ${escapeHtml(tc.tool)}()</span>`)
        .join("");
      toolsHtml = `<div class="tool-calls-trace">${pills}</div>`;
    }
    const question = msg.role === "assistant" && msg.question && Array.isArray(msg.question.options)
      ? `
        <div class="chat-guided-question">
          <strong>${escapeHtml(msg.question.prompt || "Choose an option")}</strong>
          <div>
            ${msg.question.options.map((option) => `
              <button type="button" data-guided-answer="${encodeURIComponent(option)}"
                data-guided-prompt="${encodeURIComponent(msg.question.prompt || "")}">${escapeHtml(option)}</button>
            `).join("")}
            ${msg.question.allow_custom ? `
              <button type="button" class="custom" data-guided-custom="${encodeURIComponent(msg.question.prompt || "")}">Other answer...</button>
            ` : ""}
          </div>
        </div>
      ` : "";

    bubble.innerHTML = `
      <div class="chat-role">${msg.role === "assistant" ? "Lumen" : "You"}</div>
      ${toolsHtml}
      <div class="chat-markdown">${formatSimpleMarkdown(msg.content || "")}</div>
      ${question}
    `;
    listEl.appendChild(bubble);
  });

  renderChatThinking();

  listEl.querySelectorAll("[data-guided-answer]").forEach((button) => {
    button.addEventListener("click", () => {
      const prompt = decodeURIComponent(button.dataset.guidedPrompt || "");
      const answer = decodeURIComponent(button.dataset.guidedAnswer || "");
      sendChatMessage(`For "${prompt}", my choice is: ${answer}`);
    });
  });
  listEl.querySelectorAll("[data-guided-custom]").forEach((button) => {
    button.addEventListener("click", () => {
      const prompt = decodeURIComponent(button.dataset.guidedCustom || "");
      const input = document.getElementById("chat-input");
      input.value = `For "${prompt}", my answer is: `;
      input.focus();
    });
  });

  listEl.scrollTop = listEl.scrollHeight;
}

function renderChatThinking() {
  const listEl = document.getElementById("chat-messages-list");
  if (!listEl) return;
  listEl.querySelector(".chat-thinking")?.remove();
  if (!AppState.aiThinking) return;
  const recentEvents = (AppState.aiDebug?.events || [])
    .filter((event) => ["request", "context", "memory", "orchestration", "reasoning_summary"].includes(event.type))
    .slice(-3);
  const statusItems = recentEvents.length
    ? recentEvents.map((event) => `<span>${escapeHtml(event.title || "Working")}</span>`).join("")
    : "<span>Reading workspace context</span><span>Checking existing coverage</span>";
  const thinking = document.createElement("div");
  thinking.className = "chat-thinking";
  thinking.innerHTML = `<i></i><div><strong>Lumen is thinking</strong>${statusItems}</div>`;
  listEl.appendChild(thinking);
  listEl.scrollTop = listEl.scrollHeight;
}

async function sendChatMessage(text) {
  if (!isAIReady()) {
    document.getElementById("btn-open-settings").click();
    return;
  }
  const sendBtn = document.getElementById("chat-send-btn");
  sendBtn.disabled = true;
  sendBtn.classList.add("is-loading");
  sendBtn.textContent = "thinking";
  AppState.aiThinking = true;

  // Optimistic user bubble
  AppState.chatHistory.push({ role: "user", content: text });
  renderChatPane();
  startDebugPolling();

  try {
    const res = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: text,
        force: AppState.forceGeneration,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      AppState.chatHistory.push({ role: "assistant", content: `Unable to complete the AI request: ${data.error || "Unknown error"}` });
    } else {
      applyServerState(data);
    }
    renderWorkspace();
  } finally {
    AppState.aiThinking = false;
    await refreshAIDebug();
    if (!AppState.debugPanelOpen) stopDebugPolling();
    sendBtn.classList.remove("is-loading");
    sendBtn.disabled = false;
    sendBtn.textContent = "send \u2192";
    renderChatPane();
  }
}

// ============================================================================
// 4. BUILD & ONE-CLICK PACKAGING MODAL + NODE FILE PREVIEW MODAL
// ============================================================================
function bindModalEvents() {
  const buildModal = document.getElementById("build-modal-backdrop");
  document.getElementById("btn-open-build-modal").addEventListener("click", () => {
    const selectedCount = AppState.alerts.filter((a) => a.selected).length || AppState.alerts.length;
    document.getElementById("modal-alert-count").textContent = String(selectedCount);
    document.getElementById("build-app-name").value =
      (AppState.environment && AppState.environment.app_name) || "Splunk_Program_Detections";
    buildModal.classList.remove("hidden");
  });

  const closeBuild = () => buildModal.classList.add("hidden");
  document.getElementById("btn-close-build-modal").addEventListener("click", closeBuild);
  document.getElementById("btn-cancel-build").addEventListener("click", closeBuild);

  document.querySelectorAll('input[name="build_test_mode"]').forEach((radio) => {
    radio.addEventListener("change", () => {
      document.querySelectorAll(".test-mode-radio").forEach((lbl) => lbl.classList.remove("selected"));
      radio.closest(".test-mode-radio").classList.add("selected");
    });
  });

  document.getElementById("btn-confirm-download-zip").addEventListener("click", async () => {
    const btn = document.getElementById("btn-confirm-download-zip");
    const appName = document.getElementById("build-app-name").value.trim() || "Splunk_Program_Detections";
    const splunkPath = document.getElementById("build-splunk-path").value.trim() || "C:\\Program Files\\Splunk";
    const checkedRadio = document.querySelector('input[name="build_test_mode"]:checked');
    const testMode = checkedRadio ? checkedRadio.value : "live_simulator";

    btn.textContent = "Packaging .zip...";
    btn.disabled = true;
    try {
      const res = await fetch("/api/build", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          app_name: appName,
          splunk_path: splunkPath,
          test_mode: testMode,
        }),
      });
      if (!res.ok) {
        alert("Failed to build package.");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${appName}_Detection_Bundle.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      closeBuild();
    } finally {
      btn.textContent = "Download .zip Package";
      btn.disabled = false;
    }
  });

  // Node Preview Modal
  const previewBackdrop = document.getElementById("node-preview-backdrop");
  document.getElementById("btn-close-node-preview").addEventListener("click", () => {
    previewBackdrop.classList.add("hidden");
  });
}

async function openNodePreviewModal(nodeId) {
  const res = await fetch(`/api/context/node-content?id=${encodeURIComponent(nodeId)}`);
  if (!res.ok) return;
  const data = await res.json();
  document.getElementById("preview-node-title").textContent = data.name;
  document.getElementById("preview-node-path").textContent = data.path;
  document.getElementById("preview-node-content").textContent = data.content || "";
  document.getElementById("node-preview-backdrop").classList.remove("hidden");
}

// ============================================================================
// Utilities
// ============================================================================
function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatSimpleMarkdown(text) {
  const codeBlocks = [];
  const withoutCode = String(text || "").replace(/```(?:[a-zA-Z0-9_-]+)?\s*\n?([\s\S]*?)```/g, (_, code) => {
    const token = `@@LUMEN_CODE_${codeBlocks.length}@@`;
    codeBlocks.push(`<pre class="code-preview-box">${escapeHtml(code.trim())}</pre>`);
    return token;
  });
  let safe = escapeHtml(withoutCode)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
  safe = safe.split(/\r?\n/).map((line) => {
    if (/^@@LUMEN_CODE_\d+@@$/.test(line.trim())) return line.trim();
    if (/^###\s+/.test(line)) return `<h4>${line.replace(/^###\s+/, "")}</h4>`;
    if (/^##\s+/.test(line)) return `<h3>${line.replace(/^##\s+/, "")}</h3>`;
    if (/^#\s+/.test(line)) return `<h2>${line.replace(/^#\s+/, "")}</h2>`;
    if (/^\s*[-*]\s+/.test(line)) return `<div class="md-list-item"><span>•</span><div>${line.replace(/^\s*[-*]\s+/, "")}</div></div>`;
    const numbered = line.match(/^\s*(\d+)[.)]\s+(.*)$/);
    if (numbered) return `<div class="md-list-item"><span>${numbered[1]}.</span><div>${numbered[2]}</div></div>`;
    if (!line.trim()) return `<div class="md-space"></div>`;
    return `<div class="md-line">${line}</div>`;
  }).join("");
  codeBlocks.forEach((block, index) => {
    safe = safe.replace(`@@LUMEN_CODE_${index}@@`, block);
  });
  return safe;
}
