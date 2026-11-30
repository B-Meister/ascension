// Project ASCENSION | Live Console frontend logic.
// Vanilla JS, no build step, no external CDN dependency (air-gapped friendly).
// Polling-based (fetch + setInterval), matching the Lumen reference tool's
// architecture: a single local HTTP server, polled periodically rather than
// over a persistent WebSocket, to stay fully stdlib on the backend.

(function () {
  "use strict";

  const POLL_INTERVAL_MS = 1500;
  const EXEC_POLL_INTERVAL_MS = 700;

  const el = (id) => document.getElementById(id);
  const terminalOutput = el("terminal-output");
  const chatOutput = el("chat-output");
  const debugEvents = el("debug-events");

  let isRecording = false;
  let lastRenderedCommandIds = new Set();

  function escapeHtml(text) {
    return String(text)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function formatTimestamp(unixSeconds) {
    if (!unixSeconds) return "";
    const date = new Date(unixSeconds * 1000);
    return date.toLocaleTimeString();
  }

  async function postJson(path, payload) {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const err = new Error(data.error || `Request to ${path} failed (${response.status})`);
      err.aiDiagnosis = data.ai_diagnosis;
      throw err;
    }
    return data;
  }

  async function getJson(path) {
    const response = await fetch(path);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || `Request to ${path} failed (${response.status})`);
    }
    return data;
  }

  // -- Status / state polling ----------------------------------------------

  async function refreshState() {
    try {
      const state = await getJson("/api/state");
      renderModelBadge(state.model);
      renderRecordingBadge(state.recording);
      renderCommandHistory(state.recording.commands || []);
      renderRecordingSummary(state.recording, state.summary);
      isRecording = !!state.recording.recording;
    } catch (exc) {
      // Keep the UI alive even if a single poll fails; surface quietly.
      console.warn("state poll failed", exc);
    }
  }

  function renderModelBadge(model) {
    const badge = el("model-badge");
    if (!model) return;
    if (model.available) {
      badge.textContent = `Model: ${model.name} (${model.inference_engine})`;
      badge.className = "badge badge-ok";
    } else {
      badge.textContent = `Model offline: ${model.name}`;
      badge.className = "badge badge-error";
      badge.title = model.error || "";
    }
  }

  function renderRecordingBadge(recording) {
    const badge = el("recording-badge");
    const btn = el("btn-record");
    if (recording.recording) {
      badge.textContent = "● RECORDING";
      badge.className = "badge badge-recording";
      btn.textContent = "■ Stop Recording";
      btn.classList.add("btn-record-active");
    } else {
      badge.textContent = "Idle";
      badge.className = "badge badge-muted";
      btn.textContent = "● Start Recording";
      btn.classList.remove("btn-record-active");
    }
  }

  function renderRecordingSummary(recording, summary) {
    const summaryEl = el("recording-summary");
    const reportBtn = el("btn-generate-report");
    const count = recording.recorded_count || 0;
    if (count > 0) {
      summaryEl.textContent = `${count} command(s) recorded` +
        (summary && summary.failed_count ? ` (${summary.failed_count} failed)` : "") +
        (recording.recording ? " — recording in progress." : " — ready to generate a report.");
      reportBtn.disabled = recording.recording; // must stop recording first
    } else {
      summaryEl.textContent = recording.recording
        ? "Recording — run commands to capture them."
        : "No commands recorded yet.";
      reportBtn.disabled = true;
    }
  }

  function renderCommandHistory(commands) {
    for (const command of commands) {
      if (lastRenderedCommandIds.has(command.id)) {
        updateCommandBlock(command);
        continue;
      }
      appendCommandBlock(command);
      lastRenderedCommandIds.add(command.id);
    }
  }

  function commandBlockId(executionId) {
    return `cmd-${executionId}`;
  }

  function appendCommandBlock(command) {
    const block = document.createElement("div");
    block.className = "terminal-block";
    block.id = commandBlockId(command.id);
    block.innerHTML = renderCommandBlockHtml(command);
    terminalOutput.appendChild(block);
    terminalOutput.scrollTop = terminalOutput.scrollHeight;
  }

  function updateCommandBlock(command) {
    const block = el(commandBlockId(command.id));
    if (block) block.innerHTML = renderCommandBlockHtml(command);
  }

  function renderCommandBlockHtml(command) {
    const statusClass =
      command.status === "completed"
        ? "status-ok"
        : command.status === "running"
        ? "status-running"
        : "status-fail";
    const recordedTag = command.recorded ? '<span class="tag tag-recorded">recorded</span>' : "";
    return (
      `<div class="terminal-line terminal-cmd"><span class="prompt-glyph">ascension$</span> ${escapeHtml(command.command)} ${recordedTag}</div>` +
      `<pre class="terminal-line terminal-output-text ${statusClass}">${escapeHtml(command.output || "")}</pre>` +
      `<div class="terminal-line terminal-meta ${statusClass}">[${command.status}` +
      (command.exit_code !== null && command.exit_code !== undefined ? ` exit=${command.exit_code}` : "") +
      ` ${formatTimestamp(command.start_time)}]</div>`
    );
  }

  // -- Command execution ------------------------------------------------

  async function pollExecution(executionId) {
    while (true) {
      await new Promise((resolve) => setTimeout(resolve, EXEC_POLL_INTERVAL_MS));
      let execution;
      try {
        execution = await getJson(`/api/exec/status?id=${encodeURIComponent(executionId)}`);
      } catch (exc) {
        break;
      }
      updateCommandBlock(execution);
      if (execution.status !== "running") break;
    }
    refreshState();
  }

  async function runCommand(command) {
    try {
      const { execution_id } = await postJson("/api/exec", { command });
      pollExecution(execution_id);
    } catch (exc) {
      appendSystemLine(terminalOutput, `Failed to start command: ${exc.message}`, "status-fail");
    }
  }

  function appendSystemLine(container, text, statusClass) {
    const line = document.createElement("div");
    line.className = `terminal-line terminal-system ${statusClass || ""}`;
    line.textContent = text;
    container.appendChild(line);
    container.scrollTop = container.scrollHeight;
  }

  // -- Recording toggle ---------------------------------------------------

  async function toggleRecording() {
    try {
      if (isRecording) {
        await postJson("/api/recording/stop");
      } else {
        lastRenderedCommandIds = new Set();
        terminalOutput.innerHTML = "";
        await postJson("/api/recording/start");
      }
    } catch (exc) {
      appendSystemLine(terminalOutput, `Recording toggle failed: ${exc.message}`, "status-fail");
    }
    refreshState();
  }

  // -- Report generation --------------------------------------------------

  async function generateReport() {
    const program = el("input-program").value.trim();
    const contract = el("input-contract").value.trim();
    const severity = el("input-severity").value;
    const btn = el("btn-generate-report");
    btn.disabled = true;
    btn.textContent = "Generating...";
    try {
      const result = await postJson("/api/report/generate", { program, contract, severity });
      showReportModal(result);
    } catch (exc) {
      showReportModal({
        success: false,
        error: exc.message,
        finding: "Report generation failed",
        content: exc.aiDiagnosis ? `AI diagnosis: ${exc.aiDiagnosis}` : "",
      });
    } finally {
      btn.textContent = "Generate Report";
      refreshState();
    }
  }

  function showReportModal(result) {
    const modal = el("report-modal");
    el("report-modal-title").textContent = result.finding || "Generated Report";
    el("report-modal-status").textContent = result.success
      ? `Saved to the ASCENSION database (program: ${result.program}, contract: ${result.contract}). Visible in the Director Dashboard and Analyst Workbench.`
      : `Report generation failed: ${result.error || "unknown error"}`;
    el("report-modal-body").textContent = result.content || "";
    modal.classList.remove("hidden");
    window.__lastReport = result;
  }

  function downloadReport() {
    const result = window.__lastReport;
    if (!result || !result.content) return;
    const blob = new Blob([result.content], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${(result.finding || "report").replace(/[^a-z0-9_-]+/gi, "_")}.md`;
    link.click();
    URL.revokeObjectURL(url);
  }

  // -- Chat -----------------------------------------------------------------

  async function sendChat(message) {
    appendChatLine("user", message);
    const thinkingLine = appendChatLine("assistant", "Thinking...");
    try {
      const { reply } = await postJson("/api/chat", { message });
      thinkingLine.textContent = reply;
    } catch (exc) {
      thinkingLine.textContent = `Error: ${exc.message}`;
      thinkingLine.classList.add("status-fail");
    }
  }

  function appendChatLine(role, text) {
    const line = document.createElement("div");
    line.className = `chat-line chat-${role}`;
    line.textContent = text;
    chatOutput.appendChild(line);
    chatOutput.scrollTop = chatOutput.scrollHeight;
    return line;
  }

  // -- AI Debug panel -------------------------------------------------------

  async function refreshDebug() {
    if (el("debug-panel").classList.contains("hidden")) return;
    try {
      const state = await getJson("/api/debug");
      renderDebugEvents(state.events || []);
    } catch (exc) {
      console.warn("debug poll failed", exc);
    }
  }

  function renderDebugEvents(events) {
    debugEvents.innerHTML = "";
    for (const event of events) {
      const row = document.createElement("div");
      row.className = `debug-event debug-${event.type}`;
      row.innerHTML =
        `<div class="debug-event-head"><span class="tag tag-${event.type}">${escapeHtml(event.type)}</span>` +
        `<span class="debug-event-title">${escapeHtml(event.title)}</span>` +
        `<span class="debug-event-time">${formatTimestamp(event.timestamp)}</span></div>` +
        (event.detail ? `<pre class="debug-event-detail">${escapeHtml(event.detail)}</pre>` : "");
      debugEvents.appendChild(row);
    }
  }

  async function clearDebug() {
    await postJson("/api/debug/clear");
    refreshDebug();
  }

  async function diagnoseError(errorText) {
    const { diagnosis } = await postJson("/api/debug/diagnose", { error: errorText });
    renderDebugEvents([
      { type: "ai_diagnosis", title: "On-demand diagnosis", detail: diagnosis, timestamp: Date.now() / 1000 },
    ].concat((await getJson("/api/debug")).events || []));
  }

  // -- Wiring ---------------------------------------------------------------

  document.addEventListener("DOMContentLoaded", () => {
    el("form-exec").addEventListener("submit", (event) => {
      event.preventDefault();
      const input = el("input-command");
      const command = input.value.trim();
      if (!command) return;
      input.value = "";
      runCommand(command);
    });

    el("btn-record").addEventListener("click", toggleRecording);
    el("btn-generate-report").addEventListener("click", generateReport);
    el("btn-close-report").addEventListener("click", () => el("report-modal").classList.add("hidden"));
    el("btn-download-report").addEventListener("click", downloadReport);

    el("form-chat").addEventListener("submit", (event) => {
      event.preventDefault();
      const input = el("input-chat");
      const message = input.value.trim();
      if (!message) return;
      input.value = "";
      sendChat(message);
    });

    el("btn-toggle-debug").addEventListener("click", () => {
      el("debug-panel").classList.toggle("hidden");
      refreshDebug();
    });
    el("btn-clear-debug").addEventListener("click", clearDebug);
    el("form-diagnose").addEventListener("submit", (event) => {
      event.preventDefault();
      const textarea = el("input-diagnose");
      const text = textarea.value.trim();
      if (!text) return;
      textarea.value = "";
      diagnoseError(text);
    });

    refreshState();
    setInterval(refreshState, POLL_INTERVAL_MS);
    setInterval(refreshDebug, POLL_INTERVAL_MS);
  });
})();
