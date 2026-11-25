// Milo — Local-first coding agent.
// LEGACY, NOT LOADED (16.10.2026): retained on disk for reference only.
// The canonical surface is `ide.html` + `ide.js` (Mission Control);
// `index.html` forwards there and loads nothing from this file.
// Do not extend this file — fix `ide.js` instead.

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

// ============================================================================
// STATE
// ============================================================================

let currentChatId = null;
let currentProjectId = null;
let allCommands = [];
let slashSelected = 0;
let isRunning = false;

let voiceOutEnabled = false;
let voiceInActive = false;
let recognition = null;
let assistantBuffer = "";

// ============================================================================
// ELEMENTS
// ============================================================================

const $ = (id) => document.getElementById(id);

const loginScreen = $("login");
const mainScreen = $("main");
const loginError = $("login-error");
const passwordInput = $("password");
const passwordNew = $("password-new");
const passwordConfirm = $("password-confirm");
const strengthBar = $("strength");
const stateUnlock = $("state-unlock");
const stateCreate = $("state-create");

const chatsList = $("chats-list");
const projectsList = $("projects-list");
const messagesEl = $("messages");
const inputEl = $("input");
const slashMenu = $("slash-menu");
const chatTitle = $("chat-title");
const btnSend = $("btn-send");
const btnVoice = $("btn-voice");
const btnVoiceOut = $("btn-voice-out");
const providerSelect = $("provider-select");

const wsPath = $("ws-path");
const btnWsPick = $("btn-ws-pick");
const btnWsClear = $("btn-ws-clear");

const gitBar = $("git-bar");
const gitBranchEl = $("git-branch");
const gitChangesEl = $("git-changes");

const paneThinking = $("pane-thinking");
const paneDiff = $("pane-diff");
const paneAction = $("pane-action");

const consentModal = $("consent");
const consentPreview = $("consent-preview");
const consentRemember = $("consent-remember");

const planModal = $("plan-modal");
const planPreview = $("plan-preview");

const diagBanner = $("diag-banner");
const diagText = $("diag-text");

const updateBanner = $("update-banner");
const updateText = $("update-text");

const healthBanner = $("health-banner");
const healthText = $("health-text");

let pendingConsentId = null;
let pendingUpdateVersion = null;

// ============================================================================
// CONSTANTS
// ============================================================================

const PANE_MAX_BYTES = 100 * 1024;
const SCROLL_STICK_PX = 60;

// ============================================================================
// SCROLL
// ============================================================================

function isNearBottom(el, slack = SCROLL_STICK_PX) {
  return el.scrollHeight - el.scrollTop - el.clientHeight <= slack;
}

function scrollToBottom(el) {
  el.scrollTop = el.scrollHeight;
}

// ============================================================================
// PANES
// ============================================================================

const paneBuffers = new WeakMap();

function queuePaneAppend(el, text) {
  if (!text) return;
  if (!paneBuffers.has(el)) {
    paneBuffers.set(el, { text: "", scheduled: false });
  }
  const buf = paneBuffers.get(el);
  buf.text += text;
  if (!buf.scheduled) {
    buf.scheduled = true;
    requestAnimationFrame(() => {
      buf.scheduled = false;
      const append = buf.text;
      buf.text = "";
      appendToPane(el, append);
    });
  }
}

function appendToPane(el, text) {
  if (!text) return;
  const near = isNearBottom(el);
  let next = el.textContent + text;
  if (next.length > PANE_MAX_BYTES) {
    next = "…[truncated]\n" + next.slice(next.length - PANE_MAX_BYTES);
  }
  el.textContent = next;
  if (near) scrollToBottom(el);
}

// ============================================================================
// COMPOSER LOCK
// ============================================================================

function updateComposerState() {
  if (isRunning) {
    btnSend.disabled = true;
    btnSend.textContent = "Working…";
    inputEl.setAttribute("placeholder", "Milo is working…  (commands still work)");
  } else {
    btnSend.disabled = false;
    btnSend.textContent = "Send";
    inputEl.setAttribute(
      "placeholder",
      "Tell Milo what to build …  (type / for commands)"
    );
  }
}

// ============================================================================
// HEALTH
// ============================================================================

async function checkHealth() {
  try {
    const res = await invoke("check_ollama");
    if (res.ok && res.want_model_available) {
      healthBanner.classList.add("hidden");
    } else if (res.ok && !res.want_model_available) {
      healthBanner.classList.remove("hidden");
      healthBanner.classList.remove("ok");
      healthText.textContent = `Model "${res.want_model}" not pulled. Run: ollama pull ${res.want_model}`;
    } else {
      healthBanner.classList.remove("hidden");
      healthBanner.classList.remove("ok");
      healthText.textContent = `Ollama not reachable at ${res.url} — ${res.error}. Start it with: ollama serve`;
    }
  } catch (e) {
    healthBanner.classList.remove("hidden");
    healthBanner.classList.remove("ok");
    healthText.textContent = `Health check failed: ${e}`;
  }
}

$("health-dismiss").onclick = () => {
  healthBanner.classList.add("hidden");
};

setInterval(checkHealth, 15000);

// ============================================================================
// VAULT SCREEN
// ============================================================================

async function initVaultScreen() {
  try {
    const status = await invoke("vault_status");
    if (status.exists) {
      stateUnlock.classList.remove("hidden");
      passwordInput.focus();
    } else {
      stateCreate.classList.remove("hidden");
      passwordNew.focus();
    }
  } catch (e) {
    loginError.textContent = `cannot read vault status: ${e}`;
  }
}

initVaultScreen();

passwordNew.addEventListener("input", () => {
  const v = passwordNew.value;
  let score = 0;
  if (v.length >= 12) score++;
  if (v.length >= 16) score++;
  if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score++;
  if (/[0-9]/.test(v) && /[^A-Za-z0-9]/.test(v)) score++;
  if (v.length === 0) score = 0;
  strengthBar.className = "strength" + (score > 0 ? ` s${score}` : "");
});

$("btn-unlock").onclick = async () => {
  loginError.textContent = "";
  const password = passwordInput.value;
  if (!password) {
    loginError.textContent = "password required";
    return;
  }
  try {
    await invoke("vault_unlock", { password });
    passwordInput.value = "";
    await enterMain();
  } catch (e) {
    loginError.textContent = String(e);
  }
};

$("btn-create").onclick = async () => {
  loginError.textContent = "";
  const pw = passwordNew.value;
  const cf = passwordConfirm.value;
  if (!pw) {
    loginError.textContent = "password required";
    return;
  }
  if (pw !== cf) {
    loginError.textContent = "passwords do not match";
    return;
  }
  if (pw.length < 12) {
    loginError.textContent = "password must be at least 12 characters";
    return;
  }
  try {
    await invoke("vault_create", { password: pw });
    passwordNew.value = "";
    passwordConfirm.value = "";
    await enterMain();
  } catch (e) {
    loginError.textContent = String(e);
  }
};

passwordInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("btn-unlock").click();
});
passwordNew.addEventListener("keydown", (e) => {
  if (e.key === "Enter") passwordConfirm.focus();
});
passwordConfirm.addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("btn-create").click();
});

$("btn-logout").onclick = async () => {
  await invoke("logout");
  location.reload();
};

async function refreshProviderSelect() {
  try {
    const info = await invoke("get_provider");
    providerSelect.value = info.active;
    for (const opt of providerSelect.options) {
      if (opt.value === "turbo") opt.disabled = !info.turbo_available;
      if (opt.value === "moonshot") opt.disabled = !info.moonshot_available;
      if (opt.value === "spark") opt.disabled = !info.spark_available;
      if (opt.value === "free") opt.disabled = !info.free_available;
      if (opt.value === "local") opt.disabled = false;
    }
  } catch (_) { /* ignore */ }
}

providerSelect.onchange = async () => {
  if (isRunning) {
    addMessage("system", "Milo is working — wait for it to finish.");
    providerSelect.value = (await invoke("get_provider")).active;
    return;
  }
  try {
    await invoke("set_provider", { provider: providerSelect.value });
    addMessage("system", `provider: ${providerSelect.value}`);
  } catch (e) {
    addMessage("system", `error: ${e}`);
    await refreshProviderSelect();
  }
};

async function enterMain() {
  loginScreen.classList.add("hidden");
  mainScreen.classList.remove("hidden");
  allCommands = await invoke("list_commands");
  await refreshProviderSelect();
  await refreshProjects();
  await refreshChats();
  updateComposerState();
  updateVoiceOutButton();
  await refreshWorkspaceBar();
  checkHealth();

  try {
    const tools = await invoke("mcp_tools");
    if (tools.length > 0) {
      queuePaneAppend(paneAction, `[mcp] loaded ${tools.length} tool(s)\n`);
    }
  } catch (_) { /* ignore */ }

  // P6 §9.9 (one-pass V5, UNVERIFIED): no artificial delay. The update
  // check starts immediately on entry; any waiting is real backend work,
  // never a sleep/timer placeholder.
  checkForUpdate();
}

// ============================================================================
// WORKSPACE BAR
// ============================================================================

async function refreshWorkspaceBar() {
  if (!currentChatId) {
    wsPath.textContent = "no chat active";
    wsPath.classList.add("ws-none");
    btnWsClear.classList.add("hidden");
    gitBar.classList.add("hidden");
    return;
  }
  try {
    const info = await invoke("get_workspace", { chatId: currentChatId });
    if (info.path && info.exists && info.enabled) {
      wsPath.textContent = info.path;
      wsPath.classList.remove("ws-none");
      btnWsClear.classList.remove("hidden");
    } else if (info.path && !info.exists) {
      wsPath.textContent = `missing: ${info.path} — folder no longer exists`;
      wsPath.classList.add("ws-none");
      btnWsClear.classList.remove("hidden");
    } else {
      wsPath.textContent = "no folder bound — Milo cannot touch files";
      wsPath.classList.add("ws-none");
      btnWsClear.classList.add("hidden");
      gitBar.classList.add("hidden");
    }
  } catch (e) {
    wsPath.textContent = `error: ${e}`;
    wsPath.classList.add("ws-none");
  }
}

btnWsPick.onclick = async () => {
  if (isRunning) {
    addMessage("system", "Milo is working — wait for it to finish.");
    return;
  }
  if (!currentChatId) {
    addMessage("system", "start a chat first");
    return;
  }

  const existing = await invoke("get_workspace", { chatId: currentChatId });
  if (existing.path) {
    addMessage("system", "this chat is already bound to a folder — click Unbind first");
    return;
  }

  let selected = null;
  try {
    const { open } = window.__TAURI__.dialog;
    selected = await open({ directory: true, multiple: false });
  } catch (e) {
    addMessage("system", `folder dialog unavailable: ${e}`);
    return;
  }
  if (!selected) return;

  try {
    const info = await invoke("set_workspace", {
      chatId: currentChatId,
      path: selected,
    });
    wsPath.textContent = info.path || selected;
    wsPath.classList.remove("ws-none");
    btnWsClear.classList.remove("hidden");
    addMessage("system", `workspace bound: ${info.path}`);
    await invoke("send_message", { args: { text: "/status" } }).catch(() => {});
  } catch (e) {
    addMessage("system", `error: ${e}`);
  }
};

btnWsClear.onclick = async () => {
  if (isRunning) {
    addMessage("system", "Milo is working — wait for it to finish.");
    return;
  }
  if (!currentChatId) return;
  try {
    await invoke("clear_workspace", { chatId: currentChatId });
    await refreshWorkspaceBar();
    addMessage("system", "workspace unbound — Milo can no longer touch files");
  } catch (e) {
    addMessage("system", `error: ${e}`);
  }
};

$("btn-git-refresh").onclick = () => {
  if (!currentChatId) return;
  invoke("send_message", { args: { text: "/status" } }).catch(() => {});
};

// ============================================================================
// SIDEBAR
// ============================================================================

async function refreshChats() {
  const rows = await invoke("list_chats");
  chatsList.innerHTML = "";
  for (const c of rows) {
    const li = document.createElement("li");
    li.textContent = c.title;
    if (c.workspace_path) {
      const mark = document.createElement("span");
      mark.textContent = " ⚓";
      mark.style.opacity = "0.5";
      mark.title = c.workspace_path;
      li.appendChild(mark);
    }
    if (c.id === currentChatId) li.classList.add("active");
    li.onclick = () => selectChat(c.id, c.title);
    chatsList.appendChild(li);
  }
}

async function refreshProjects() {
  const rows = await invoke("list_projects");
  projectsList.innerHTML = "";
  for (const p of rows) {
    const li = document.createElement("li");
    li.textContent = p.name;
    li.onclick = () => {
      currentProjectId = p.id;
      refreshChats();
    };
    projectsList.appendChild(li);
  }
}

$("btn-new-chat").onclick = async () => {
  if (isRunning) {
    addMessage("system", "Milo is working — wait for it to finish.");
    return;
  }
  const title = prompt("Chat name?", "New chat");
  if (!title) return;
  try {
    const id = await invoke("create_chat", { title, projectId: currentProjectId });
    currentChatId = id;
    chatTitle.textContent = title;
    messagesEl.innerHTML = "";
    renderEmptyState();
    await refreshChats();
    await refreshWorkspaceBar();
  } catch (e) {
    addMessage("system", `error: ${e}`);
  }
};

$("btn-new-project").onclick = async () => {
  if (isRunning) {
    addMessage("system", "Milo is working — wait for it to finish.");
    return;
  }
  const name = prompt("Project name?");
  if (!name) return;
  try {
    await invoke("create_project", { name });
    await refreshProjects();
  } catch (e) {
    addMessage("system", `error: ${e}`);
  }
};

async function selectChat(id, title) {
  if (isRunning) {
    addMessage("system", "Milo is working — wait for it to finish before switching chats.");
    return;
  }
  try {
    const msgs = await invoke("select_chat", { chatId: id });
    currentChatId = id;
    chatTitle.textContent = title;
    messagesEl.innerHTML = "";
    if (msgs.length === 0) {
      renderEmptyState();
    } else {
      for (const m of msgs) addMessage(m.role, m.content);
    }
    refreshChats();
    await refreshWorkspaceBar();
  } catch (e) {
    addMessage("system", `error: ${e}`);
  }
}

// ============================================================================
// MESSAGES
// ============================================================================

function renderEmptyState() {
  messagesEl.innerHTML = "";
  const wrap = document.createElement("div");
  wrap.className = "msg system";
  wrap.style.textAlign = "center";
  wrap.style.opacity = "0.6";
  wrap.style.marginTop = "40px";
  wrap.textContent =
    "Type a message. Milo reads, plans, and builds. " +
    "Prefix with / to see commands.";
  messagesEl.appendChild(wrap);
}

function isPlaceholder(el) {
  return (
    el &&
    el.classList &&
    el.classList.contains("system") &&
    typeof el.textContent === "string" &&
    el.textContent.startsWith("Type a message.")
  );
}

function addMessage(role, content) {
  const first = messagesEl.firstElementChild;
  if (isPlaceholder(first)) {
    messagesEl.removeChild(first);
  }

  const stick = isNearBottom(messagesEl);

  const div = document.createElement("div");
  div.className = `msg ${role}`;
  div.textContent = content;
  messagesEl.appendChild(div);

  if (stick) scrollToBottom(messagesEl);
  return div;
}

function appendToLast(role, delta) {
  const stick = isNearBottom(messagesEl);

  const last = messagesEl.lastElementChild;
  if (last && last.classList.contains(role)) {
    last.textContent += delta;
    if (stick) scrollToBottom(messagesEl);
    return last;
  }

  return addMessage(role, delta);
}

// ============================================================================
// COMPOSER + SLASH MENU
// ============================================================================

inputEl.addEventListener("input", onInput);
inputEl.addEventListener("keydown", onKeyDown);

function onInput() {
  const v = inputEl.value;
  if (v.startsWith("/") && !v.includes("\n")) {
    showSlashMenu(v.slice(1));
  } else {
    hideSlashMenu();
  }
}

function showSlashMenu(query) {
  const q = query.toLowerCase();
  // Backend names carry a leading "/" (`list_commands`), the query
  // does not (`slice(1)` at the call site) — compare slashless on
  // both sides so filtering works past the first character.
  const filtered = allCommands.filter((c) => {
    const n = c.name.startsWith("/") ? c.name.slice(1) : c.name;
    return n.toLowerCase().startsWith(q);
  });
  if (filtered.length === 0) { hideSlashMenu(); return; }
  slashSelected = 0;
  slashMenu.innerHTML = "";
  filtered.forEach((c, i) => {
    const div = document.createElement("div");
    div.className = "item" + (i === 0 ? " active" : "");
    div.innerHTML = `<span class="name">/${c.name}</span><span class="args">${c.args}</span><span class="help">${c.help}</span>`;
    div.onclick = () => {
      inputEl.value = `/${c.name} `;
      hideSlashMenu();
      inputEl.focus();
    };
    slashMenu.appendChild(div);
  });
  slashMenu.classList.remove("hidden");
}

function hideSlashMenu() {
  slashMenu.classList.add("hidden");
  slashMenu.innerHTML = "";
}

function onKeyDown(e) {
  if (!slashMenu.classList.contains("hidden")) {
    const items = slashMenu.querySelectorAll(".item");
    if (e.key === "ArrowDown") {
      e.preventDefault();
      slashSelected = (slashSelected + 1) % items.length;
      updateSlashSelection(items);
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      slashSelected = (slashSelected - 1 + items.length) % items.length;
      updateSlashSelection(items);
      return;
    }
    if (e.key === "Tab" || e.key === "Enter") {
      e.preventDefault();
      items[slashSelected].click();
      return;
    }
    if (e.key === "Escape") {
      hideSlashMenu();
      return;
    }
  }
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    send();
  }
}

function updateSlashSelection(items) {
  items.forEach((it, i) => it.classList.toggle("active", i === slashSelected));
}

btnSend.onclick = send;

async function send() {
  const text = inputEl.value.trim();
  if (!text) return;

  const isCommand = text.startsWith("/");
  if (!isCommand && isRunning) return;

  if (!isCommand) {
    isRunning = true;
    assistantBuffer = "";
    updateComposerState();
  }

  inputEl.value = "";
  hideSlashMenu();

  if (!isCommand) {
    addMessage("user", text);
  }

  try {
    const res = await invoke("send_message", { args: { text } });
    if (!res.ok && res.error) {
      addMessage("system", `error: ${res.error}`);
      if (!isCommand) {
        isRunning = false;
        updateComposerState();
      }
    }
  } catch (e) {
    addMessage("system", `error: ${e}`);
    if (!isCommand) {
      isRunning = false;
      updateComposerState();
    }
  }
}

// ============================================================================
// VOICE — OUTPUT
// ============================================================================

function updateVoiceOutButton() {
  btnVoiceOut.classList.toggle("active", voiceOutEnabled);
  btnVoiceOut.title = voiceOutEnabled
    ? "Voice output is on — click to mute"
    : "Read assistant replies aloud";
}

btnVoiceOut.onclick = async () => {
  voiceOutEnabled = !voiceOutEnabled;
  updateVoiceOutButton();
  try {
    await invoke("send_message", {
      args: { text: voiceOutEnabled ? "/voice on" : "/voice off" },
    });
  } catch (_) { /* ignore */ }
};

async function speakText(text) {
  if (!text) return;
  const clean = text.trim();
  if (!clean) return;
  try {
    await invoke("tts_speak", { text: clean });
  } catch (e) {
    console.warn("TTS failed:", e);
  }
}

// ============================================================================
// VOICE — INPUT
// ============================================================================

function getRecognition() {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SR) return null;
  const r = new SR();
  r.lang = navigator.language || "en-US";
  r.interimResults = true;
  r.continuous = false;
  r.maxAlternatives = 1;
  return r;
}

function setVoiceInActive(active) {
  voiceInActive = active;
  btnVoice.classList.toggle("recording", active);
  btnVoice.title = active ? "Listening… click to stop" : "Voice input (click to speak)";
}

btnVoice.onclick = () => {
  if (voiceInActive) {
    if (recognition) {
      try { recognition.stop(); } catch (_) {}
    }
    return;
  }

  const r = getRecognition();
  if (!r) {
    addMessage("system",
      "Speech recognition is not available in this build. " +
      "Check your microphone privacy settings."
    );
    return;
  }

  recognition = r;
  const baseline = inputEl.value;

  r.onstart = () => setVoiceInActive(true);

  r.onresult = (ev) => {
    let interim = "";
    let final = "";
    for (let i = ev.resultIndex; i < ev.results.length; i++) {
      const res = ev.results[i];
      if (res.isFinal) {
        final += res[0].transcript;
      } else {
        interim += res[0].transcript;
      }
    }
    if (final) {
      inputEl.value = (baseline + " " + final).trim() + " ";
    } else if (interim) {
      inputEl.value = (baseline + " " + interim).trim();
    }
  };

  r.onerror = (ev) => {
    if (ev.error !== "no-speech" && ev.error !== "aborted") {
      addMessage("system", `voice input error: ${ev.error}`);
    }
  };

  r.onend = () => {
    setVoiceInActive(false);
    recognition = null;
    inputEl.focus();
  };

  try {
    r.start();
  } catch (e) {
    setVoiceInActive(false);
    recognition = null;
    addMessage("system", `could not start voice input: ${e}`);
  }
};

// ============================================================================
// EVENT LISTENERS — agent
// ============================================================================

listen("agent-event", (event) => {
  const ev = event.payload;
  switch (ev.type) {
    case "thinking":
      queuePaneAppend(paneThinking, ev.delta);
      break;
    case "message":
      assistantBuffer += ev.delta;
      appendToLast("assistant", ev.delta);
      break;
    case "action":
      queuePaneAppend(paneAction, `→ ${ev.preview}\n`);
      break;
    case "diff": {
      let block = `\n--- ${ev.path} ---\n`;
      for (const line of ev.diff.split("\n")) {
        block += line + "\n";
      }
      queuePaneAppend(paneDiff, block);
      break;
    }
    case "result":
      queuePaneAppend(
        paneAction,
        `   ${ev.ok ? "ok" : "fail"}: ${ev.output.slice(0, 200)}\n`
      );
      break;
    case "consent_required":
      pendingConsentId = ev.request_id;
      consentPreview.textContent = ev.preview;
      consentModal.classList.remove("hidden");
      break;
    case "context_compacted":
      queuePaneAppend(
        paneThinking,
        `\n⟳ context compacted: ${ev.tokens_before} → ${ev.tokens_after} tokens` +
        ` (summary ${ev.summary_len} chars)\n`
      );
      break;
    case "provider":
      queuePaneAppend(paneAction, `\n[provider] ${ev.name} · ${ev.model}\n`);
      break;
    case "test_run": {
      const mark = ev.ok ? "✔" : "✖";
      queuePaneAppend(paneAction, `\n${mark} tests: ${ev.summary}\n`);
      break;
    }
    case "diagnostics":
      diagText.textContent =
        `LSP: ${ev.count} issue(s) in ${ev.file} — ${(ev.summary || "").split("\n")[0]}`;
      diagBanner.classList.remove("hidden");
      queuePaneAppend(
        paneAction,
        `\n[lsp] ${ev.file}: ${ev.count} issue(s)\n${ev.summary}\n`
      );
      break;
    case "mcp_servers": {
      const names = (ev.names || []).join(", ");
      queuePaneAppend(paneAction, `\n[mcp] ${ev.count} server(s): ${names}\n`);
      break;
    }
    case "plan_proposed":
      planPreview.textContent = ev.plan_text;
      planModal.classList.remove("hidden");
      break;
    case "plan_accepted":
      planModal.classList.add("hidden");
      queuePaneAppend(paneAction, `\n[plan] accepted — executing\n`);
      break;
    case "plan_rejected":
      planModal.classList.add("hidden");
      queuePaneAppend(paneAction, `\n[plan] rejected\n`);
      break;
    case "cache_stats":
      queuePaneAppend(
        paneAction,
        `   cache: ${ev.hit} hit / ${ev.miss} miss (${(ev.ratio * 100).toFixed(1)}%)\n`
      );
      break;
    case "index_built":
      queuePaneAppend(
        paneAction,
        `\n[index] ${ev.files} files, ${ev.chunks} chunks\n`
      );
      break;
    case "graph_accepted":
      addMessage("system", `Task graph accepted:\n\n${ev.checklist}`);
      break;
    case "graph_task_started":
      updateGraphProgress({
        done: ev.index,
        total: ev.total,
        title: ev.title,
      });
      queuePaneAppend(
        paneAction,
        `\n[graph ${ev.index + 1}/${ev.total}] start: ${ev.title}\n`
      );
      break;
    case "graph_task_done":
      queuePaneAppend(
        paneAction,
        `[graph] done: ${ev.id} — ${ev.result}\n`
      );
      break;
    case "graph_complete":
      removeGraphProgress();
      addMessage("system", `Graph complete: ${ev.summary}`);
      break;
    case "done":
      queuePaneAppend(paneAction, `\n[done] ${ev.summary}\n`);
      break;
    case "error":
      queuePaneAppend(paneAction, `\n[error] ${ev.message}\n`);
      break;
  }
});

// ============================================================================
// GRAPH PROGRESS BAR
// ============================================================================

function updateGraphProgress(ev) {
  let bar = document.getElementById("graph-progress-bar");
  if (!bar) {
    bar = document.createElement("div");
    bar.id = "graph-progress-bar";
    bar.className = "graph-progress-bar";
    const composer = document.getElementById("composer");
    if (composer) composer.prepend(bar);
  }
  const pct = ev.total > 0 ? Math.floor((ev.done / ev.total) * 100) : 0;
  bar.textContent = `Graph ${ev.done + 1}/${ev.total} (${pct}%) — ${ev.title}`;
}

function removeGraphProgress() {
  const bar = document.getElementById("graph-progress-bar");
  if (bar) setTimeout(() => bar.remove(), 3000);
}

// ============================================================================
// AGENT RUN COMPLETE
// ============================================================================

listen("agent-run-complete", () => {
  isRunning = false;
  updateComposerState();
  refreshChats();
  refreshWorkspaceBar();

  if (voiceOutEnabled && assistantBuffer.trim()) {
    const text = assistantBuffer.trim();
    assistantBuffer = "";
    speakText(text);
  } else {
    assistantBuffer = "";
  }
});

// ============================================================================
// COMMAND RESULT
// ============================================================================

listen("command-result", (event) => {
  const { ok, output } = event.payload;

  if (output.startsWith("branch: ")) {
    const lines = output.split("\n");
    const branchLine = lines[0].replace("branch: ", "").trim();
    gitBranchEl.textContent = branchLine;

    const clean = output.includes("\nclean");
    gitChangesEl.textContent = clean ? "clean" : "modified";
    gitChangesEl.className = "git-changes " + (clean ? "clean" : "dirty");
    gitBar.classList.remove("hidden");
  }

  addMessage("system", `${ok ? "" : "error: "}${output}`);
});

listen("chat-renamed", (event) => {
  const { chat_id, title } = event.payload;
  if (currentChatId === chat_id) {
    chatTitle.textContent = title;
  }
  refreshChats();
});

listen("provider-changed", async () => {
  await refreshProviderSelect();
});

// ============================================================================
// CONSENT
// ============================================================================

async function answerConsent(allow, remember) {
  if (pendingConsentId === null) return;
  await invoke("consent_response", {
    args: { requestId: pendingConsentId, allow, remember },
  });
  consentModal.classList.add("hidden");
  consentRemember.checked = false;
  pendingConsentId = null;
}

$("consent-allow").onclick = () => answerConsent(true, consentRemember.checked);
$("consent-deny").onclick  = () => answerConsent(false, false);

// ============================================================================
// PLAN MODAL
//
// Plan decisions use request_id === 0 (see agent.rs). We answer via the
// consent channel instead of sending a slash command, so no Session lock
// is required and there is no deadlock.
// ============================================================================

$("plan-accept").onclick = async () => {
  planModal.classList.add("hidden");
  try {
    await invoke("consent_response", {
      args: { requestId: 0, allow: true, remember: false },
    });
  } catch (e) {
    addMessage("system", `plan error: ${e}`);
  }
};

$("plan-reject").onclick = async () => {
  planModal.classList.add("hidden");
  try {
    await invoke("consent_response", {
      args: { requestId: 0, allow: false, remember: false },
    });
  } catch (e) {
    addMessage("system", `plan error: ${e}`);
  }
};

// ============================================================================
// DIAGNOSTICS BANNER
// ============================================================================

$("diag-dismiss").onclick = () => {
  diagBanner.classList.add("hidden");
};

// ============================================================================
// UPDATE BANNER
// ============================================================================

async function checkForUpdate() {
  // Auto-update is explicitly disabled in this build (R5 decision:
  // no signing keys, no endpoints — a wired-but-keyless updater is
  // a half-open pipe, not a feature). New releases are downloaded
  // manually. This stub stays so the banner wiring below keeps a
  // single, honest no-op instead of a dangling invoke.
}

$("btn-update-dismiss").onclick = () => {
  updateBanner.classList.add("hidden");
};

$("btn-update-install").onclick = async () => {
  updateBanner.classList.add("hidden");
  // No backend: auto-update is disabled (see checkForUpdate).
  // Kept as an explicit message, not a silent no-op.
  addMessage("system", "auto-update is disabled in this build — download new releases manually");
};

// ============================================================================
// GLOBAL KEYBOARD
// ============================================================================

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (!consentModal.classList.contains("hidden")) {
      e.preventDefault();
      answerConsent(false, false);
      return;
    }
    if (!planModal.classList.contains("hidden")) {
      e.preventDefault();
      planModal.classList.add("hidden");
      invoke("consent_response", {
        args: { requestId: 0, allow: false, remember: false },
      }).catch(() => {});
      return;
    }
  }
});

// ============================================================================
// PANES
// ============================================================================

document.querySelectorAll(".tab").forEach((tab) => {
  tab.onclick = () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".pane").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    document.getElementById(`pane-${tab.dataset.pane}`).classList.add("active");
  };
});

// ============================================================================
// MODE SWITCH
// ============================================================================

document.querySelectorAll(".mode").forEach((btn) => {
  btn.onclick = async () => {
    if (isRunning) {
      addMessage("system", "Milo is working — wait for it to finish.");
      return;
    }
    try {
      await invoke("set_mode", { mode: btn.dataset.mode });
      document.querySelectorAll(".mode").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
    } catch (e) {
      addMessage("system", `error: ${e}`);
    }
  };
});