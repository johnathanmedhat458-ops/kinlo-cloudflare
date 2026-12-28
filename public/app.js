(() => {
  "use strict";
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const state = {
    mode: "login", challengeId: "", challengeEmail: "", resendUntil: 0, resendTimer: null,
    pendingPassword: "", pendingIdentity: null, user: null, settings: {}, privateKey: null,
    conversations: [], activeId: null, active: null, messages: [], moreCursor: null,
    reply: null, typingTimer: null, lastType: 0, eventSource: null, pollTimer: null,
    eventCursor: null, transport: null, polling: false, loadingOlder: false,
  };

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function b64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let s = "";
    for (let i = 0; i < arr.length; i += 0x8000) s += String.fromCharCode(...arr.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function unb64(value) {
    let s = String(value).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return Uint8Array.from(atob(s), c => c.charCodeAt(0));
  }
  function randomBytes(size) { return crypto.getRandomValues(new Uint8Array(size)); }
  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    const isForm = options.body instanceof FormData;
    headers.set("X-Kinlo-Request", "1");
    if (options.body !== undefined && !isForm && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
    let payload;
    try { payload = await response.json(); } catch { payload = {}; }
    if (!response.ok) {
      const error = new Error(payload.error || "Something went wrong. Try again.");
      error.status = response.status; error.data = payload; throw error;
    }
    return payload;
  }
  function toast(text) {
    const el = $("#toast"); el.textContent = text; el.classList.add("show");
    clearTimeout(toast.timer); toast.timer = setTimeout(() => el.classList.remove("show"), 2600);
  }
  function setError(id, text, success = false) {
    const el = $(id); el.textContent = text || ""; el.classList.toggle("success", success);
  }
  function shortTime(value) {
    if (!value) return "";
    const d = new Date(value); const today = new Date();
    if (d.toDateString() === today.toDateString()) return d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    return d.toLocaleDateString([], { month: "short", day: "numeric" });
  }
  function fullDate(value) {
    const d = new Date(value); const now = new Date();
    return d.toDateString() === now.toDateString() ? "Today" : d.toLocaleDateString([], { weekday: "long", month: "long", day: "numeric" });
  }
  function avatarHtml(user, className = "avatar") {
    const label = user?.displayName || user?.username || "?";
    const letter = (label.trim()[0] || "?").toLowerCase();
    return `<span class="${className}">${user?.avatar ? `<img src="${esc(user.avatar)}" alt="">` : esc(letter)}</span>`;
  }
  function systemMessagePreview(message) {
    if (!message) return "A quiet place to start";
    return "Encrypted message";
  }

  async function derivePasswordKey(password, salt, iterations) {
    const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function wrapPrivateKey(privateKey, password) {
    const jwk = await crypto.subtle.exportKey("jwk", privateKey);
    const iterations = 310000, salt = randomBytes(16), iv = randomBytes(12);
    const key = await derivePasswordKey(password, salt, iterations);
    const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode("kinlo-private-key-v1") }, key, enc.encode(JSON.stringify(jwk)));
    return { v: 1, kdf: "PBKDF2-SHA256", iterations, salt: b64(salt), iv: b64(iv), ciphertext: b64(cipher) };
  }
  async function unlockPrivateKey(bundle, password) {
    if (!bundle || bundle.v !== 1 || bundle.kdf !== "PBKDF2-SHA256" || !Number.isInteger(bundle.iterations) || bundle.iterations < 100000 || bundle.iterations > 1000000) throw new Error("This key bundle is not supported.");
    const key = await derivePasswordKey(password, unb64(bundle.salt), bundle.iterations);
    const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(bundle.iv), additionalData: enc.encode("kinlo-private-key-v1") }, key, unb64(bundle.ciphertext));
    const jwk = JSON.parse(dec.decode(raw));
    return crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  }
  async function makeIdentity(password) {
    const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey", "deriveBits"]);
    return { publicKey: await crypto.subtle.exportKey("jwk", pair.publicKey), privateKey: pair.privateKey, encryptedPrivateKey: await wrapPrivateKey(pair.privateKey, password) };
  }
  function aad(conversationId, senderId, recipientId) { return `${conversationId}|${senderId}|${recipientId}|1`; }
  async function envelopeFor(conversationId, recipientId, publicJwk, plaintext) {
    const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const recipientKey = await crypto.subtle.importKey("jwk", publicJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: recipientKey }, ephemeral.privateKey, 256);
    const salt = randomBytes(16), iv = randomBytes(12);
    const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const info = enc.encode(`kinlo|v1|${conversationId}|${state.user.id}|${recipientId}`);
    const aes = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad(conversationId, state.user.id, recipientId)) }, aes, enc.encode(JSON.stringify(plaintext)));
    return { to: recipientId, eph: await crypto.subtle.exportKey("jwk", ephemeral.publicKey), salt: b64(salt), iv: b64(iv), ct: b64(ciphertext) };
  }
  async function encryptPayload(conversation, content) {
    const members = conversation.type === "self" ? [state.user] : [state.user, conversation.peer];
    const envelopes = await Promise.all(members.map(member => envelopeFor(conversation.id, member.id, member.publicKey, content)));
    return { v: 1, envelopes };
  }
  async function decryptMessage(message) {
    const envelope = message.payload?.envelopes?.find(item => item.to === state.user.id);
    if (!envelope) throw new Error("No key for this account");
    const ephemeral = await crypto.subtle.importKey("jwk", envelope.eph, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: ephemeral }, state.privateKey, 256);
    const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const info = enc.encode(`kinlo|v1|${message.conversationId}|${message.senderId}|${state.user.id}`);
    const aes = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: unb64(envelope.salt), info }, hkdf, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(envelope.iv), additionalData: enc.encode(aad(message.conversationId, message.senderId, state.user.id)) }, aes, unb64(envelope.ct));
    return JSON.parse(dec.decode(raw));
  }
  async function encryptAttachment(file) {
    if (file.size > 10 * 1024 * 1024) throw new Error("Files must be 10 MB or smaller.");
    const keyBytes = randomBytes(32), iv = randomBytes(12);
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    const raw = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode("kinlo-attachment-v1") }, key, await file.arrayBuffer());
    const form = new FormData(); form.append("file", new Blob([raw], { type: "application/octet-stream" }), "encrypted.bin");
    const uploaded = await api(`/api/conversations/${encodeURIComponent(state.active.id)}/attachments`, { method: "POST", body: form });
    return { kind: "attachment", attachmentId: uploaded.attachmentId, fileKey: b64(keyBytes), fileIv: b64(iv), filename: file.name, mime: file.type || "application/octet-stream", size: file.size };
  }
  async function decryptAttachment(content, button) {
    try {
      button.disabled = true; button.querySelector("small").textContent = "Opening safely…";
      const response = await fetch(`/api/attachments/${encodeURIComponent(content.attachmentId)}`, { credentials: "same-origin" });
      if (!response.ok) throw new Error("This attachment is no longer available.");
      const cipher = await response.arrayBuffer();
      const key = await crypto.subtle.importKey("raw", unb64(content.fileKey), { name: "AES-GCM" }, false, ["decrypt"]);
      const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(content.fileIv), additionalData: enc.encode("kinlo-attachment-v1") }, key, cipher);
      const blob = new Blob([raw], { type: content.mime || "application/octet-stream" });
      const url = URL.createObjectURL(blob), link = document.createElement("a");
      link.href = url; link.download = content.filename || "kinlo-file"; document.body.append(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000); button.querySelector("small").textContent = "Downloaded · encrypted in transit";
    } catch (error) { button.querySelector("small").textContent = error.message || "Could not decrypt"; }
    finally { button.disabled = false; }
  }

  function applySettings() {
    let theme = state.settings.theme || "system";
    if (theme === "system") theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.setProperty("--message-size", `${Number(state.settings.fontSize || 16)}px`);
  }
  function showAuth(mode = "login") {
    state.mode = mode; $("#auth-view").hidden = false; $("#otp-view").hidden = true; $("#app-shell").hidden = true;
    $("#tab-sign-in").classList.toggle("selected", mode === "login"); $("#tab-create").classList.toggle("selected", mode === "register");
    $("#tab-sign-in").setAttribute("aria-selected", String(mode === "login")); $("#tab-create").setAttribute("aria-selected", String(mode === "register"));
    $("#register-fields").hidden = mode !== "register";
    $("#password").autocomplete = mode === "register" ? "new-password" : "current-password";
    $("#auth-submit").firstElementChild.textContent = mode === "register" ? "Create your account" : "Continue";
    setError("#auth-error", "");
  }
  function beginResend(seconds) {
    clearInterval(state.resendTimer); state.resendUntil = Date.now() + seconds * 1000;
    state.otpExpiresAt = Date.now() + 300000;
    const update = () => {
      const remaining = Math.max(0, Math.ceil((state.resendUntil - Date.now()) / 1000));
      $("#resend-countdown").textContent = String(remaining); $("#resend-button").disabled = remaining > 0;
      $("#resend-button").innerHTML = remaining ? `Resend in <span id="resend-countdown">${remaining}</span>s` : "Resend code";
      const codeSeconds = Math.max(0, Math.ceil((state.otpExpiresAt - Date.now()) / 1000));
      $("#otp-validity").textContent = codeSeconds ? `Code expires in ${Math.floor(codeSeconds / 60)}:${String(codeSeconds % 60).padStart(2, "0")}.` : "This code has expired. Request another one.";
      if (!remaining) clearInterval(state.resendTimer);
    };
    update(); state.resendTimer = setInterval(update, 300);
  }
  function showOtp(email, challengeId, resendAfter = 60) {
    state.challengeEmail = email; state.challengeId = challengeId;
    $("#auth-view").hidden = true; $("#otp-view").hidden = false; $("#app-shell").hidden = true;
    $("#otp-email").textContent = email; $("#otp-form").reset(); setError("#otp-error", ""); beginResend(resendAfter); $("#otp-0").focus();
  }
  async function startAuth(event) {
    event.preventDefault(); setError("#auth-error", "");
    const email = $("#email").value.trim(), password = $("#password").value;
    const button = $("#auth-submit"); button.disabled = true;
    try {
      let response;
      if (state.mode === "register") {
        const username = $("#username").value.trim();
        if (!username) throw new Error("Choose a username first.");
        if (password.length < 12) throw new Error("Use a password with at least 12 characters.");
        if (!crypto?.subtle) throw new Error("This browser does not support secure message keys.");
        const identity = await makeIdentity(password);
        response = await api("/api/auth/register", { method: "POST", body: JSON.stringify({ username, displayName: $("#display-name").value.trim() || username, email, password, publicKey: identity.publicKey, encryptedPrivateKey: identity.encryptedPrivateKey }) });
        state.pendingIdentity = identity;
      } else {
        response = await api("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
      }
      state.pendingPassword = password;
      showOtp(email, response.challengeId, response.resendAfter || 60);
    } catch (error) { setError("#auth-error", error.message); }
    finally { button.disabled = false; }
  }
  async function completeOtp(event) {
    event.preventDefault();
    const code = $$(".otp-inputs input").map(input => input.value).join("");
    if (code.length !== 6) return;
    const button = $("#otp-submit"); button.disabled = true; setError("#otp-error", "");
    try {
      const result = await api("/api/auth/verify", { method: "POST", body: JSON.stringify({ challengeId: state.challengeId, code }) });
      state.user = result.user; state.settings = result.settings || {};
      const bundle = await api("/api/auth/key-bundle");
      state.privateKey = await unlockPrivateKey(bundle.encryptedPrivateKey, state.pendingPassword);
      state.pendingPassword = ""; state.pendingIdentity = null;
      clearInterval(state.resendTimer); enterApp();
    } catch (error) { setError("#otp-error", error.message); button.disabled = false; }
  }
  async function resendCode() {
    if ($("#resend-button").disabled) return;
    const button = $("#resend-button"); button.disabled = true; setError("#otp-error", "");
    try {
      const result = await api("/api/auth/resend", { method: "POST", body: JSON.stringify({ challengeId: state.challengeId }) });
      state.challengeId = result.challengeId; beginResend(result.resendAfter || 60); setError("#otp-error", "A fresh code is on its way.", true);
    } catch (error) { setError("#otp-error", error.message); beginResend(error.data?.retryAfter || 15); }
  }
  function enterApp() {
    $("#auth-view").hidden = true; $("#otp-view").hidden = true; $("#app-shell").hidden = false;
    applySettings(); updateCurrentProfile(); loadConversations().then(() => { if (state.conversations.length) openConversation(state.conversations.find(c => c.type === "self")?.id || state.conversations[0].id); });
    startEvents();
  }
  function updateCurrentProfile() {
    if (!state.user) return;
    $("#current-display").textContent = state.user.displayName; $("#current-username").textContent = `@${state.user.username}`;
    const setAvatar = el => { el.innerHTML = state.user.avatar ? `<img src="${esc(state.user.avatar)}" alt="">` : esc((state.user.displayName || state.user.username || "k")[0].toLowerCase()); };
    setAvatar($("#current-avatar")); setAvatar($("#settings-avatar"));
  }

  async function boot() {
    if (!window.crypto?.subtle) { setError("#auth-error", "Secure messages require a modern browser on HTTPS or localhost."); }
    try {
      const result = await api("/api/auth/me");
      state.user = result.user; state.settings = result.settings || {}; enterApp();
      const dialog = $("#unlock-dialog"); dialog.showModal();
    } catch { showAuth("login"); }
  }
  async function unlockSession(event) {
    event.preventDefault();
    const input = $("#unlock-password");
    try {
      const bundle = await api("/api/auth/key-bundle"); state.privateKey = await unlockPrivateKey(bundle.encryptedPrivateKey, input.value); input.value = "";
      $("#unlock-dialog").close(); $("#unlock-error").textContent = ""; enterApp();
    } catch { setError("#unlock-error", "That password could not unlock this key."); }
  }

  async function loadConversations() {
    try {
      const result = await api("/api/conversations"); state.conversations = result.conversations || [];
      state.conversations.sort((a, b) => Number(b.pinned) - Number(a.pinned)); renderConversationList();
    } catch (error) { if (error.status === 401) signedOut(); else toast(error.message); }
  }
  async function previewText(conversation) {
    if (!conversation.last) return "A quiet place to start";
    if (!state.privateKey) return "Encrypted message";
    try {
      const message = { ...conversation.last, conversationId: conversation.id };
      const content = await decryptMessage(message);
      if (content.kind === "attachment") return `↧  ${content.filename || "Attachment"}`;
      return content.text || "Encrypted message";
    } catch { return "Encrypted message"; }
  }
  async function renderConversationList() {
    const host = $("#conversation-list"); $("#chat-count").textContent = state.conversations.length;
    if (!state.conversations.length) { host.innerHTML = `<div class="empty-list">Your own notes will appear here.<br>Find someone by their exact username to start a chat.</div>`; return; }
    host.innerHTML = state.conversations.map(c => {
      const peer = c.peer, title = c.type === "self" ? "My Notes" : (peer?.displayName || peer?.username || "Conversation");
      const av = c.type === "self" ? `<span class="avatar self-avatar">✦</span>` : avatarHtml(peer);
      return `<div class="conversation-row ${c.id === state.activeId ? "active" : ""} ${c.unread ? "unread" : ""}" role="button" tabindex="0" data-conversation="${esc(c.id)}">
        ${av}<span class="conversation-copy"><span class="conversation-title-line"><strong>${esc(title)}</strong><span class="conversation-time">${esc(shortTime(c.last?.createdAt || ""))}</span></span><span class="conversation-preview-line"><span class="conversation-preview" data-preview="${esc(c.id)}">Encrypted message</span>${c.unread ? `<i class="unread-dot"></i>` : ""}</span></span><button class="pin-toggle" type="button" data-pin-conversation="${esc(c.id)}" aria-label="${c.pinned ? "Unpin" : "Pin"} conversation">${c.pinned ? "✦" : "＋"}</button></div>`;
    }).join("");
    for (const c of state.conversations) {
      const node = $(`[data-preview="${CSS.escape(c.id)}"]`); if (node) node.textContent = await previewText(c);
    }
  }
  async function openConversation(id) {
    const conversation = state.conversations.find(c => c.id === id); if (!conversation) return;
    state.activeId = id; state.active = conversation; state.messages = []; state.moreCursor = null; state.reply = null;
    $("#empty-state").hidden = true; $("#chat-view").hidden = false; $("#app-shell").classList.add("mobile-chat-open");
    const isSelf = conversation.type === "self", peer = conversation.peer;
    $("#chat-title").textContent = isSelf ? "My Notes" : (peer?.displayName || peer?.username || "Conversation");
    $("#chat-subtitle").textContent = isSelf ? "A private space for your thoughts" : `@${peer?.username || ""} · End-to-end encrypted`;
    const avatar = $("#peer-avatar"); avatar.innerHTML = isSelf ? "✦" : (peer?.avatar ? `<img src="${esc(peer.avatar)}" alt="">` : esc((peer?.displayName || peer?.username || "?")[0].toLowerCase()));
    avatar.dataset.userId = peer?.id || "";
    const pref = conversation.wallpaper || state.settings.wallpaper || "paper";
    setConversationWallpaper(pref, false);
    $("#messages").innerHTML = `<div class="empty-list">Opening your encrypted conversation…</div>`;
    try {
      const response = await api(`/api/conversations/${encodeURIComponent(id)}/messages`);
      if (state.activeId !== id) return;
      state.messages = response.messages || []; state.moreCursor = response.next; await renderMessages(true); await loadConversations();
    } catch (error) { toast(error.message); }
  }
  async function loadOlder() {
    if (!state.moreCursor || state.loadingOlder || !state.active) return;
    state.loadingOlder = true; const el = $("#message-scroll"), beforeHeight = el.scrollHeight, cursor = state.moreCursor;
    try {
      const response = await api(`/api/conversations/${encodeURIComponent(state.active.id)}/messages?before=${encodeURIComponent(cursor)}`);
      state.messages = [...response.messages, ...state.messages]; state.moreCursor = response.next; await renderMessages(false); el.scrollTop += el.scrollHeight - beforeHeight;
    } catch (error) { toast(error.message); }
    finally { state.loadingOlder = false; }
  }
  async function renderMessages(scrollBottom = false) {
    const host = $("#messages");
    if (!state.messages.length) { host.innerHTML = `<div class="empty-list">This is a lovely place for a first hello.</div>`; return; }
    const fragments = []; let previousDay = "";
    for (const message of state.messages) {
      const day = fullDate(message.createdAt);
      if (day !== previousDay) { fragments.push(`<div class="date-divider">${esc(day)}</div>`); previousDay = day; }
      const own = message.senderId === state.user.id, peer = state.active?.peer;
      let content;
      if (message.deleted) content = { kind: "deleted" };
      else {
        try { content = await decryptMessage(message); }
        catch { content = { kind: "decrypt-error" }; }
      }
      const body = content.kind === "deleted" ? `<span class="deleted-copy">Message removed</span>` : content.kind === "decrypt-error" ? `<span class="decrypt-error">Unable to decrypt on this device</span>` : content.kind === "attachment" ? `<button class="attachment-chip" data-attachment="${esc(message.id)}" type="button"><span class="file-mark">${content.mime?.startsWith("image/") ? "▧" : "↧"}</span><span class="attachment-copy"><strong>${esc(content.filename || "Private attachment")}</strong><small>${esc(formatBytes(content.size || 0))} · Tap to decrypt</small></span></button>` : `<div class="bubble-text">${content.replyTo ? `<div class="reply-quote">↳ ${esc(content.replyText || "Replied message")}</div>` : ""}${esc(content.text || "").replace(/\n/g, "<br>")}</div>`;
      const reactions = (message.reactions || []).map(r => `<button class="reaction-chip ${r.mine ? "mine" : ""}" type="button" data-reaction-message="${esc(message.id)}" data-emoji="${esc(r.emoji)}">${esc(r.emoji)} ${r.count}</button>`).join("");
      const reactionPicker = `<div class="reaction-picker" hidden>${["❤️", "😂", "👍", "😮", "😢", "🔥", "🎉"].map(emoji => `<button type="button" data-react-message="${esc(message.id)}" data-emoji="${emoji}">${emoji}</button>`).join("")}</div>`;
      fragments.push(`<article class="message-row ${own ? "own" : "other"}" data-message="${esc(message.id)}">${!own && !peer?.avatar && state.active?.type !== "self" ? `<span class="message-avatar">${esc((peer?.displayName || "?")[0].toLowerCase())}</span>` : ""}<div class="bubble-wrap"><div class="bubble">${body}<div class="bubble-meta"><span>${esc(shortTime(message.createdAt))}</span>${message.editedAt ? `<span class="edited-label">edited</span>` : ""}${own ? `<span aria-label="sent">✓</span>` : ""}</div></div>${reactions ? `<div class="reaction-list">${reactions}</div>` : ""}<div class="bubble-actions"><button class="mini-action" type="button" data-action="react" aria-label="React">☺</button><button class="mini-action" type="button" data-action="reply" aria-label="Reply">↶</button>${own && !message.deleted ? `<button class="mini-action" type="button" data-action="edit" aria-label="Edit">✎</button><button class="mini-action" type="button" data-action="delete" aria-label="Delete">×</button>` : ""}</div>${reactionPicker}</div></article>`);
    }
    host.innerHTML = fragments.join("");
    if (scrollBottom) $("#message-scroll").scrollTop = $("#message-scroll").scrollHeight;
  }
  function formatBytes(n) { if (n < 1024) return `${n} B`; if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`; return `${(n / 1024 / 1024).toFixed(1)} MB`; }
  async function sendContent(content) {
    if (!state.active || !state.privateKey) throw new Error("Unlock this device to send messages.");
    const payload = await encryptPayload(state.active, content);
    const result = await api(`/api/conversations/${encodeURIComponent(state.active.id)}/messages`, { method: "POST", body: JSON.stringify({ payload }) });
    state.messages.push(result.message); await renderMessages(true); await loadConversations();
  }
  async function sendMessage(event) {
    event.preventDefault(); const input = $("#message-input"), text = input.value.trim(); if (!text) return;
    input.disabled = true;
    try {
      let content = { kind: "text", text };
      if (state.reply) content = { ...content, replyTo: state.reply.id, replyText: state.reply.text };
      await sendContent(content); input.value = ""; input.style.height = "37px"; clearReply();
    } catch (error) { toast(error.message); }
    finally { input.disabled = false; input.focus(); }
  }
  function clearReply() { state.reply = null; $("#reply-preview").hidden = true; $("#reply-preview").innerHTML = ""; }
  async function uploadAndSend(file) {
    if (!file || !state.active) return;
    try { toast("Encrypting your attachment…"); const content = await encryptAttachment(file); await sendContent(content); }
    catch (error) { toast(error.message); }
    finally { $("#attachment-input").value = ""; }
  }
  async function toggleReaction(messageId, emoji) {
    try {
      const result = await api(`/api/messages/${encodeURIComponent(messageId)}/reactions`, { method: "POST", body: JSON.stringify({ emoji }) });
      const message = state.messages.find(m => m.id === messageId); if (message) message.reactions = result.reactions;
      await renderMessages(false);
    } catch (error) { toast(error.message); }
  }
  async function editMessage(messageId) {
    const message = state.messages.find(m => m.id === messageId); if (!message) return;
    try {
      const old = await decryptMessage(message); if (old.kind !== "text") return toast("Only text messages can be edited.");
      const value = prompt("Edit your message", old.text); if (value === null || !value.trim()) return;
      const next = { ...old, text: value.trim() }, payload = await encryptPayload(state.active, next);
      const result = await api(`/api/messages/${encodeURIComponent(messageId)}`, { method: "PATCH", body: JSON.stringify({ payload }) });
      state.messages = state.messages.map(m => m.id === messageId ? result.message : m); await renderMessages(false);
    } catch (error) { toast(error.message); }
  }
  async function deleteMessage(messageId) {
    if (!confirm("Remove this message for everyone in the conversation?")) return;
    try { await api(`/api/messages/${encodeURIComponent(messageId)}`, { method: "DELETE" }); const m = state.messages.find(x => x.id === messageId); if (m) m.deleted = true; await renderMessages(false); }
    catch (error) { toast(error.message); }
  }
  async function openSearch(username) {
    try {
      const result = await api(`/api/conversations/direct`, { method: "POST", body: JSON.stringify({ username }) });
      await loadConversations(); await openConversation(result.conversationId); $("#user-search").value = ""; $("#search-result").hidden = true;
    } catch (error) { toast(error.message); }
  }
  let searchTimeout;
  async function searchUsername() {
    clearTimeout(searchTimeout); const input = $("#user-search"), term = input.value.trim(), host = $("#search-result");
    if (!term) { host.hidden = true; return; }
    if (term.length < 3 || !/^@?[a-zA-Z0-9_]{3,24}$/.test(term)) { host.hidden = false; host.innerHTML = `<div class="search-empty">Use one exact username (letters, numbers, and underscores).</div>`; return; }
    searchTimeout = setTimeout(async () => {
      try {
        const result = await api(`/api/users/search?username=${encodeURIComponent(term.replace(/^@/, ""))}`);
        if (input.value.trim() !== term) return;
        host.hidden = false;
        if (!result.user) host.innerHTML = `<div class="search-empty">No exact match for <strong>@${esc(term.replace(/^@/, ""))}</strong>.</div>`;
        else host.innerHTML = `<button class="search-result-row" type="button" data-open-username="${esc(result.user.username)}">${avatarHtml(result.user)}<span class="search-result-copy"><strong>${esc(result.user.displayName)}</strong><small>@${esc(result.user.username)}</small></span><span class="search-result-arrow">↗</span></button>`;
      } catch (error) { host.hidden = false; host.innerHTML = `<div class="search-empty">${esc(error.message)}</div>`; }
    }, 260);
  }
  async function handleIncoming(message) {
    if (!message) return;
    if (message.seq) state.eventCursor = Math.max(state.eventCursor || 0, message.seq);
    if (message.senderId !== state.user.id && message.conversationId !== state.activeId && document.hidden && state.settings.notifications !== false && "Notification" in window && Notification.permission === "granted") {
      const conversation = state.conversations.find(c => c.id === message.conversationId);
      new Notification(conversation?.title || "A new message", { body: "An encrypted message is waiting for you." });
    }
    const index = state.messages.findIndex(m => m.id === message.id);
    if (index >= 0) state.messages[index] = message;
    else if (message.conversationId === state.activeId) state.messages.push(message);
    await loadConversations();
    if (message.conversationId === state.activeId) await renderMessages(true);
  }
  async function pollEvents() {
    if (!state.user || state.polling) return;
    state.polling = true;
    try {
      const path = state.eventCursor === null ? "/api/events/poll" : `/api/events/poll?after=${encodeURIComponent(state.eventCursor)}`;
      const result = await api(path);
      state.eventCursor = result.next;
      for (const message of result.messages || []) await handleIncoming(message);
    } catch (error) { if (error.status === 401) signedOut(); }
    finally { state.polling = false; }
  }
  async function startEvents() {
    state.eventSource?.close(); state.eventSource = null; clearInterval(state.pollTimer); state.pollTimer = null;
    if (!state.transport) {
      try { state.transport = (await api("/api/health")).realtime || "sse"; }
      catch { state.transport = "sse"; }
    }
    if (state.transport === "poll") {
      await pollEvents(); state.pollTimer = setInterval(pollEvents, 2200); return;
    }
    state.eventSource = new EventSource("/api/events");
    state.eventSource.onmessage = async event => {
      try { await handleIncoming(JSON.parse(event.data).message); }
      catch { /* The next fetch restores the conversation state. */ }
    };
    state.eventSource.addEventListener("reconnect", async () => { state.eventSource?.close(); if (state.activeId) await openConversation(state.activeId); startEvents(); });
    state.eventSource.onerror = () => { /* EventSource reconnects automatically. */ };
  }
  async function reportTyping() {
    if (!state.active || Date.now() - state.lastType < 1000) return;
    state.lastType = Date.now(); api(`/api/conversations/${encodeURIComponent(state.active.id)}/typing`, { method: "POST", body: "{}" }).catch(() => {});
  }
  async function pollTyping() {
    if (!state.active || state.active.type === "self") return;
    try {
      const result = await api(`/api/conversations/${encodeURIComponent(state.active.id)}/typing`);
      const el = $("#typing-indicator"); el.hidden = !result.typing.length;
      el.innerHTML = result.typing.length ? `${esc(result.typing[0])} is typing<span class="typing-dots"> ···</span>` : "";
    } catch {}
  }

  function populateSettings() {
    $("#settings-display").value = state.user.displayName; $("#settings-username").value = state.user.username; $("#settings-status").value = state.user.status || "";
    $("#theme-select").value = state.settings.theme || "system"; $("#font-size-select").value = String(state.settings.fontSize || 16);
    $("#online-toggle").checked = state.settings.onlineVisible !== false; $("#notification-toggle").checked = state.settings.notifications !== false;
    $$(".wallpaper-choice").forEach(button => button.classList.toggle("selected", button.dataset.wallpaper === (state.settings.wallpaper || "paper")));
  }
  function showSettingsPage(name) {
    $$("[data-settings-page]").forEach(page => page.hidden = page.dataset.settingsPage !== name);
    $$("[data-settings-section]").forEach(button => button.classList.toggle("active", button.dataset.settingsSection === name));
  }
  async function saveSetting(key, value) {
    try { const result = await api("/api/settings", { method: "PATCH", body: JSON.stringify({ [key]: value }) }); state.settings = result.settings; applySettings(); }
    catch (error) { toast(error.message); }
  }
  async function setConversationWallpaper(value, persist = true) {
    const scroll = $("#message-scroll"); ["paper", "sage", "sky", "night"].forEach(name => scroll.classList.toggle(`wallpaper-${name}`, name === value));
    state.active.wallpaper = value;
    if (persist) {
      try { await api(`/api/conversations/${encodeURIComponent(state.active.id)}/settings`, { method: "PATCH", body: JSON.stringify({ wallpaper: value }) }); }
      catch (error) { toast(error.message); }
    }
  }
  function cycleWallpaper() {
    if (!state.active) return;
    const options = ["paper", "sage", "sky", "night"], next = options[(options.indexOf(state.active.wallpaper || state.settings.wallpaper || "paper") + 1) % options.length];
    setConversationWallpaper(next, true); toast(`Chat background: ${next}`);
  }
  async function showProfile(user) {
    if (!user) return;
    let online = false;
    try { const result = await api(`/api/users/${encodeURIComponent(user.id)}`); online = result.online; user = result.user; } catch {}
    $("#profile-content").innerHTML = `<div class="profile-view">${avatarHtml(user)}<h2>${esc(user.displayName)}</h2><span class="profile-handle">@${esc(user.username)}</span>${user.status ? `<p>${esc(user.status)}</p>` : ""}<span class="profile-online">${online ? "● Online recently" : "Private profile"}</span><button class="primary-button" id="profile-message" type="button">Open conversation <span>↗</span></button></div>`;
    $("#profile-dialog").showModal();
    $("#profile-message").onclick = async () => { $("#profile-dialog").close(); await openSearch(user.username); };
  }
  async function saveProfile(event) {
    event.preventDefault();
    try {
      const result = await api("/api/profile", { method: "PATCH", body: JSON.stringify({ displayName: $("#settings-display").value.trim(), username: $("#settings-username").value.trim(), status: $("#settings-status").value.trim() }) });
      state.user = { ...state.user, ...result.user }; updateCurrentProfile(); toast("Profile saved"); await loadConversations();
    } catch (error) { toast(error.message); }
  }
  async function updatePassword(event) {
    event.preventDefault();
    const current = $("#current-password").value, next = $("#new-password").value;
    if (next.length < 12) return toast("Use a password with at least 12 characters.");
    try {
      const bundle = await wrapPrivateKey(state.privateKey, next);
      await api("/api/account/password", { method: "POST", body: JSON.stringify({ currentPassword: current, newPassword: next, encryptedPrivateKey: bundle }) });
      $("#password-form").reset(); toast("Password and encrypted key updated");
    } catch (error) { toast(error.message); }
  }
  async function uploadAvatar(file) {
    if (!file) return;
    try {
      const form = new FormData(); form.append("file", file);
      const result = await api("/api/profile/avatar", { method: "POST", body: form });
      state.user.avatar = result.avatar; updateCurrentProfile(); toast("Profile picture updated"); await loadConversations();
    } catch (error) { toast(error.message); }
    finally { $("#profile-file").value = ""; }
  }
  async function pinConversation(id) {
    try { const result = await api(`/api/conversations/${encodeURIComponent(id)}/pin`, { method: "POST", body: "{}" }); const c = state.conversations.find(x => x.id === id); if (c) c.pinned = result.pinned; await loadConversations(); }
    catch (error) { toast(error.message); }
  }
  async function signedOut() {
    state.eventSource?.close(); state.eventSource = null; clearInterval(state.pollTimer); state.pollTimer = null; state.user = null; state.privateKey = null; state.messages = []; state.conversations = [];
    $("#settings-dialog").close(); $("#unlock-dialog").close(); $("#app-shell").classList.remove("mobile-chat-open"); showAuth("login");
  }

  $("#tab-sign-in").addEventListener("click", () => showAuth("login"));
  $("#tab-create").addEventListener("click", () => showAuth("register"));
  $("#auth-form").addEventListener("submit", startAuth);
  $("#toggle-password").addEventListener("click", () => { const p = $("#password"); p.type = p.type === "password" ? "text" : "password"; $("#toggle-password").textContent = p.type === "password" ? "Show" : "Hide"; });
  $("#otp-form").addEventListener("submit", completeOtp);
  $("#otp-back").addEventListener("click", () => { clearInterval(state.resendTimer); state.pendingPassword = ""; showAuth(state.mode); });
  $("#resend-button").addEventListener("click", resendCode);
  const otpInputs = $$(".otp-inputs input");
  otpInputs.forEach((input, index) => {
    input.addEventListener("input", () => { input.value = input.value.replace(/\D/g, "").slice(-1); if (input.value && index < 5) otpInputs[index + 1].focus(); if (otpInputs.every(i => i.value)) $("#otp-form").requestSubmit(); });
    input.addEventListener("keydown", event => { if (event.key === "Backspace" && !input.value && index > 0) otpInputs[index - 1].focus(); if (event.key === "ArrowLeft" && index > 0) otpInputs[index - 1].focus(); if (event.key === "ArrowRight" && index < 5) otpInputs[index + 1].focus(); });
    input.addEventListener("paste", event => { const digits = event.clipboardData.getData("text").replace(/\D/g, "").slice(0, 6); if (digits.length) { event.preventDefault(); otpInputs.forEach((el, i) => el.value = digits[i] || ""); otpInputs[Math.min(digits.length, 5)].focus(); if (digits.length === 6) $("#otp-form").requestSubmit(); } });
  });
  $("#unlock-form").addEventListener("submit", unlockSession);
  $("#open-settings").addEventListener("click", () => { populateSettings(); showSettingsPage("account"); $("#settings-dialog").showModal(); });
  $("#current-avatar").addEventListener("click", () => { populateSettings(); showSettingsPage("account"); $("#settings-dialog").showModal(); });
  $$("[data-settings-section]").forEach(button => button.addEventListener("click", () => showSettingsPage(button.dataset.settingsSection)));
  $("#profile-form").addEventListener("submit", saveProfile);
  $("#password-form").addEventListener("submit", updatePassword);
  $("#profile-file").addEventListener("change", event => uploadAvatar(event.target.files[0]));
  $("#theme-select").addEventListener("change", event => saveSetting("theme", event.target.value));
  $("#font-size-select").addEventListener("change", event => saveSetting("fontSize", Number(event.target.value)));
  $("#online-toggle").addEventListener("change", event => saveSetting("onlineVisible", event.target.checked));
  $("#notification-toggle").addEventListener("change", async event => {
    if (event.target.checked && "Notification" in window && Notification.permission === "default") await Notification.requestPermission();
    if (event.target.checked && (!("Notification" in window) || Notification.permission !== "granted")) { event.target.checked = false; return toast("Allow browser notifications to turn this on."); }
    saveSetting("notifications", event.target.checked);
  });
  $$(".wallpaper-choice").forEach(button => button.addEventListener("click", () => { $$(".wallpaper-choice").forEach(b => b.classList.toggle("selected", b === button)); saveSetting("wallpaper", button.dataset.wallpaper); if (state.active) setConversationWallpaper(button.dataset.wallpaper, false); }));
  $("#logout-button").addEventListener("click", async () => { try { await api("/api/auth/logout", { method: "POST", body: "{}" }); } catch {} await signedOut(); });
  $("#search-form").addEventListener("submit", event => { event.preventDefault(); const result = $("#search-result button[data-open-username]"); if (result) openSearch(result.dataset.openUsername); });
  $("#user-search").addEventListener("input", searchUsername);
  $("#user-search").addEventListener("focus", searchUsername);
  $("#search-result").addEventListener("click", event => { const button = event.target.closest("[data-open-username]"); if (button) openSearch(button.dataset.openUsername); });
  $("#conversation-list").addEventListener("click", event => { const pin = event.target.closest("[data-pin-conversation]"); if (pin) { event.stopPropagation(); pinConversation(pin.dataset.pinConversation); return; } const row = event.target.closest("[data-conversation]"); if (row) openConversation(row.dataset.conversation); });
  $("#conversation-list").addEventListener("keydown", event => { const row = event.target.closest("[data-conversation]"); if (row && (event.key === "Enter" || event.key === " ")) { event.preventDefault(); openConversation(row.dataset.conversation); } });
  $("#mobile-back").addEventListener("click", () => $("#app-shell").classList.remove("mobile-chat-open"));
  $("#chat-options").addEventListener("click", cycleWallpaper);
  $("#peer-avatar").addEventListener("click", () => { if (state.active?.peer) showProfile(state.active.peer); else toast("Your Notes are only visible to you."); });
  $("#composer-form").addEventListener("submit", sendMessage);
  $("#message-input").addEventListener("input", event => { const input = event.target; input.style.height = "auto"; input.style.height = `${Math.min(input.scrollHeight, 120)}px`; reportTyping(); clearTimeout(state.typingTimer); state.typingTimer = setTimeout(pollTyping, 600); });
  $("#message-input").addEventListener("keydown", event => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); $("#composer-form").requestSubmit(); } });
  $("#attachment-button").addEventListener("click", () => $("#attachment-input").click());
  $("#attachment-input").addEventListener("change", event => uploadAndSend(event.target.files[0]));
  const emojiPicker = document.createElement("div"); emojiPicker.className = "emoji-picker"; emojiPicker.hidden = true; emojiPicker.innerHTML = ["😊", "😂", "🥹", "❤️", "👍", "✨", "🥰", "🎉", "🌿", "☕", "👋", "🔥"].map(emoji => `<button type="button">${emoji}</button>`).join(""); $("#composer-form").append(emojiPicker);
  $("#emoji-button").addEventListener("click", () => emojiPicker.hidden = !emojiPicker.hidden);
  emojiPicker.addEventListener("click", event => { if (event.target.tagName !== "BUTTON") return; const input = $("#message-input"); input.value += event.target.textContent; input.focus(); input.dispatchEvent(new Event("input", { bubbles: true })); emojiPicker.hidden = true; });
  $("#messages").addEventListener("click", async event => {
    const attachmentButton = event.target.closest("[data-attachment]"); if (attachmentButton) { const msg = state.messages.find(m => m.id === attachmentButton.dataset.attachment); if (msg) try { await decryptAttachment(await decryptMessage(msg), attachmentButton); } catch { toast("Could not decrypt this attachment."); } return; }
    const pickerBtn = event.target.closest("[data-react-message]"); if (pickerBtn) { await toggleReaction(pickerBtn.dataset.reactMessage, pickerBtn.dataset.emoji); return; }
    const chip = event.target.closest("[data-reaction-message]"); if (chip) { await toggleReaction(chip.dataset.reactionMessage, chip.dataset.emoji); return; }
    const row = event.target.closest("[data-message]"); if (!row) return;
    const action = event.target.closest("[data-action]")?.dataset.action, messageId = row.dataset.message;
    if (action === "react") { const picker = $(".reaction-picker", row); picker.hidden = !picker.hidden; }
    else if (action === "reply") { const msg = state.messages.find(m => m.id === messageId); try { const c = await decryptMessage(msg); state.reply = { id: msg.id, text: c.text || c.filename || "Attachment" }; $("#reply-preview").innerHTML = `<span></span><div><strong>Replying to ${msg.senderId === state.user.id ? "yourself" : esc(state.active.peer?.displayName || "them")}</strong><p>${esc(state.reply.text)}</p></div><button class="reply-cancel" type="button" aria-label="Cancel reply">×</button>`; $("#reply-preview").hidden = false; $("#message-input").focus(); } catch { toast("Could not prepare this reply."); } }
    else if (action === "edit") editMessage(messageId); else if (action === "delete") deleteMessage(messageId);
  });
  $("#reply-preview").addEventListener("click", event => { if (event.target.closest(".reply-cancel")) clearReply(); });
  $("#message-scroll").addEventListener("scroll", () => { if ($("#message-scroll").scrollTop < 48) loadOlder(); });
  $("#mobile-new-chat").addEventListener("click", () => $("#user-search").focus());
  document.addEventListener("click", event => { if (!event.target.closest("#search-form")) $("#search-result").hidden = true; if (!event.target.closest("#emoji-button, .emoji-picker")) emojiPicker.hidden = true; });
  setInterval(pollTyping, 2600);
  matchMedia("(prefers-color-scheme: dark)").addEventListener?.("change", () => { if (state.settings.theme === "system") applySettings(); });
  boot();
})();
