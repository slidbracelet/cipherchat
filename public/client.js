const joinForm = document.querySelector("#join-form");
const chatPanel = document.querySelector("#chat-panel");
const messagesPanel = document.querySelector("#messages");
const presenceLabel = document.querySelector("#presence");
const chatError = document.querySelector("#chat-error");
const messageInput = document.querySelector("#message-input");
const messageForm = document.querySelector("#message-form");
const aiButton = document.querySelector("#ask-ai-button");
const aiConsent = document.querySelector("#ai-consent");

const encoder = new TextEncoder();
const decoder = new TextDecoder();
let encryptionKey;
let nickname;
let hasMessages = false;
let activeRoom;
let clientId;
let messageCursor = 0;
let polling = false;
let pollAbortController;

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function deriveEncryptionKey(passphrase, room) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: encoder.encode(`cipherchat-room-v1:${room}`),
      iterations: 310_000,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptMessage(text, sender, kind = "message") {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const payload = encoder.encode(JSON.stringify({
    text,
    sender,
    kind,
    sentAt: new Date().toISOString(),
  }));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, encryptionKey, payload);
  return {
    type: "message",
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

async function decryptMessage(message) {
  const cleartext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(message.iv) },
    encryptionKey,
    base64ToBytes(message.ciphertext),
  );
  return JSON.parse(decoder.decode(cleartext));
}

function showError(message) {
  chatError.textContent = message;
}

function addSystemMessage(text) {
  if (!hasMessages) {
    messagesPanel.replaceChildren();
    hasMessages = true;
  }
  const note = document.createElement("p");
  note.className = "empty-state";
  note.textContent = text;
  messagesPanel.append(note);
  messagesPanel.scrollTop = messagesPanel.scrollHeight;
}

function renderMessage(message) {
  if (message && typeof message.text === "string" && typeof message.sender === "string") {
    if (!hasMessages) {
      messagesPanel.replaceChildren();
      hasMessages = true;
    }

    const article = document.createElement("article");
    const isAi = message.kind === "assistant";
    article.className = `message${message.sender === nickname ? " own" : ""}${isAi ? " ai" : ""}`;
    const meta = document.createElement("div");
    meta.className = "message-meta";
    const sender = document.createElement("strong");
    sender.textContent = isAi ? "AI assistant" : message.sender;
    const time = document.createElement("time");
    const date = new Date(message.sentAt);
    time.dateTime = Number.isNaN(date.getTime()) ? "" : date.toISOString();
    time.textContent = Number.isNaN(date.getTime())
      ? ""
      : date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    const text = document.createElement("p");
    text.textContent = message.text;
    meta.append(sender, time);
    article.append(meta, text);
    messagesPanel.append(article);
    messagesPanel.scrollTop = messagesPanel.scrollHeight;
    return;
  }

  showError("A message could not be decrypted. Check that everyone is using the same passphrase.");
}

async function postJson(path, payload) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || `Server returned HTTP ${response.status}.`);
  return result;
}

async function pollRoom() {
  const room = activeRoom;
  const currentClientId = clientId;
  let cursor = messageCursor;
  pollAbortController = new AbortController();
  const { signal } = pollAbortController;
  polling = true;
  while (polling && !signal.aborted) {
    const query = new URLSearchParams({
      room,
      after: String(cursor),
    });
    try {
      const response = await fetch(`/api/poll?${query}`, {
        headers: { "X-Chat-Client": currentClientId },
        signal,
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || `Server returned HTTP ${response.status}.`);
      if (signal.aborted) break;
      presenceLabel.textContent = `${result.count} ${result.count === 1 ? "person" : "people"} in this room`;
      if (result.missed) {
        addSystemMessage("Some encrypted messages could not be delivered while you were disconnected.");
      }
      for (const entry of result.messages) {
        if (signal.aborted) break;
        if (!Number.isInteger(entry.sequence) || entry.sequence <= cursor) continue;
        try {
          renderMessage(await decryptMessage(entry.envelope));
        } catch {
          renderMessage(null);
        }
        if (signal.aborted) break;
        cursor = entry.sequence;
        messageCursor = cursor;
      }
    } catch (error) {
      if (!polling || signal.aborted) break;
      showError(error instanceof TypeError ? "Lost connection to the chat server. Reconnecting…" : error.message);
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
  }
}

async function sendEncryptedMessage(text, kind = "message") {
  const encrypted = await encryptMessage(text, nickname, kind);
  if (encoder.encode(JSON.stringify(encrypted)).byteLength > 30 * 1024) {
    throw new Error("This message is too long to send. Shorten it and try again.");
  }
  await postJson("/api/send", { room: activeRoom, clientId, ...encrypted });
}

joinForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submitButton = joinForm.querySelector('button[type="submit"]');
  const errorLabel = document.querySelector("#join-error");
  errorLabel.textContent = "";

  if (!window.crypto?.subtle) {
    errorLabel.textContent = "This browser does not support secure encryption. Use a current browser over HTTPS.";
    return;
  }

  const formData = new FormData(joinForm);
  const room = String(formData.get("room")).trim();
  const passphrase = String(formData.get("passphrase"));
  const enteredName = String(formData.get("nickname")).trim();
  if (passphrase.length < 12) {
    errorLabel.textContent = "Choose a passphrase with at least 12 characters.";
    return;
  }

  submitButton.disabled = true;
  submitButton.textContent = "Preparing secure room…";
  try {
    encryptionKey = await deriveEncryptionKey(passphrase, room);
    nickname = enteredName;
    activeRoom = room;
    document.querySelector("#passphrase").value = "";
    document.querySelector("#active-room").textContent = room;
    joinForm.hidden = true;
    document.querySelector(".intro").hidden = true;
    chatPanel.hidden = false;
    addSystemMessage("You’re in. Messages are encrypted on your device and are not saved by the server.");
    const result = await postJson("/api/join", { room });
    clientId = result.clientId;
    messageCursor = result.cursor;
    presenceLabel.textContent = `${result.count} ${result.count === 1 ? "person" : "people"} in this room`;
    pollRoom();
  } catch (error) {
    encryptionKey = undefined;
    nickname = undefined;
    activeRoom = undefined;
    joinForm.hidden = false;
    document.querySelector(".intro").hidden = false;
    chatPanel.hidden = true;
    hasMessages = false;
    messagesPanel.replaceChildren();
    errorLabel.textContent = error.message || "Could not set up encryption. Please try again.";
  } finally {
    submitButton.disabled = false;
    submitButton.innerHTML = 'Enter private room <span aria-hidden="true">→</span>';
  }
});

messageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = messageInput.value.trim();
  if (!text) return;
  showError("");
  try {
    await sendEncryptedMessage(text);
    messageInput.value = "";
  } catch (error) {
    showError(error.message);
  }
});

async function askAi(text) {
  if (!aiConsent.checked) {
    showError("Check the AI privacy consent before sending a prompt.");
    return;
  }

  const endpointInput = document.querySelector("#ai-endpoint");
  const modelInput = document.querySelector("#ai-model");
  const keyInput = document.querySelector("#ai-key");
  let endpoint;
  try {
    endpoint = new URL(endpointInput.value);
  } catch {
    showError("Enter a valid AI provider URL.");
    return;
  }
  if (
    endpoint.protocol !== "https:" &&
    !(endpoint.protocol === "http:" && ["localhost", "127.0.0.1"].includes(endpoint.hostname))
  ) {
    showError("AI providers must use HTTPS, except local providers on this device.");
    return;
  }
  if (!modelInput.value.trim()) {
    showError("Enter an AI model in Configure AI provider.");
    return;
  }

  aiButton.disabled = true;
  showError("");
  const headers = { "Content-Type": "application/json" };
  if (keyInput.value.trim()) headers.Authorization = `Bearer ${keyInput.value.trim()}`;
  try {
    const response = await fetch(endpoint.href, {
      method: "POST",
      headers,
      body: JSON.stringify({
        model: modelInput.value.trim(),
        messages: [{ role: "user", content: text }],
      }),
    });
    if (!response.ok) {
      throw new Error(`AI provider returned HTTP ${response.status}. Check the endpoint, model, and API key.`);
    }
    const result = await response.json();
    const answer = result.choices?.[0]?.message?.content;
    if (typeof answer !== "string" || !answer.trim()) {
      throw new Error("The AI provider returned an empty or unsupported response.");
    }
    await sendEncryptedMessage(answer.trim(), "assistant");
  } catch (error) {
    showError(error instanceof TypeError
      ? "Could not reach the AI provider. Check its URL and browser CORS settings."
      : error.message);
  } finally {
    aiButton.disabled = false;
  }
}

aiButton.addEventListener("click", async () => {
  const text = messageInput.value.trim();
  if (!text) {
    showError("Write a message first, then choose Ask AI.");
    return;
  }
  await askAi(text);
});

document.querySelector("#leave-button").addEventListener("click", () => {
  polling = false;
  if (pollAbortController) pollAbortController.abort();
  if (activeRoom && clientId) {
    postJson("/api/leave", { room: activeRoom, clientId })
      .catch((error) => { document.querySelector("#join-error").textContent = error.message; });
  }
  encryptionKey = undefined;
  nickname = undefined;
  activeRoom = undefined;
  clientId = undefined;
  messageCursor = 0;
  hasMessages = false;
  messagesPanel.replaceChildren();
  joinForm.reset();
  joinForm.hidden = false;
  document.querySelector(".intro").hidden = false;
  chatPanel.hidden = true;
  document.querySelector("#join-error").textContent = "";
  showError("");
});

window.addEventListener("pagehide", () => {
  if (!activeRoom || !clientId) return;
  const body = new Blob(
    [JSON.stringify({ room: activeRoom, clientId })],
    { type: "application/json" },
  );
  navigator.sendBeacon("/api/leave", body);
});
