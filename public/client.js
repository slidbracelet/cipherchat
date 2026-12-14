const authView = document.querySelector("#auth-view");
const workspace = document.querySelector("#workspace");
const messagesPanel = document.querySelector("#messages");
const chatError = document.querySelector("#chat-error");
const messageInput = document.querySelector("#message-input");
const messageForm = document.querySelector("#message-form");
const sendButton = document.querySelector("#send-button");
const aiButton = document.querySelector("#ask-ai-button");
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const PRIVATE_KEY_ITERATIONS = 310_000;

let currentUser;
let privateKey;
let friends = [];
let chats = [];
let activeChat;
let activeChatKey;
let messageCursor = 0;
let pollTimer;
let loadingMessages = false;
let passwordResetToken = "";

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function showError(element, message) {
  element.textContent = message || "";
}

function showAuthPage(page) {
  document.querySelector("#login-page").hidden = page !== "login";
  document.querySelector("#register-page").hidden = page !== "register";
}

document.querySelector("#show-register").addEventListener("click", (event) => {
  event.preventDefault();
  showAuthPage("register");
});
document.querySelector("#show-login").addEventListener("click", (event) => {
  event.preventDefault();
  showAuthPage("login");
});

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

async function getJson(path) {
  const response = await fetch(path);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || `Server returned HTTP ${response.status}.`);
  return result;
}

async function derivePasswordKey(password, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PRIVATE_KEY_ITERATIONS,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function makeAccountKeys(password) {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const publicKey = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const privateBytes = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrappingKey = await derivePasswordKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrappingKey, privateBytes);
  return {
    publicKey,
    privateKeyEnvelope: {
      ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
      iv: bytesToBase64(iv),
      salt: bytesToBase64(salt),
    },
  };
}

async function unlockPrivateKey(user, password) {
  const envelope = user.privateKeyEnvelope;
  const wrappingKey = await derivePasswordKey(password, base64ToBytes(envelope.salt));
  let clearPrivateKey;
  try {
    clearPrivateKey = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(envelope.iv) },
      wrappingKey,
      base64ToBytes(envelope.ciphertext),
    );
  } catch (error) {
    if (error.name === "OperationError") {
      throw new Error("This password cannot unlock the private key. Accounts created with a different encryption passphrase may not be accessible.");
    }
    throw error;
  }
  return crypto.subtle.importKey(
    "pkcs8",
    clearPrivateKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
}

async function deriveWrapKey(remotePublicJwk, context) {
  const remotePublicKey = await crypto.subtle.importKey(
    "jwk",
    remotePublicJwk,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "ECDH", public: remotePublicKey },
    privateKey,
    256,
  );
  const material = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: encoder.encode(`cipherchat-key-v1:${context}`),
      info: encoder.encode("conversation-key-wrap"),
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapConversationKey(rawKey, member, context) {
  const key = await deriveWrapKey(member.publicKey, context);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, rawKey);
  return {
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

async function newConversationKey(members, context) {
  const contentKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const rawKey = await crypto.subtle.exportKey("raw", contentKey);
  const keyEnvelopes = {};
  for (const member of members) {
    keyEnvelopes[String(member.id)] = await wrapConversationKey(rawKey, member, context);
  }
  return { keyEnvelopes };
}

async function unwrapConversationKey(chat) {
  if (!chat.keyEnvelope) throw new Error("The encrypted conversation key is missing.");
  const wrappingKey = await deriveWrapKey(
    chat.keyEnvelope.senderPublicKey,
    chat.keyContext,
  );
  const rawKey = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(chat.keyEnvelope.iv) },
    wrappingKey,
    base64ToBytes(chat.keyEnvelope.ciphertext),
  );
  return crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptMessage(text, kind = "message") {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const payload = encoder.encode(JSON.stringify({
    text,
    kind,
    sender: currentUser.username,
    senderId: currentUser.id,
    sentAt: new Date().toISOString(),
  }));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(String(activeChat.id)) },
    activeChatKey,
    payload,
  );
  return {
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

async function decryptMessage(message, key, chatId) {
  const cleartext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: base64ToBytes(message.iv),
      additionalData: encoder.encode(String(chatId)),
    },
    key,
    base64ToBytes(message.ciphertext),
  );
  return JSON.parse(decoder.decode(cleartext));
}

function addSystemMessage(text) {
  if (messagesPanel.childElementCount === 0) {
    const note = document.createElement("p");
    note.className = "empty-state";
    note.textContent = text;
    messagesPanel.append(note);
  }
}

function renderMessage(message) {
  messagesPanel.querySelector(".empty-state")?.remove();
  const article = document.createElement("article");
  const isAi = message.kind === "assistant";
  article.className = `message${message.senderId === currentUser.id ? " own" : ""}${isAi ? " ai" : ""}`;
  const meta = document.createElement("div");
  meta.className = "message-meta";
  const sender = document.createElement("strong");
  sender.textContent = isAi ? (currentUser.aiName || "Your AI") : message.sender;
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
}

function clearPolling() {
  if (pollTimer) window.clearInterval(pollTimer);
  pollTimer = undefined;
  loadingMessages = false;
}

function setComposerEnabled(enabled) {
  messageInput.disabled = !enabled;
  sendButton.disabled = !enabled;
  aiButton.disabled = !enabled || activeChat?.type !== "ai";
  messageInput.placeholder = enabled ? "Write a message…" : "Choose a conversation…";
}

async function loadMessages(chatId, initial = false) {
  if (loadingMessages || !activeChat || activeChat.id !== chatId) return;
  const chat = activeChat;
  const key = activeChatKey;
  const cursor = initial ? 0 : messageCursor;
  loadingMessages = true;
  try {
    const query = new URLSearchParams({ chatId: String(chatId), after: String(cursor) });
    const result = await getJson(`/api/chats/messages?${query}`);
    if (activeChat !== chat || activeChatKey !== key) return;
    for (const entry of result.messages) {
      if (entry.id <= messageCursor && !initial) continue;
      try {
        renderMessage(await decryptMessage(entry, key, chatId));
      } catch {
        showError(chatError, "A message could not be decrypted. The conversation key may be unavailable.");
      }
      messageCursor = Math.max(messageCursor, entry.id);
    }
    if (initial && result.messages.length === 0) {
      messagesPanel.replaceChildren();
      addSystemMessage("This conversation is end-to-end encrypted. Only its members have the key.");
    }
  } catch (error) {
    showError(chatError, error.message);
  } finally {
    loadingMessages = false;
  }
}

async function openChat(chat) {
  clearPolling();
  activeChat = chat;
  messageCursor = 0;
  showError(chatError, "");
  messagesPanel.replaceChildren();
  document.querySelector("#active-chat-title").textContent =
    chat.type === "direct" ? chat.name : (chat.name || "Your AI");
  document.querySelector("#active-chat-subtitle").textContent =
    chat.type === "ai" ? "Private AI conversation · prompts are shared only when you choose Ask AI" : "End-to-end encrypted conversation";
  document.querySelector("#ai-settings").hidden = chat.type !== "ai";
  document.querySelector("#ai-name").value = currentUser.aiName || "Your AI";
  try {
    activeChatKey = await unwrapConversationKey(chat);
    setComposerEnabled(true);
    await loadMessages(chat.id, true);
    pollTimer = window.setInterval(() => loadMessages(chat.id), 1500);
    renderChatList();
  } catch (error) {
    activeChatKey = undefined;
    setComposerEnabled(false);
    showError(chatError, error.message);
  }
}

function renderChatList() {
  const container = document.querySelector("#chat-list");
  container.replaceChildren();
  for (const chat of chats) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `chat-list-item${activeChat?.id === chat.id ? " selected" : ""}`;
    button.textContent = chat.type === "direct"
      ? chat.name
      : (chat.name || (chat.type === "ai" ? "Your AI" : "Group"));
    button.addEventListener("click", () => openChat(chat));
    container.append(button);
  }
}

async function refreshWorkspace() {
  const [friendResult, requestResult, chatResult] = await Promise.all([
    getJson("/api/friends"),
    getJson("/api/friend-requests"),
    getJson("/api/chats"),
  ]);
  friends = friendResult.friends;
  chats = chatResult.chats.map((chat) => {
    if (chat.type === "direct") chat.name = chat.otherUsername || "Direct message";
    return chat;
  });
  renderFriends();
  renderFriendRequests(requestResult.requests);
  renderChatList();
  populateGroupMembers();
  if (activeChat) {
    const refreshed = chats.find((chat) => chat.id === activeChat.id);
    if (refreshed) {
      activeChat = refreshed;
      try {
        activeChatKey = await unwrapConversationKey(refreshed);
      } catch {
        showError(chatError, "Could not unlock this conversation key.");
      }
    } else {
      activeChat = undefined;
      activeChatKey = undefined;
      setComposerEnabled(false);
    }
  }
}

function renderFriends() {
  const container = document.querySelector("#friends-list");
  container.replaceChildren();
  if (friends.length === 0) {
    container.textContent = "No friends yet.";
    return;
  }
  for (const friend of friends) {
    const row = document.createElement("div");
    row.className = "list-row";
    const name = document.createElement("span");
    name.textContent = `@${friend.username}`;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary-button";
    button.textContent = "Message";
    button.addEventListener("click", () => startDirectChat(friend));
    row.append(name, button);
    container.append(row);
  }
}

function renderFriendRequests(requests) {
  const container = document.querySelector("#friend-requests");
  container.replaceChildren();
  if (requests.length === 0) {
    container.textContent = "No pending requests.";
    return;
  }
  for (const request of requests) {
    const row = document.createElement("div");
    row.className = "list-row";
    const name = document.createElement("span");
    name.textContent = `@${request.username}`;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary-button";
    button.textContent = "Accept";
    button.addEventListener("click", async () => {
      try {
        await postJson("/api/friends/accept", { requestId: request.id });
        await refreshWorkspace();
      } catch (error) {
        showError(chatError, error.message);
      }
    });
    row.append(name, button);
    container.append(row);
  }
}

function populateGroupMembers() {
  const select = document.querySelector("#group-members");
  select.replaceChildren();
  for (const friend of friends) {
    const option = document.createElement("option");
    option.value = friend.id;
    option.textContent = `@${friend.username}`;
    select.append(option);
  }
}

async function enterWorkspace(user, password) {
  if (!window.crypto?.subtle) {
    throw new Error("This browser does not support secure encryption. Use a current browser over HTTPS.");
  }
  privateKey = await unlockPrivateKey(user, password);
  currentUser = user;
  document.querySelector("#account-name").textContent = `@${user.username}`;
  try {
    await refreshWorkspace();
  } catch (error) {
    privateKey = undefined;
    currentUser = undefined;
    throw error;
  }
  authView.hidden = true;
  workspace.hidden = false;
  showError(chatError, "");
  setComposerEnabled(false);
}

async function startDirectChat(friend) {
  try {
    const existing = chats.find((chat) =>
      chat.type === "direct" && chat.otherUsername === friend.username,
    );
    if (existing) {
      await openChat(existing);
      return;
    }
    const keyContext = crypto.randomUUID().replace(/-/g, "");
    const { keyEnvelopes } = await newConversationKey(
      [currentUser, friend],
      keyContext,
    );
    const result = await postJson("/api/chats/direct", {
      friendId: friend.id,
      keyContext,
      keyEnvelopes,
    });
    await refreshWorkspace();
    const chat = chats.find((item) => item.id === result.chatId);
    if (chat) await openChat(chat);
  } catch (error) {
    showError(chatError, error.message);
  }
}

async function openPersonalAI() {
  try {
    let chat = chats.find((item) => item.type === "ai");
    if (!chat) {
      const keyContext = crypto.randomUUID().replace(/-/g, "");
      const { keyEnvelopes } = await newConversationKey([currentUser], keyContext);
      const result = await postJson("/api/chats/ai", {
        keyContext,
        keyEnvelope: keyEnvelopes[String(currentUser.id)],
      });
      await refreshWorkspace();
      chat = chats.find((item) => item.id === result.chatId);
      if (!chat) throw new Error("Personal AI conversation could not be loaded.");
    }
    await openChat(chat);
  } catch (error) {
    showError(chatError, error.message);
  }
}

async function sendCurrentMessage(text, kind = "message") {
  const envelope = await encryptMessage(text, kind);
  await postJson("/api/chats/message", {
    chatId: activeChat.id,
    ...envelope,
  });
  await loadMessages(activeChat.id);
}

document.querySelector("#register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const errorLabel = document.querySelector("#register-error");
  showError(errorLabel, "");
  const data = new FormData(form);
  const password = String(data.get("password"));
  const passwordConfirm = String(data.get("passwordConfirm"));
  if (password.length < 12) {
    showError(errorLabel, "Your account password must be at least 12 characters.");
    return;
  }
  if (password !== passwordConfirm) {
    showError(errorLabel, "Passwords do not match.");
    return;
  }
  try {
    const keys = await makeAccountKeys(password);
    const result = await postJson("/api/register", {
      username: String(data.get("username")).trim(),
      email: String(data.get("email")).trim() || null,
      password,
      ...keys,
    });
    if (result.verificationRequired) {
      showError(
        document.querySelector("#auth-message"),
        result.message,
      );
      form.reset();
      showAuthPage("login");
      return;
    }
    await enterWorkspace(result.user, password);
    form.reset();
  } catch (error) {
    showError(errorLabel, error.message);
  }
});

async function handleGoogleCredential(credential) {
  const errorLabel = document.querySelector("#google-error");
  showError(errorLabel, "");
  const username = document.querySelector("#google-username").value.trim();
  const password = document.querySelector("#google-password").value;
  if (!username || password.length < 12) {
    showError(errorLabel, "Enter your Chad Chat username and account password first.");
    return;
  }
  try {
    const keys = await makeAccountKeys(password);
    const result = await postJson("/api/auth/google", {
      credential,
      username,
      password,
      ...keys,
    });
    await enterWorkspace(result.user, password);
  } catch (error) {
    showError(errorLabel, error.message);
  }
}

async function configureGoogleSignIn() {
  try {
    const providers = await getJson("/api/auth/providers");
    if (!providers.googleClientId) return;
    document.querySelector("#google-auth").hidden = false;
    const script = document.createElement("script");
    script.src = "https://accounts.google.com/gsi/client";
    script.async = true;
    script.onload = () => {
      if (!window.google?.accounts?.id) {
        showError(document.querySelector("#google-error"), "Google sign-in could not be loaded.");
        return;
      }
      window.google.accounts.id.initialize({
        client_id: providers.googleClientId,
        callback: ({ credential }) => handleGoogleCredential(credential),
      });
      window.google.accounts.id.renderButton(
        document.querySelector("#google-button"),
        { theme: "filled_black", size: "large", shape: "rectangular", text: "continue_with" },
      );
    };
    script.onerror = () => showError(
      document.querySelector("#google-error"),
      "Google sign-in could not be loaded.",
    );
    document.head.append(script);
  } catch {
    showError(
      document.querySelector("#auth-message"),
      "Google sign-in settings could not be loaded. Please try again later.",
    );
  }
}

document.querySelector("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const errorLabel = document.querySelector("#login-error");
  showError(errorLabel, "");
  const data = new FormData(form);
  try {
    const result = await postJson("/api/login", {
      login: String(data.get("login")).trim(),
      password: String(data.get("password")),
    });
    await enterWorkspace(result.user, String(data.get("password")));
    form.reset();
  } catch (error) {
    showError(errorLabel, error.message);
  }
});

document.querySelector("#unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errorLabel = document.querySelector("#unlock-error");
  showError(errorLabel, "");
  try {
    const { user } = await getJson("/api/session");
    if (!user) throw new Error("Your session has expired. Sign in again.");
    await enterWorkspace(user, document.querySelector("#unlock-password").value);
    event.currentTarget.reset();
  } catch (error) {
    showError(errorLabel, error.message);
  }
});

document.querySelector("#resend-verification-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const { message } = await postJson("/api/email/resend", {
      email: document.querySelector("#resend-email").value.trim(),
    });
    showError(document.querySelector("#auth-message"), message);
  } catch (error) {
    showError(document.querySelector("#auth-message"), error.message);
  }
});

document.querySelector("#reset-request-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const { message } = await postJson("/api/password-reset/request", {
      email: document.querySelector("#reset-email").value.trim(),
    });
    showError(document.querySelector("#auth-message"), message);
  } catch (error) {
    showError(document.querySelector("#auth-message"), error.message);
  }
});

document.querySelector("#reset-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await postJson("/api/password-reset/confirm", {
      token: passwordResetToken,
      password: document.querySelector("#reset-password").value,
    });
    passwordResetToken = "";
    document.querySelector("#reset-form").hidden = true;
    document.querySelector("#auth-forms").hidden = false;
    showAuthPage("login");
    showError(document.querySelector("#auth-message"), "Password reset. Sign in with your new password. If your private key was encrypted with your previous password, encrypted chats may not be accessible.");
  } catch (error) {
    showError(document.querySelector("#reset-error"), error.message);
  }
});

document.querySelector("#search-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const container = document.querySelector("#search-results");
  container.replaceChildren();
  try {
    const term = document.querySelector("#user-search").value.trim();
    const { users } = await getJson(`/api/users/search?q=${encodeURIComponent(term)}`);
    if (users.length === 0) container.textContent = "No matching users.";
    for (const candidate of users) {
      const row = document.createElement("div");
      row.className = "list-row";
      const name = document.createElement("span");
      name.textContent = `@${candidate.username}`;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary-button";
      button.textContent = "Add";
      button.addEventListener("click", async () => {
        try {
          const result = await postJson("/api/friends/request", { userId: candidate.id });
          button.textContent = result.status === "friends" ? "Friends" : "Requested";
          button.disabled = true;
          if (result.status === "friends") await refreshWorkspace();
        } catch (error) {
          showError(chatError, error.message);
        }
      });
      row.append(name, button);
      container.append(row);
    }
  } catch (error) {
    showError(chatError, error.message);
  }
});

document.querySelector("#group-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errorLabel = document.querySelector("#group-error");
  showError(errorLabel, "");
  const memberIds = Array.from(document.querySelector("#group-members").selectedOptions)
    .map((option) => Number(option.value));
  if (memberIds.length < 2) {
    showError(errorLabel, "Choose at least two friends for a group.");
    return;
  }
  if (memberIds.length > 99) {
    showError(errorLabel, "Groups are limited to 100 members, including you.");
    return;
  }
  try {
    const members = [currentUser, ...friends.filter((friend) => memberIds.includes(friend.id))];
    const keyContext = crypto.randomUUID().replace(/-/g, "");
    const { keyEnvelopes } = await newConversationKey(members, keyContext);
    const result = await postJson("/api/chats/group", {
      name: document.querySelector("#group-name").value.trim(),
      memberIds,
      keyContext,
      keyEnvelopes,
    });
    await refreshWorkspace();
    const chat = chats.find((item) => item.id === result.chatId);
    if (chat) await openChat(chat);
    event.currentTarget.reset();
  } catch (error) {
    showError(errorLabel, error.message);
  }
});

document.querySelector("#open-ai-button").addEventListener("click", openPersonalAI);

document.querySelector("#ai-name-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const result = await postJson("/api/ai/name", {
      name: document.querySelector("#ai-name").value.trim(),
    });
    currentUser.aiName = result.aiName;
    showError(chatError, "Your AI name was saved.");
  } catch (error) {
    showError(chatError, error.message);
  }
});

messageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = messageInput.value.trim();
  if (!text || !activeChat || !activeChatKey) return;
  showError(chatError, "");
  try {
    await sendCurrentMessage(text);
    messageInput.value = "";
  } catch (error) {
    showError(chatError, error.message);
  }
});

aiButton.addEventListener("click", async () => {
  const text = messageInput.value.trim();
  if (!text || activeChat?.type !== "ai") {
    showError(chatError, "Open Your AI and write a prompt first.");
    return;
  }
  if (!document.querySelector("#ai-consent").checked) {
    showError(chatError, "Consent to sharing this prompt with OpenAI before asking Your AI.");
    return;
  }
  aiButton.disabled = true;
  showError(chatError, "");
  try {
    await sendCurrentMessage(text);
    messageInput.value = "";
    const { reply } = await postJson("/api/ai/personal", { text, consent: true });
    await sendCurrentMessage(reply, "assistant");
  } catch (error) {
    showError(chatError, `Your message may be saved, but the AI reply failed: ${error.message}`);
    await loadMessages(activeChat.id);
  } finally {
    aiButton.disabled = false;
  }
});

async function signOut() {
  clearPolling();
  let logoutError;
  try {
    await postJson("/api/logout", {});
  } catch (error) {
    logoutError = error;
  } finally {
    currentUser = undefined;
    privateKey = undefined;
    activeChatKey = undefined;
    activeChat = undefined;
    chats = [];
    friends = [];
    workspace.hidden = true;
    authView.hidden = false;
    document.querySelector("#auth-forms").hidden = false;
    showAuthPage("login");
    document.querySelector("#unlock-form").hidden = true;
    setComposerEnabled(false);
    messagesPanel.replaceChildren();
  }
  if (logoutError) {
    showError(
      document.querySelector("#auth-message"),
      `Signed out on this device, but the server did not confirm sign-out: ${logoutError.message}`,
    );
  }
}

document.querySelector("#logout-button").addEventListener("click", signOut);
document.querySelector("#signout-locked").addEventListener("click", signOut);

async function restoreSession() {
  if (!window.crypto?.subtle) return;
  try {
    const { user } = await getJson("/api/session");
    if (!user) return;
    authView.hidden = false;
    document.querySelector("#auth-forms").hidden = true;
    document.querySelector("#unlock-form").hidden = false;
  } catch (error) {
    showError(document.querySelector("#auth-message"), error.message);
  }
}

async function handleEmailLinks() {
  const params = new URLSearchParams(window.location.search);
  const verificationToken = params.get("verify");
  passwordResetToken = params.get("reset") || "";
  if (verificationToken) {
    try {
      await postJson("/api/email/verify", { token: verificationToken });
      showError(document.querySelector("#auth-message"), "Email verified. You can now sign in.");
      window.history.replaceState({}, "", window.location.pathname);
    } catch (error) {
      showError(document.querySelector("#auth-message"), error.message);
    }
  }
  if (passwordResetToken) {
    document.querySelector("#auth-forms").hidden = true;
    document.querySelector("#reset-form").hidden = false;
  }
}

Promise.all([restoreSession(), configureGoogleSignIn(), handleEmailLinks()]);
