// Connects this browser profile to secret. It opens a page in a tab of its own and reports what is there.
// It decides nothing: secret compares the address and asks the user.

const HOST = "local.secret.browser";
const VERSION = 1;
// Tools that attach a debugger to every new tab, but leave one alone if they are asked to.
const OMP = "dopibifnhnfhfckkmnkjfgcopkcfdidp";
const PAGE_SECONDS = 40;
const QUIET_MS = 800;

let port;
// Sites that the user has to allow. A click can only ask for them if they are known at once.
let wanted = [];

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const base64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

// The private key can be used here, but not even this extension can read it.
function store(mode, work) {
  return new Promise((done, failed) => {
    const opening = indexedDB.open("secret", 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("keys");
    opening.onerror = () => failed(opening.error);
    opening.onsuccess = () => {
      const db = opening.result;
      const change = db.transaction("keys", mode);
      const request = work(change.objectStore("keys"));
      change.oncomplete = () => { db.close(); done(request.result); };
      change.onabort = () => { db.close(); failed(change.error); };
    };
  });
}
const savedKey = () => store("readonly", (keys) => keys.get("own"));
async function newKey() {
  const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  await store("readwrite", (keys) => keys.put(key, "own"));
  return key;
}

function badge(text, title) {
  chrome.action.setBadgeText({ text });
  chrome.action.setTitle({ title: title ?? "Connect this profile to secret" });
}

// `offers` after a click. Without one, only a profile that was clicked before connects.
async function connect(offers) {
  const key = (await savedKey()) ?? (offers ? await newKey() : undefined);
  if (!key || (port && !offers)) return;
  port?.disconnect();
  const mine = chrome.runtime.connectNative(HOST);
  port = mine;
  mine.onDisconnect.addListener(() => {
    // Reading it keeps Chrome from reporting an error.
    const problem = chrome.runtime.lastError?.message;
    if (port !== mine) return;
    port = undefined;
    badge("×", problem ? `Not connected to secret: ${problem}` : "Not connected to secret");
  });
  mine.onMessage.addListener(async (message) => {
    if (message.type === "nonce") {
      const statement = new Uint8Array([
        ...new TextEncoder().encode("local.secret.browser.v1\n"), ...bytes(message.nonce)]);
      const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, statement);
      mine.postMessage({ type: "proof", signature: base64(signature) });
    } else if (message.type === "ready") {
      badge("");
    } else if (message.type === "open") {
      const report = await visit(message).catch(() => ({ problem: "failed" }));
      mine.postMessage({ type: "report", id: message.id, ...report });
    }
  });
  const shared = await crypto.subtle.exportKey("raw", key.publicKey);
  mine.postMessage({ type: "hello", version: VERSION, key: base64(shared), offers });
}

async function isDebugged(tabId) {
  const targets = await chrome.debugger.getTargets();
  return targets.some((target) => target.tabId === tabId && target.attached);
}

// Resolves when nothing has changed for a moment, or with why that did not happen.
async function settled(tabId) {
  const end = Date.now() + PAGE_SECONDS * 1000;
  let last = "", since = Date.now();
  while (Date.now() < end) {
    const tab = await chrome.tabs.get(tabId).catch(() => undefined);
    if (!tab) return "closed";
    if (await isDebugged(tabId)) return "debugger";
    const now = `${tab.status} ${tab.url}`;
    if (now !== last || tab.status !== "complete" || tab.pendingUrl) [last, since] = [now, Date.now()];
    else if (Date.now() - since >= QUIET_MS) return undefined;
    await sleep(100);
  }
  return "slow";
}

async function visit({ start, signIn }) {
  const origins = [...new Set([start, ...signIn].map((address) => new URL(address).origin + "/*"))];
  if (!(await chrome.permissions.contains({ origins }))) {
    wanted = origins;
    badge("!", "Allow secret to see the sites of a login");
    return { problem: "access" };
  }
  const { id } = await chrome.tabs.create({ url: "about:blank", active: false });
  try {
    await Promise.race([chrome.runtime.sendMessage(OMP, { omp: "yieldTab", tabId: id }).catch(() => {}), sleep(1000)]);
    // The answer proves nothing, so look.
    if (await isDebugged(id)) return { problem: "debugger" };
    await chrome.tabs.update(id, { url: start });
    const problem = await settled(id);
    if (problem) return { problem };
    const tab = await chrome.tabs.get(id);
    const found = await chrome.scripting
      .executeScript({ target: { tabId: id }, func: look })
      .then(([frame]) => frame.result)
      // Not one of the allowed sites, so what is there does not matter.
      .catch(() => undefined);
    return { address: tab.url, forms: found?.forms ?? 0, fields: found?.fields ?? [] };
  } finally {
    await chrome.tabs.remove(id).catch(() => {});
  }
}

// Runs in the page, so it can use nothing from above. Reads no values.
function look() {
  const kind = (input) => {
    if (input.disabled || input.readOnly || !input.checkVisibility({ visibilityProperty: true })) return undefined;
    const says = input.autocomplete.split(" ").pop();
    const name = `${input.name} ${input.id}`;
    if (says === "one-time-code" || /\b(otp|totp|mfa|2fa)\b/i.test(name)) return "code";
    if (input.type === "password") return "password";
    if (!["text", "email", "tel"].includes(input.type)) return undefined;
    return says === "username" || says === "email" || /user|login|e-?mail/i.test(name) ? "username" : undefined;
  };
  const forms = new Map();
  for (const input of document.querySelectorAll("input")) {
    const field = kind(input);
    if (field) forms.set(input.form, [...(forms.get(input.form) ?? []), field]);
  }
  return { forms: forms.size, fields: [...new Set([...forms.values()].flat())] };
}

chrome.action.onClicked.addListener(() => {
  if (wanted.length === 0) return connect(true);
  // Chrome only shows its question if nothing else comes first.
  chrome.permissions.request({ origins: wanted }).then((allowed) => { if (allowed) badge(""); });
  wanted = [];
});
chrome.runtime.onInstalled.addListener(() => connect(false));
chrome.runtime.onStartup.addListener(() => connect(false));
// The service or the helper may have been updated.
chrome.alarms.create("connect", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener(() => connect(false));
