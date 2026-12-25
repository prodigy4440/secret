// Connects this browser profile to secret. It opens a page in a tab of its own, reports what is there, and fills in
// what secret sends. It decides nothing: secret compares the address and asks the user.

const HOST = "local.secret.browser";
const VERSION = 1;
// Tools that attach a debugger to every new tab, but leave one alone if they are asked to.
const OMP = "dopibifnhnfhfckkmnkjfgcopkcfdidp";
const PAGE_SECONDS = 40;
const QUIET_MS = 800;
// For a site that sends a form with a script, so that no new page shows when it is done.
const SCRIPT_SECONDS = 10;
// How long a script gets that has removed its form but shows nothing else yet.
const BLANK_SECONDS = 3;
// Less than secret waits for each step.
const STEP_SECONDS = 55;
// Longer than two approvals take. Usually secret closes the tab long before.
const TAB_SECONDS = 600;
// Longer ones do not fit into a message with everything else.
const ADDRESS_LENGTH = 8192;

let port;
// The tabs that secret works in, by the ID it gave them.
const visits = new Map();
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
  // Chrome does not tell this side that it has disconnected.
  for (const id of visits.keys()) close(id);
  port?.disconnect();
  const mine = chrome.runtime.connectNative(HOST);
  port = mine;
  mine.onDisconnect.addListener(() => {
    // Reading it keeps Chrome from reporting an error.
    const problem = chrome.runtime.lastError?.message;
    if (port !== mine) return;
    port = undefined;
    // Nobody could go on with them.
    for (const id of visits.keys()) close(id);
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
    } else if (steps[message.type]) {
      const report = await take(message, mine);
      if (port === mine) mine.postMessage({ type: "report", id: message.id, ...report });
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

async function close(id) {
  const visit = visits.get(id);
  visits.delete(id);
  if (!visit) return;
  clearTimeout(visit.timer);
  await chrome.tabs.remove(visit.tabId).catch(() => {});
}

// One step. A page can hang, and then nothing that runs in it ever answers.
async function take(message, from) {
  const submitted = message.type === "fill";
  const late = sleep(STEP_SECONDS * 1000).then(() => ({ problem: "slow", submitted, late: true }));
  const step = steps[message.type](message, from).catch(() => ({ problem: "failed", submitted }));
  const { late: isLate, ...report } = await Promise.race([step, late]);
  if (isLate) await close(message.id);
  return report;
}

// What is on the page now, and which document it is, so that nothing is filled in on another one.
async function describe(tabId) {
  const target = { tabId };
  const tab = await chrome.tabs.get(tabId);
  if (tab.url.length > ADDRESS_LENGTH) return { problem: "failed" };
  try {
    await chrome.scripting.executeScript({ target, files: ["page.js"] });
    const [{ result, documentId }] = await chrome.scripting.executeScript({ target, func: () => secretPage.look() });
    const { isError, isOpen, ...page } = result;
    if (page.target.length > ADDRESS_LENGTH || (isError && !page.fields.length)) return { problem: "failed" };
    return { documentId, isOpen, page: { address: tab.url, ...page } };
  } catch {
    // Chrome shows its own page if a site cannot be reached, under the address of that site.
    const origins = [tab.url.replace(/^(https:\/\/[^/?#:]+)(:\d+)?.*$/, "$1/*")];
    if (await chrome.permissions.contains({ origins }).catch(() => false)) return { problem: "failed" };
    // Not one of the allowed sites, so what is there does not matter.
    return { page: { address: tab.url, forms: 0, fields: [], target: "" } };
  }
}

// One function for each step that secret asks for. The answer becomes the report.
const steps = {
  async open({ id, start, signIn, keep }, from) {
    const origins = [...new Set([start, ...signIn].map((address) => new URL(address).origin + "/*"))];
    if (!(await chrome.permissions.contains({ origins }))) {
      wanted = origins;
      badge("!", "Allow secret to see the sites of a login");
      return { problem: "access" };
    }
    const { id: tabId } = await chrome.tabs.create({ url: "about:blank", active: false });
    const visit = { tabId, timer: setTimeout(() => close(id), TAB_SECONDS * 1000) };
    visits.set(id, visit);
    let stays = false;
    try {
      if (port !== from) return { problem: "closed" };
      const yielding = chrome.runtime.sendMessage(OMP, { omp: "yieldTab", tabId }).catch(() => {});
      await Promise.race([yielding, sleep(1000)]);
      // The answer proves nothing, so look.
      if (await isDebugged(tabId)) return { problem: "debugger" };
      await chrome.tabs.update(tabId, { url: start });
      const problem = await settled(tabId);
      if (problem) return { problem };
      const found = await describe(tabId);
      if (found.problem) return { problem: found.problem };
      visit.documentId = found.documentId;
      stays = keep;
      return found.page;
    } finally {
      if (!stays) await close(id);
    }
  },

  async fill({ id, address, target, values }, from) {
    const visit = visits.get(id);
    const tab = visit && (await chrome.tabs.get(visit.tabId).catch(() => undefined));
    if (!tab) return { problem: "closed" };
    const { tabId, documentId } = visit;
    if (!documentId || tab.url !== address || tab.pendingUrl) return { problem: "changed" };
    if (await isDebugged(tabId)) return { problem: "debugger" };
    if (port !== from) return { problem: "closed" };
    const result = await chrome.scripting
      .executeScript({
        target: { tabId, documentIds: [documentId] },
        func: (...all) => secretPage.fill(...all),
        args: [address, target, values],
      })
      .then(([frame]) => frame.result)
      // The page can be gone before it answers, because the form was sent.
      .catch((error) => (/no document/i.test(error.message) ? "changed" : "sent"));
    if (result !== "sent") return { problem: result ?? "changed" };
    try {
      const next = await answered(visit, address);
      if (next.problem) return { problem: next.problem, submitted: true };
      visit.documentId = next.documentId;
      return next.page;
    } catch {
      return { problem: "failed", submitted: true };
    }
  },

  async close({ id }) {
    await close(id);
    return { closed: true };
  },
};

// What the page is after the site has reacted to a form.
async function answered({ tabId, documentId }, address) {
  const start = Date.now();
  let blank;
  while (true) {
    const problem = await settled(tabId);
    if (problem) return { problem };
    const now = await describe(tabId);
    if (now.problem || now.documentId !== documentId || now.page.address !== address) return now;
    // The same document at the same address, so a script sends the form.
    const isLate = Date.now() - start >= SCRIPT_SECONDS * 1000;
    if (now.isOpen) {
      blank = undefined;
      // It shows the form, but nobody can type: it still waits for the site.
      if (isLate) return now.page.fields.length ? now : { problem: "slow" };
    } else {
      blank ??= Date.now();
      if (now.page.fields.length || Date.now() - blank >= BLANK_SECONDS * 1000) return now;
    }
    await sleep(300);
  }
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
