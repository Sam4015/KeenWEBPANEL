const manifest = chrome.runtime.getManifest();
const panel = new URL(manifest.content_scripts[0].matches[0]).origin;

async function findRouter({vpn, fingerprint}) {
  const tabs = await chrome.tabs.query({url: manifest.host_permissions});
  const candidates = await Promise.all(tabs.map(async tab => {
    try {
      const match = await chrome.tabs.sendMessage(tab.id, {type: "match", vpn}, {frameId: 0});
      if (!match?.key) return null;
      const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(match.key));
      const digest = Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join("");
      return digest === fingerprint ? match.name : null;
    } catch { return null; }
  }));
  const names = new Set(candidates.filter(Boolean));
  return names.size === 1 ? [...names][0] : null;
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab || !sender.url) return;
  const url = new URL(sender.url);
  if (url.origin !== panel || !/^\/routers\/[0-9]+\/$/.test(url.pathname) ||
      url.searchParams.get("setup") !== "wg" || message?.type !== "find" ||
      !/^[0-9a-f]{64}$/.test(message.fingerprint) || !/^\d{1,3}(\.\d{1,3}){3}$/.test(message.vpn)) return;
  findRouter(message).then(respond, () => respond(null));
  return true;
});
