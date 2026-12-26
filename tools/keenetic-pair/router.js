// Runs only on the configured LAN host. All RCI calls are same-origin reads.
async function readRCI(path) {
  const response = await fetch("/rci/show/" + path, {
    credentials: "same-origin", mode: "same-origin", cache: "no-store",
    redirect: "error", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(4000)
  });
  if (!response.ok) return null;
  const text = await response.text();
  return text.length <= 512000 ? JSON.parse(text) : null;
}

async function matchRouter(vpn) {
  const result = await readRCI("interface");
  if (!result) return null;
  const items = result.interface ?? result.interfaces ?? result;
  const rows = Object.entries(items).map(([id, row]) => ({id, ...row}))
    .filter(row => row.address === vpn && /^wireguard[0-9]{1,5}$/i.test(row.id));
  if (rows.length !== 1) return null;
  const row = rows[0];
  const live = row.wireguard?.["public-key"] ? row : await readRCI("interface/" + row.id);
  if (live?.address !== vpn || live.id !== row.id) return null;
  const key = live.wireguard?.["public-key"];
  if (typeof key !== "string" || !/^[a-zA-Z0-9+/]{43}=$/.test(key)) return null;
  const data = await readRCI("acme");
  const acme = data?.acme ?? data;
  let name = acme?.["default-domain"];
  if (acme?.["default-domain-certificate-valid"] !== true ||
      typeof name !== "string" || !/^[0-9a-f]{24}\.(keenetic|netcraze)\.io$/i.test(name)) {
    name = acme?.["ndns-domain"];
    if (acme?.["ndns-domain-acme"] !== true || acme?.["ndns-domain-error"] !== false ||
        typeof name !== "string" || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(keenetic|netcraze)\.link$/i.test(name)) return null;
  }
  // No interface lists, session data or ACME account fields leave this tab.
  return {key, name: name.toLowerCase()};
}

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.tab || message?.type !== "match" ||
      location.port || !/^\d{1,3}(\.\d{1,3}){3}$/.test(message.vpn)) return;
  matchRouter(message.vpn).then(respond, () => respond(null));
  return true;
});
