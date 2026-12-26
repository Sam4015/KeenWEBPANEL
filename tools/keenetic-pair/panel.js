(async () => {
  if (location.port || !/^\/routers\/[0-9]+\/$/.test(location.pathname)) return;
  const start = document.querySelector("[data-wg-assist]");
  if (start) start.hidden = false;
  const form = document.querySelector("form[data-wg-pair]");
  const notice = document.querySelector("[data-pair-status]");
  if (!form || !notice ||
      new URLSearchParams(location.search).get("setup") !== "wg" ||
      form.action !== location.origin + location.pathname + "wg/access/") return;
  const vpn = form.dataset.vpn;
  const fingerprint = form.dataset.wgPair;
  notice.textContent = "Помощник ждёт открытой вкладки Keenetic. Войдите в роутер по локальному адресу в этом браузере.";
  // The card is rendered only after the server reports a fresh handshake and an SNI alert.
  const end = Date.now() + 600000;
  let attempts = 0;
  while (attempts < 20 && Date.now() < end) {
    if (!document.hidden && !document.querySelector("dialog[open]")) {
      attempts++;
      const name = await chrome.runtime.sendMessage({type: "find", vpn, fingerprint}).catch(() => null);
      if (typeof name === "string" && (/^[0-9a-f]{24}\.(keenetic|netcraze)\.io$/.test(name) ||
          /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(keenetic|netcraze)\.link$/.test(name))
          && !document.hidden && !document.querySelector("dialog[open]")) {
        notice.textContent = "Туннель совпал. Проверяем сертификат и вход через WireGuard…";
        form.elements.hostname.value = name;
        form.requestSubmit();
        return;
      }
    }
    await new Promise(resolve => setTimeout(resolve, 6000));
  }
  notice.textContent = "Совпадение не найдено. Проверьте локальную вкладку Keenetic и обновите карточку.";
})();
