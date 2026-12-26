// Both the file picker and the advanced editor keep ACME account data local.
function certificateName(data) {
  const acme = data.acme ?? data;
  const device = /^[a-f0-9]{24}\.(keenetic|netcraze)\.io$/i;
  const link = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(keenetic|netcraze)\.link$/i;
  let name = acme["default-domain"];
  if (typeof name !== "string" || !device.test(name) || acme["default-domain-certificate-valid"] === false) {
    name = acme["ndns-domain"];
    if (typeof name !== "string" || !link.test(name) || acme["ndns-domain-acme"] !== true
        || acme["ndns-domain-error"] !== false) {
      const entries = Array.isArray(data.certificate) ? data.certificate : [];
      const names = [...new Set(entries.filter(c => c?.["is-ndns"] === true && c["is-expired"] === false
        && typeof c.domain === "string").map(c => c.domain.toLowerCase()))];
      const devices = names.filter(n => device.test(n));
      const options = devices.length ? devices : names.filter(n => link.test(n));
      name = options.length === 1 ? options[0] : "";
    }
  }
  return name.toLowerCase();
}

document.querySelectorAll("[data-certificate-file]").forEach(form => {
  const picker = form.querySelector('input[type="file"]'); // No name: never included in the POST.
  const button = form.querySelector("button");
  const status = form.querySelector('[role="status"]');
  button.addEventListener("click", () => picker.click());
  picker.addEventListener("change", async () => {
    const file = picker.files[0];
    if (!file) return;
    picker.value = "";
    button.disabled = true;
    let name;
    try {
      if (file.size <= 65536) name = certificateName(JSON.parse(await file.text()));
    } catch { /* Do not echo the file or a parser error. */ }
    if (!name) {
      status.textContent = "Нет однозначного имени сертификата. Проверьте файл show acme.";
      button.disabled = false;
      return;
    }
    form.elements.hostname.value = name;
    status.textContent = "Проверяем сертификат и вход через WireGuard…";
    form.requestSubmit();
  });
});

document.querySelector("input[data-acme]")?.addEventListener("paste", event => {
  const text = event.clipboardData?.getData("text/plain").trim();
  if (!text) return;
  const field = event.currentTarget;
  if (/^https?:/i.test(text)) {
    event.preventDefault();
    field.value = "";
    field.setCustomValidity("Нужен адрес HTTPS с доменным именем или ответ show acme.");
    try {
      const url = new URL(text);
      if (url.protocol === "https:" && !url.port && !url.username && !url.password
          && /^[a-z0-9.-]+\.[a-z]{2,63}$/i.test(url.hostname)) {
        field.value = url.hostname;
        field.setCustomValidity("");
      }
    } catch {}
    field.reportValidity();
    return;
  }
  if (!text.startsWith("{")) return;
  event.preventDefault();
  field.value = "";
  field.setCustomValidity("Не удалось выбрать сертификат. Укажите его действующее имя.");
  try {
    const data = JSON.parse(text);
    const name = certificateName(data);
    if (name) {
      field.value = name.toLowerCase();
      field.setCustomValidity("");
    }
  } catch {}
  field.reportValidity();
});
document.querySelector("input[data-acme]")?.addEventListener("input", event => {
  event.currentTarget.setCustomValidity("");
});

document.querySelectorAll("#theme-toggle, [data-theme-toggle]").forEach(button => {
  button.addEventListener("click", () => {
    const root = document.documentElement;
    root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem("theme", root.dataset.theme); } catch {}
  });
});
document.querySelectorAll("input[pattern]").forEach(input=>{input.addEventListener("invalid",()=>{if(input.validity.patternMismatch)input.setCustomValidity("Введите домен без протокола, пути и порта.")});input.addEventListener("input",()=>input.setCustomValidity(""))});
document.querySelectorAll('input[type="password"]').forEach(input=>{const wrapper=document.createElement("span");wrapper.className="password-field";input.parentNode.insertBefore(wrapper,input);wrapper.append(input);const toggle=document.createElement("button");toggle.type="button";toggle.className="password-toggle";toggle.textContent="Показать";toggle.setAttribute("aria-label","Показать пароль");toggle.setAttribute("aria-pressed","false");toggle.addEventListener("click",event=>{event.preventDefault();event.stopPropagation();const visible=input.type==="password";input.type=visible?"text":"password";toggle.textContent=visible?"Скрыть":"Показать";toggle.setAttribute("aria-label",visible?"Скрыть пароль":"Показать пароль");toggle.setAttribute("aria-pressed",String(visible));input.focus()});wrapper.append(toggle)});

document.querySelectorAll("select[data-wg-login]").forEach(mode=>{
  const fields = ["login", "password"].map(key=>mode.form.elements.namedItem(key));
  function showLogin() {
    const manual = mode.value === "manual";
    const hint = mode.form.querySelector("[data-login-hint]");
    if (hint) hint.textContent = ({
      manual: "Приложение откроется в браузере. Введите данные на его странице, если оно их запросит.",
      awg: "Укажите логин и пароль от веб-интерфейса роутера. Их получит AWG Manager.",
      awg_entware: "Нужна отдельная учётная запись Entware, обычно root. Проверьте, что этот способ есть на странице входа AWG Manager.",
      hydra: "Используйте логин и пароль от HydraRoute."
    })[mode.value] || "Используйте данные HTTP Basic этого приложения.";
    fields[0].placeholder = ({awg: "admin", awg_entware: "root"})[mode.value] || "";
    for (const field of fields) {
      field.disabled = manual;
      field.closest("p").hidden = manual;
    }
  }
  mode.addEventListener("change", () => {
    for (const field of fields) field.value = "";
    showLogin();
  });
  showLogin();
});

document.querySelectorAll('input[list="wg-app-ports"]').forEach(name=>{
  const port = name.form.elements.port;
  let suggested = "";
  port.addEventListener("input", ()=>{ suggested = ""; });
  function suggestPort() {
    if (port.value && port.value !== suggested) return;
    const label = name.value.trim().toLowerCase();
    const option = Array.from(name.list.options).find(item=>item.value.toLowerCase() === label);
    suggested = option?.dataset.port || "";
    port.value = suggested;
  }
  name.addEventListener("input", suggestPort);
  suggestPort();
});

document.querySelectorAll("[data-target-preview]").forEach(preview => {
  const form = preview.closest("form");
  const {scheme, lan_ip, port} = form.elements;
  function showTarget() {
    preview.textContent = scheme.value.toUpperCase() + " · " + (lan_ip.value || preview.dataset.ip) + ":" + (port.value || "…");
  }
  form.addEventListener("input", showTarget);
  showTarget();
});

document.querySelectorAll("select[data-wg-rci]").forEach(scheme=>{
  const {hostname, port, internal, auth_method, username, password} = scheme.form.elements;
  function showLogin() {
    const token = auth_method.value === "token";
    username.closest("p").hidden = username.disabled = token;
    username.required = !token;
    password.labels[0].textContent = token ? "Токен доступа" : "Пароль Keenetic";
  }
  auth_method.addEventListener("change", () => { password.value = ""; showLogin(); });
  showLogin();
  function showFields() {
    const tls = scheme.value === "https";
    for (const [field, active] of [[hostname, tls], [internal, !tls]]) {
      field.closest("p").hidden = !active;
      field.disabled = !active;
      field.required = active;
    }
  }
  scheme.addEventListener("change", ()=>{
    if (["80", "443", ""].includes(port.value)) port.value = scheme.value === "https" ? "443" : "80";
    showFields();
  });
  showFields();
});

document.querySelectorAll("[data-ip-choices]").forEach(box => {
  const select = box.querySelector("select");
  const consent = box.querySelector("[data-http-consent]");
  const checkbox = consent.querySelector("input");
  const lan = box.querySelector("[data-auto-lan]");
  function sync() {
    const auto = !select.value;
    const http = select.value.startsWith("http-");
    if (lan) {
      const field = lan.querySelector("input");
      lan.hidden = field.disabled = !auto;
      if (!auto) field.checked = false;
    }
    consent.hidden = checkbox.disabled = !auto && !http;
    if (checkbox.disabled) checkbox.checked = false;
    checkbox.required = http && !select.form.classList.contains("wg-setup");
    consent.querySelector("small").hidden = !auto;
    box.querySelector("[data-auto-info]").hidden = !auto;
  }
  select.addEventListener("change", () => { checkbox.checked = false; sync(); });
  select.form.addEventListener("reset", () => setTimeout(sync, 0));
  sync();
});

document.querySelectorAll("[data-wg-intro]").forEach(intro => {
  const form = intro.closest("form");
  const mode = intro.querySelector("[data-setup-mode]");
  const submit = intro.querySelector("[data-allow-rules]");
  const {wg_username: login, wg_password: password, wg_http: http} = form.elements;
  const summary = intro.querySelector("[data-access-summary]");
  const automatic = summary.textContent;
  const edit = intro.querySelector("[data-edit-login]");
  const loginBox = intro.querySelector("[data-login-edit]");
  function reveal(show) {
    loginBox.hidden = !show;
    edit.setAttribute("aria-expanded", String(show));
    if (show) login.focus();
  }
  edit.addEventListener("click", () => reveal(loginBox.hidden));
  form.addEventListener("reset", () => reveal(false));
  function sync() {
    const tunnel = mode.value === "tunnel";
    for (const fields of intro.querySelectorAll("[data-wg-credentials], [data-wg-manual]")) {
      fields.hidden = fields.disabled = tunnel;
    }
    intro.querySelector("[data-mode-label]").textContent = ({
      managed: "Автовход и правила", login: "Автовход без правил", tunnel: "Только туннель"
    })[mode.value] + " · изменить";
    summary.textContent = http.checked ? automatic : "Для входа используем только HTTPS через WireGuard.";
    intro.querySelector("[data-login-notice]").hidden = tunnel;
    intro.querySelector("[data-login-only]").hidden = mode.value !== "login";
    intro.querySelector("[data-rule-notice]").hidden = mode.value !== "managed";
    intro.querySelector("[data-tunnel-only]").hidden = !tunnel;
    intro.querySelector("[data-login-name]").textContent = login.value || "не указан";
    submit.value = mode.value;
    login.required = password.required = !tunnel;
  }
  mode.addEventListener("change", sync);
  http.addEventListener("change", sync);
  login.addEventListener("input", sync);
  login.addEventListener("invalid", () => reveal(true));
  form.addEventListener("reset", () => setTimeout(sync, 0));
  // An implicit Enter must not opt in to firewall changes.
  form.addEventListener("keydown", event => {
    if (intro.disabled || event.isComposing || event.key !== "Enter" || event.target.tagName !== "INPUT") return;
    event.preventDefault();
    if (event.target === form.elements.name && mode.value !== "tunnel" && !password.value) password.focus();
    else submit.focus();
  });
  form.addEventListener("submit", event => {
    if (!intro.disabled && event.submitter !== submit) event.preventDefault();
  });
  sync();
});

const clientDialog = document.querySelector("#client-create-dialog");
if (clientDialog) {
  const form = clientDialog.querySelector("[data-create]");
  const intro = form.querySelector("[data-wg-intro]");
  const https = form.querySelector("[data-https-fields]");
  const {username, password, auth_method: auth} = form.elements;
  function showCredentials() {
    if (!auth) return;
    const token = auth.value === "token";
    form.querySelector("[data-login]").hidden = token;
    username.disabled = token;
    username.required = !token;
    password.labels[0].textContent = token ? "Токен доступа" : "Пароль Keenetic";
  }
  function showMethod(wg) {
    if (!https) return;
    if (intro) {
      intro.hidden = intro.disabled = !wg;
      form.querySelector("[data-vpn-label]").hidden = !wg;
      form.elements.via.value = wg ? "wg" : "https";
    }
    https.disabled = https.hidden = wg;
    if (wg && intro) {
      const note = intro.querySelector("[data-capacity]");
      if (note) {
        note.hidden = true;
        fetch(form.action + "?capacity=1", {mode:"same-origin", cache:"no-store", redirect:"error"})
          .then(response => response.json())
          .then(({hint}) => { note.textContent = hint; note.hidden = !hint; })
          .catch(() => {}); // The allocator rechecks atomically at submission.
      }
    }
    showCredentials();
    clientDialog.scrollTop = 0;
  }
  form.querySelector("[data-to-https]")?.addEventListener("click", () => showMethod(false));
  form.querySelector("[data-to-wg]")?.addEventListener("click", () => showMethod(true));
  auth?.addEventListener("change", () => {
    password.value = "";
    showCredentials();
  });
  form.addEventListener("submit", event => {
    if (event.defaultPrevented) return;
    if (form.dataset.submitting) event.preventDefault();
    else form.dataset.submitting = "true";
  });
  document.querySelectorAll("[data-open-client-dialog]").forEach(button => button.addEventListener("click", () => {
    showMethod(!!intro);
    clientDialog.showModal();
  }));
  window.addEventListener("pageshow", () => { delete form.dataset.submitting; });
  const close = clientDialog.querySelector("[data-close-client-dialog]");
  close.addEventListener("click", () => clientDialog.close());
  clientDialog.addEventListener("close", () => {
    form.reset();
    for (const toggle of form.querySelectorAll('.password-toggle[aria-pressed="true"]')) toggle.click();
    if (clientDialog.dataset.autoOpen === "true") location.assign(close.dataset.returnToOverview);
  });
  if (clientDialog.dataset.autoOpen === "true") {
    showMethod(!!intro && !form.hasAttribute("data-retry"));
    clientDialog.showModal();
  }
}

const download = document.querySelector("form[data-download-now]");
if (download) {
  download.removeAttribute("data-download-now");
  window.addEventListener("load", () => download.requestSubmit(), {once: true});
}

document.querySelectorAll("[data-modal]").forEach(button => {
  button.addEventListener("click", () => document.getElementById(button.dataset.modal).showModal());
});
document.querySelectorAll("[data-dismiss]").forEach(button => {
  button.addEventListener("click", () => button.closest("dialog").close());
});
document.querySelectorAll(".client-removed").forEach(note => setTimeout(() => note.remove(), 5000));
document.querySelectorAll("[data-dismiss-removal]").forEach(form => {
  const note = form.closest(".removal-receipt");
  const success = note.classList.contains("success");
  const dismiss = async () => {
    if (!note.isConnected) return;
    if (success) note.remove();
    try {
      const result = await fetch(form.action, {method: "POST", body: new FormData(form),
        credentials: "same-origin", mode: "same-origin", redirect: "error", headers: {Accept: "application/json"}});
      if (result.ok && (await result.json()).dismissed) note.remove();
    } catch { /* Leave unacknowledged warnings visible. */ }
  };
  form.addEventListener("submit", event => { event.preventDefault(); dismiss(); });
  if (success) {
    setTimeout(dismiss, Number(note.dataset.bannerMs));
  } else {
    // Preserve unconfirmed router cleanup for inspection, even after the banner disappears.
    const historyList = document.querySelector("[data-removal-history]");
    const archive = () => {
      if (!note.isConnected || historyList.contains(note)) return;
      if (note.matches(":focus-within")) {
        note.addEventListener("focusout", () => setTimeout(archive, 0), {once: true});
        return;
      }
      historyList.append(note);
    };
    setTimeout(archive, Number(note.dataset.bannerMs));
    setTimeout(() => note.remove(), Number(note.dataset.remainingMs));
  }
});

const inventory = document.querySelector("[data-inventory]");
const deleting = [...document.querySelectorAll("[data-deleting]")];
if (inventory || deleting.length) {
  const clients = document.querySelector("main").dataset.clientsUrl;
  let checking = false, timer;
  async function checkInventory() {
    if (checking) return;
    clearTimeout(timer);
    if (document.hidden) return;
    checking = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    try {
      if (document.querySelector("dialog[open]")) return;
      const response = await fetch(clients, {headers: {Accept: "application/json"}, cache: "no-store",
        credentials: "same-origin", mode: "same-origin", redirect: "error", signal: controller.signal});
      if (!response.ok) return;
      const {deleting: pending, paused = [], revision} = await response.json();
      if (document.hidden || document.querySelector("dialog[open]")) return;
      if (deleting.some(row => !pending.includes(Number(row.dataset.deleting)))) {
        location.replace(clients);
      } else if ((inventory && revision && inventory.dataset.inventory !== revision) ||
                 deleting.some(row => row.hasAttribute("data-paused") !== paused.includes(Number(row.dataset.deleting)))) {
        location.reload();
      }
    } catch { /* Retry when the tab is visible or the server is back. */ }
    finally {
      clearTimeout(timeout);
      checking = false;
      if (!document.hidden) timer = setTimeout(checkInventory, deleting.length ? 4000 : 60000);
    }
  }
  document.addEventListener("visibilitychange", checkInventory);
  window.addEventListener("pageshow", event => { if (event.persisted) checkInventory(); });
  timer = setTimeout(checkInventory, deleting.length ? 1500 : 60000);
}

document.querySelector("#client-delete form")?.addEventListener("submit", event => {
  const button = event.currentTarget.querySelector("[type=submit]");
  button.disabled = true;
  button.textContent = "Удаляем…";
});

document.querySelector("[data-search]")?.addEventListener("input", event => {
  const term = event.target.value.trim().toLowerCase();
  const rows = document.querySelectorAll("[data-client]");
  for (const row of rows) row.hidden = !row.dataset.client.toLowerCase().includes(term);
  document.querySelector("[data-no-results]").hidden = !!document.querySelector("[data-client]:not([hidden])");
});

document.querySelector("[data-open-updates]")?.addEventListener("click", () => {
  document.querySelectorAll("[data-update]").forEach(details => { details.open = true; });
});

const picker = document.querySelector("[data-route-select]");
if (picker) {
  function showRoute() {
    document.querySelectorAll("[data-route]").forEach(route => {
      route.hidden = route.dataset.route !== picker.value;
    });
  }
  picker.addEventListener("change", showRoute);
  window.addEventListener("pageshow", showRoute);
  showRoute();
}

// Preserve separate ownership checks and timeouts for each management connection.
document.querySelectorAll("form.check").forEach(form => {
  const targets = form.querySelectorAll("[data-check-url]");
  if (targets.length < 2) return;
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    button.textContent = "Проверяем…";
    let failed = false;
    for (const target of targets) {
      try {
        const response = await fetch(target.dataset.checkUrl, {
          method: "POST", mode: "same-origin", redirect: "error", body: new FormData(form),
          headers: {Accept: "application/json"}
        });
        if (!response.ok || (await response.json()).status === "error") failed = true;
      } catch {
        failed = true;
      }
    }
    if (failed) window.alert("Не все проверки завершились. Подробности доступны в подключениях клиента.");
    location.reload();
  });
});

const renameDialog=document.querySelector("#client-rename-dialog");
document.querySelector("[data-open-router-rename-dialog]")?.addEventListener("click",()=>renameDialog?.showModal?.());
document.querySelectorAll("[data-close-router-rename-dialog]").forEach(button=>button.addEventListener("click",()=>renameDialog?.close?.()));
renameDialog?.addEventListener("click",event=>{if(event.target===renameDialog)renameDialog.close()});

document.querySelectorAll("[data-interface-panel]").forEach(panel=>{
  const toggle=panel.querySelector("[data-hide-inactive-toggle]");
  const status=panel.querySelector("[data-interface-order-status]");
  const endpoint=panel.dataset.saveOrderUrl;
  const csrf=(document.cookie.match(/(?:^|; )__Host-keen-csrf=([^;]+)/)||document.cookie.match(/(?:^|; )csrftoken=([^;]+)/)||[])[1];
  const visibilityEndpoint=panel.dataset.saveInterfaceVisibilityUrl;
  const groupList=panel.querySelector(".interface-groups-list");
  const interfaceRows=groupList?[...groupList.querySelectorAll(":scope > .diagnostic-interface")]:[];
  const typeFilter=panel.querySelector("[data-interface-type-filter]");
  const typeFilterToggle=panel.querySelector("[data-interface-type-filter-toggle]");
  const setInactiveVisibility=hideInactive=>{
    if(!toggle)return;
    toggle.setAttribute("aria-pressed",String(hideInactive));
    toggle.textContent=hideInactive?"Показать все":"Скрыть неактивные";
    panel.classList.toggle("hide-inactive",hideInactive);
    applyVisibility();
  };
  const applyVisibility=()=>{
    const hideInactive=toggle?.getAttribute("aria-pressed")==="true";
    interfaceRows.forEach(row=>{
      const typeToggle=[...panel.querySelectorAll("[data-interface-visibility-toggle]")].find(input=>input.value===row.dataset.interfaceType);
      const showType=typeToggle?typeToggle.checked:true;
      row.hidden=!showType||(hideInactive&&row.dataset.status==="offline");
    });
  };
  setInactiveVisibility(toggle?.getAttribute("aria-pressed")==="true");
  toggle?.addEventListener("click",async()=>{
    const hideInactive=toggle.getAttribute("aria-pressed")!=="true";
    const previous=toggle.getAttribute("aria-pressed")==="true";
    setInactiveVisibility(hideInactive);
    if(!visibilityEndpoint)return;
    toggle.disabled=true;
    if(status)status.textContent="Сохраняем настройку…";
    try{
      const response=await fetch(visibilityEndpoint,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRFToken":decodeURIComponent(csrf||"")},body:JSON.stringify({hide_inactive:hideInactive})});
      if(!response.ok)throw new Error("save failed");
      if(status)status.textContent="Настройка сохранена";
    }catch(error){
      setInactiveVisibility(previous);
      if(status)status.textContent="Не удалось сохранить настройку";
    }finally{toggle.disabled=false}
  });
  typeFilterToggle?.addEventListener("click",()=>{
    const expanded=typeFilterToggle.getAttribute("aria-expanded")!=="true";
    typeFilterToggle.setAttribute("aria-expanded",String(expanded));
    typeFilterToggle.textContent=expanded?"Скрыть фильтр":"Фильтр интерфейсов";
    if(typeFilter)typeFilter.hidden=!expanded;
  });
  typeFilter?.querySelectorAll("[data-interface-visibility-toggle]").forEach(input=>input.addEventListener("change",async()=>{
    applyVisibility();
    if(!visibilityEndpoint)return;
    if(status)status.textContent="Сохраняем фильтр…";
    try{
      const hiddenGroups=[...typeFilter.querySelectorAll("[data-interface-visibility-toggle]:not(:checked)")].map(item=>item.value);
      const response=await fetch(visibilityEndpoint,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRFToken":decodeURIComponent(csrf||"")},body:JSON.stringify({hidden_groups:hiddenGroups})});
      if(!response.ok)throw new Error("save failed");
      if(status)status.textContent="Фильтр сохранён";
    }catch(error){if(status)status.textContent="Не удалось сохранить фильтр"}
  }));
  let dragged=null;
  let originalOrder="";
  let changed=false;
  const persistOrder=async()=>{
    if(!endpoint||!status)return;
    status.textContent="Сохраняем порядок…";
    try{
      const order=[...groupList.querySelectorAll(":scope > .diagnostic-interface")].map(row=>row.dataset.interfaceId);
      const response=await fetch(endpoint,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRFToken":decodeURIComponent(csrf||"")},body:JSON.stringify({order})});
      if(!response.ok)throw new Error("save failed");
      status.textContent="Порядок сохранён";
    }catch(error){status.textContent="Не удалось сохранить порядок"}
  };
  panel.addEventListener("pointerdown",event=>{
    if(!event.target.closest("[data-interface-drag-handle]"))return;
    const row=event.target.closest(".diagnostic-interface");
    if(!row||row.hidden)return;
    dragged=row;
    originalOrder=[...groupList.querySelectorAll(":scope > .diagnostic-interface")].map(item=>item.dataset.interfaceId).join("|");
    changed=false;
    row.classList.add("is-dragging");
    event.target.setPointerCapture?.(event.pointerId);
    event.preventDefault();
  });
  panel.addEventListener("pointermove",event=>{
    if(!dragged)return;
    const target=document.elementFromPoint(event.clientX,event.clientY)?.closest(".diagnostic-interface");
    if(!target||target===dragged||target.parentElement!==groupList)return;
    panel.querySelectorAll(".diagnostic-interface.is-drop-target").forEach(row=>row.classList.remove("is-drop-target"));
    target.classList.add("is-drop-target");
    const bounds=target.getBoundingClientRect();
    target.parentElement.insertBefore(dragged,event.clientY<bounds.top+bounds.height/2?target:target.nextSibling);
    changed=true;
  });
  const finishDrag=()=>{
    if(!dragged)return;
    const currentOrder=[...groupList.querySelectorAll(":scope > .diagnostic-interface")].map(item=>item.dataset.interfaceId).join("|");
    dragged.classList.remove("is-dragging");
    panel.querySelectorAll(".diagnostic-interface.is-drop-target").forEach(row=>row.classList.remove("is-drop-target"));
    dragged=null;
    if(changed&&currentOrder!==originalOrder)persistOrder();
  };
  panel.addEventListener("pointerup",finishDrag);
  panel.addEventListener("pointercancel",finishDrag);
  panel.querySelectorAll(".diagnostic-interface").forEach(row=>row.addEventListener("keydown",event=>{
    if(!event.target.matches("[data-interface-drag-handle]"))return;
    if(event.key!=="ArrowUp"&&event.key!=="ArrowDown")return;
    event.preventDefault();
    const sibling=event.key==="ArrowUp"?row.previousElementSibling:row.nextElementSibling;
    if(!sibling)return;
    groupList.insertBefore(row,event.key==="ArrowUp"?sibling: sibling.nextSibling);
    event.target.focus();
    persistOrder();
  }));
});


document.querySelectorAll("[data-app-status-url]").forEach(card => {
  const rows = new Map(Array.from(card.querySelectorAll("[data-app-health]"), row => [row.dataset.appHealth, row]));
  const tunnel = card.querySelector("[data-live-tunnel]");
  const isCard = card.hasAttribute("data-router-card");
  if (!rows.size && !isCard) return;
  let timer, loading = false, quick = 5;
  const notice = card.querySelector("[data-health-notice]");
  function write(element, text) {
    if (element.textContent !== text) element.textContent = text;
  }
  function badge(element, state, label) {
    element.classList.remove("online", "offline", "unknown");
    element.classList.add(state);
    write(element.querySelector("span"), label);
  }
  function updateTunnel(live) {
    // Replace setup instructions with the metrics or the SNI prompt once.
    document.querySelectorAll(".notice.check-alert").forEach(note => {
      const id = note.className.match(/\bcheck-(\d+)\b/)?.[1];
      if (id && (!live.connections[id] || live.connections[id].status === "online")) note.remove();
    });
    const access = live.connections[card.dataset.awaitAccess]?.status;
    const statusChanged = access && access !== card.dataset.accessState;
    const tunnelChanged = access === "offline" && live.tunnel !== card.dataset.tunnelState;
    const actionChanged = card.dataset.accessRevision && live.revision !== card.dataset.accessRevision;
    if ((statusChanged || tunnelChanged || actionChanged)
        && !document.querySelector("dialog[open]")
        && !card.querySelector("input:focus,select:focus,textarea:focus,[data-interface-drag-handle]:focus")
        && !card.querySelector("form[data-dirty]")) {
      location.reload();
      return;
    }
    badge(tunnel, live.tunnel, live.tunnel_label);
    badge(card.querySelector("[data-live-client]"), live.state, live.state === "unknown" ? "Нет данных" : live.label);
    card.querySelector("[data-live-partial]").hidden = !live.partial || !!card.querySelector("[data-guide]");
    card.querySelector("[data-rules-note]").hidden = !live.fields.rules;
    for (const field of card.querySelectorAll("[data-live]")) {
      write(field, live.fields[field.dataset.live]);
    }
    for (const row of card.querySelectorAll("[data-live-connection]")) {
      const connection = live.connections[row.dataset.liveConnection];
      if (connection) badge(row, connection.status, connection.label);
    }
    for (const intro of card.querySelectorAll("[data-before-join]")) intro.hidden = live.joined;
    for (const ready of card.querySelectorAll("[data-after-join]")) ready.hidden = !live.joined;
  }
  async function refresh() {
    clearTimeout(timer);
    if (loading || document.hidden) return;
    loading = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    let waiting = false;
    try {
      const response = await fetch(card.dataset.appStatusUrl, {
        credentials: "same-origin", mode: "same-origin", cache: "no-store",
        redirect: "error", signal: controller.signal
      });
      if (!response.ok && response.status !== 404) throw new Error();
      const {apps, live, deleting, missing} = await response.json();
      if (isCard && ((response.status === 404 && missing) || (response.ok && deleting))) {
        location.replace(document.querySelector("main").dataset.clientsUrl);
        return;
      }
      if (!response.ok) throw new Error();
      if (isCard && !!tunnel !== !!live) {
        location.reload();
        return;
      }
      if (tunnel) {
        updateTunnel(live);
        if (["waiting", "checking", "retry"].includes(live.step)) waiting = true;
      }
      for (const app of apps) {
        const row = rows.get(String(app.id));
        if (!row) continue;
        row.querySelector(".status-led").className = "status-led " + app.status;
        write(row.querySelector("[data-label-text]"), app.label);
        const checked = row.querySelector("[data-check-time]");
        checked.title = app.checked;
        const fullTime = row.closest(".app-item")?.querySelector("[data-full-time]");
        if (fullTime) write(fullTime, app.checked ? "Проверено " + app.checked : "");
        const time = checked.hasAttribute("data-short-time") ? app.checked.slice(11, 16) : "Проверено " + app.checked;
        write(checked, app.checked ? " · " + time : "");
        const reason = row.querySelector("[data-check-message]");
        write(reason, app.message);
        reason.hidden = !app.message;
        if (app.status === "unknown") waiting = true;
      }
      if (notice) notice.hidden = true;
    } catch {
      if (tunnel) {
        badge(tunnel, "unknown", "Нет свежих данных");
        badge(card.querySelector("[data-live-client]"), "unknown", "Нет свежих данных");
      }
      if (notice) notice.hidden = false;
    } finally {
      clearTimeout(timeout);
      loading = false;
      if (!waiting) quick = 5;
      const fast = waiting && quick > 0;
      if (fast) quick--;
      if (!document.hidden) timer = setTimeout(refresh, fast ? 2000 : 15000);
    }
  }
  card.addEventListener("input", event => {
    if (event.target.matches("input:not([type=hidden]),textarea")) {
      const form = event.target.closest("form");
      if (form && !form.closest("dialog")) form.dataset.dirty = "true";
    }
  });
  document.addEventListener("visibilitychange", refresh);
  window.addEventListener("pageshow", event => { if (event.persisted) refresh(); });
  timer = setTimeout(refresh, 1500);
});
