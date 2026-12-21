(() => {
  "use strict";
  const fmt = (n, digits = 1) => n.toLocaleString("ru-RU", {maximumFractionDigits: digits});
  const mbps = n => n > 0 && n < 0.01 ? "<0,01" : fmt(n, n < 10 ? 2 : 1);
  function scaled(n, units) {
    let i = 0;
    while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
    return fmt(n, 2) + " " + units[i];
  }
  const bytes = n => scaled(n, ["Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"]);
  const rate = n => scaled(n, ["бит/с", "кбит/с", "Мбит/с", "Гбит/с"]);
  const stamp = (seconds, period, full = false) => {
    const d = new Date(seconds * 1000);
    const date = d.toLocaleDateString("ru-RU", {month:"2-digit", day:"2-digit"});
    const clock = d.toLocaleTimeString("ru-RU", {hour:"2-digit", minute:"2-digit",
      second: full && period === 300 ? "2-digit" : undefined});
    return period > 86400 ? date + (full ? " " + clock : "") : clock;
  };

  // Each point represents a real measured interval. Nulls interrupt the lines.
  function liveSeries(data, key) {
    const rows = Array(60).fill(null), start = data.now - 300;
    for (const [t, rx, tx, dt] of data.live[key] || []) {
      const i = Math.max(0, Math.min(59, Math.ceil((t - start) / 5) - 1));
      const prev = rows[i] || [0, 0, 0];
      rows[i] = [prev[0] + rx, prev[1] + tx, prev[2] + dt];
    }
    return {start, step:5, rows};
  }

  function chart(canvas, series, bars, mini = false) {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    const ratio = Math.min(3, window.devicePixelRatio || 1);
    canvas.width = Math.round(w * ratio);
    canvas.height = Math.round(h * ratio);
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    const css = getComputedStyle(canvas);
    const color = name => css.getPropertyValue("--" + name).trim();
    const colors = [color("blue"), color("teal")];
    const {rows, step, start} = series, period = step * rows.length;
    const values = rows.map(r => r && [0,1].map(j => bars ? r[j] : r[j] * 8 / r[2]));
    const peak = Math.max(1, ...values.flat());
    const units = bars ? ["Б","КБ","МБ","ГБ","ТБ"] : ["бит/с","кбит/с","Мбит/с","Гбит/с"];
    const power = Math.min(units.length - 1, Math.floor(Math.log10(peak) / 3));
    const divisor = 1000 ** power;
    const base = 10 ** Math.floor(Math.log10(peak / divisor / 4));
    const tick = Math.ceil(peak / divisor / 4 / base) * base;
    const max = tick * 4 * divisor;
    const left = mini ? 0 : 39, right = w - (mini ? 0 : 7);
    const top = mini ? 2 : 10, bottom = h - (mini ? 2 : 25);
    const dx = (right - left) / values.length;
    const x = i => left + dx * (i + 0.5);
    const y = n => bottom - (bottom - top) * n / max;
    if (!mini) {
      const panel = canvas.closest(".traffic-detail");
      const stepLabel = step < 60 ? step+" с" : step < 3600 ? step/60+" мин" : step/3600+" ч";
      panel.querySelector("[data-scale]").textContent =
        (bars ? "Трафик за " + stepLabel : step > 5 ? "Средняя скорость за " + stepLabel : "Скорость") + ", " + units[power];
      ctx.font = "11px system-ui, sans-serif";
      ctx.fillStyle = color("muted");
      ctx.textAlign = "right";
      ctx.setLineDash([3,4]);
      for (let k=0; k<=4; k++) {
        const yy = y(k * tick * divisor);
        ctx.strokeStyle = color("line");
        ctx.beginPath(); ctx.moveTo(left, yy); ctx.lineTo(right, yy); ctx.stroke();
        ctx.fillText(fmt(k*tick,2), left-6, yy+4);
      }
      ctx.setLineDash([]);
      const count = w < 360 ? 2 : w < 550 ? 3 : 5;
      for (let i=0; i<=count; i++) {
        ctx.textAlign = i === 0 ? "left" : i === count ? "right" : "center";
        ctx.fillText(stamp(start + period*i/count,period), left + (right-left)*i/count, h-5);
      }
      const output = canvas.nextElementSibling;
      const inspect = event => {
        const pos = event.clientX - canvas.getBoundingClientRect().left;
        const i = Math.min(values.length-1, Math.max(0,Math.floor((pos-left)/dx)));
        const point = values[i], pretty = bars ? bytes : rate;
        output.hidden = false;
        output.textContent = stamp(start+step*(i+1),period,true) + (point ?
          "\n↓ " + pretty(point[0]) + "\n↑ " + pretty(point[1]) : "\nНет замера");
        output.style.left = Math.max(0,Math.min(w-output.offsetWidth,x(i)+(pos>w/2?-output.offsetWidth-9:9))) + "px";
      };
      canvas.onpointermove = canvas.onpointerdown = inspect;
      canvas.onpointerleave = canvas.onpointercancel = () => {output.hidden = true;};
    }

    colors.forEach((c,j) => {
      ctx.fillStyle = ctx.strokeStyle = c;
      if (bars) {
        values.forEach((r,i) => {
          if (!r) return;
          ctx.fillRect(x(i) + (j ? .02 : -.43)*dx, y(r[j]), dx*.41, bottom-y(r[j]));
        });
        return;
      }
      ctx.lineWidth = mini ? 1.4 : 2;
      ctx.lineJoin = "round";
      let first = -1;
      values.forEach((v,i) => {
        if (!v) return;
        if (first < 0) {first=i; ctx.beginPath(); ctx.moveTo(x(i), y(v[j]));}
        else ctx.lineTo(x(i),y(v[j]));
        if (values[i+1]) return;
        ctx.stroke();
        if (first !== i) {
          ctx.lineTo(x(i),bottom); ctx.lineTo(x(first),bottom); ctx.closePath();
          const gradient = ctx.createLinearGradient(0,top,0,bottom);
          gradient.addColorStop(0,c); gradient.addColorStop(1,"transparent");
          ctx.save(); ctx.globalAlpha=.22; ctx.fillStyle=gradient; ctx.fill(); ctx.restore();
        }
        ctx.beginPath(); ctx.arc(x(i), y(v[j]), mini?1.5:3, 0, 2*Math.PI); ctx.fill();
        first = -1;
      });
    });
  }

  function init(panel) {
    const network = panel.closest("details"), template = panel.querySelector("[data-traffic-template]");
    if (!template || !network) return;
    const status = panel.querySelector("[data-traffic-status]");
    const rows = Array.from(panel.querySelectorAll(".diagnostic-interface"));
    let open = null, period = 300, bars = false, paused = false, data = null, history = null;
    let timer, pending, lastHistory = 0, started = Date.now();
    const active = () => network.open && !document.hidden && !paused;
    const key = () => open?.dataset.interfaceId || "";

    function detail() {
      if (!open) return;
      const box = open.querySelector(".traffic-detail");
      const series = period === 300 && data ? liveSeries(data,key()) : history;
      const samples = series?.rows.filter(Boolean) || [];
      const totals = box.querySelectorAll(".traffic-totals b");
      const plot = box.querySelector(".traffic-plot");
      plot.hidden = !samples.length;
      const info = box.querySelector(".traffic-info");
      if (!samples.length) {
        box.querySelector("[data-scale]").textContent = "";
        totals.forEach(t => t.textContent = "—");
        if (!series) info.textContent = "Загружаем измерения…";
        else if (!data.online) info.textContent = "Подключение недоступно. За выбранный период нет измерений.";
        else if (data.stamp && !data.known.includes(key())) info.textContent = "Роутер не передал счётчики этого интерфейса.";
        else if (period === 300) info.textContent = "Для расчёта скорости нужны два замера.";
        else info.textContent = "За выбранный период пока нет измерений.";
        return;
      }
      chart(plot.querySelector("canvas"), series, bars);
      const measured = samples.reduce((sum,r) => sum+r[2],0);
      info.textContent = measured < period*.97 ?
        "Данные за часть периода. Пропуски не входят в расчёт." : "";
      for (let j=0; j<2; j++) {
        totals[j].textContent = bytes(samples.reduce((sum,r)=>sum+r[j],0));
        totals[2+j].textContent = rate(series.peaks?.[j] ?? Math.max(...samples.map(r=>r[j]*8/r[2])));
      }
    }

    function draw() {
      if (!data || !network.open) return;
      const fresh = data.online && data.stamp && data.now-data.stamp <= 15;
      if (paused) status.textContent = "Пауза · " + stamp(data.now,300,true);
      else if (!data.online) status.textContent = "Нет связи с роутером · доступна сохранённая история";
      else if (!fresh) status.textContent = Date.now()-started < 20000 ?
        "Запрашиваем счётчики…" : "Нет свежих данных. Проверьте службу сбора трафика.";
      else if (!data.known.length) status.textContent = "Роутер не передал счётчики трафика.";
      else status.textContent = "Обновление каждые 5 с · " + stamp(data.stamp,300,true);
      for (const row of rows) {
        if (row.hidden) continue;
        const id = row.dataset.interfaceId, samples = data.live[id] || [], last = samples.at(-1);
        const current = fresh && last && last[0] === data.stamp;
        const spark = row.querySelector(".spark");
        for (const [j,cls] of ["rx","tx"].entries()) {
          row.querySelector(".traffic-"+cls+" b").textContent = current ? mbps(last[j+1]*8/last[3]/1e6) : "—";
        }
        if (samples.length) {
          const canvas = spark.firstElementChild || spark.appendChild(document.createElement("canvas"));
          chart(canvas,liveSeries(data,id),false,true);
        } else spark.replaceChildren();
      }
      detail();
    }

    async function poll() {
      clearTimeout(timer);
      pending?.abort();
      if (!active()) return;
      const ctrl = pending = new AbortController();
      const long = period > 300 && open && (!history || Date.now()-lastHistory > 60000);
      const body = new URLSearchParams();
      if (long) {body.set("interface",key()); body.set("period",period);}
      const csrf = document.querySelector("input[name=csrfmiddlewaretoken]")?.value;
      try {
        const response = await fetch(panel.dataset.trafficUrl, {method:"POST", mode:"same-origin",
          redirect:"error", signal:ctrl.signal, headers:{"X-CSRFToken":csrf || ""}, body});
        if (!response.ok) throw new Error();
        const result = await response.json();
        if (ctrl.signal.aborted) return;
        data = result;
        if (long) {history=result.history; lastHistory=Date.now();}
        draw();
      } catch {
        if (ctrl.signal.aborted) return;
        if (data) {data.online=false;draw();}
        status.textContent = "Не удалось обновить статистику. Повторим через 5 секунд.";
      } finally {
        if (active() && !ctrl.signal.aborted) timer=setTimeout(poll,5000);
      }
    }

    function close() {
      if (!open) return;
      open.querySelector(".traffic-row").setAttribute("aria-expanded","false");
      const box = open.querySelector(".traffic-detail");
      box.hidden=true;
      box.replaceChildren();
      open=null; history=null; paused=false;
    }

    panel.addEventListener("click", event => {
      const btn=event.target.closest("button");
      if (!btn) return;
      if (btn.matches(".traffic-row")) {
        const row = btn.closest(".diagnostic-interface"), same = row===open;
        close();
        if (!same) {
          open=row; period=300; bars=false;
          const box = row.querySelector(".traffic-detail");
          box.append(template.content.cloneNode(true));
          box.hidden=false;
          btn.setAttribute("aria-expanded","true");
          detail();
        }
        poll();
      } else if (btn.hasAttribute("data-pause")) {
        paused=!paused;
        btn.textContent=paused?"Продолжить":"Пауза";
        btn.setAttribute("aria-pressed",String(paused));
        draw(); poll();
      } else if (btn.matches("[data-period],[data-chart]")) {
        for (const item of btn.parentElement.children) item.setAttribute("aria-pressed",String(item===btn));
        open.querySelector("output").hidden=true;
        if (btn.dataset.chart) bars=btn.dataset.chart==="bytes";
        else {
          period=Number(btn.dataset.period); history=null;
          if (paused) open.querySelector("[data-pause]").click();
          else poll();
        }
        detail();
      }
    });
    const visibility = new MutationObserver(() => {
      if (open?.hidden) {close();poll();}
      draw();
    });
    for (const row of rows) visibility.observe(row,{attributes:true,attributeFilter:["hidden"]});
    new ResizeObserver(draw).observe(panel);
    new MutationObserver(draw).observe(document.documentElement,{attributes:true,attributeFilter:["data-theme"]});
    function resume() {started=Date.now();poll();}
    network.addEventListener("toggle",resume);
    document.addEventListener("visibilitychange",resume);
    window.addEventListener("pageshow",resume);
    if (active()) poll();
  }
  document.querySelectorAll("[data-traffic-url]").forEach(init);
})();
