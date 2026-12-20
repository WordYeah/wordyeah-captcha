((g, d) => {
  var I = {}, Q = 0;
  var N1 = "https://captcha.wenpai.net/", N2 = "https://captcha.wuyan.org/";
  var A = (n, k, v) => n.setAttribute(k, v);
  var L = s => (s || "").toLowerCase();
  var pv = e => e && e.preventDefault && e.preventDefault();
  var J = JSON.stringify, N = Date.now, b64 = o => btoa(J(o));
  var DK = p => p + "{--a:var(--wy-accent,#5b7cfa);--m:var(--wy-muted,#a3a09b);--b:var(--wy-border,#2e2c29);background:var(--wy-bg,#1c1b19);color:var(--wy-fg,#f3f1ed)}";

  var CS =
    ":host{display:block;width:100%}" +
    ".wyc button{all:unset;gap:10px;cursor:pointer}" +
    ".wyc,.wyc *{box-sizing:border-box;font-weight:400;box-shadow:none}" +
    ".wyc,.wyc button,.wyi{display:flex;align-items:center}" +
    ".wyc{--a:var(--wy-accent,#3858e9);--m:var(--wy-muted,#8b91a0);--b:var(--wy-border,#e5e5ea);justify-content:space-between;gap:12px;width:100%;padding:11px 14px;margin:0 0 12px;border:1px solid var(--b);border-radius:var(--wy-radius,8px);background:var(--wy-bg,#fff);color:var(--wy-fg,#1c1e26);font-family:inherit;font-size:14px}" +
    ".wyc[s=err]{border-color:#d22}" +
    ".wyc button:focus-visible{outline:2px solid var(--a);outline-offset:2px;border-radius:4px}" +
    ".wyi{width:18px;height:18px;border-radius:4px;border:1.5px solid var(--m);justify-content:center;font-size:11px}" +
    ".wyc[s=idle]:hover .wyi{border-color:var(--a)}" +
    ":not([s=idle]) .wyi{border-radius:50%;border-color:currentColor}" +
    "[s=busy] .wyi{border-color:var(--b);border-top-color:var(--a);animation:wys 1s infinite}" +
    "[s=ok] .wyi{color:#16a34a}[s=dg] .wyi{color:#b50}[s=err] .wyi{color:#d22}" +
    "[s=ok] .wyi::after{content:'✓'}[s=dg] .wyi::after,[s=err] .wyi::after{content:'!'}" +
    ".wyb{font-size:12px;color:var(--m)}@keyframes wys{to{rotate:360deg}}" +
    "@media(prefers-reduced-motion:reduce){[s=busy] .wyi{animation:none}}" +
    DK(".wyc[t=dark]") +
    "@media(prefers-color-scheme:dark){" + DK(".wyc[t=auto]") + "}" +
    "@media (forced-colors:active){.wyc,.wyc[s=err]{forced-color-adjust:none;--a:Highlight;--m:CanvasText;--b:CanvasText;background:Canvas;color:CanvasText;border-color:CanvasText}.wyc button,.wyi,[s=dg] .wyi,[s=err] .wyi{color:ButtonText;border-color:ButtonText}[s=ok] .wyi{color:Highlight}}";

  var tk = () => new Promise(r => setTimeout(r, 0));
  var fb = (ep, ex) => ex || (ep.indexOf(N1) == 0 ? N2 + ep.slice(N1.length) : ep.indexOf(N2) == 0 ? N1 + ep.slice(N2.length) : "");

  function sha(m) {
    var b = typeof m == "string" ? new TextEncoder().encode(m) : m instanceof Uint8Array ? m : new Uint8Array(m);
    var l = b.length, n = ((l + 9 + 63) >> 6) << 6, p = new Uint8Array(n), v = new DataView(p.buffer);
    var K = sha.k, H0 = sha.h, i, j, c, f, M = 2 ** 32;
    if (!K) {
      K = sha.k = []; H0 = sha.h = [];
      for (c = 2, i = 0; i < 64; c++) {
        for (f = 1, j = 2; j * j <= c; j++) if (!(c % j)) { f = 0; break; }
        if (f) {
          if (i < 8) H0[i] = ((c ** 0.5 % 1) * M) | 0;
          K[i++] = ((c ** (1 / 3) % 1) * M) | 0;
        }
      }
    }
    p.set(b); p[l] = 128;
    v.setUint32(n - 8, Math.floor(l / 536870912));
    v.setUint32(n - 4, (l << 3) >>> 0);
    var H = H0.slice(), w = new Int32Array(64), r = (x, s) => (x >>> s) | (x << (32 - s));
    for (var o = 0; o < n; o += 64) {
      for (i = 0; i < 16; i++) w[i] = v.getInt32(o + i * 4);
      for (; i < 64; i++) {
        w[i] = (w[i - 16] + (r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3)) +
          w[i - 7] + (r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10))) | 0;
      }
      var a = H[0], x = H[1], y = H[2], z = H[3], e = H[4], q = H[5], t = H[6], u = H[7];
      for (i = 0; i < 64; i++) {
        var t1 = (u + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & q) ^ (~e & t)) + K[i] + w[i]) | 0;
        var t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & x) ^ (a & y) ^ (x & y))) | 0;
        u = t; t = q; q = e; e = (z + t1) | 0; z = y; y = x; x = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + x) | 0; H[2] = (H[2] + y) | 0; H[3] = (H[3] + z) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + q) | 0; H[6] = (H[6] + t) | 0; H[7] = (H[7] + u) | 0;
    }
    for (var s = "", i = 0; i < 8; i++) s += ((H[i] >>> 0) + M).toString(16).slice(1);
    return s;
  }

  function sh(s) {
    var cs = (typeof isSecureContext == "undefined" || isSecureContext) && typeof crypto != "undefined" && crypto && crypto.subtle;
    return cs ? cs.digest("SHA-256", (sh.t || (sh.t = new TextEncoder())).encode(s)).then(b => {
      for (var a = new Uint8Array(b), o = "", k = 0; k < a.length; k++) o += (a[k] + 256).toString(16).slice(1);
      return o;
    }) : sha(s);
  }

  function pj(u, b, ms, ka) {
    var o = { method: "POST", headers: { "Content-Type": "application/json" }, body: J(b) };
    var ac = typeof g.AbortController == "function" ? new g.AbortController() : null;
    if (ka) o.keepalive = true;
    if (ac) o.signal = ac.signal;
    if (!ms || ms <= 0) return g.fetch(u, o);
    return new Promise((r, j) => {
      var dn = 0, tm = setTimeout(() => {
        if (dn) return;
        dn = 1;
        if (ac) try { ac.abort(); } catch {}
        j({ code: "timeout", retryable: true });
      }, ms);
      Promise.resolve().then(() => g.fetch(u, o)).then(
        v => { if (!dn) { dn = 1; clearTimeout(tm); r(v); } },
        e => { if (!dn) { dn = 1; clearTimeout(tm); j(e && e.name == "AbortError" ? { code: "timeout", retryable: true } : e); } }
      );
    });
  }

  async function iss(ep, fep, b, ms) {
    async function at(u) {
      var r = await pj(u, b, ms);
      if (!r || !r.ok) {
        var s = r ? r.status : 0, rt = s >= 500 || !s;
        throw { code: rt ? "http_" + (s || "err") : "" + s, status: s, retryable: rt };
      }
      return r.json();
    }
    try { return await at(ep); }
    catch (e) {
      if ((!e || e.code == "timeout" || e.retryable || !e.status) && fep && fep != ep) return await at(fep);
      throw e;
    }
  }

  async function core(c, ms, y, sx) {
    var end = Date.now() + ms, cap = c.provider == "cap" || !("" + (c.version || "")).indexOf("cap");
    var sl = c.salt || "", tg = c.challenge || "", t = c.token || tg, sg = "" + (c.signature || "");
    var df = +c.difficulty || 4, pf = "0".repeat(df), mx = cap ? 1 / 0 : +c.maxnumber || 5e4;
    for (var i = 0; i <= mx; i++) {
      if (i && !(i % 2e3)) {
        if (Date.now() >= end) throw { code: "timeout" };
        if (y) await y();
      }
      var h = await sh(cap ? t + ":" + sl + ":" + i : sl + i);
      if (cap ? !h.indexOf(pf) : h == tg) {
        var p = cap
          ? { token: t, salt: sl, difficulty: df, expires_at: +c.expires_at, signature: sg, nonce: i }
          : { algorithm: "SHA-256", challenge: tg, number: i, salt: sl, signature: sg };
        if (sx) p.signals = sx;
        return btoa(JSON.stringify(p));
      }
    }
    throw { code: "unsolved" };
  }

  function wk(fn, bd, er, ms, start) {
    var U = g.URL;
    if (!(g.Worker && g.Blob && U && U.createObjectURL)) return Promise.reject(1);
    var code = "var sha=" + sha + ",sh=" + sh + ",fn=" + fn + ";onmessage=async e=>{var d=e.data;postMessage([2]);try{postMessage(" + bd + ")}catch(k){postMessage([" + er + "k&&k.code?k:1])}}";
    var u = U.createObjectURL(new g.Blob([code], { type: "application/javascript" }));
    return new Promise((r, j) => {
      var t, ak = 0, ws = [], cl = 0, end = N() + ms;
      var x = () => {
        if (cl) return;
        cl = 1; clearTimeout(t);
        ws.forEach(w => { try { w.terminate(); } catch {} });
        ws.length = 0;
        try { U.revokeObjectURL(u); } catch {}
      };
      var fl = e => { if (!cl) { x(); j(e); } };
      var oa = () => { if (!ak) { ak = 1; clearTimeout(t); t = setTimeout(() => fl({ code: "timeout" }), Math.max(1, end - N())); } };
      var spawn = onMsg => {
        var w = new g.Worker(u);
        ws.push(w);
        w.onmessage = e => {
          if (cl) return;
          var m = e && e.data;
          if (m && m[0] == 2) { oa(); return; }
          oa(); onMsg(w, m);
        };
        w.onerror = e => { pv(e); fl(1); };
        return w;
      };
      try {
        t = setTimeout(() => fl(ms >= 120 ? 1 : { code: "timeout" }), ms >= 120 ? Math.min(500, ms >> 1) : ms);
        start(spawn, r, fl, x, end);
      } catch { fl(1); }
    });
  }

  var W = (c, ms, sx) => wk(
    core, "[await fn(d[0],d[1],0,d[2])]", "0,", ms,
    (spawn, r, fl, x) => spawn((_, m) => { x(); m && m[0] ? r(m[0]) : fl(m ? m[1] : 1); }).postMessage([c, ms, sx])
  );

  var isV2 = c => !!(c && (c.provider == "wordyeah-pow-v2" || (c.version == 2 && Array.isArray(c.challenges))));
  var encV2 = (c, sol, sx) => {
    var chs = c.challenges || [], cnt = +c.count || chs.length, sm = +c.submax || 5e4;
    var p = { algorithm: c.algorithm || "SHA-256", version: 2, salt: c.salt || "", count: cnt, submax: sm, challenges: chs, solutions: sol, signature: "" + (c.signature || "") };
    if (sx) p.signals = sx;
    return b64(p);
  };

  async function subV2(idx, sl, tg, sm, end, y) {
    if (Date.now() >= end) throw { code: "timeout" };
    for (var pf = sl + ":" + idx + ":", n = 0; n <= sm; n++) {
      if (n && !(n % 2e3)) {
        if (Date.now() >= end) throw { code: "timeout" };
        if (y) await y();
      }
      if ((await sh(pf + n)) == tg) return n;
    }
    throw { code: "unsolved" };
  }

  async function coreV2(c, ms, y, sx) {
    var chs = c.challenges || [], cnt = +c.count || chs.length, sm = +c.submax || 5e4, sl = c.salt || "", end = N() + ms;
    if (!cnt || chs.length < cnt) throw { code: "unsolved" };
    for (var sol = new Array(cnt), i = 0; i < cnt; i++) {
      sol[i] = await subV2(i, sl, chs[i], sm, end, y);
      if (y) await y();
    }
    return encV2(c, sol, sx);
  }

  function W2(c, ms, sx) {
    var chs = c.challenges || [], cnt = +c.count || chs.length, sm = +c.submax || 5e4, sl = c.salt || "";
    if (!cnt || chs.length < cnt) return Promise.reject({ code: "unsolved" });
    return wk(
      subV2, "[1,d[0],await fn(d[0],d[1],d[2],d[3],d[4])]", "0,d[0],", ms,
      (spawn, r, fl, x, end) => {
        var nx = 0, dn = 0, sol = new Array(cnt);
        var ps = Math.max(1, Math.min((g.navigator && g.navigator.hardwareConcurrency) || 2, 4, cnt));
        var as = w => { if (nx < cnt) { var i = nx++; w.postMessage([i, sl, chs[i], sm, end]); } };
        for (var p = 0; p < ps; p++) as(spawn((w, m) => {
          if (m && m[0] == 1) {
            sol[m[1]] = m[2];
            ++dn == cnt ? (x(), r(encV2(c, sol, sx))) : as(w);
          } else fl(m ? m[2] : 1);
        }));
      }
    );
  }

  function solve(c, o = {}) {
    var ms = +(o && o.timeoutMs) || 5e3, sx = o && o.signals, st = N();
    var rm = () => Math.max(Math.min(ms, 100), ms - (N() - st));
    return isV2(c)
      ? W2(c, ms, sx).catch(e => e == 1 ? coreV2(c, rm(), tk, sx) : Promise.reject(e))
      : W(c, ms, sx).catch(e => e == 1 ? core(c, rm(), tk, sx) : Promise.reject(e));
  }

  function render(el, o = {}) {
    el = typeof el == "string" ? d.querySelector(el) : el;
    if (!el) return null;
    var G = k => o[k] !== undefined ? o[k] : el.getAttribute("data-" + k.replace(/[A-Z]/g, m => "-" + L(m)));
    var B0 = k => (k = G(k), k === true || k == "true");
    var nc = G("nonce"), lg = L(G("lang") || "auto");
    var z = lg == "auto" ? !L((d.documentElement && d.documentElement.lang) || (g.navigator && g.navigator.language) || "zh").indexOf("zh") : lg == "zh";
    var T = (z ? "点击验证|验证中|验证已通过|验证失败，点击重试|兼容验证|无言核验" : "Click to verify|Verifying|Verified|Failed, click to retry|Fallback|WordYeah").split("|");
    var th = L(G("theme")), md = L(G("mode") || (B0("auto") ? "auto" : ""));
    var id = "wyc-" + (++Q), sid = id + "-s", sk = G("sitekey") || "";
    var ep = G("endpoint") || G("issueUrl") || "/v1/public/challenge/issue";
    var fep = fb(ep, G("fallbackEndpoint") || "");
    var dep = G("degradeEndpoint") || ep.replace("issue", "degrade");
    var nm = G("inputName") || "wordyeah-token";
    var wl = B0("whitelabel"), br = wl ? "" : (G("brand") != null ? G("brand") : T[5]);
    var rm = +G("timeoutMs"), fms = rm > 0 ? rm : 3500, sms = rm > 0 ? rm : 5e3;
    var fc = B0("failClosed"), rp = G("provider") || "", ra = G("action");
    var ac = (typeof ra == "string" ? ra : "").replace(/[^\w.:-]/g, "").slice(0, 64);

    if (th != "light" && th != "dark") th = "auto";
    if (md != "auto" && md != "invisible") md = "checkbox";
    el.style.display = md == "invisible" ? "none" : "block";
    el.style.width = "100%";
    A(el, "data-wy-mode", md);
    A(el, "data-wy-whitelabel", wl);
    A(el, "data-wy-brand", br);

    var sr = el.shadowRoot || (typeof el.attachShadow == "function" ? el.attachShadow({ mode: "open" }) : null);
    var ht = '<div class="wy-challenge wyc" t="' + th + '" m="' + md + '"><button type="button" role="checkbox" aria-checked="false" aria-describedby="' + sid + '" tabindex="0"><i class="wyi" aria-hidden="true"></i><span id="' + sid + '" role="status" aria-live="polite"></span></button><span class="wyb"><span></span></span>';
    var sty = (t, i) => { var s = d.createElement("style"); if (i) s.id = i; if (nc) A(s, "nonce", nc); s.textContent = CS; t.appendChild(s); };
    var b, f;
    if (sr) {
      sr.innerHTML = ht + "</div>"; b = sr.firstChild; sty(sr);
      f = d.createElement("input"); A(f, "type", "hidden"); f.name = nm;
      el.innerHTML = ""; el.appendChild(f);
    } else {
      if (!d.getElementById("wy-s") && d.head) sty(d.head, "wy-s");
      el.innerHTML = ht + '<input type="hidden"></div>';
      b = el.firstChild; f = b.lastChild; f.name = nm;
    }

    var [u, bd] = b.children, st = u.lastChild, B = 0, P0 = rp || "altcha", mt = N(), it = false;
    var oi = e => { if (e && e.isTrusted === true) it = true; }, po = { passive: true };
    var em = (n, x) => el.dispatchEvent(new g.CustomEvent("wordyeah:" + n, { detail: x, bubbles: true }));
    var ss = (k, t, x) => {
      A(b, "s", k); A(el, "data-wy-state", k); st.textContent = t; u.disabled = !!x;
      A(u, "aria-busy", k == "busy"); A(u, "aria-checked", k == "ok"); A(u, "aria-invalid", k == "err");
    };
    ["pointerdown", "keydown", "focusin"].forEach(v => [d, el, u].forEach(t => t.addEventListener && t.addEventListener(v, oi, po)));
    ss("idle", T[0]);
    if (br) bd.lastChild.textContent = br; else bd.style.display = "none";

    async function deg(r, msg) {
      var m = { id, sitekey: sk, reason: r, degraded: true };
      ss("dg", msg || T[4]);
      if (dep) {
        var p = { sitekey: sk, provider: P0, reason: r };
        if (g.fetch) await pj(dep, p, 2e3, true).catch(() => {});
        else if (g.navigator && g.navigator.sendBeacon && g.Blob) {
          try { g.navigator.sendBeacon(dep, new g.Blob([J(p)], { type: "application/json" })); } catch {}
        }
      }
      if (r == "timeout" && o.onTimeout) o.onTimeout(m);
      if (o.onDegrade) o.onDegrade(m);
      em("degraded", m); em("degrade", m);
    }

    async function run() {
      if (B) return;
      B = 1;
      var sx = {
        dwell_ms: Math.min(3e5, Math.max(0, Math.round(N() - mt))),
        interacted: it,
        webdriver: !!(g.navigator && g.navigator.webdriver),
        hidden: d.visibilityState === "hidden"
      };
      ss("busy", T[1], 1);
      try {
        var qb = { sitekey: sk };
        if (rp) qb.provider = rp;
        if (ac) qb.action = ac;
        var j = await iss(ep, fep, qb, fms), ch = j && j.challenge && j.challenge.salt ? j.challenge : j;
        P0 = "" + ((ch && ch.provider) || (j && j.provider) || P0 || "altcha");
        var tok = await solve(ch, { timeoutMs: sms, signals: sx });
        f.value = tok; ss("ok", T[2], 1);
        if (o.onSuccess) o.onSuccess(tok, { id, provider: P0 });
        if (o.callback) o.callback(tok);
        em("verified", { id, token: tok });
      } catch (e) {
        var c = e && e.code ? "" + e.code : "network_error";
        if (!fc && (c == "timeout" || c == "network_error" || !!(e && e.retryable))) await deg(c);
        else { ss("err", T[3]); if (o.onError) o.onError(e); em("error", { id, error: c }); }
      } finally { B = 0; }
    }

    u.addEventListener("click", run);
    u.addEventListener("keydown", e => { if (e && (e.key == "Enter" || e.key == " ")) { pv(e); run(); } });
    I[id] = () => { B = 0; it = false; mt = N(); f.value = ""; ss("idle", T[0]); };
    if (md != "checkbox") run();
    return id;
  }

  var init = () => d.querySelectorAll("[data-wordyeah-challenge]").forEach(n => n._wy || (n._wy = 1, render(n)));
  g.wordyeahChallenge = { render, reset: id => I[id] && I[id](), solve, sha256: sha };
  if (d.readyState[0] == "l") d.addEventListener("DOMContentLoaded", init);
  else init();
})(window, document);
