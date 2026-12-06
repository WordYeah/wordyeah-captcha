(function (g, d) {
  var INSTANCES = {};
  var seq = 0;
  var NODE_CN = "https://captcha.wenpai.net/";
  var NODE_GL = "https://captcha.wuyan.org/";

  var setAttr = function (n, k, v) { n.setAttribute(k, v); };
  var lower = function (s) { return (s || "").toLowerCase(); };
  var darkRule = function (sel) {
    return sel + "{--a:var(--wy-accent,#5b7cfa);--m:var(--wy-muted,#9aa3b8);--b:var(--wy-border,#232a3d);background:var(--wy-bg,#141824);color:var(--wy-fg,#edf0f7)}";
  };

  var CSS =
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
    darkRule(".wyc[t=dark]") +
    "@media(prefers-color-scheme:dark){" + darkRule(".wyc[t=auto]") + "}" +
    "@media (forced-colors:active){.wyc,.wyc[s=err]{forced-color-adjust:none;--a:Highlight;--m:CanvasText;--b:CanvasText;background:Canvas;color:CanvasText;border-color:CanvasText}.wyc button,.wyi,[s=dg] .wyi,[s=err] .wyi{color:ButtonText;border-color:ButtonText}[s=ok] .wyi{color:Highlight}}";

  var tick = function () { return new Promise(function (r) { setTimeout(r, 0); }); };

  function resolveFallback(ep, explicit) {
    if (explicit) return explicit;
    if (ep.indexOf(NODE_CN) === 0) return NODE_GL + ep.slice(NODE_CN.length);
    if (ep.indexOf(NODE_GL) === 0) return NODE_CN + ep.slice(NODE_GL.length);
    return "";
  }

  function sanitizeAction(raw) {
    return (typeof raw === "string" ? raw : "").replace(/[^a-zA-Z0-9._:-]/g, "").slice(0, 64);
  }

  function postJson(url, body, timeoutMs, keepalive) {
    var opts = {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    };
    if (keepalive) opts.keepalive = true;
    var ac = typeof g.AbortController === "function" ? new g.AbortController() : null;
    if (ac) opts.signal = ac.signal;
    if (!timeoutMs || timeoutMs <= 0) return g.fetch(url, opts);
    return new Promise(function (resolve, reject) {
      var done = false;
      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        if (ac) { try { ac.abort(); } catch (_) {} }
        reject({ code: "timeout", retryable: true });
      }, timeoutMs);
      Promise.resolve()
        .then(function () { return g.fetch(url, opts); })
        .then(
          function (res) {
            if (done) return;
            done = true;
            clearTimeout(timer);
            resolve(res);
          },
          function (err) {
            if (done) return;
            done = true;
            clearTimeout(timer);
            reject(err && err.name === "AbortError" ? { code: "timeout", retryable: true } : err);
          }
        );
    });
  }

  async function issueChallenge(ep, fep, payload, timeoutMs) {
    async function attempt(url) {
      var res = await postJson(url, payload, timeoutMs);
      if (!res || !res.ok) {
        var st = res ? res.status : 0;
        var retryable = st >= 500 || !st;
        throw { code: retryable ? "http_" + (st || "err") : String(st), status: st, retryable: retryable };
      }
      return res.json();
    }
    try {
      return await attempt(ep);
    } catch (err) {
      var retryable = !err || err.code === "timeout" || err.retryable || !err.status;
      if (retryable && fep && fep !== ep) {
        return await attempt(fep);
      }
      throw err;
    }
  }

  async function core(c, ms, yieldFn, sig) {
    var cs = typeof crypto !== "undefined" && crypto && crypto.subtle;
    if (!cs) throw { code: "webcrypto_unavailable" };
    var te = new TextEncoder();
    var end = Date.now() + ms;
    var sha = function (s) {
      return cs.digest("SHA-256", te.encode(s)).then(function (b) {
        var a = new Uint8Array(b);
        var out = "";
        for (var k = 0; k < a.length; k++) out += (a[k] + 256).toString(16).slice(1);
        return out;
      });
    };
    var isCap = c.provider === "cap" || String(c.version || "").indexOf("cap") === 0;
    var sl = c.salt || "";
    var tg = c.challenge || "";
    var tk = c.token || tg;
    var sg = String(c.signature || "");
    var df = +c.difficulty || 4;
    var pf = "0".repeat(df);
    var mx = isCap ? Infinity : +c.maxnumber || 50000;
    for (var i = 0; i <= mx; i++) {
      if (i && i % 2000 === 0) {
        if (Date.now() >= end) throw { code: "timeout" };
        if (yieldFn) await yieldFn();
      }
      var h = await sha(isCap ? tk + ":" + sl + ":" + i : sl + i);
      if (isCap ? h.indexOf(pf) === 0 : h === tg) {
        var out = isCap
          ? { token: tk, salt: sl, difficulty: df, expires_at: +c.expires_at, signature: sg, nonce: i }
          : { algorithm: "SHA-256", challenge: tg, number: i, salt: sl, signature: sg };
        if (sig) out.signals = sig;
        return btoa(JSON.stringify(out));
      }
    }
    throw { code: "unsolved" };
  }

  function solveInWorker(c, ms, sig) {
    if (!(g.Worker && g.Blob && g.URL && g.URL.createObjectURL)) {
      return Promise.reject(1);
    }
    return new Promise(function (resolve, reject) {
      var url, worker, timer, cleaned = false;
      function cleanup() {
        if (cleaned) return;
        cleaned = true;
        clearTimeout(timer);
        if (worker) {
          try { worker.terminate(); } catch (_) {}
          worker = null;
        }
        if (url) {
          try { g.URL.revokeObjectURL(url); } catch (_) {}
          url = null;
        }
      }
      try {
        var body = "onmessage=async function(e){try{postMessage([await(" + core.toString() + ")(e.data[0],e.data[1],0,e.data[2])])}catch(k){postMessage([0,k&&k.code?k:1])}}";
        url = g.URL.createObjectURL(new g.Blob([body], { type: "application/javascript" }));
        worker = new g.Worker(url);
        timer = setTimeout(function () {
          cleanup();
          reject({ code: "timeout" });
        }, ms);
        worker.onmessage = function (e) {
          cleanup();
          if (e && e.data && e.data[0]) resolve(e.data[0]);
          else reject(e && e.data ? e.data[1] : 1);
        };
        worker.onerror = function () {
          cleanup();
          reject(1);
        };
        worker.postMessage([c, ms, sig]);
      } catch (_) {
        cleanup();
        reject(1);
      }
    });
  }

  function isPowV2(c) {
    return !!(c && (c.provider === "wordyeah-pow-v2" || (c.version === 2 && Array.isArray(c.challenges))));
  }

  function encodeV2(c, solutions, sig) {
    var chs = c.challenges || [];
    var cnt = +c.count || chs.length;
    var sm = +c.submax || 50000;
    var out = {
      algorithm: c.algorithm || "SHA-256",
      version: 2,
      salt: c.salt || "",
      count: cnt,
      submax: sm,
      challenges: chs,
      solutions: solutions,
      signature: String(c.signature || "")
    };
    if (sig) out.signals = sig;
    return btoa(JSON.stringify(out));
  }

  async function solveSubV2(idx, salt, target, submax, endMs, yieldFn) {
    var cs = typeof crypto !== "undefined" && crypto && crypto.subtle;
    if (!cs) throw { code: "webcrypto_unavailable" };
    if (Date.now() >= endMs) throw { code: "timeout" };
    var te = new TextEncoder();
    var pfx = salt + ":" + idx + ":";
    for (var n = 0; n <= submax; n++) {
      if (n && n % 2000 === 0) {
        if (Date.now() >= endMs) throw { code: "timeout" };
        if (yieldFn) await yieldFn();
      }
      var b = await cs.digest("SHA-256", te.encode(pfx + n));
      var a = new Uint8Array(b);
      var out = "";
      for (var k = 0; k < a.length; k++) out += (a[k] + 256).toString(16).slice(1);
      if (out === target) return n;
    }
    throw { code: "unsolved" };
  }

  async function coreV2(c, ms, yieldFn, sig) {
    var chs = c.challenges || [];
    var cnt = +c.count || chs.length;
    var sm = +c.submax || 50000;
    var sl = c.salt || "";
    var end = Date.now() + ms;
    if (!cnt || chs.length < cnt) throw { code: "unsolved" };
    var sol = new Array(cnt);
    for (var i = 0; i < cnt; i++) {
      sol[i] = await solveSubV2(i, sl, chs[i], sm, end, yieldFn);
      if (yieldFn) await yieldFn();
    }
    return encodeV2(c, sol, sig);
  }

  function solveV2InWorkers(c, ms, sig) {
    if (!(g.Worker && g.Blob && g.URL && g.URL.createObjectURL)) {
      return Promise.reject(1);
    }
    var chs = c.challenges || [];
    var cnt = +c.count || chs.length;
    var sm = +c.submax || 50000;
    var sl = c.salt || "";
    if (!cnt || chs.length < cnt) return Promise.reject({ code: "unsolved" });

    return new Promise(function (resolve, reject) {
      var url, timer, workers = [], cleaned = false;
      var next = 0, done = 0, sol = new Array(cnt);
      var end = Date.now() + ms;
      var hc = (g.navigator && g.navigator.hardwareConcurrency) || 2;
      var poolSize = Math.max(1, Math.min(hc, 4, cnt));

      function cleanup() {
        if (cleaned) return;
        cleaned = true;
        clearTimeout(timer);
        for (var j = 0; j < workers.length; j++) {
          try { workers[j].terminate(); } catch (_) {}
        }
        workers.length = 0;
        if (url) {
          try { g.URL.revokeObjectURL(url); } catch (_) {}
          url = null;
        }
      }

      function fail(err) {
        if (cleaned) return;
        cleanup();
        reject(err);
      }

      function assign(w) {
        if (cleaned || next >= cnt) return;
        var idx = next++;
        w.postMessage([idx, sl, chs[idx], sm, end]);
      }

      try {
        var body =
          "var fn=" + solveSubV2.toString() + ";" +
          "onmessage=async function(e){var d=e.data;try{postMessage([1,d[0],await fn(d[0],d[1],d[2],d[3],d[4])])}catch(k){postMessage([0,d[0],k&&k.code?k:1])}}";
        url = g.URL.createObjectURL(new g.Blob([body], { type: "application/javascript" }));
        timer = setTimeout(function () { fail({ code: "timeout" }); }, ms);
        for (var p = 0; p < poolSize; p++) {
          (function () {
            var w = new g.Worker(url);
            workers.push(w);
            w.onmessage = function (e) {
              if (cleaned) return;
              var m = e && e.data;
              if (m && m[0] === 1) {
                sol[m[1]] = m[2];
                done++;
                if (done === cnt) {
                  cleanup();
                  resolve(encodeV2(c, sol, sig));
                } else {
                  assign(w);
                }
              } else {
                fail(m ? m[2] : 1);
              }
            };
            w.onerror = function () { fail(1); };
            assign(w);
          })();
        }
      } catch (_) {
        fail(1);
      }
    });
  }

  function solve(c, o) {
    var ms = +(o && o.timeoutMs) || 5000;
    var sig = o && o.signals;
    if (isPowV2(c)) {
      return solveV2InWorkers(c, ms, sig).catch(function (e) {
        return e === 1 ? coreV2(c, ms, tick, sig) : Promise.reject(e);
      });
    }
    return solveInWorker(c, ms, sig).catch(function (e) {
      return e === 1 ? core(c, ms, tick, sig) : Promise.reject(e);
    });
  }

  function render(el, o) {
    o = o || {};
    el = typeof el === "string" ? d.querySelector(el) : el;
    if (!el) return null;

    var getOpt = function (k) {
      return o[k] !== undefined
        ? o[k]
        : el.getAttribute("data-" + k.replace(/[A-Z]/g, function (m) { return "-" + lower(m); }));
    };

    var nonce = getOpt("nonce");
    var lg = lower(getOpt("lang") || "auto");
    var isZh = lg === "auto"
      ? lower((d.documentElement && d.documentElement.lang) || (g.navigator && g.navigator.language) || "zh").indexOf("zh") === 0
      : lg === "zh";
    var T = (isZh
      ? "点击验证|验证中|验证已通过|验证失败，点击重试|兼容验证|无言验证|需 HTTPS 环境（已降级）"
      : "Click to verify|Verifying|Verified|Failed, click to retry|Fallback|WordYeah|HTTPS required (degraded)"
    ).split("|");

    var theme = lower(getOpt("theme"));
    if (theme !== "light" && theme !== "dark") theme = "auto";

    var mode = lower(getOpt("mode") || (o.auto || getOpt("auto") === "true" ? "auto" : ""));
    if (mode !== "auto" && mode !== "invisible") mode = "checkbox";

    var id = "wyc-" + (++seq);
    var sid = id + "-s";
    var sk = getOpt("sitekey") || "";
    var ep = getOpt("endpoint") || getOpt("issueUrl") || "/v1/public/challenge/issue";
    var fep = resolveFallback(ep, getOpt("fallbackEndpoint") || "");
    var dep = getOpt("degradeEndpoint") || ep.replace("issue", "degrade");
    var inputName = getOpt("inputName") || "wordyeah-token";
    var wl = getOpt("whitelabel") === "true" || o.whitelabel === true;
    var brand = wl ? "" : (getOpt("brand") != null ? getOpt("brand") : T[5]);
    var rawMs = +getOpt("timeoutMs");
    var fetchMs = rawMs > 0 ? rawMs : 3500;
    var solveMs = rawMs > 0 ? rawMs : 5000;
    var failClosed = getOpt("failClosed") === "true" || o.failClosed === true;
    var reqProvider = getOpt("provider") || "";
    var act = sanitizeAction(getOpt("action"));

    el.style.display = mode === "invisible" ? "none" : "block";
    el.style.width = "100%";

    var sr = el.shadowRoot || (typeof el.attachShadow === "function" ? el.attachShadow({ mode: "open" }) : null);
    var htmlHead =
      '<div class="wy-challenge wyc" t="' + theme + '" m="' + mode + '">' +
      '<button type="button" role="checkbox" aria-checked="false" aria-describedby="' + sid + '" tabindex="0"><i class="wyi" aria-hidden="true"></i><span id="' + sid + '" role="status" aria-live="polite"></span></button>' +
      '<span class="wyb"><span></span></span>';
    var card, field;
    if (sr) {
      sr.innerHTML = htmlHead + "</div>";
      card = sr.firstChild;
      var sShadow = d.createElement("style");
      if (nonce) setAttr(sShadow, "nonce", nonce);
      sShadow.textContent = CSS;
      sr.appendChild(sShadow);
      field = d.createElement("input");
      setAttr(field, "type", "hidden");
      field.type = "hidden";
      field.name = inputName;
      el.innerHTML = "";
      el.appendChild(field);
    } else {
      if (!d.getElementById("wy-s") && d.head) {
        var s0 = d.createElement("style");
        s0.id = "wy-s";
        if (nonce) setAttr(s0, "nonce", nonce);
        s0.textContent = CSS;
        d.head.appendChild(s0);
      }
      el.innerHTML = htmlHead + '<input type="hidden"></div>';
      card = el.firstChild;
      field = card.children[2];
      field.name = inputName;
    }

    var btn = card.children[0];
    var badge = card.children[1];
    var statusEl = btn.lastChild;
    setAttr(btn, "aria-describedby", sid);
    setAttr(statusEl, "id", sid);
    var busy = false;
    var provider = reqProvider || "altcha";
    var mountTs = Date.now(), interacted = false;
    var onTr = function (e) { if (e && e.isTrusted === true) interacted = true; };
    ["pointerdown", "keydown", "focusin"].forEach(function (ev) {
      var po = { passive: true };
      if (d.addEventListener) d.addEventListener(ev, onTr, po);
      el.addEventListener(ev, onTr, po);
      btn.addEventListener(ev, onTr, po);
    });

    function emit(name, detail) {
      el.dispatchEvent(new g.CustomEvent("wordyeah:" + name, { detail: detail, bubbles: true }));
    }

    function setState(st, text, disabled) {
      setAttr(card, "s", st);
      statusEl.textContent = text;
      btn.disabled = !!disabled;
      setAttr(btn, "aria-busy", st === "busy");
      setAttr(btn, "aria-checked", st === "ok");
      setAttr(btn, "aria-invalid", st === "err");
    }

    function isInsecure() {
      return g.isSecureContext === false || !g.crypto || !g.crypto.subtle;
    }

    setState("idle", T[0], false);
    if (brand) badge.lastChild.textContent = brand;
    else badge.style.display = "none";

    async function degrade(reason, msg) {
      var meta = { id: id, sitekey: sk, reason: reason, degraded: true };
      setState("dg", msg || T[4], false);
      if (dep) {
        var payload = { sitekey: sk, provider: provider, reason: reason };
        if (g.fetch) {
          await postJson(dep, payload, 2000, true).catch(function () {});
        } else if (g.navigator && typeof g.navigator.sendBeacon === "function" && g.Blob) {
          try {
            g.navigator.sendBeacon(dep, new g.Blob([JSON.stringify(payload)], { type: "application/json" }));
          } catch (_) {}
        }
      }
      if (reason === "timeout" && o.onTimeout) o.onTimeout(meta);
      if (o.onDegrade) o.onDegrade(meta);
      emit("degraded", meta);
      emit("degrade", meta);
    }

    async function run() {
      if (busy) return;
      if (isInsecure()) {
        if (failClosed) {
          setState("err", T[6], false);
          if (o.onError) o.onError({ code: "insecure_context" });
          emit("error", { id: id, error: "insecure_context" });
        } else {
          await degrade("insecure_context", T[6]);
        }
        return;
      }
      busy = true;
      var sig = {
        dwell_ms: Math.min(300000, Math.max(0, Math.round(Date.now() - mountTs))),
        interacted: interacted,
        webdriver: Boolean(g.navigator && g.navigator.webdriver),
        hidden: d.visibilityState === "hidden"
      };
      setState("busy", T[1], true);
      try {
        var reqBody = { sitekey: sk };
        if (reqProvider) reqBody.provider = reqProvider;
        if (act) reqBody.action = act;
        var data = await issueChallenge(ep, fep, reqBody, fetchMs);
        var ch = data && data.challenge && data.challenge.salt ? data.challenge : data;
        provider = String((ch && ch.provider) || (data && data.provider) || provider || "altcha");
        var tok = await solve(ch, { timeoutMs: solveMs, signals: sig });
        field.value = tok;
        setState("ok", T[2], true);
        if (o.onSuccess) o.onSuccess(tok, { id: id, provider: provider });
        if (o.callback) o.callback(tok);
        emit("verified", { id: id, token: tok });
      } catch (e) {
        var code = e && e.code ? String(e.code) : "network_error";
        var canDegrade =
          !failClosed &&
          (code === "timeout" ||
            code === "webcrypto_unavailable" ||
            code === "insecure_context" ||
            code === "network_error" ||
            !!(e && e.retryable));
        if (canDegrade) {
          await degrade(code);
        } else {
          setState("err", T[3], false);
          if (o.onError) o.onError(e);
          emit("error", { id: id, error: code });
        }
      } finally {
        busy = false;
      }
    }

    btn.addEventListener("click", run);
    btn.addEventListener("keydown", function (e) {
      if (e && (e.key === "Enter" || e.key === " ")) {
        if (e.preventDefault) e.preventDefault();
        run();
      }
    });

    INSTANCES[id] = function () {
      busy = false;
      interacted = false;
      mountTs = Date.now();
      field.value = "";
      setState("idle", T[0], false);
    };

    if (isInsecure()) {
      run();
    } else if (mode !== "checkbox") {
      run();
    }

    return id;
  }

  var init = function () {
    d.querySelectorAll("[data-wordyeah-challenge]").forEach(function (n) {
      if (!n._wy) {
        n._wy = 1;
        render(n);
      }
    });
  };

  g.wordyeahChallenge = {
    render: render,
    reset: function (id) { if (INSTANCES[id]) INSTANCES[id](); },
    solve: solve
  };

  if (d.readyState[0] === "l") d.addEventListener("DOMContentLoaded", init);
  else init();
})(window, document);
