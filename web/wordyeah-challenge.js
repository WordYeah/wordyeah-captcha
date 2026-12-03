/* WordYeah Captcha embedded fallback widget (replaced by Lane 2 bundle) */
(function (global) {
  "use strict";

  async function sha256Hex(text) {
    var data = new TextEncoder().encode(text);
    var digest = await crypto.subtle.digest("SHA-256", data);
    var bytes = new Uint8Array(digest);
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  async function solveAltcha(challenge) {
    var max = Number(challenge.maxnumber || 50000);
    for (var n = 0; n <= max; n++) {
      var hash = await sha256Hex(challenge.salt + String(n));
      if (hash === challenge.challenge) {
        var payload = {
          algorithm: challenge.algorithm || "SHA-256",
          challenge: challenge.challenge,
          number: n,
          salt: challenge.salt,
          signature: challenge.signature
        };
        return btoa(JSON.stringify(payload));
      }
    }
    throw new Error("wordyeah: altcha solution not found");
  }

  async function solveCap(challenge) {
    var prefix = "0".repeat(Number(challenge.difficulty || 4));
    for (var nonce = 0; nonce < 50000000; nonce++) {
      var hash = await sha256Hex(challenge.token + ":" + challenge.salt + ":" + String(nonce));
      if (hash.startsWith(prefix)) {
        var payload = {
          token: challenge.token,
          salt: challenge.salt,
          difficulty: challenge.difficulty,
          expires_at: challenge.expires_at,
          signature: challenge.signature,
          nonce: nonce
        };
        return btoa(JSON.stringify(payload));
      }
    }
    throw new Error("wordyeah: cap solution not found");
  }

  async function run(options) {
    var baseUrl = (options.endpoint || "").replace(/\/$/, "");
    var res = await fetch(baseUrl + "/v1/public/challenge/issue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sitekey: options.sitekey })
    });
    if (!res.ok) {
      throw new Error("wordyeah: issue failed with status " + res.status);
    }
    var data = await res.json();
    if (data.provider === "cap-sha256-v1") {
      return solveCap(data.challenge);
    }
    return solveAltcha(data.challenge);
  }

  global.WordYeahCaptcha = {
    version: "0.1.0-fallback",
    run: run,
    solveAltcha: solveAltcha,
    solveCap: solveCap
  };
})(typeof window !== "undefined" ? window : globalThis);
