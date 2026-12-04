import { apiInitializer } from "discourse/lib/api";

const DEFAULT_ENDPOINT = "https://captcha.wenpai.net/v1/public/challenge/issue";
const DEFAULT_FALLBACK_ENDPOINT =
  "https://captcha.wuyan.org/v1/public/challenge/issue";
const DEFAULT_WIDGET_URL = "https://captcha.wenpai.net/v1/public/widget.js";
const DEFAULT_FALLBACK_WIDGET_URL =
  "https://captcha.wuyan.org/v1/public/widget.js";

const SIGNUP_FORM_SELECTORS = [
  ".create-account-form",
  ".d-modal.create-account form",
  ".signup-page-cta form",
  ".signup-body form",
  "#signup-form",
];

let widgetLoaderPromise = null;
let transportHooked = false;

const captchaState = {
  token: "",
  degraded: false,
  degradedReason: "",
  instanceId: null,
};

function injectScriptOnce(url) {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(
      `script[data-wordyeah-widget="true"][src="${url}"]`
    );
    if (existing) {
      if (
        window.wordyeahChallenge &&
        typeof window.wordyeahChallenge.render === "function"
      ) {
        resolve(window.wordyeahChallenge);
        return;
      }
      existing.addEventListener("load", () => resolve(window.wordyeahChallenge), {
        once: true,
      });
      existing.addEventListener(
        "error",
        () => reject(new Error(`Failed to load WordYeah widget: ${url}`)),
        { once: true }
      );
      return;
    }

    const script = document.createElement("script");
    script.src = url;
    script.async = true;
    script.defer = true;
    script.setAttribute("data-wordyeah-widget", "true");

    script.onload = () => {
      resolve(window.wordyeahChallenge || null);
    };

    script.onerror = () => {
      if (script.parentNode) {
        script.parentNode.removeChild(script);
      }
      reject(new Error(`Failed to load WordYeah widget: ${url}`));
    };

    const target = document.head || document.documentElement || document.body;
    if (!target) {
      reject(new Error("No DOM container available for WordYeah widget script"));
      return;
    }
    target.appendChild(script);
  });
}

function loadWordYeahWidget(primaryUrl, fallbackUrl) {
  if (
    window.wordyeahChallenge &&
    typeof window.wordyeahChallenge.render === "function"
  ) {
    return Promise.resolve(window.wordyeahChallenge);
  }

  if (widgetLoaderPromise) {
    return widgetLoaderPromise;
  }

  widgetLoaderPromise = injectScriptOnce(primaryUrl)
    .catch((primaryErr) => {
      if (fallbackUrl && fallbackUrl !== primaryUrl) {
        return injectScriptOnce(fallbackUrl);
      }
      throw primaryErr;
    })
    .then((api) => {
      if (!api || typeof api.render !== "function") {
        throw new Error("WordYeah widget API unavailable after script load");
      }
      return api;
    })
    .catch((err) => {
      widgetLoaderPromise = null;
      throw err;
    });

  return widgetLoaderPromise;
}

function isSignupRequest(url, method) {
  if (!url || !method || method.toUpperCase() !== "POST") {
    return false;
  }
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.pathname === "/u" || parsed.pathname === "/u.json";
  } catch {
    return url === "/u" || url === "/u.json";
  }
}

function appendCaptchaParams(body) {
  const token = captchaState.token || "";
  const degraded = captchaState.degraded;
  const degradedReason = captchaState.degradedReason || "";

  if (!token && !degraded) {
    return body;
  }

  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    if (token) {
      body.set("wordyeah_token", token);
    }
    if (degraded) {
      body.set("wordyeah_degraded", "true");
      if (degradedReason) {
        body.set("wordyeah_degraded_reason", degradedReason);
      }
    }
    return body;
  }

  if (typeof FormData !== "undefined" && body instanceof FormData) {
    if (token) {
      body.set("wordyeah_token", token);
    }
    if (degraded) {
      body.set("wordyeah_degraded", "true");
      if (degradedReason) {
        body.set("wordyeah_degraded_reason", degradedReason);
      }
    }
    return body;
  }

  if (typeof body === "string") {
    const trimmed = body.trim();
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          if (token) {
            parsed.wordyeah_token = token;
          }
          if (degraded) {
            parsed.wordyeah_degraded = true;
            if (degradedReason) {
              parsed.wordyeah_degraded_reason = degradedReason;
            }
          }
          return JSON.stringify(parsed);
        }
      } catch {
        return body;
      }
    }

    const params = new URLSearchParams(body);
    if (token) {
      params.set("wordyeah_token", token);
    }
    if (degraded) {
      params.set("wordyeah_degraded", "true");
      if (degradedReason) {
        params.set("wordyeah_degraded_reason", degradedReason);
      }
    }
    return params.toString();
  }

  if (body && typeof body === "object") {
    if (token) {
      body.wordyeah_token = token;
    }
    if (degraded) {
      body.wordyeah_degraded = true;
      if (degradedReason) {
        body.wordyeah_degraded_reason = degradedReason;
      }
    }
  }

  return body;
}

function resetCaptchaWidget() {
  captchaState.token = "";
  captchaState.degraded = false;
  captchaState.degradedReason = "";
  if (
    captchaState.instanceId &&
    window.wordyeahChallenge &&
    typeof window.wordyeahChallenge.reset === "function"
  ) {
    try {
      window.wordyeahChallenge.reset(captchaState.instanceId);
    } catch {
      // Ignore reset errors if the modal has already been unmounted.
    }
  }
}

function installSignupTransportHook() {
  if (transportHooked) {
    return;
  }
  transportHooked = true;

  if (window.jQuery && typeof window.jQuery.ajaxPrefilter === "function") {
    window.jQuery.ajaxPrefilter((options, originalOptions, jqXHR) => {
      const method = options.type || options.method || "GET";
      if (!isSignupRequest(options.url, method)) {
        return;
      }
      options.data = appendCaptchaParams(options.data || "");
      if (jqXHR && typeof jqXHR.fail === "function") {
        jqXHR.fail((xhr) => {
          if (xhr && xhr.status === 422) {
            resetCaptchaWidget();
          }
        });
      }
    });
  }

  if (typeof window.fetch === "function") {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = function wordyeahFetchWrapper(input, init) {
      const url = typeof input === "string" ? input : input && input.url;
      const method =
        (init && init.method) ||
        (typeof input === "object" && input && input.method) ||
        "GET";

      if (!isSignupRequest(url, method)) {
        return nativeFetch(input, init);
      }

      const nextInit = Object.assign({}, init || {});
      if (nextInit.body !== undefined) {
        nextInit.body = appendCaptchaParams(nextInit.body);
      }

      return nativeFetch(input, nextInit).then((response) => {
        if (response && response.status === 422) {
          resetCaptchaWidget();
        }
        return response;
      });
    };
  }
}

function findSignupForm() {
  for (const selector of SIGNUP_FORM_SELECTORS) {
    const form = document.querySelector(selector);
    if (form) {
      return form;
    }
  }
  return null;
}

function mountWidgetIntoSignupForm(siteSettings) {
  const form = findSignupForm();
  if (!form || form.querySelector(".wordyeah-captcha")) {
    return;
  }

  const container = document.createElement("div");
  container.className = "wordyeah-captcha";
  container.setAttribute("data-wordyeah-mounted", "1");

  const submitAnchor =
    form.querySelector(".modal-footer") ||
    form.querySelector(".create-account__footer") ||
    form.querySelector('button[type="submit"]');

  if (submitAnchor && submitAnchor.parentNode) {
    submitAnchor.parentNode.insertBefore(container, submitAnchor);
  } else {
    form.appendChild(container);
  }

  captchaState.token = "";
  captchaState.degraded = false;
  captchaState.degradedReason = "";

  container.addEventListener("wordyeah:verified", (event) => {
    const token =
      event && event.detail && typeof event.detail.token === "string"
        ? event.detail.token
        : "";
    captchaState.token = token;
    captchaState.degraded = false;
    captchaState.degradedReason = "";
  });

  container.addEventListener("wordyeah:degraded", (event) => {
    captchaState.token = "";
    captchaState.degraded = true;
    captchaState.degradedReason =
      (event && event.detail && event.detail.reason) || "widget_degraded";
  });

  container.addEventListener("wordyeah:error", () => {
    captchaState.token = "";
  });

  const primaryWidgetUrl =
    siteSettings.wordyeah_captcha_widget_url || DEFAULT_WIDGET_URL;
  const fallbackWidgetUrl =
    siteSettings.wordyeah_captcha_fallback_widget_url ||
    DEFAULT_FALLBACK_WIDGET_URL;
  const primaryEndpoint =
    siteSettings.wordyeah_captcha_endpoint || DEFAULT_ENDPOINT;
  const fallbackEndpoint =
    siteSettings.wordyeah_captcha_fallback_endpoint || DEFAULT_FALLBACK_ENDPOINT;

  loadWordYeahWidget(primaryWidgetUrl, fallbackWidgetUrl)
    .then((widgetApi) => {
      if (!container.isConnected) {
        return;
      }
      container._wy = 1;
      captchaState.instanceId = widgetApi.render(container, {
        sitekey: siteSettings.wordyeah_captcha_sitekey || "",
        endpoint: primaryEndpoint,
        fallbackEndpoint: fallbackEndpoint,
        inputName: "wordyeah_token",
        theme: "auto",
        lang: "auto",
        failClosed: false,
      });
    })
    .catch(() => {
      captchaState.token = "";
      captchaState.degraded = true;
      captchaState.degradedReason = "widget_script_load_failed";
    });
}

export default apiInitializer("1.14.0", (api) => {
  const siteSettings = api.container.lookup("service:site-settings");
  if (
    !siteSettings ||
    !siteSettings.wordyeah_captcha_enabled ||
    !siteSettings.wordyeah_captcha_protect_signup
  ) {
    return;
  }

  installSignupTransportHook();

  const tryMount = () => mountWidgetIntoSignupForm(siteSettings);

  tryMount();
  api.onPageChange(tryMount);

  if (typeof MutationObserver === "function" && document.body) {
    const observer = new MutationObserver(() => {
      tryMount();
    });
    observer.observe(document.body, { childList: true, subtree: true });
  }
});
