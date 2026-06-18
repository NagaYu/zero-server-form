/*!
 * Zero-Server Form Fortress — Zero-Data Bridge SDK
 * -------------------------------------------------
 * Embed a form on any website and ship every submission, end-to-end encrypted,
 * straight to the customer's own self-hosted collector. No middleman server is
 * ever in the data path.
 *
 *   <script src="https://your-collector.example.com/fortress.js" defer></script>
 *   <form data-fortress
 *         data-fortress-endpoint="https://your-collector.example.com">
 *     <input name="name" />
 *     <input name="email" type="email" />
 *     <textarea name="message"></textarea>
 *     <button type="submit">Send</button>
 *   </form>
 *
 * Encryption (envelope / hybrid):
 *   1. Generate a fresh AES-256-GCM content key in-browser (WebCrypto).
 *   2. AES-GCM encrypt the JSON payload.
 *   3. RSA-OAEP(SHA-256) wrap the AES key with the customer's PUBLIC key.
 *   4. POST { k, iv, ct } — pure ciphertext, zero plaintext — to the collector.
 *
 * ~4 KB, zero dependencies, no build step. Vanilla JS, runs anywhere.
 *
 * @license MIT
 */
(function (global) {
  "use strict";

  var DEFAULT_PUBKEY_PATH = "/fortress/v1/pubkey";
  var DEFAULT_COLLECT_PATH = "/fortress/v1/collect";
  var HONEYPOT_FIELD = "_fortress_hp";

  // --------------------------------------------------------------------- //
  //  Small helpers
  // --------------------------------------------------------------------- //

  function ensureCrypto() {
    if (!global.crypto || !global.crypto.subtle) {
      throw new Error(
        "Fortress: WebCrypto unavailable. A secure context (HTTPS or localhost) is required."
      );
    }
  }

  function abToB64(buffer) {
    var bytes = new Uint8Array(buffer);
    var binary = "";
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(
        null,
        bytes.subarray(i, i + chunk)
      );
    }
    return global.btoa(binary);
  }

  function b64ToAb(b64) {
    var binary = global.atob(b64);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function utf8Bytes(str) {
    return new TextEncoder().encode(str);
  }

  function joinUrl(base, path) {
    if (!base) return path;
    return base.replace(/\/+$/, "") + path;
  }

  // --------------------------------------------------------------------- //
  //  Public key cache — one import per endpoint
  // --------------------------------------------------------------------- //

  var keyCache = Object.create(null);

  async function getPublicKey(endpoint) {
    var base = endpoint || "";
    if (keyCache[base]) return keyCache[base];

    var res = await fetch(joinUrl(base, DEFAULT_PUBKEY_PATH), {
      method: "GET",
      mode: "cors",
      credentials: "omit",
    });
    if (!res.ok) {
      throw new Error("Fortress: failed to fetch public key (" + res.status + ")");
    }
    var info = await res.json();
    var spki = b64ToAb(info.public_key);
    var cryptoKey = await global.crypto.subtle.importKey(
      "spki",
      spki,
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["encrypt"]
    );
    var entry = { key: cryptoKey, kid: info.key_id, alg: info.alg };
    keyCache[base] = entry;
    return entry;
  }

  // --------------------------------------------------------------------- //
  //  Core: seal a plain object into a Fortress envelope
  // --------------------------------------------------------------------- //

  /**
   * Encrypt `data` for the collector at `options.endpoint`.
   * Returns the wire envelope { v, kid, form_id, k, iv, ct } plus timing
   * metadata useful for visualisation. No network write happens here.
   */
  async function seal(data, options) {
    ensureCrypto();
    options = options || {};
    var endpoint = options.endpoint || "";
    var t0 = (global.performance || Date).now();

    var pub = await getPublicKey(endpoint);

    var plaintext = utf8Bytes(JSON.stringify(data || {}));

    // 1. Fresh per-message AES-256-GCM content key.
    var aesKey = await global.crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt"]
    );

    // 2. Encrypt the payload.
    var iv = global.crypto.getRandomValues(new Uint8Array(12));
    var ct = await global.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv },
      aesKey,
      plaintext
    );

    // 3. Wrap the AES key with the customer's RSA public key.
    var rawAes = await global.crypto.subtle.exportKey("raw", aesKey);
    var wrapped = await global.crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      pub.key,
      rawAes
    );

    var t1 = (global.performance || Date).now();

    return {
      envelope: {
        v: 1,
        kid: pub.kid,
        form_id: options.formId || "default",
        k: abToB64(wrapped),
        iv: abToB64(iv.buffer),
        ct: abToB64(ct),
      },
      meta: {
        keyId: pub.kid,
        alg: "AES-256-GCM + RSA-OAEP-256",
        plaintextBytes: plaintext.length,
        ciphertextBytes: new Uint8Array(ct).byteLength,
        encryptMs: Math.max(0, Math.round((t1 - t0) * 100) / 100),
      },
    };
  }

  /**
   * Seal `data` and POST it directly to the customer's collector.
   * Resolves with { ok, status, response, meta }.
   */
  async function submit(data, options) {
    options = options || {};
    var endpoint = options.endpoint || "";
    var sealed = await seal(data, options);

    var res = await fetch(joinUrl(endpoint, DEFAULT_COLLECT_PATH), {
      method: "POST",
      mode: "cors",
      credentials: "omit",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(sealed.envelope),
    });

    var body = null;
    try {
      body = await res.json();
    } catch (e) {
      body = null;
    }

    return {
      ok: res.ok,
      status: res.status,
      response: body,
      envelope: sealed.envelope,
      meta: sealed.meta,
    };
  }

  // --------------------------------------------------------------------- //
  //  Form collection + auto-attach
  // --------------------------------------------------------------------- //

  function collectFormData(form) {
    var data = {};
    var fd = new FormData(form);
    fd.forEach(function (value, key) {
      // Group repeated names (checkboxes etc.) into arrays.
      if (Object.prototype.hasOwnProperty.call(data, key)) {
        if (!Array.isArray(data[key])) data[key] = [data[key]];
        data[key].push(value);
      } else {
        data[key] = value;
      }
    });
    return data;
  }

  function injectHoneypot(form) {
    if (form.querySelector("[name='" + HONEYPOT_FIELD + "']")) return;
    var hp = document.createElement("input");
    hp.type = "text";
    hp.name = HONEYPOT_FIELD;
    hp.tabIndex = -1;
    hp.autocomplete = "off";
    hp.setAttribute("aria-hidden", "true");
    hp.style.cssText =
      "position:absolute!important;left:-9999px!important;width:1px;height:1px;opacity:0;pointer-events:none;";
    form.appendChild(hp);
  }

  function setBusy(form, busy) {
    var btn = form.querySelector("[type='submit'],button:not([type])");
    if (!btn) return;
    if (busy) {
      btn.dataset.fortressLabel = btn.textContent;
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
    } else {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
      if (btn.dataset.fortressLabel) btn.textContent = btn.dataset.fortressLabel;
    }
  }

  function attach(form) {
    if (!form || form.__fortressBound) return;
    form.__fortressBound = true;

    var endpoint =
      form.getAttribute("data-fortress-endpoint") ||
      global.FORTRESS_ENDPOINT ||
      "";
    var formId = form.getAttribute("data-fortress-form-id") || "default";

    injectHoneypot(form);

    form.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      setBusy(form, true);
      var detail;
      try {
        var data = collectFormData(form);
        var result = await submit(data, { endpoint: endpoint, formId: formId });
        if (!result.ok) {
          throw new Error(
            (result.response && result.response.detail) ||
              "Submission rejected (" + result.status + ")"
          );
        }
        detail = result;
        form.dispatchEvent(
          new CustomEvent("fortress:success", { detail: result, bubbles: true })
        );
        if (form.hasAttribute("data-fortress-reset")) form.reset();
      } catch (err) {
        detail = { error: err };
        form.dispatchEvent(
          new CustomEvent("fortress:error", { detail: err, bubbles: true })
        );
        if (!form.__fortressSilent) {
          console.error("[Fortress] submission failed:", err);
        }
      } finally {
        setBusy(form, false);
      }
      return detail;
    });
  }

  function autoInit() {
    var forms = document.querySelectorAll("form[data-fortress]");
    Array.prototype.forEach.call(forms, attach);
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", autoInit);
    } else {
      autoInit();
    }
  }

  // --------------------------------------------------------------------- //
  //  Public API
  // --------------------------------------------------------------------- //

  var Fortress = {
    version: "1.0.0",
    seal: seal,
    submit: submit,
    attach: attach,
    autoInit: autoInit,
    getPublicKey: getPublicKey,
    collectFormData: collectFormData,
    HONEYPOT_FIELD: HONEYPOT_FIELD,
  };

  global.Fortress = Fortress;

  if (typeof module !== "undefined" && module.exports) {
    module.exports = Fortress;
  }
})(typeof self !== "undefined" ? self : this);
