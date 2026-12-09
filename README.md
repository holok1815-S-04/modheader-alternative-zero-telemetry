# ModHeader Alternative (No Ads, Zero Telemetry, Manifest V3, `connect-src 'none'`)

[![Chrome Web Store — HeaderVault v1.1.0](https://img.shields.io/badge/Chrome_Web_Store-Install_HeaderVault_v1.1.0-1a73e8?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/mekgfdmfeecjffojgdpiogmdhdgbphfn)
[![HeaderVault Pro Lifetime ($29)](https://img.shields.io/badge/HeaderVault_Pro-$29_Lifetime_(No_Subscription)-635bff?style=for-the-badge&logo=stripe&logoColor=white)](https://buy.stripe.com/fZu14n6ezbJacCGbYabbG02)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_(Pure_Node_ESM)-2ea44f?style=for-the-badge)](#quick-start-cli--nodejs-library)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](./LICENSE)

Looking for a **clean, ad-free, zero-telemetry ModHeader alternative** built natively on Chrome **Manifest V3 (`declarativeNetRequest`)** that cannot leak your staging `Authorization: Bearer` tokens, internal URLs, or cookies?

This repository provides:
1. **The Open-Source Zero-Dependency Node.js CLI & ESM Library (`modheader-alternative-zero-telemetry`)** — Convert Chrome DevTools `Copy as cURL` commands and `.env` files into valid Manifest V3 `declarativeNetRequest` header rules, generate spec-compliant CORS preflight/response headers, and audit JWT expiry & claims **100% offline**.
2. **Direct 1-Click Browser Integration via [HeaderVault — HTTP Headers, CORS & Auth Switcher v1.1.0](https://chromewebstore.google.com/detail/mekgfdmfeecjffojgdpiogmdhdgbphfn)** — Our live Chrome Web Store extension engineered with strict **`Content-Security-Policy: default-src 'self'; connect-src 'none'`**, making outbound telemetry, ad injection, or secret exfiltration architecturally impossible.

---

## Why Developers Are Replacing Legacy HTTP Header Extensions in 2026

HTTP header modifiers sit in the most sensitive position in your browser: they handle production and staging **`Authorization: Bearer` JWTs**, **`X-Api-Key` credentials**, **session cookies**, and **internal microservice hostnames**.

Over the past few years, developers searching for a **ModHeader alternative** have cited four recurring pain points with legacy header extensions:
- **Adware & Pop-up Monetization Updates:** Unsolicited affiliate redirects, coupon popups, or new-tab announcements interrupting local debugging.
- **Background Telemetry & Cloud Account Sync:** Extensions with broad host permissions *plus* open outbound network policies (`connect-src *`) that phone home to analytics endpoints.
- **Clunky Multi-Environment Switching:** Manually copy-pasting JWTs out of DevTools Network tabs or `.env.staging` files every 15 minutes when tokens expire.
- **Broken CORS Wildcards with Credentials:** Injecting `Access-Control-Allow-Origin: *` alongside `withCredentials: true`, triggering instant browser CORS blocks.

### Architectural Comparison

| Feature / Security Control | Legacy Ad-Supported Header Extensions | **HeaderVault v1.1.0 + Open-Source CLI** |
| :--- | :--- | :--- |
| **Outbound Network Policy (`CSP`)** | Open outbound `fetch` / XHR telemetry | **`connect-src 'none'`** (Browser blocks all outbound calls) |
| **Ads, Affiliate Scripts, Popups** | Yes / Opt-out required | **Zero Ads. Zero Analytics. Forever.** |
| **Account Login Required** | Often nudged for profile sync | **No account needed** — 100% local `chrome.storage.local` |
| **Chrome Manifest V3 Engine** | Partial / legacy migration | **Native `declarativeNetRequest` (`modifyHeaders`)** |
| **`Copy as cURL` & `.env` Import** | Manual row-by-row typing | **Instant 1-paste import** (Extension + CLI) |
| **Smart CORS Unblocker** | Naive `*` wildcard (breaks credentials) | **Origin-aware CORS + `Vary: Origin` + Preflight headers** |
| **Offline JWT Expiry & Claim Decoder** | Requires pasting tokens into web decoders | **Built-in 100% offline Base64URL claim & expiry inspector** |

---

## 1-Click Browser Extension: HeaderVault v1.1.0 (Live on Chrome Web Store)

If you want an instant UI inside Chrome/Edge/Brave/Arc without building unpacked rules manually:

- **Install Free from Google Chrome Web Store:**  
  👉 **[HeaderVault — HTTP Headers, CORS & Auth Switcher v1.1.0](https://chromewebstore.google.com/detail/mekgfdmfeecjffojgdpiogmdhdgbphfn)**
- **Unlock Unlimited Profiles, `Copy as cURL` / `.env` Bulk Importer, Smart CORS Presets & Team Export (`$29` One-Time Lifetime License — No Recurring SaaS Fee):**  
  👉 **[Get HeaderVault Pro Lifetime ($29 via Stripe)](https://buy.stripe.com/fZu14n6ezbJacCGbYabbG02)**

---

## Quick Start: Open-Source CLI & Node.js Library

Zero external npm packages. Runs on any **Node.js 18+** machine completely offline.

```bash
git clone https://github.com/holok1815-S-04/modheader-alternative-zero-telemetry.git
cd modheader-alternative-zero-telemetry
node --test test.mjs
```

### 1. Convert Chrome DevTools `Copy as cURL` into Manifest V3 `declarativeNetRequest` Rules

Supports both macOS/Linux POSIX (`\` continuations, `$'...'` ANSI-C quotes) and Windows CMD (`^` continuations), automatically stripping HTTP/2 pseudo-headers (`:authority`) and browser-managed `sec-ch-ua` noise:

```bash
node cli.mjs curl-to-dnr "curl 'https://api.staging.acme.dev/v2/orders' \
  -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.demo.sig' \
  -H 'X-Tenant-Id: hk-enterprise-01'"
```

Add `--mask` when committing rule templates to Git so secrets are redacted (`Bearer eyJh...sig`):

```bash
node cli.mjs curl-to-dnr --file ./staging-curl.txt --mask > rules.staging.json
```

**Output (`declarativeNetRequest` JSON):**
```json
[
  {
    "id": 1,
    "priority": 1,
    "action": {
      "type": "modifyHeaders",
      "requestHeaders": [
        {
          "header": "Authorization",
          "operation": "set",
          "value": "Bearer eyJh....sig"
        },
        {
          "header": "X-Tenant-Id",
          "operation": "set",
          "value": "hk-enterprise-01"
        }
      ]
    },
    "condition": {
      "urlFilter": "||api.staging.acme.dev/",
      "resourceTypes": [
        "main_frame",
        "sub_frame",
        "stylesheet",
        "script",
        "image",
        "font",
        "object",
        "xmlhttprequest",
        "ping",
        "csp_report",
        "media",
        "websocket",
        "webtransport",
        "webbundle",
        "other"
      ]
    }
  }
]
```

### 2. Compile `.env` Files Directly into Browser Header Profiles

Automatically maps `BEARER_TOKEN` / `AUTH_TOKEN` -> `Authorization: Bearer ...`, `API_KEY` -> `X-Api-Key`, `BASIC_AUTH` -> `Authorization: Basic <base64>`, and any `HEADER_<NAME>` variable (e.g. `HEADER_X_REGION=ap-east-1` -> `X-Region: ap-east-1`):

```bash
node cli.mjs env-to-dnr --file .env.staging --url-filter "||staging-api.internal/"
```

### 3. Generate Credential-Safe CORS Response & Preflight Rules

Stop fighting `The value of the 'Access-Control-Allow-Origin' header in the response must not be the wildcard '*' when the request's credentials mode is 'include'`:

```bash
node cli.mjs cors --origin http://localhost:5173 --credentials --dnr
```

### 4. Audit JWT Expiry & Security Claims 100% Offline (Never Paste Production JWTs into Web Sites!)

Pasting live production JWTs into third-party online JWT debuggers risks exposing customer PII, internal role claims, and active bearer tokens to third-party logs or browser analytics scripts. Audit them locally instead:

```bash
node cli.mjs jwt "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
```

Flags:
- Expired tokens & exact remaining TTL in seconds
- `alg: "none"` unsigned token vulnerabilities & missing signatures
- Missing `exp` claims (non-expiring tokens)
- Sensitive cleartext claim keys (`password`, `secret`, `api_key`, `ssn`) accidentally serialized into JWT payloads

---

## Programmatic ESM API

```js
import {
  parseCurlCommand,
  parseEnvToHeaders,
  buildDeclarativeNetRequestRules,
  generateCorsHeaders,
  decodeJwtLocal
} from './index.mjs';

// 1. Parse Copy-as-cURL and compile MV3 rules
const parsed = parseCurlCommand(`curl 'https://api.example.com/v1/items' -H 'X-Api-Key: demo_123'`);
const dnrRules = buildDeclarativeNetRequestRules(parsed, { id: 10 });

// 2. Generate credential-safe CORS headers + MV3 responseHeaders rules
const { headers, dnrRules: corsRules } = generateCorsHeaders({
  origin: 'http://localhost:3000',
  credentials: true
});

// 3. Offline JWT inspection
const audit = decodeJwtLocal(process.env.STAGING_JWT);
console.log(audit.isExpired, audit.expiresAtIso, audit.warnings);
```

---

## Upgrade Your Daily Browser Workflow

Use this open-source CLI in CI/CD and local scripts — and install **HeaderVault** in Chrome for instant visual profile switching, domain-scoped `urlFilter` isolation, CORS toggles, and live JWT countdown badges:

- **Free Chrome Extension:** [HeaderVault — HTTP Headers, CORS & Auth Switcher v1.1.0](https://chromewebstore.google.com/detail/mekgfdmfeecjffojgdpiogmdhdgbphfn)
- **Pro Lifetime Unlock (`$29` One-Time):** [Buy HeaderVault Pro Lifetime on Stripe](https://buy.stripe.com/fZu14n6ezbJacCGbYabbG02)

## License

MIT © SnapSuite Labs
