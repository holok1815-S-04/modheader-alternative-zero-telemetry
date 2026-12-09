/**
 * modheader-alternative-zero-telemetry
 * Zero-dependency, 100% offline HTTP header rule compiler, CORS generator, and local JWT auditor.
 * Companion open-source CLI/library for HeaderVault (Manifest V3, connect-src 'none').
 */

const DEFAULT_RESOURCE_TYPES = [
  'main_frame',
  'sub_frame',
  'stylesheet',
  'script',
  'image',
  'font',
  'object',
  'xmlhttprequest',
  'ping',
  'csp_report',
  'media',
  'websocket',
  'webtransport',
  'webbundle',
  'other'
];

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token'
]);

/**
 * Tokenize a POSIX shell or Windows CMD "Copy as cURL" string without external dependencies.
 * Handles single quotes, ANSI-C $'...' quotes, double quotes, backslash continuations, and CMD ^ continuations.
 * @param {string} raw
 * @returns {string[]}
 */
export function tokenizeCurl(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('cURL command must be a non-empty string.');
  }

  // Normalize line endings and join shell multiline continuations (\ or Windows ^ at line end)
  const normalized = raw
    .replace(/\r\n/g, '\n')
    .replace(/\\\n\s*/g, ' ')
    .replace(/\^\n\s*/g, ' ')
    .trim();

  const tokens = [];
  let current = '';
  let inToken = false;
  let i = 0;

  while (i < normalized.length) {
    const ch = normalized[i];

    // Whitespace outside quotes splits tokens
    if (/\s/.test(ch)) {
      if (inToken) {
        tokens.push(current);
        current = '';
        inToken = false;
      }
      i++;
      continue;
    }

    // ANSI-C quoting: $'...'
    if (ch === '$' && normalized[i + 1] === "'") {
      inToken = true;
      i += 2;
      while (i < normalized.length && normalized[i] !== "'") {
        if (normalized[i] === '\\' && i + 1 < normalized.length) {
          const next = normalized[i + 1];
          if (next === 'n') current += '\n';
          else if (next === 'r') current += '\r';
          else if (next === 't') current += '\t';
          else if (next === "'" || next === '\\') current += next;
          else current += next;
          i += 2;
        } else {
          current += normalized[i];
          i++;
        }
      }
      i++; // consume closing '
      continue;
    }

    // Standard single-quoted string '...' (Note: Chrome sometimes emits '\'' for embedded quotes)
    if (ch === "'") {
      inToken = true;
      i++;
      while (i < normalized.length && normalized[i] !== "'") {
        current += normalized[i];
        i++;
      }
      i++; // consume closing '
      continue;
    }

    // Double-quoted string "..." (also unescapes Windows Copy-as-cURL "" or \")
    if (ch === '"') {
      inToken = true;
      i++;
      while (i < normalized.length) {
        if (normalized[i] === '\\' && i + 1 < normalized.length) {
          const next = normalized[i + 1];
          if (next === '"' || next === '\\' || next === '$') {
            current += next;
            i += 2;
            continue;
          }
        }
        if (normalized[i] === '"') {
          if (normalized[i + 1] === '"') {
            current += '"';
            i += 2;
            continue;
          }
          i++; // consume closing "
          break;
        }
        current += normalized[i];
        i++;
      }
      continue;
    }

    // Windows CMD caret escape outside quotes (e.g. ^" or ^& or ^{)
    if (ch === '^' && i + 1 < normalized.length) {
      inToken = true;
      current += normalized[i + 1];
      i += 2;
      continue;
    }

    // POSIX backslash escape outside quotes
    if (ch === '\\' && i + 1 < normalized.length) {
      inToken = true;
      current += normalized[i + 1];
      i += 2;
      continue;
    }

    inToken = true;
    current += ch;
    i++;
  }

  if (inToken) {
    tokens.push(current);
  }

  return tokens;
}

/**
 * Parse a "Copy as cURL" command from Chrome/Firefox/Safari DevTools into structured request metadata.
 * @param {string} curlInput
 */
export function parseCurlCommand(curlInput) {
  const tokens = tokenizeCurl(curlInput);
  let idx = 0;

  if (tokens[0] && /^(curl|curl\.exe)$/i.test(tokens[0])) {
    idx = 1;
  }

  let url = '';
  let explicitMethod = '';
  let hasBody = false;
  let body = null;
  const headers = [];

  const upsertHeader = (name, value) => {
    const trimmedName = name.trim();
    const trimmedValue = value.trim();
    if (!trimmedName) return;
    const existingIdx = headers.findIndex(
      (h) => h.name.toLowerCase() === trimmedName.toLowerCase()
    );
    if (existingIdx >= 0) {
      headers[existingIdx] = { name: trimmedName, value: trimmedValue };
    } else {
      headers.push({ name: trimmedName, value: trimmedValue });
    }
  };

  while (idx < tokens.length) {
    const tok = tokens[idx];

    if ((tok === '-H' || tok === '--header') && idx + 1 < tokens.length) {
      const rawHeader = tokens[++idx];
      const colonPos = rawHeader.indexOf(':');
      if (colonPos > 0) {
        const hName = rawHeader.slice(0, colonPos).trim();
        const hVal = rawHeader.slice(colonPos + 1).trim();
        // Ignore HTTP/2 pseudo-headers like :authority, :method, :path
        if (!hName.startsWith(':')) {
          upsertHeader(hName, hVal);
        }
      } else if (rawHeader.endsWith(';')) {
        // cURL empty header syntax `X-Custom;`
        const hName = rawHeader.slice(0, -1).trim();
        if (hName && !hName.startsWith(':')) {
          upsertHeader(hName, '');
        }
      }
      idx++;
      continue;
    }

    if ((tok === '-X' || tok === '--request') && idx + 1 < tokens.length) {
      explicitMethod = tokens[++idx].toUpperCase();
      idx++;
      continue;
    }

    if ((tok === '-b' || tok === '--cookie') && idx + 1 < tokens.length) {
      upsertHeader('Cookie', tokens[++idx]);
      idx++;
      continue;
    }

    if ((tok === '-A' || tok === '--user-agent') && idx + 1 < tokens.length) {
      upsertHeader('User-Agent', tokens[++idx]);
      idx++;
      continue;
    }

    if ((tok === '-e' || tok === '--referer') && idx + 1 < tokens.length) {
      upsertHeader('Referer', tokens[++idx]);
      idx++;
      continue;
    }

    if ((tok === '-u' || tok === '--user') && idx + 1 < tokens.length) {
      const creds = tokens[++idx];
      const encoded = Buffer.from(creds, 'utf8').toString('base64');
      upsertHeader('Authorization', `Basic ${encoded}`);
      idx++;
      continue;
    }

    if (
      (tok === '-d' ||
        tok === '--data' ||
        tok === '--data-raw' ||
        tok === '--data-binary' ||
        tok === '--data-ascii' ||
        tok === '--data-urlencode' ||
        tok === '--json') &&
      idx + 1 < tokens.length
    ) {
      hasBody = true;
      body = tokens[++idx];
      if (tok === '--json') {
        upsertHeader('Content-Type', 'application/json');
        upsertHeader('Accept', 'application/json');
      }
      idx++;
      continue;
    }

    if (tok === '--url' && idx + 1 < tokens.length) {
      url = tokens[++idx];
      idx++;
      continue;
    }

    // Known flags without values
    if (
      tok === '--compressed' ||
      tok === '-k' ||
      tok === '--insecure' ||
      tok === '-L' ||
      tok === '--location' ||
      tok === '-s' ||
      tok === '--silent' ||
      tok === '-S' ||
      tok === '--show-error' ||
      tok === '-i' ||
      tok === '--include' ||
      tok === '-v' ||
      tok === '--verbose'
    ) {
      idx++;
      continue;
    }

    // Positional URL
    if (!tok.startsWith('-') && !url && /^https?:\/\//i.test(tok)) {
      url = tok;
      idx++;
      continue;
    }

    if (!tok.startsWith('-') && !url) {
      url = tok;
    }
    idx++;
  }

  const method = explicitMethod || (hasBody ? 'POST' : 'GET');
  let origin = null;
  let hostname = null;
  if (url) {
    try {
      const normalizedUrl = /^https?:\/\//i.test(url) ? url : `https://${url}`;
      const parsedUrl = new URL(normalizedUrl);
      origin = parsedUrl.origin;
      hostname = parsedUrl.hostname;
      url = normalizedUrl;
    } catch {
      // Leave url as-is if non-standard pattern
    }
  }

  return {
    url,
    origin,
    hostname,
    method,
    headers,
    body
  };
}

/**
 * Parse a .env string into HTTP headers using developer-friendly conventions:
 * - HEADER_X_CUSTOM_ID=123 -> X-Custom-Id: 123
 * - BEARER_TOKEN / AUTH_TOKEN / JWT_TOKEN -> Authorization: Bearer <val>
 * - BASIC_AUTH -> Authorization: Basic <base64 or raw>
 * - API_KEY / X_API_KEY -> X-Api-Key: <val>
 * - AUTHORIZATION -> Authorization: <val>
 * - Custom explicit map via options.keyMap
 *
 * @param {string} envText
 * @param {{ headerPrefix?: string, keyMap?: Record<string, string>, includeUnmapped?: boolean }} [options]
 */
export function parseEnvToHeaders(envText, options = {}) {
  if (typeof envText !== 'string') {
    throw new Error('envText must be a string.');
  }

  const headerPrefix = options.headerPrefix ?? 'HEADER_';
  const keyMap = options.keyMap ?? {};
  const includeUnmapped = Boolean(options.includeUnmapped);
  const headers = [];

  const upsert = (name, value) => {
    const idx = headers.findIndex((h) => h.name.toLowerCase() === name.toLowerCase());
    if (idx >= 0) headers[idx] = { name, value };
    else headers.push({ name, value });
  };

  const toHeaderCase = (rawKey) =>
    rawKey
      .split('_')
      .filter(Boolean)
      .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
      .join('-');

  const lines = envText.replace(/\r\n/g, '\n').split('\n');
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const cleaned = line.startsWith('export ') ? line.slice(7).trim() : line;
    const eqIdx = cleaned.indexOf('=');
    if (eqIdx <= 0) continue;

    const key = cleaned.slice(0, eqIdx).trim();
    let val = cleaned.slice(eqIdx + 1).trim();

    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    } else {
      // Strip trailing inline comment for unquoted values (`foo # comment`)
      const hashIdx = val.indexOf(' #');
      if (hashIdx >= 0) {
        val = val.slice(0, hashIdx).trim();
      }
    }

    if (!key) continue;

    if (keyMap[key]) {
      upsert(keyMap[key], val);
      continue;
    }

    const upper = key.toUpperCase();
    if (upper.startsWith(headerPrefix.toUpperCase())) {
      const stripped = key.slice(headerPrefix.length);
      if (stripped) {
        upsert(toHeaderCase(stripped), val);
      }
      continue;
    }

    if (upper === 'BEARER_TOKEN' || upper === 'AUTH_TOKEN' || upper === 'JWT_TOKEN' || upper === 'ACCESS_TOKEN') {
      const normalizedVal = /^Bearer\s+/i.test(val) ? val : `Bearer ${val}`;
      upsert('Authorization', normalizedVal);
      continue;
    }

    if (upper === 'AUTHORIZATION') {
      upsert('Authorization', val);
      continue;
    }

    if (upper === 'BASIC_AUTH') {
      const isAlreadyBasic = /^Basic\s+/i.test(val);
      const headerVal = isAlreadyBasic
        ? val
        : val.includes(':')
          ? `Basic ${Buffer.from(val, 'utf8').toString('base64')}`
          : `Basic ${val}`;
      upsert('Authorization', headerVal);
      continue;
    }

    if (upper === 'API_KEY' || upper === 'X_API_KEY') {
      upsert('X-Api-Key', val);
      continue;
    }

    if (upper === 'COOKIE') {
      upsert('Cookie', val);
      continue;
    }

    if (includeUnmapped) {
      upsert(`X-${toHeaderCase(key)}`, val);
    }
  }

  return headers;
}

/**
 * Mask secret values so developers can commit or share DNR rule templates safely.
 * @param {string} headerName
 * @param {string} value
 */
function maskHeaderValueIfSensitive(headerName, value) {
  if (!value) return value;
  const lower = headerName.toLowerCase();
  const looksSensitive =
    SENSITIVE_HEADER_NAMES.has(lower) ||
    lower.includes('token') ||
    lower.includes('secret') ||
    lower.includes('key') ||
    /^Bearer\s+/i.test(value);

  if (!looksSensitive) return value;

  if (/^Bearer\s+/i.test(value)) {
    const raw = value.replace(/^Bearer\s+/i, '');
    return raw.length > 8
      ? `Bearer ${raw.slice(0, 4)}...${raw.slice(-4)}`
      : 'Bearer ****';
  }
  return value.length > 8 ? `${value.slice(0, 3)}...${value.slice(-3)}` : '****';
}

/**
 * Compile headers (from parseCurlCommand, parseEnvToHeaders, array, or plain object)
 * into valid Chrome Manifest V3 declarativeNetRequest `modifyHeaders` rules.
 *
 * @param {Array<{name?: string, header?: string, value?: string, operation?: 'set'|'append'|'remove'}> | Record<string, string> | { headers: Array<{name: string, value: string}>, hostname?: string, url?: string }} source
 * @param {{
 *   id?: number,
 *   priority?: number,
 *   urlFilter?: string,
 *   resourceTypes?: string[],
 *   initiatorDomains?: string[],
 *   target?: 'request' | 'response',
 *   operation?: 'set' | 'append' | 'remove',
 *   excludeBrowserDefaults?: boolean,
 *   maskSecrets?: boolean
 * }} [options]
 */
export function buildDeclarativeNetRequestRules(source, options = {}) {
  const startId = Number.isInteger(options.id) && options.id > 0 ? options.id : 1;
  const priority = Number.isInteger(options.priority) && options.priority > 0 ? options.priority : 1;
  const target = options.target === 'response' ? 'response' : 'request';
  const defaultOperation = options.operation ?? 'set';
  const excludeBrowserDefaults = options.excludeBrowserDefaults ?? true;
  const maskSecrets = Boolean(options.maskSecrets);

  // Normalize headers array
  let rawHeaders = [];
  let inferredHost = null;

  if (Array.isArray(source)) {
    rawHeaders = source;
  } else if (source && typeof source === 'object' && Array.isArray(source.headers)) {
    rawHeaders = source.headers;
    inferredHost = source.hostname || null;
  } else if (source && typeof source === 'object') {
    rawHeaders = Object.entries(source).map(([name, value]) => ({
      name,
      value: String(value ?? '')
    }));
  } else {
    throw new Error('Unsupported header source passed to buildDeclarativeNetRequestRules.');
  }

  const browserManagedHeaders = new Set([
    'accept-encoding',
    'connection',
    'content-length',
    'host',
    'sec-ch-ua',
    'sec-ch-ua-mobile',
    'sec-ch-ua-platform',
    'sec-fetch-dest',
    'sec-fetch-mode',
    'sec-fetch-site',
    'sec-fetch-user',
    'upgrade-insecure-requests'
  ]);

  const dnrHeaders = [];
  for (const item of rawHeaders) {
    const headerName = String(item.header ?? item.name ?? '').trim();
    if (!headerName) continue;
    if (excludeBrowserDefaults && target === 'request' && browserManagedHeaders.has(headerName.toLowerCase())) {
      continue;
    }

    const op = item.operation ?? defaultOperation;
    if (op === 'remove') {
      dnrHeaders.push({
        header: headerName,
        operation: 'remove'
      });
    } else {
      const rawVal = String(item.value ?? '');
      dnrHeaders.push({
        header: headerName,
        operation: op,
        value: maskSecrets ? maskHeaderValueIfSensitive(headerName, rawVal) : rawVal
      });
    }
  }

  if (dnrHeaders.length === 0) {
    return [];
  }

  const urlFilter =
    options.urlFilter ??
    (inferredHost ? `||${inferredHost}/` : '*');

  const condition = {
    urlFilter,
    resourceTypes: Array.isArray(options.resourceTypes) && options.resourceTypes.length > 0
      ? options.resourceTypes
      : [...DEFAULT_RESOURCE_TYPES]
  };

  if (Array.isArray(options.initiatorDomains) && options.initiatorDomains.length > 0) {
    condition.initiatorDomains = options.initiatorDomains;
  }

  const action = {
    type: 'modifyHeaders',
    ...(target === 'response'
      ? { responseHeaders: dnrHeaders }
      : { requestHeaders: dnrHeaders })
  };

  return [
    {
      id: startId,
      priority,
      action,
      condition
    }
  ];
}

/**
 * Generate compliant CORS response & preflight headers (plus ready-to-load Manifest V3 DNR rules).
 * Protects against the classic browser error where `Access-Control-Allow-Origin: *` is combined with `Access-Control-Allow-Credentials: true`.
 *
 * @param {{
 *   origin?: string,
 *   methods?: string[],
 *   headers?: string[],
 *   exposeHeaders?: string[],
 *   credentials?: boolean,
 *   maxAge?: number,
 *   urlFilter?: string,
 *   ruleId?: number
 * }} [options]
 */
export function generateCorsHeaders(options = {}) {
  const credentials = Boolean(options.credentials);
  let origin = (options.origin ?? '*').trim() || '*';
  const warnings = [];

  if (credentials && origin === '*') {
    origin = 'http://localhost:3000';
    warnings.push(
      'Browsers block Access-Control-Allow-Origin: "*" when Access-Control-Allow-Credentials is true. Defaulted origin to "http://localhost:3000"; pass an explicit origin (e.g. --origin http://localhost:5173).'
    );
  }

  const methods =
    Array.isArray(options.methods) && options.methods.length > 0
      ? options.methods.map((m) => m.toUpperCase())
      : ['GET', 'HEAD', 'PUT', 'PATCH', 'POST', 'DELETE', 'OPTIONS'];

  const allowHeaders =
    Array.isArray(options.headers) && options.headers.length > 0
      ? options.headers
      : ['Authorization', 'Content-Type', 'X-Api-Key', 'X-Requested-With', 'Accept', 'Origin'];

  const exposeHeaders =
    Array.isArray(options.exposeHeaders) && options.exposeHeaders.length > 0
      ? options.exposeHeaders
      : [];

  const maxAge = Number.isInteger(options.maxAge) ? options.maxAge : 86400;

  /** @type {Record<string, string>} */
  const responseHeaders = {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': methods.join(', '),
    'Access-Control-Allow-Headers': allowHeaders.join(', '),
    'Access-Control-Max-Age': String(maxAge)
  };

  if (credentials) {
    responseHeaders['Access-Control-Allow-Credentials'] = 'true';
  }

  if (exposeHeaders.length > 0) {
    responseHeaders['Access-Control-Expose-Headers'] = exposeHeaders.join(', ');
  }

  if (origin !== '*') {
    responseHeaders['Vary'] = 'Origin';
  }

  const dnrRules = buildDeclarativeNetRequestRules(responseHeaders, {
    id: options.ruleId ?? 100,
    target: 'response',
    urlFilter: options.urlFilter ?? '*'
  });

  return {
    headers: responseHeaders,
    warnings,
    dnrRules
  };
}

/**
 * Decode a Base64URL segment strictly into UTF-8 text.
 * @param {string} segment
 */
function decodeBase64UrlToUtf8(segment) {
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(segment)) {
    throw new Error('Invalid Base64URL characters in JWT segment.');
  }
  const base64 = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

/**
 * Offline, zero-network JWT decoder and claim/expiry auditor.
 * Never transmits tokens over the network (`connect-src 'none'` safe).
 *
 * @param {string} tokenOrHeader - Raw JWT (`eyJ...`) or `Authorization: Bearer eyJ...`
 * @param {{ nowMs?: number, clockSkewSeconds?: number }} [options]
 */
export function decodeJwtLocal(tokenOrHeader, options = {}) {
  if (typeof tokenOrHeader !== 'string' || !tokenOrHeader.trim()) {
    throw new Error('JWT input must be a non-empty string.');
  }

  let cleaned = tokenOrHeader.trim();
  cleaned = cleaned.replace(/^Authorization\s*:\s*/i, '').trim();
  cleaned = cleaned.replace(/^Bearer\s+/i, '').trim();

  const parts = cleaned.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    throw new Error('Malformed JWT: expected 3 dot-separated segments (header.payload.signature).');
  }

  let header;
  let payload;
  try {
    header = JSON.parse(decodeBase64UrlToUtf8(parts[0]));
  } catch (err) {
    throw new Error(`Invalid JWT header JSON: ${err.message}`);
  }

  try {
    payload = JSON.parse(decodeBase64UrlToUtf8(parts[1]));
  } catch (err) {
    throw new Error(`Invalid JWT payload JSON: ${err.message}`);
  }

  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const skew = Number.isFinite(options.clockSkewSeconds) ? options.clockSkewSeconds : 0;

  const hasExp = typeof payload.exp === 'number' && Number.isFinite(payload.exp);
  const hasIat = typeof payload.iat === 'number' && Number.isFinite(payload.iat);
  const hasNbf = typeof payload.nbf === 'number' && Number.isFinite(payload.nbf);

  const expiresInSeconds = hasExp ? payload.exp - nowSec : null;
  const isExpired = hasExp ? nowSec - skew >= payload.exp : false;
  const isNotYetValid = hasNbf ? nowSec + skew < payload.nbf : false;

  const warnings = [];
  if (!header.alg || String(header.alg).toLowerCase() === 'none') {
    warnings.push('CRITICAL: JWT header uses alg="none" (unsigned token vulnerability).');
  }
  if (!parts[2]) {
    warnings.push('CRITICAL: JWT signature segment is empty.');
  }
  if (!hasExp) {
    warnings.push('WARNING: JWT has no "exp" (expiration) claim — token does not self-expire.');
  }
  if (isExpired) {
    warnings.push(`EXPIRED: Token expired ${Math.abs(expiresInSeconds)}s ago.`);
  }
  if (isNotYetValid) {
    warnings.push(`NOT_YET_VALID: Token "nbf" is ${payload.nbf - nowSec}s in the future.`);
  }

  const sensitiveClaimKeys = Object.keys(payload).filter((k) =>
    /password|secret|private_key|ssn|credit_card|api_key/i.test(k)
  );
  if (sensitiveClaimKeys.length > 0) {
    warnings.push(
      `PRIVACY: Payload contains potentially sensitive cleartext claim key(s): ${sensitiveClaimKeys.join(', ')}.`
    );
  }

  return {
    header,
    payload,
    signaturePresent: Boolean(parts[2]),
    isExpired,
    isNotYetValid,
    expiresInSeconds,
    expiresAtIso: hasExp ? new Date(payload.exp * 1000).toISOString() : null,
    issuedAtIso: hasIat ? new Date(payload.iat * 1000).toISOString() : null,
    notBeforeIso: hasNbf ? new Date(payload.nbf * 1000).toISOString() : null,
    warnings
  };
}
