import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import {
  tokenizeCurl,
  parseCurlCommand,
  parseEnvToHeaders,
  buildDeclarativeNetRequestRules,
  generateCorsHeaders,
  decodeJwtLocal
} from './index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = join(__dirname, 'cli.mjs');

function makeJwt(headerObj, payloadObj, sig = 'demo_sig_segment') {
  const b64u = (obj) =>
    Buffer.from(JSON.stringify(obj), 'utf8')
      .toString('base64')
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
  return `${b64u(headerObj)}.${b64u(payloadObj)}.${sig}`;
}

test('parseCurlCommand extracts headers, inferred POST method, and hostname from POSIX DevTools cURL', () => {
  const curl = `curl 'https://api.staging.acme.dev/v2/orders' \\
    -H ':authority: api.staging.acme.dev' \\
    -H 'authorization: Bearer demo_jwt_staging_value_123456' \\
    -H 'x-tenant-id: org_hk_88' \\
    -b 'sid=session_abc' \\
    --data-raw '{"sku":"A100"}' \\
    --compressed`;

  const parsed = parseCurlCommand(curl);
  assert.equal(parsed.url, 'https://api.staging.acme.dev/v2/orders');
  assert.equal(parsed.hostname, 'api.staging.acme.dev');
  assert.equal(parsed.method, 'POST');
  assert.equal(parsed.body, '{"sku":"A100"}');

  // Pseudo-header :authority must be stripped
  assert.equal(parsed.headers.some((h) => h.name.startsWith(':')), false);
  assert.deepEqual(
    parsed.headers.find((h) => h.name.toLowerCase() === 'x-tenant-id'),
    { name: 'x-tenant-id', value: 'org_hk_88' }
  );
  assert.deepEqual(
    parsed.headers.find((h) => h.name === 'Cookie'),
    { name: 'Cookie', value: 'sid=session_abc' }
  );
});

test('parseCurlCommand supports Windows CMD Copy-as-cURL (^ multiline and double quotes)', () => {
  const winCurl = `curl "https://internal.acme.local/graphql" ^
    -H "Accept: application/json" ^
    -H "X-Feature-Flag: checkout_v3" ^
    -u "devuser:devpass"`;

  const parsed = parseCurlCommand(winCurl);
  assert.equal(parsed.hostname, 'internal.acme.local');
  assert.equal(parsed.method, 'GET');
  const auth = parsed.headers.find((h) => h.name === 'Authorization');
  assert.ok(auth);
  assert.equal(auth.value, `Basic ${Buffer.from('devuser:devpass').toString('base64')}`);
});

test('tokenizeCurl supports ANSI-C $ quoting used by Chrome DevTools', () => {
  const tokens = tokenizeCurl(`curl $'https://example.com/path' -H $'X-Note: line1\\tval'`);
  assert.equal(tokens[1], 'https://example.com/path');
  assert.equal(tokens[3], 'X-Note: line1\tval');
});

test('parseEnvToHeaders maps BEARER_TOKEN, API_KEY, BASIC_AUTH, and HEADER_* prefixes accurately', () => {
  const envSample = `
# Staging override headers
export BEARER_TOKEN="eyJhbGciOiJIUzI1NiJ9.demo.sig"
API_KEY=demo_api_value_998877 # trailing comment
HEADER_X_REGION=ap-east-1
HEADER_CF_ACCESS_CLIENT_ID="client_id_demo"
UNMAPPED_DB_PORT=5432
`;

  const headers = parseEnvToHeaders(envSample);
  assert.deepEqual(headers, [
    { name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiJ9.demo.sig' },
    { name: 'X-Api-Key', value: 'demo_api_value_998877' },
    { name: 'X-Region', value: 'ap-east-1' },
    { name: 'Cf-Access-Client-Id', value: 'client_id_demo' }
  ]);
});

test('buildDeclarativeNetRequestRules generates Manifest V3 modifyHeaders JSON and filters browser-managed headers', () => {
  const parsed = parseCurlCommand(
    `curl 'https://api.acme.dev/v1/me' -H 'sec-ch-ua: "Chromium";v="130"' -H 'Authorization: Bearer secret_long_value_9999' -H 'X-Env: staging'`
  );

  const rules = buildDeclarativeNetRequestRules(parsed, { id: 7, priority: 2 });
  assert.equal(rules.length, 1);
  assert.equal(rules[0].id, 7);
  assert.equal(rules[0].priority, 2);
  assert.equal(rules[0].action.type, 'modifyHeaders');
  assert.equal(rules[0].condition.urlFilter, '||api.acme.dev/');

  const reqHeaders = rules[0].action.requestHeaders;
  assert.equal(reqHeaders.length, 2);
  assert.deepEqual(reqHeaders[0], {
    header: 'Authorization',
    operation: 'set',
    value: 'Bearer secret_long_value_9999'
  });
  assert.deepEqual(reqHeaders[1], {
    header: 'X-Env',
    operation: 'set',
    value: 'staging'
  });
});

test('buildDeclarativeNetRequestRules masks sensitive tokens when maskSecrets is true', () => {
  const rules = buildDeclarativeNetRequestRules(
    [{ name: 'Authorization', value: 'Bearer abcdefghijklmnop1234' }],
    { maskSecrets: true, urlFilter: '||staging.local/' }
  );
  assert.equal(rules[0].action.requestHeaders[0].value, 'Bearer abcd...1234');
});

test('generateCorsHeaders prevents invalid wildcard origin when credentials=true and builds MV3 response rules', () => {
  const res = generateCorsHeaders({ origin: '*', credentials: true, urlFilter: '||api.local/' });
  assert.equal(res.warnings.length, 1);
  assert.equal(res.headers['Access-Control-Allow-Origin'], 'http://localhost:3000');
  assert.equal(res.headers['Access-Control-Allow-Credentials'], 'true');
  assert.equal(res.headers['Vary'], 'Origin');
  assert.equal(res.dnrRules[0].action.type, 'modifyHeaders');
  assert.ok(Array.isArray(res.dnrRules[0].action.responseHeaders));
});

test('decodeJwtLocal decodes claims offline, computes expiry, and flags alg=none & cleartext secrets', () => {
  const nowMs = 1_750_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);

  const validToken = makeJwt(
    { alg: 'RS256', typ: 'JWT' },
    { sub: 'usr_42', iat: nowSec - 60, exp: nowSec + 3600, role: 'admin' }
  );

  const audit = decodeJwtLocal(`Bearer ${validToken}`, { nowMs });
  assert.equal(audit.isExpired, false);
  assert.equal(audit.expiresInSeconds, 3600);
  assert.equal(audit.payload.sub, 'usr_42');
  assert.equal(audit.warnings.length, 0);

  const insecureToken = makeJwt(
    { alg: 'none', typ: 'JWT' },
    { sub: 'usr_99', exp: nowSec - 120, user_password: 'bad_practice_in_jwt' },
    ''
  );
  const insecureAudit = decodeJwtLocal(insecureToken, { nowMs });
  assert.equal(insecureAudit.isExpired, true);
  assert.equal(insecureAudit.signaturePresent, false);
  assert.ok(insecureAudit.warnings.some((w) => w.includes('alg="none"')));
  assert.ok(insecureAudit.warnings.some((w) => w.includes('EXPIRED')));
  assert.ok(insecureAudit.warnings.some((w) => w.includes('PRIVACY')));
});

test('CLI subcommands curl-to-dnr, cors, and jwt execute cleanly with zero dependencies', () => {
  const dnrOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'curl-to-dnr', `curl https://api.test.local/v1 -H "X-Trace: 101"`],
    { encoding: 'utf8' }
  );
  const parsedDnr = JSON.parse(dnrOut);
  assert.equal(parsedDnr[0].condition.urlFilter, '||api.test.local/');
  assert.equal(parsedDnr[0].action.requestHeaders[0].header, 'X-Trace');

  const corsOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'cors', '--origin', 'http://localhost:5173', '--credentials', '--dnr'],
    { encoding: 'utf8' }
  );
  const parsedCors = JSON.parse(corsOut);
  assert.equal(
    parsedCors[0].action.responseHeaders.find((h) => h.header === 'Access-Control-Allow-Origin').value,
    'http://localhost:5173'
  );

  const sampleJwt = makeJwt({ alg: 'HS256', typ: 'JWT' }, { sub: 'cli_user', exp: 4102444800 });
  const jwtOut = execFileSync(
    process.execPath,
    [CLI_PATH, 'jwt', sampleJwt, '--json'],
    { encoding: 'utf8' }
  );
  const parsedJwt = JSON.parse(jwtOut);
  assert.equal(parsedJwt.payload.sub, 'cli_user');
  assert.equal(parsedJwt.isExpired, false);
});
