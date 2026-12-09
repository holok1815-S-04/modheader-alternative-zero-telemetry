#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import {
  parseCurlCommand,
  parseEnvToHeaders,
  buildDeclarativeNetRequestRules,
  generateCorsHeaders,
  decodeJwtLocal
} from './index.mjs';

function printHelp() {
  console.log(`modheader-alternative-zero-telemetry (HeaderVault Open-Source CLI v1.1.0)
100% offline, zero-dependency HTTP Header / DNR / CORS / JWT toolkit.

Usage:
  node cli.mjs curl-to-dnr --file <curl.txt> [--url-filter "||api.example.com/"] [--mask]
  node cli.mjs curl-to-dnr "curl 'https://api.example.com/v1' -H 'Authorization: Bearer ...'"
  node cli.mjs env-to-dnr --file <.env.staging> [--url-filter "||staging.example.com/"] [--mask]
  node cli.mjs cors [--origin http://localhost:5173] [--credentials] [--dnr]
  node cli.mjs jwt "<eyJ... or Bearer eyJ...>" [--json]

Prefer 1-click profile switching inside Chrome (Zero Telemetry, connect-src 'none')?
  Chrome Web Store: https://chromewebstore.google.com/detail/mekgfdmfeecjffojgdpiogmdhdgbphfn
  HeaderVault Pro ($29 Lifetime): https://buy.stripe.com/fZu14n6ezbJacCGbYabbG02
`);
}

function getArgValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return null;
}

function readPositionalOrFile(args) {
  const filePath = getArgValue(args, '--file') ?? getArgValue(args, '-f');
  if (filePath) {
    return readFileSync(filePath, 'utf8');
  }
  // Find first non-flag argument after subcommand
  const flagsWithVal = new Set(['--file', '-f', '--url-filter', '--id', '--origin', '--methods', '--headers']);
  for (let i = 1; i < args.length; i++) {
    if (flagsWithVal.has(args[i])) {
      i++;
      continue;
    }
    if (!args[i].startsWith('-')) {
      return args[i];
    }
  }
  if (!process.stdin.isTTY) {
    return readFileSync(0, 'utf8');
  }
  return '';
}

function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    printHelp();
    process.exit(0);
  }

  try {
    if (cmd === 'curl-to-dnr') {
      const input = readPositionalOrFile(args);
      if (!input.trim()) {
        throw new Error('Provide a cURL command string or --file <path>.');
      }
      const parsed = parseCurlCommand(input);
      const urlFilter = getArgValue(args, '--url-filter') ?? undefined;
      const idRaw = getArgValue(args, '--id');
      const maskSecrets = args.includes('--mask');

      const rules = buildDeclarativeNetRequestRules(parsed, {
        id: idRaw ? Number(idRaw) : 1,
        urlFilter,
        maskSecrets
      });
      console.log(JSON.stringify(rules, null, 2));
      return;
    }

    if (cmd === 'env-to-dnr') {
      const input = readPositionalOrFile(args);
      if (!input.trim()) {
        throw new Error('Provide .env text or --file <path>.');
      }
      const headers = parseEnvToHeaders(input, {
        includeUnmapped: args.includes('--include-unmapped')
      });
      const urlFilter = getArgValue(args, '--url-filter') ?? '*';
      const idRaw = getArgValue(args, '--id');
      const maskSecrets = args.includes('--mask');

      const rules = buildDeclarativeNetRequestRules(headers, {
        id: idRaw ? Number(idRaw) : 1,
        urlFilter,
        maskSecrets
      });
      console.log(JSON.stringify(rules, null, 2));
      return;
    }

    if (cmd === 'cors') {
      const origin = getArgValue(args, '--origin') ?? '*';
      const credentials = args.includes('--credentials');
      const methodsArg = getArgValue(args, '--methods');
      const headersArg = getArgValue(args, '--headers');
      const urlFilter = getArgValue(args, '--url-filter') ?? '*';

      const result = generateCorsHeaders({
        origin,
        credentials,
        urlFilter,
        methods: methodsArg ? methodsArg.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
        headers: headersArg ? headersArg.split(',').map((s) => s.trim()).filter(Boolean) : undefined
      });

      if (result.warnings.length > 0) {
        for (const w of result.warnings) {
          console.error(`[CORS Warning] ${w}`);
        }
      }

      if (args.includes('--dnr')) {
        console.log(JSON.stringify(result.dnrRules, null, 2));
      } else {
        console.log(JSON.stringify(result.headers, null, 2));
      }
      return;
    }

    if (cmd === 'jwt') {
      const input = readPositionalOrFile(args);
      if (!input.trim()) {
        throw new Error('Provide a JWT string ("eyJ..." or "Bearer eyJ...").');
      }
      const decoded = decodeJwtLocal(input);
      if (args.includes('--json')) {
        console.log(JSON.stringify(decoded, null, 2));
      } else {
        console.log('=== Offline JWT Audit (Zero Network Calls) ===');
        console.log('Algorithm :', decoded.header.alg ?? '(missing)');
        console.log('Expired   :', decoded.isExpired ? 'YES' : 'NO');
        if (decoded.expiresAtIso) {
          console.log('Expires At:', `${decoded.expiresAtIso} (${decoded.expiresInSeconds}s)`);
        }
        if (decoded.issuedAtIso) {
          console.log('Issued At :', decoded.issuedAtIso);
        }
        console.log('\nHeader:\n' + JSON.stringify(decoded.header, null, 2));
        console.log('\nPayload:\n' + JSON.stringify(decoded.payload, null, 2));
        if (decoded.warnings.length > 0) {
          console.log('\nWarnings:');
          for (const w of decoded.warnings) {
            console.log(`  - ${w}`);
          }
        }
      }
      return;
    }

    throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}

main();
