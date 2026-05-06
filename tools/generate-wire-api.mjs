import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const scriptPath = fileURLToPath(import.meta.url);
const root = path.resolve(path.dirname(scriptPath), '..');
const args = parseArgs(process.argv.slice(2));
const release = args.release ?? 'r2026_05';
const count = Number.parseInt(args.count ?? '1000', 10);

if (!/^[a-z][a-z0-9_]{1,31}$/.test(release)) {
  fail('release must be 2-32 chars of lowercase ASCII letters, digits, or underscores and start with a letter');
}
if (!Number.isInteger(count) || count !== 1000) {
  fail('count must be exactly 1000; every release gets 1000 Warden wire variants');
}

const specPath = path.join(root, 'wire-api', 'routes.json');
const spec = JSON.parse(fs.readFileSync(specPath, 'utf8'));
const routes = spec.routes.map(normalizeRoute);
const wardenRoutes = routes.filter((route) => route.warden);
const nonWardenFirstSegments = new Set(
  routes
    .filter((route) => !route.warden)
    .map((route) => route.public.split('/')[0])
);
const variants = generateVariants(release, count, wardenRoutes, nonWardenFirstSegments);
const defaultVariant = variants[0];
for (const route of wardenRoutes) {
  route.public = defaultVariant.paths[route.rust];
}

writeFile(
  path.join(root, 'src', 'wire_api_generated.rs'),
  renderRustGenerated(routes, variants, release)
);
writeFile(
  path.join(root, 'frontend', 'src', 'wireApi.ts'),
  renderTypeScriptGenerated(routes, variants, release)
);
writeFile(
  path.join(root, 'load-tests', 'wire-api.js'),
  renderK6Generated(routes, variants, release)
);
writeFile(
  path.join(root, 'wire-api', 'releases', `${release}.json`),
  renderReleaseManifest(routes, variants, release)
);

console.log(`generated ${variants.length} ${release} Warden wire variants`);

function parseArgs(raw) {
  const parsed = {};
  for (let index = 0; index < raw.length; index += 1) {
    const arg = raw[index];
    if (arg === '--release') {
      parsed.release = raw[index + 1];
      index += 1;
    } else if (arg === '--count') {
      parsed.count = raw[index + 1];
      index += 1;
    } else {
      fail(`unknown argument: ${arg}`);
    }
  }
  return parsed;
}

function normalizeRoute(route) {
  const params = route.params ?? inferParams(route.readable);
  const inferred = inferParams(route.readable);
  if (params.join(',') !== inferred.join(',')) {
    fail(`${route.rust} params do not match readable path placeholders`);
  }
  if (!route.warden && !route.public) {
    fail(`${route.rust} is missing a public path`);
  }
  return {
    rust: route.rust,
    ts: route.ts,
    readable: route.readable,
    public: route.public ?? '',
    admin: Boolean(route.admin),
    warden: Boolean(route.warden),
    params
  };
}

function inferParams(template) {
  return [...template.matchAll(/<([a-z_]+)>/g)].map((match) => match[1]);
}

function generateVariants(releaseId, variantCount, variantRoutes, reservedFirstSegments) {
  const variants = [];
  const usedPaths = new Set();
  const usedFirstSegments = new Set(reservedFirstSegments);

  for (let index = 0; index < variantCount; index += 1) {
    const id = `${releaseId}_${String(index).padStart(4, '0')}`;
    const paths = {};
    for (const route of variantRoutes) {
      const pathValue = generateUniqueRoutePath(
        releaseId,
        index,
        route,
        usedPaths,
        usedFirstSegments
      );
      paths[route.rust] = pathValue;
      usedPaths.add(pathValue);
      usedFirstSegments.add(pathValue.split('/')[0]);
    }
    variants.push({ id, paths });
  }
  return variants;
}

function generateUniqueRoutePath(releaseId, variantIndex, route, usedPaths, usedFirstSegments) {
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const hash = hashHex(`${releaseId}:${variantIndex}:${route.rust}:${attempt}`);
    const tokenCount = 2 + (byteAt(hash, 0) % 5);
    const segments = [];
    for (let index = 0; index < tokenCount; index += 1) {
      segments.push(token(hash, index));
    }
    const params = shuffledParams(route.params, hash);
    for (const [index, param] of params.entries()) {
      const insertionByte = byteAt(hash, 8 + index);
      const minPosition = index === 0 ? 1 : 0;
      const position = minPosition + (insertionByte % (segments.length + 1 - minPosition));
      segments.splice(position, 0, `<${param}>`);
    }
    const candidate = segments.join('/');
    const firstSegment = segments[0];
    if (
      !usedPaths.has(candidate) &&
      !usedFirstSegments.has(firstSegment) &&
      candidateIsOpaque(candidate)
    ) {
      return candidate;
    }
  }
  fail(`could not generate a unique path for ${route.rust} variant ${variantIndex}`);
}

function shuffledParams(params, hash) {
  const shuffled = [...params];
  for (let index = shuffled.length - 1; index > 0; index -= 1) {
    const swap = byteAt(hash, 16 + index) % (index + 1);
    [shuffled[index], shuffled[swap]] = [shuffled[swap], shuffled[index]];
  }
  return shuffled;
}

function hashHex(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function byteAt(hex, byteIndex) {
  const offset = (byteIndex * 2) % hex.length;
  return Number.parseInt(hex.slice(offset, offset + 2), 16);
}

function token(hex, index) {
  const source = hashHex(`${hex}:${index}`);
  return `x${source.slice(0, 8)}`;
}

function candidateIsOpaque(candidate) {
  const forbidden = [
    'api',
    'account',
    'auth',
    'ticket',
    'profile',
    'admin',
    'warden',
    'challenge',
    'attest',
    'variant',
    'bundle',
    'artifact',
    'user',
    'device',
    'flag',
    'role',
    'register',
    'verify',
    'login',
    'logout',
    'health',
    'metrics',
    'capability'
  ];
  return candidate
    .split('/')
    .filter((segment) => !segment.startsWith('<'))
    .every((segment) => forbidden.every((word) => !segment.includes(word)));
}

function renderRustGenerated(routeList, variantList, releaseId) {
  const adminPrefixes = adminWirePrefixes(routeList, variantList);
  const lines = [
    '// @generated by tools/generate-wire-api.mjs; do not edit by hand.',
    `// release: ${releaseId}; warden_variant_count: ${variantList.length}`,
    '',
    '#[rustfmt::skip]',
    'define_wire_api_routes! {'
  ];
  for (const route of routeList) {
    lines.push(
      `    ${route.rust} => { ts: ${rustString(route.ts)}, readable: ${rustString(route.readable)}, public: ${rustString(route.public)}, admin: ${route.admin}, warden: ${route.warden} },`
    );
  }
  lines.push('}');
  lines.push('');
  lines.push('#[rustfmt::skip]');
  lines.push('define_warden_wire_release! {');
  lines.push(`    release: ${rustString(releaseId)},`);
  lines.push(`    default_variant: ${rustString(variantList[0].id)},`);
  lines.push('    variants: [');
  for (const variant of variantList) {
    lines.push('        {');
    lines.push(`            id: ${rustString(variant.id)},`);
    lines.push('            paths: {');
    for (const route of routeList.filter((candidate) => candidate.warden)) {
      lines.push(`                ${route.rust} => ${rustString(variant.paths[route.rust])},`);
    }
    lines.push('            }');
    lines.push('        },');
  }
  lines.push('    ],');
  lines.push('    admin_prefixes: [');
  for (const prefix of adminPrefixes) {
    lines.push(`        ${rustString(prefix)},`);
  }
  lines.push('    ],');
  lines.push('}');
  return `${lines.join('\n')}\n`;
}

function renderTypeScriptGenerated(routeList, variantList, releaseId) {
  const normalRoutes = routeList.filter((route) => !route.warden);
  const warden = routeList.filter((route) => route.warden);
  const lines = [
    '// @generated by tools/generate-wire-api.mjs; do not edit by hand.',
    `// release: ${releaseId}; Warden route variants load on demand.`,
    '',
    'export type WireRoute =',
    ...normalRoutes.map((route, index) => `  ${index === normalRoutes.length - 1 ? `| '${route.ts}';` : `| '${route.ts}'`}`),
    '',
    'export type WardenWireRoute =',
    ...warden.map((route, index) => `  ${index === warden.length - 1 ? `| '${route.ts}';` : `| '${route.ts}'`}`),
    '',
    `export const wireApiReleaseId = ${jsString(releaseId)};`,
    '',
    'const wireRoutes: Record<WireRoute, string> = {',
    ...normalRoutes.map((route) => `  ${route.ts}: ${jsString(`/${route.public}`)},`),
    '};',
    '',
    'type WardenWireRouteMap = Record<WardenWireRoute, string>;',
    '',
    'let wardenWireRoutes: Partial<WardenWireRouteMap> = {};'
  ];
  lines.push('');
  lines.push(`export function installWardenWireRoutes(routes: WardenWireRouteMap): void {
  wardenWireRoutes = routes;
}

export function clearWardenWireRoutes(): void {
  wardenWireRoutes = {};
}

export function hasWardenWireRoutes(): boolean {
  return Object.keys(wardenWireRoutes).length > 0;
}

export function wirePath(route: WireRoute, params: Record<string, string> = {}): string {
  return fillWirePath(wireRoutes[route], params);
}

export function wardenWirePath(
  route: WardenWireRoute,
  params: Record<string, string> = {}
): string {
  const template = wardenWireRoutes[route];
  if (!template) {
    throw new Error('Warden wire API routes have not been loaded.');
  }
  return fillWirePath(template, params);
}

function fillWirePath(template: string, params: Record<string, string>): string {
  return template.replace(/<([a-z_]+)>/g, (_match, key: string) => {
    const value = params[key];
    if (!value) {
      throw new Error(\`Missing wire API path parameter: \${key}\`);
    }
    return encodeURIComponent(value);
  });
}
`);
  return `${lines.join('\n')}`;
}

function renderK6Generated(routeList, variantList, releaseId) {
  const lines = [
    '// @generated by tools/generate-wire-api.mjs; do not edit by hand.',
    `// release: ${releaseId}; warden_variant_count: ${variantList.length}`,
    '',
    `export const wireApiReleaseId = ${jsString(releaseId)};`,
    '',
    'export const wireRoutes = {'
  ];
  for (const route of routeList.filter((candidate) => !candidate.warden)) {
    lines.push(`  ${route.ts}: ${jsString(`/${route.public}`)},`);
  }
  lines.push('};');
  lines.push('');
  lines.push('export const wardenWireRoutes = {');
  const loadTestVariant = variantList[0];
  for (const route of routeList.filter((candidate) => candidate.warden)) {
    lines.push(`  ${route.ts}: ${jsString(`/${loadTestVariant.paths[route.rust]}`)},`);
  }
  lines.push('};');
  lines.push('');
  lines.push(`export function wirePath(route, params = {}) {
  if (wireRoutes[route]) {
    return fillWirePath(wireRoutes[route], params);
  }
  return wardenWirePath(route, params);
}

export function wardenWirePath(route, params = {}) {
  return fillWirePath(wardenWireRoutes[route], params);
}

export function wirePathWithQuery(route, query, params = {}) {
  const encoded = Object.entries(query)
    .filter((entry) => entry[1] !== undefined && entry[1] !== null && entry[1] !== '')
    .map((entry) => \`\${encodeURIComponent(entry[0])}=\${encodeURIComponent(entry[1])}\`)
    .join('&');
  const pathValue = wirePath(route, params);
  return encoded ? \`\${pathValue}?\${encoded}\` : pathValue;
}

function fillWirePath(template, params) {
  return template.replace(/<([a-z_]+)>/g, (_match, key) => {
    const value = params[key];
    if (!value) {
      throw new Error(\`Missing wire API path parameter: \${key}\`);
    }
    return encodeURIComponent(value);
  });
}
`);
  return `${lines.join('\n')}`;
}

function renderReleaseManifest(routeList, variantList, releaseId) {
  const manifest = {
    generated_by: 'tools/generate-wire-api.mjs',
    release: releaseId,
    warden_variant_count: variantList.length,
    default_warden_wire_variant: variantList[0].id,
    routes: Object.fromEntries(
      routeList.map((route) => [
        route.ts,
        {
          rust: route.rust,
          readable: route.readable,
          public: route.public,
          admin: route.admin,
          warden: route.warden,
          params: route.params
        }
      ])
    ),
    warden_variants: Object.fromEntries(
      variantList.map((variant) => [
        variant.id,
        Object.fromEntries(
          routeList
            .filter((route) => route.warden)
            .map((route) => [route.ts, `/${variant.paths[route.rust]}`])
        )
      ])
    )
  };
  return `${JSON.stringify(manifest, null, 2)}\n`;
}

function adminWirePrefixes(routeList, variantList) {
  const prefixes = new Set(
    routeList
      .filter((route) => route.admin && !route.warden)
      .map((route) => route.public.split('/')[0])
  );
  for (const variant of variantList) {
    for (const route of routeList.filter((candidate) => candidate.admin && candidate.warden)) {
      prefixes.add(variant.paths[route.rust].split('/')[0]);
    }
  }
  return [...prefixes].sort();
}

function rustString(value) {
  return JSON.stringify(value);
}

function jsString(value) {
  return JSON.stringify(value);
}

function writeFile(target, contents) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, contents, 'utf8');
}

function fail(message) {
  console.error(message);
  process.exit(1);
}
