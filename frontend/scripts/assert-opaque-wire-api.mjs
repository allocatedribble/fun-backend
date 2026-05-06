import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const root = process.cwd();
const checkedPaths = [
  path.join(root, 'src'),
  path.join(root, 'dist'),
  path.join(root, 'vite.config.ts')
];
const readableRoutePattern =
  /\/api\/(?:account|auth|profile|admin|warden|health|metrics)(?:\/|['"`?])/;
const wardenVariantIdPattern = /r20[0-9]{2}_[0-9]{2}_[0-9]{4}/;
const bundledWardenPathPattern = /\/x[0-9a-f]{8}(?:\/|['"`?])/;

const failures = [];
const variantFailures = [];
const bundledWardenPathFailures = [];

for (const checkedPath of checkedPaths) {
  for (const file of walk(checkedPath)) {
    const source = fs.readFileSync(file, 'utf8');
    if (readableRoutePattern.test(source)) {
      failures.push(path.relative(root, file));
    }
    if (wardenVariantIdPattern.test(source)) {
      variantFailures.push(path.relative(root, file));
    }
    if (bundledWardenPathPattern.test(source)) {
      bundledWardenPathFailures.push(path.relative(root, file));
    }
  }
}

if (failures.length > 0) {
  console.error(`Readable backend route paths remain in frontend code: ${failures.join(', ')}`);
  process.exit(1);
}
if (variantFailures.length > 0) {
  console.error(`Warden variant IDs must not be bundled into hosted frontend code: ${variantFailures.join(', ')}`);
  process.exit(1);
}
if (bundledWardenPathFailures.length > 0) {
  console.error(`Warden route variants must load on demand instead of being bundled: ${bundledWardenPathFailures.join(', ')}`);
  process.exit(1);
}

function* walk(entry) {
  const stat = fs.statSync(entry);
  if (stat.isDirectory()) {
    for (const child of fs.readdirSync(entry)) {
      yield* walk(path.join(entry, child));
    }
    return;
  }
  if (entry.endsWith('.svelte') || entry.endsWith('.ts') || entry.endsWith('.js')) {
    yield entry;
  }
}
