import { readFileSync } from 'node:fs';

const app = readFileSync(new URL('../src/App.svelte', import.meta.url), 'utf8');
const auth = readFileSync(new URL('../src/auth.ts', import.meta.url), 'utf8');
const capabilities = readFileSync(
  new URL('../src/capabilities.ts', import.meta.url),
  'utf8'
);

const forbiddenNeedles = [
  'requestFirstBackendTicket',
  'wardenBackendCapabilities',
  'wardenDeveloperCapabilities',
  'wardenInvestigateCapabilities',
  'wardenBlockCapabilities',
  'wardenArtifactCapabilities',
  'const candidates = [',
  'for (const capabilities of candidates)'
];

for (const needle of forbiddenNeedles) {
  if (app.includes(needle) || auth.includes(needle)) {
    throw new Error(`Frontend broad ticket probing was reintroduced: ${needle}`);
  }
}

const broadBackendSet =
  /'warden_read'[\s\S]*'warden_investigate'[\s\S]*'warden_artifact_upload'[\s\S]*'warden_block'[\s\S]*'admin_users_read'[\s\S]*'admin_users_write'/;
if (auth.match(broadBackendSet)) {
  throw new Error('Auth frontend constants must not define a broad backend ticket set.');
}

for (const [purpose, capability] of [
  ['warden_list', 'warden_read'],
  ['warden_investigate', 'warden_investigate'],
  ['warden_artifact_upload', 'warden_artifact_upload'],
  ['warden_block', 'warden_block'],
  ['admin_users_write', 'admin_users_write']
]) {
  if (!capabilities.includes(`${purpose}: ['${capability}']`)) {
    throw new Error(`Missing minimal ticket capability mapping for ${purpose}.`);
  }
}
