const SANDBOX_TTL_MS = 24 * 60 * 60 * 1000;
const sandboxDevices = new Map();

export function normalizeSandboxCode(rawCode) {
  return String(rawCode || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_\-]/g, '')
    .slice(0, 50);
}

function pruneExpired() {
  const now = Date.now();
  for (const [code, meta] of sandboxDevices.entries()) {
    if (!meta || now - meta.updatedAt > SANDBOX_TTL_MS) {
      sandboxDevices.delete(code);
    }
  }
}

export function registerSandboxDevice(rawCode) {
  pruneExpired();
  const code = normalizeSandboxCode(rawCode);
  if (!code || code.length < 2) return '';
  const now = Date.now();
  const prev = sandboxDevices.get(code);
  sandboxDevices.set(code, {
    registeredAt: prev?.registeredAt || now,
    updatedAt: now
  });
  return code;
}

export function unregisterSandboxDevice(rawCode) {
  const code = normalizeSandboxCode(rawCode);
  if (!code) return false;
  return sandboxDevices.delete(code);
}

export function isSandboxDevice(rawCode) {
  pruneExpired();
  const code = normalizeSandboxCode(rawCode);
  if (!code) return false;
  const meta = sandboxDevices.get(code);
  if (!meta) return false;
  meta.updatedAt = Date.now();
  return true;
}

export function listSandboxDevices() {
  pruneExpired();
  return Array.from(sandboxDevices.keys());
}
