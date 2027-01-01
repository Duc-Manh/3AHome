import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const LICENSE_PREFIX = '3ALIC1';

export const SUPPORTED_PROJECTS = [
  {
    code: 'AAA_BMS',
    name: 'Hệ thống Local BMS 3AHOME',
    description: 'Phần mềm Local BMS/HMI chạy offline mạng LAN dùng chung cho các công trình & nhà máy'
  },
  {
    code: 'AAA_FACTORY',
    name: '3AHOME Factory BMS',
    description: 'Phần mềm điều khiển & giám sát BMS/HMI nhà máy dùng chung cho mọi khách hàng'
  },
  {
    code: 'AAA_BIA5H',
    name: 'Nhà máy bia Ngũ Hành (BMS HMI Local)',
    description: 'Hệ thống điều khiển & giám sát BMS/HMI chạy offline mạng LAN (SQLite + MQTT)'
  },
  {
    code: 'AAA_IOT_LOCAL',
    name: 'Cụm IoT Gateway Offline 3AHOME',
    description: 'Trạm thu thập & điều khiển IoT Gateway cục bộ'
  }
];

let cachedKeyPair = null;

function loadOrCreateKeyPair() {
  if (cachedKeyPair) return cachedKeyPair;

  const envPrivB64 = String(process.env.LICENSE_PRIVATE_KEY_B64 || '').trim();
  if (envPrivB64) {
    const privateKeyPem = Buffer.from(envPrivB64, 'base64').toString('utf8');
    const privateKey = crypto.createPrivateKey(privateKeyPem);
    const publicKey = crypto.createPublicKey(privateKey);
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    cachedKeyPair = { privateKey, publicKey, privateKeyPem, publicKeyPem };
    return cachedKeyPair;
  }

  // Fallback: lưu tự động trong thư mục data nội bộ nếu .env chưa có khóa
  const fallbackFile = path.resolve(__dirname, '../../data/license_ed25519_keypair.json');
  if (fs.existsSync(fallbackFile)) {
    const saved = JSON.parse(fs.readFileSync(fallbackFile, 'utf8'));
    const privateKey = crypto.createPrivateKey(saved.privateKeyPem);
    const publicKey = crypto.createPublicKey(privateKey);
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    cachedKeyPair = { privateKey, publicKey, privateKeyPem: saved.privateKeyPem, publicKeyPem };
    return cachedKeyPair;
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

  fs.mkdirSync(path.dirname(fallbackFile), { recursive: true });
  fs.writeFileSync(
    fallbackFile,
    JSON.stringify({ privateKeyPem, publicKeyPem, createdAt: new Date().toISOString() }, null, 2),
    { mode: 0o600 }
  );

  cachedKeyPair = { privateKey, publicKey, privateKeyPem, publicKeyPem };
  return cachedKeyPair;
}

export function getPublicKeyPem() {
  return loadOrCreateKeyPair().publicKeyPem;
}

export function normalizeMachineId(raw) {
  return String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/\s+/g, '');
}

export function normalizeProjectCode(raw) {
  return String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, '');
}

export function inferProjectCodeFromMachineId(rawMachineId) {
  const normalized = normalizeMachineId(rawMachineId);
  // Hỗ trợ cả định dạng 5 cụm (3A-<SLUG>-XXXX-XXXX-XXXX) lẫn định dạng rút gọn 4 cụm dùng chung (3A-XXXX-XXXX-XXXX)
  const fivePartMatch = normalized.match(/^3A-([A-Z0-9_]+)-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/);
  if (fivePartMatch && fivePartMatch[1]) {
    const slug = fivePartMatch[1];
    return slug.startsWith('AAA_') ? slug : `AAA_${slug}`;
  }
  return 'AAA_BMS';
}

export function generateLicenseCode(projectCode) {
  const shortProj = normalizeProjectCode(projectCode)
    .replace(/^AAA_/, '')
    .slice(0, 8) || 'PROJ';
  const year = new Date().getFullYear();
  const rand = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `LIC-${shortProj}-${year}-${rand}`;
}

export function signOfflineLicense({
  licenseCode,
  projectCode,
  projectName,
  customerName = '',
  machineId,
  planType = 'term',
  issuedAt = new Date(),
  expiresAt = null,
  features = {}
}) {
  const { privateKey } = loadOrCreateKeyPair();

  const issuedDate = issuedAt instanceof Date ? issuedAt : new Date(issuedAt);
  const expiresDate =
    planType === 'perpetual' || !expiresAt
      ? null
      : expiresAt instanceof Date
        ? expiresAt
        : new Date(expiresAt);

  const payload = {
    v: 1,
    id: String(licenseCode).trim(),
    proj: normalizeProjectCode(projectCode),
    name: String(projectName || projectCode).trim(),
    cust: String(customerName || '').trim(),
    mid: normalizeMachineId(machineId),
    plan: ['trial', 'term', 'perpetual'].includes(planType) ? planType : 'term',
    iat: issuedDate.getTime(),
    exp: expiresDate ? expiresDate.getTime() : null,
    feat: features && typeof features === 'object' ? features : {}
  };

  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = crypto.sign(null, Buffer.from(payloadB64, 'utf8'), privateKey);
  const signatureB64 = signature.toString('base64url');

  const licenseKey = `${LICENSE_PREFIX}.${payloadB64}.${signatureB64}`;
  return { licenseKey, payload };
}

export function extractLicenseKeyString(rawInput) {
  const text = String(rawInput || '').trim();
  if (!text) return '';
  if (text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed.licenseKey === 'string') {
        return parsed.licenseKey.trim();
      }
      if (parsed && typeof parsed.license_key === 'string') {
        return parsed.license_key.trim();
      }
    } catch {
      // fall through
    }
  }
  return text.replace(/\s+/g, '');
}

export function verifyOfflineLicense(rawInput) {
  const licenseKey = extractLicenseKeyString(rawInput);
  if (!licenseKey) {
    return { valid: false, reason: 'EMPTY', message: 'Chuỗi license trống.' };
  }

  const parts = licenseKey.split('.');
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return { valid: false, reason: 'INVALID_FORMAT', message: 'Định dạng license không hợp lệ.' };
  }

  const [, payloadB64, signatureB64] = parts;
  try {
    const { publicKey } = loadOrCreateKeyPair();
    const sigBuf = Buffer.from(signatureB64, 'base64url');
    const isSigValid = crypto.verify(null, Buffer.from(payloadB64, 'utf8'), publicKey, sigBuf);
    if (!isSigValid) {
      return { valid: false, reason: 'INVALID_SIGNATURE', message: 'Chữ ký số không khớp hoặc license đã bị chỉnh sửa.' };
    }

    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const now = Date.now();
    const expired = Boolean(payload.exp && now > Number(payload.exp));
    const remainingDays = payload.exp
      ? Math.ceil((Number(payload.exp) - now) / (24 * 60 * 60 * 1000))
      : null;

    return {
      valid: !expired,
      expired,
      remainingDays,
      reason: expired ? 'EXPIRED' : 'VALID',
      message: expired ? 'License đã hết hạn sử dụng.' : 'License hợp lệ.',
      payload,
      licenseKey
    };
  } catch (err) {
    return {
      valid: false,
      reason: 'PARSE_ERROR',
      message: `Không thể giải mã license: ${err.message}`
    };
  }
}

export function buildLicFileObject(row) {
  let features = {};
  try {
    features = row.features_json ? JSON.parse(row.features_json) : {};
  } catch {
    features = {};
  }
  return {
    format: '3AHOME_OFFLINE_LICENSE',
    version: 1,
    licenseCode: row.license_code,
    projectCode: row.project_code,
    projectName: row.project_name,
    customerName: row.customer_name || '',
    machineId: row.machine_id,
    planType: row.plan_type,
    issuedAt: row.issued_at ? new Date(row.issued_at).toISOString() : null,
    expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
    features,
    licenseKey: row.license_key
  };
}
