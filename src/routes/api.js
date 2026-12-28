import express from 'express';
import bcrypt from 'bcryptjs';
import {
  registerSandboxDevice,
  unregisterSandboxDevice,
  listSandboxDevices
} from '../services/labSandboxRegistry.js';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import rateLimit from 'express-rate-limit';
import fs from 'fs';
import path from 'path';
import { exec } from 'child_process';
import util from 'util';
import { fileURLToPath } from 'url';
import { pool } from '../config/db.js';
import { sendConsultNotificationMail, sendCustomerAccountMail } from '../services/mailService.js';
import { createLicenseRouter } from './licenseRoutes.js';

const execAsync = util.promisify(exec);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SOFTWARE_ROOT = path.resolve(__dirname, '../../../AAA_Software');
const WEB_ROOT = path.resolve(__dirname, '../../../AAA_Web');
const PKG_PATH = path.join(SOFTWARE_ROOT, 'package.json');
const PUBLIC_META_PATH = path.join(SOFTWARE_ROOT, 'public/build-meta.json');
const DIST_META_PATH = path.join(SOFTWARE_ROOT, 'dist/build-meta.json');

function getLatestDirMtime(dirPath) {
  let maxMtime = 0;
  if (!fs.existsSync(dirPath)) return maxMtime;
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'dist') continue;
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      const subMax = getLatestDirMtime(fullPath);
      if (subMax > maxMtime) maxMtime = subMax;
    } else if (entry.isFile()) {
      const stat = fs.statSync(fullPath);
      if (stat.mtimeMs > maxMtime) maxMtime = stat.mtimeMs;
    }
  }
  return maxMtime;
}

async function getGitHead(repoDir) {
  try {
    if (!fs.existsSync(repoDir)) return '';
    const { stdout } = await execAsync('git rev-parse HEAD', { cwd: repoDir });
    return stdout.trim();
  } catch {
    return '';
  }
}

function readPackageVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(PKG_PATH, 'utf-8'));
    return pkg.version || '1.0.0';
  } catch {
    return '1.0.0';
  }
}

function readBuildMeta() {
  try {
    if (fs.existsSync(PUBLIC_META_PATH)) {
      return JSON.parse(fs.readFileSync(PUBLIC_META_PATH, 'utf-8'));
    }
    if (fs.existsSync(DIST_META_PATH)) {
      return JSON.parse(fs.readFileSync(DIST_META_PATH, 'utf-8'));
    }
  } catch {
    // ignore
  }
  return null;
}

function syncDirRecursive(srcDir, destDir) {
  if (!fs.existsSync(srcDir)) return;
  if (!fs.existsSync(destDir)) {
    fs.mkdirSync(destDir, { recursive: true });
  }
  const entries = fs.readdirSync(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      syncDirRecursive(srcPath, destPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

// Hàm tạo tên file ảnh an toàn, triệt tiêu nguy cơ Path Traversal (../) và giới hạn đuôi file ảnh
function generateSafeImageName(prefix = '', rawFileName = '') {
  let ext = '.jpg';
  if (rawFileName && typeof rawFileName === 'string') {
    const rawExt = path.extname(path.basename(rawFileName)).toLowerCase();
    if (['.jpg', '.jpeg', '.png', '.webp'].includes(rawExt)) {
      ext = rawExt;
    }
  }
  const now = new Date();
  const dd = String(now.getDate()).padStart(2, '0');
  const mm = String(now.getMonth() + 1).padStart(2, '0');
  const yyyy = now.getFullYear();
  const codeimg = Math.random().toString(36).substring(2, 8).toUpperCase();

  if (prefix === 'proj') {
    const yy = String(yyyy).slice(-2);
    return `proj[${dd}-${mm}-${yy}][${codeimg}]${ext}`;
  }
  if (prefix === 'device') {
    const yy = String(yyyy).slice(-2);
    return `device[${dd}-${mm}-${yy}][${codeimg}]${ext}`;
  }
  return `[${dd}-${mm}-${yyyy}][${codeimg}]${ext}`;
}

export function createApiRouter(broadcastWs, publishMqttCommand) {
  const router = express.Router();

  // Cấu hình JWT Secret Key & Quản lý phiên làm việc bảo mật
  const JWT_SECRET =
    process.env.JWT_SECRET ||
    (process.env.NODE_ENV === 'production' ? '' : '3ahome_smart_iot_secret_jwt_key_2026');
  if (process.env.NODE_ENV === 'production' && (!JWT_SECRET || JWT_SECRET.length < 16)) {
    throw new Error('CRITICAL SECURITY: Biến môi trường JWT_SECRET bắt buộc phải được cấu hình (tối thiểu 16 ký tự) trên Production.');
  }

  function parseCookies(req) {
    const list = {};
    const cookieHeader = req.headers?.cookie;
    if (!cookieHeader) return list;
    cookieHeader.split(';').forEach(cookie => {
      let [name, ...rest] = cookie.split('=');
      name = name?.trim();
      if (!name) return;
      const value = rest.join('=').trim();
      list[name] = decodeURIComponent(value);
    });
    return list;
  }

  function extractToken(req) {
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) {
      return authHeader.substring(7).trim();
    }
    if (authHeader) {
      return authHeader.trim();
    }
    const cookies = parseCookies(req);
    if (cookies.token) {
      return cookies.token;
    }
    if (req.headers['x-access-token']) {
      return req.headers['x-access-token'];
    }
    return null;
  }

  // Middleware bảo vệ các tài nguyên yêu cầu người dùng/nhân sự đã đăng nhập (bắt buộc JWT hợp lệ)
  const authenticateToken = (req, res, next) => {
    const token = extractToken(req);
    if (!token) {
      return res.status(401).json({ success: false, message: 'Yêu cầu đăng nhập để truy cập tài nguyên này.' });
    }
    jwt.verify(token, JWT_SECRET, (err, decoded) => {
      if (err) {
        return res.status(403).json({ success: false, message: 'Phiên làm việc đã hết hạn hoặc không hợp lệ. Vui lòng đăng nhập lại.' });
      }
      req.user = decoded;
      next();
    });
  };

  // Middleware chỉ cho phép Nhân sự / Quản trị viên nội bộ (chặn tài khoản khách hàng truy cập dữ liệu toàn hệ thống)
  const requireStaff = (req, res, next) => {
    authenticateToken(req, res, () => {
      const isStaff =
        req.user &&
        (req.user.role === 'staff' ||
          req.user.role === 'admin' ||
          Number(req.user.authen) === 1 ||
          Number(req.user.authen) === 2);
      if (isStaff) {
        return next();
      }
      return res.status(403).json({
        success: false,
        message: 'Tài khoản không có quyền nhân sự / quản trị để thực hiện thao tác này.'
      });
    });
  };

  // Middleware xác thực Webhook IoT HTTP (chấp nhận JWT hợp lệ HOẶC khóa x-gateway-key/x-api-key)
  const authenticateTelemetryIngest = (req, res, next) => {
    const configuredKey = (process.env.IOT_WEBHOOK_KEY || '').trim();
    const providedKey = String(req.headers['x-gateway-key'] || req.headers['x-api-key'] || '').trim();
    if (configuredKey && providedKey && providedKey === configuredKey) {
      req.user = { id: 0, role: 'gateway' };
      return next();
    }
    const token = extractToken(req);
    if (token) {
      return jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) {
          return res.status(403).json({ success: false, message: 'Token xác thực không hợp lệ.' });
        }
        req.user = decoded;
        return next();
      });
    }
    if (process.env.NODE_ENV === 'production' || configuredKey) {
      return res.status(401).json({
        success: false,
        message: 'Yêu cầu khóa xác thực IoT Gateway (x-gateway-key) hoặc JWT Token.'
      });
    }
    return next();
  };

  // Middleware bảo vệ các tài nguyên quản trị cao cấp chỉ dành cho Quản trị viên (Admin authen = 1)
  const requireAdmin = (req, res, next) => {
    authenticateToken(req, res, () => {
      if (req.user && (Number(req.user.authen) === 1 || req.user.role === 'admin')) {
        return next();
      }
      return res.status(403).json({ success: false, message: 'Bạn không có quyền quản trị viên (Admin) để thực hiện thao tác này.' });
    });
  };

  // 1. Health check endpoint (phục vụ kiểm tra kết nối từ Web / App)
  router.get('/health', async (req, res) => {
    try {
      const [rows] = await pool.query('SELECT 1 as test');
      res.json({
        status: 'online',
        database: 'connected',
        serverTime: new Date().toISOString(),
        message: 'AAA_Backend đang hoạt động ổn định trên VPS'
      });
    } catch (err) {
      res.status(500).json({
        status: 'degraded',
        database: 'disconnected',
        error: err.message
      });
    }
  });

  // 2. Lấy danh sách toàn bộ thiết bị
  router.get('/devices', async (req, res) => {
    try {
      const [rows] = await pool.query('SELECT * FROM devices ORDER BY id ASC');
      // Format lại trường dữ liệu cho khớp với Front-end (camelCase)
      const devices = rows.map((r) => ({
        id: r.id,
        name: r.name,
        clusterId: r.cluster_id,
        roomId: r.room_id,
        type: r.type,
        isOnline: Boolean(r.is_online),
        isOn: Boolean(r.is_on),
        brightness: r.brightness,
        colorValue: r.color_value,
        currentTemp: r.current_temp,
        targetTemp: r.target_temp,
        acMode: r.ac_mode,
        fanSpeed: r.fan_speed,
        humidity: r.humidity,
        powerWatts: r.power_watts,
        mqttTopic: r.mqtt_topic,
        lastUpdated: r.last_updated,
      }));
      res.json(devices);
    } catch (err) {
      res.status(500).json({ error: 'Lỗi truy vấn danh sách thiết bị', details: err.message });
    }
  });

  // 3. Nhận lệnh điều khiển thiết bị từ Web / Mobile App (Yêu cầu xác thực tài khoản)
  router.post('/devices/:id/command', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const patch = req.body;

    try {
      // Xây dựng câu truy vấn UPDATE động theo các trường gửi lên
      const updateFields = [];
      const values = [];

      if (patch.isOn !== undefined) {
        updateFields.push('is_on = ?');
        values.push(patch.isOn ? 1 : 0);
      }
      if (patch.brightness !== undefined) {
        updateFields.push('brightness = ?');
        values.push(patch.brightness);
      }
      if (patch.colorValue !== undefined) {
        updateFields.push('color_value = ?');
        values.push(patch.colorValue);
      }
      if (patch.targetTemp !== undefined) {
        updateFields.push('target_temp = ?');
        values.push(patch.targetTemp);
      }
      if (patch.acMode !== undefined) {
        updateFields.push('ac_mode = ?');
        values.push(patch.acMode);
      }
      if (patch.fanSpeed !== undefined) {
        updateFields.push('fan_speed = ?');
        values.push(patch.fanSpeed);
      }

      if (updateFields.length > 0) {
        values.push(id);
        const sql = `UPDATE devices SET ${updateFields.join(', ')} WHERE id = ?`;
        await pool.query(sql, values);

        // Ghi log hoạt động
        const actionDesc = patch.isOn !== undefined ? (patch.isOn ? 'Bật thiết bị' : 'Tắt thiết bị') : 'Cập nhật thông số';
        await pool.query(
          'INSERT INTO activity_logs (source, device_name, message, level) VALUES (?, ?, ?, ?)',
          [patch.source || 'AAA_Client', id, actionDesc, 'info']
        );

        // Bắn WebSocket thông báo cho tất cả Web & Mobile cùng cập nhật ngay lập tức
        if (typeof broadcastWs === 'function') {
          broadcastWs({
            type: 'DEVICE_UPDATED',
            deviceId: id,
            patch,
          });
        }
      }

      res.json({ success: true, message: 'Đã cập nhật trạng thái thiết bị thành công' });
    } catch (err) {
      res.status(500).json({ error: 'Lỗi cập nhật thiết bị', details: err.message });
    }
  });

  // 4. Nhận dữ liệu cảm biến đo lường từ Cụm thiết bị ngoại vi (IoT Telemetry)
  router.post('/telemetry', async (req, res) => {
    const { deviceId, currentTemp, humidity, powerWatts, isOnline } = req.body;
    try {
      await pool.query(
        `UPDATE devices SET 
          current_temp = COALESCE(?, current_temp), 
          humidity = COALESCE(?, humidity), 
          power_watts = COALESCE(?, power_watts),
          is_online = COALESCE(?, is_online)
        WHERE id = ?`,
        [currentTemp, humidity, powerWatts, isOnline !== undefined ? (isOnline ? 1 : 0) : null, deviceId]
      );

      // Bắn WebSocket thông báo số liệu mới
      if (typeof broadcastWs === 'function') {
        broadcastWs({
          type: 'TELEMETRY_UPDATE',
          deviceId,
          data: { currentTemp, humidity, powerWatts, isOnline }
        });
      }

      res.json({ success: true, message: 'Dữ liệu đo đạc đã được ghi nhận' });
    } catch (err) {
      res.status(500).json({ error: 'Lỗi ghi nhận dữ liệu', details: err.message });
    }
  });

  // 5. Lấy danh sách Logs hoạt động (yêu cầu Nhân sự/Admin)
  router.get('/logs', requireStaff, async (req, res) => {
    try {
      const [rows] = await pool.query('SELECT * FROM activity_logs ORDER BY id DESC LIMIT 50');
      res.json(rows);
    } catch (err) {
      res.status(500).json({ error: 'Lỗi lấy nhật ký hoạt động', details: err.message });
    }
  });

  // 6. Quản lý người dùng phòng mô phỏng 3D (Bảng simu trong database 3ahome)
  router.get('/simu', requireStaff, async (req, res) => {
    try {
      const [rows] = await pool.query('SELECT * FROM simu ORDER BY id DESC');
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ error: err.message || 'Lỗi truy vấn bảng simu' });
    }
  });

  router.post('/simu', async (req, res) => {
    const { full_name, email, phone } = req.body;
    if (!full_name || !email || !phone) {
      return res.status(400).json({ error: 'Vui lòng điền đầy đủ thông tin' });
    }

    try {
      const cleanName = full_name.trim();
      const cleanEmail = email.trim();
      const cleanPhone = phone.trim();

      const [existingRows] = await pool.query(
        'SELECT * FROM simu WHERE full_name = ? AND email = ? AND phone = ? LIMIT 1',
        [cleanName, cleanEmail, cleanPhone]
      );

      if (existingRows.length > 0) {
        const existing = existingRows[0];
        await pool.query('UPDATE simu SET count = count + 1, time = NOW() WHERE id = ?', [existing.id]);
        const [updatedRows] = await pool.query('SELECT * FROM simu WHERE id = ?', [existing.id]);
        return res.json({
          success: true,
          isReturning: true,
          message: 'Chào mừng bạn quay trở lại',
          record: updatedRows[0],
        });
      }

      const [insertRes] = await pool.query(
        'INSERT INTO simu (time, full_name, email, phone, count) VALUES (NOW(), ?, ?, ?, 1)',
        [cleanName, cleanEmail, cleanPhone]
      );
      const [newRows] = await pool.query('SELECT * FROM simu WHERE id = ?', [insertRes.insertId]);
      return res.json({
        success: true,
        isReturning: false,
        message: 'Đăng ký phòng mô phỏng thành công',
        record: newRows[0],
      });
    } catch (err) {
      res.status(500).json({ error: err.message || 'Lỗi lưu thông tin simu' });
    }
  });

  // 1. Rate Limiter cho các API xác thực: Tối đa 15 requests trong 5 phút từ 1 IP
  const authLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 15,
    message: {
      success: false,
      message: 'Bạn đã thử đăng nhập quá nhiều lần từ IP này. Vui lòng thử lại sau 5 phút.'
    },
    standardHeaders: true,
    legacyHeaders: false,
  });

  // 7. Tự động khởi tạo bảng login_logs phục vụ giám sát an ninh
  let isLoginLogsTableReady = false;
  async function ensureLoginLogsTable() {
    if (isLoginLogsTableReady) return;
    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS login_logs (
          id INT AUTO_INCREMENT PRIMARY KEY,
          email VARCHAR(150) NOT NULL,
          role VARCHAR(50) DEFAULT 'staff',
          ip_address VARCHAR(100) DEFAULT NULL,
          user_agent VARCHAR(255) DEFAULT NULL,
          status VARCHAR(50) DEFAULT 'SUCCESS',
          reason VARCHAR(255) DEFAULT '',
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
      `);
      isLoginLogsTableReady = true;
    } catch (err) {
      console.warn('Lỗi kiểm tra bảng login_logs:', err.message);
    }
  }
  ensureLoginLogsTable();

  // 7. Ghi Audit Log Lịch sử đăng nhập vào bảng login_logs
  async function recordLoginAudit(email, role, req, status, reason = '') {
    try {
      await ensureLoginLogsTable();
      const ip = req.headers['x-forwarded-for'] || req.socket?.remoteAddress || req.ip || '';
      const userAgent = req.headers['user-agent'] || '';
      await pool.query(
        'INSERT INTO login_logs (email, role, ip_address, user_agent, status, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
        [email || 'unknown', role, String(ip).slice(0, 100), String(userAgent).slice(0, 255), status, reason]
      );
    } catch (err) {
      console.warn('Không thể ghi login audit log:', err.message);
    }
  }

  // 6. In-memory OTP storage cho Xác thực 2 lớp (TTL: 5 phút)
  const otpStore = new Map(); // key: email -> { otp: string, expiresAt: number }

  // 7. Xác thực đăng nhập nhân viên/admin từ bảng login
  router.post('/login', authLimiter, async (req, res) => {
    const { gmail, password } = req.body;
    if (!gmail || !password) {
      return res.status(400).json({ success: false, message: 'Vui lòng điền đầy đủ Email và Mật khẩu.' });
    }

    try {
      const inputEmail = gmail.trim().toLowerCase();
      const inputPass = String(password).trim();

      const [rows] = await pool.query(
        'SELECT id, time, full_name, room, position, gmail, password, phone, authen, state FROM login WHERE LOWER(gmail) = ? LIMIT 1',
        [inputEmail]
      );

      if (rows.length === 0) {
        // Kiểm tra tài khoản khách hàng trong bảng locations
        const [locRows] = await pool.query(
          'SELECT location_id, location_name, address, customer_name, customer_phone, customer_email, customer_pass, status FROM locations WHERE LOWER(customer_email) = ? LIMIT 1',
          [inputEmail]
        );
        if (locRows.length > 0) {
          const loc = locRows[0];
          const validPass = loc.customer_pass || '3AH@me';
          let isCustomerPassMatch = false;
          if (validPass.startsWith('$2a$') || validPass.startsWith('$2b$')) {
            isCustomerPassMatch = await bcrypt.compare(inputPass, validPass);
          } else {
            isCustomerPassMatch = (validPass === inputPass);
            if (isCustomerPassMatch) {
              // 5. Tự động băm Bcrypt 100% mật khẩu
              const upgradedHash = await bcrypt.hash(inputPass, 10);
              await pool.query('UPDATE locations SET customer_pass = ? WHERE location_id = ?', [upgradedHash, loc.location_id]);
            }
          }
          if (isCustomerPassMatch) {
            // 3. Cấp JWT Token có thời hạn 30 ngày
            const token = jwt.sign(
              { id: loc.location_id, email: loc.customer_email, role: 'customer' },
              JWT_SECRET,
              { expiresIn: '30d' }
            );
            await recordLoginAudit(loc.customer_email, 'customer', req, 'SUCCESS', 'Đăng nhập khách hàng thành công');
            res.cookie('token', token, {
              path: '/',
              maxAge: 30 * 24 * 3600 * 1000,
              sameSite: 'lax',
              secure: process.env.NODE_ENV === 'production'
            });
            return res.json({
              success: true,
              role: 'customer',
              message: 'Đăng nhập khách hàng thành công',
              token: token,
              user: {
                id: loc.location_id,
                full_name: loc.customer_name || loc.location_name,
                gmail: loc.customer_email,
                phone: loc.customer_phone,
                role: 'customer',
                projectName: loc.location_name,
                address: loc.address,
                status: loc.status
              }
            });
          }
        }
        // 2. Chống Account Enumeration: Thông báo lỗi chung thống nhất
        await recordLoginAudit(inputEmail, 'staff', req, 'FAILED', 'Tài khoản không tồn tại hoặc sai mật khẩu');
        return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không chính xác.' });
      }

      const user = rows[0];
      if (user.state && user.state.toLowerCase() === 'inactive') {
        await recordLoginAudit(inputEmail, 'staff', req, 'FAILED', 'Tài khoản đang bị khóa');
        return res.status(403).json({ success: false, message: 'Tài khoản của bạn đang bị khóa.' });
      }

      let isMatch = false;
      if (user.password && (user.password.startsWith('$2a$') || user.password.startsWith('$2b$'))) {
        isMatch = await bcrypt.compare(inputPass, user.password);
      } else {
        isMatch = (inputPass === user.password);
        if (isMatch) {
          // 5. Tự động nâng cấp mã hoá sang bcrypt
          const upgradedHash = await bcrypt.hash(inputPass, 10);
          await pool.query('UPDATE login SET password = ? WHERE id = ?', [upgradedHash, user.id]);
        }
      }

      if (!isMatch) {
        // 2. Chống Account Enumeration: Thông báo lỗi chung thống nhất
        await recordLoginAudit(inputEmail, 'staff', req, 'FAILED', 'Mật khẩu không chính xác');
        return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không chính xác.' });
      }

      // 3. Cấp JWT Token có thời hạn 30 ngày
      const token = jwt.sign(
        { id: user.id, email: user.gmail, authen: user.authen, role: 'staff' },
        JWT_SECRET,
        { expiresIn: '30d' }
      );

      // Cập nhật trạng thái và ghi log audit
      try {
        await pool.query('UPDATE login SET last_online = NOW() WHERE id = ?', [user.id]);
        await recordLoginAudit(user.gmail, 'staff', req, 'SUCCESS', 'Đăng nhập nhân viên thành công');
      } catch {
        // ignore
      }

      res.cookie('token', token, {
        path: '/',
        maxAge: 30 * 24 * 3600 * 1000,
        sameSite: 'lax',
        secure: process.env.NODE_ENV === 'production'
      });

      return res.json({
        success: true,
        message: 'Đăng nhập thành công',
        token: token,
        user: {
          id: user.id,
          full_name: user.full_name,
          room: user.room,
          position: user.position,
          gmail: user.gmail,
          phone: user.phone,
          authen: Number(user.authen),
          state: user.state
        }
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi máy chủ cơ sở dữ liệu' });
    }
  });

  // 7.1. API Đăng nhập Khách hàng qua customer_email & customer_pass
  router.post('/customer-login', authLimiter, async (req, res) => {
    const { email, password, gmail } = req.body;
    const inputEmail = (email || gmail || '').trim().toLowerCase();
    const inputPass = (password || '').trim();

    if (!inputEmail || !inputPass) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập đầy đủ Email và Mật khẩu.' });
    }

    try {
      await ensureIotTables();
      const [rows] = await pool.query(
        'SELECT location_id, location_name, address, customer_name, customer_phone, customer_email, customer_pass, status, created_at FROM locations WHERE LOWER(customer_email) = ? LIMIT 1',
        [inputEmail]
      );

      // 2. Chống Account Enumeration: Thông báo lỗi chung thống nhất
      if (rows.length === 0) {
        await recordLoginAudit(inputEmail, 'customer', req, 'FAILED', 'Email không tồn tại');
        return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không chính xác.' });
      }

      const loc = rows[0];
      const validPass = loc.customer_pass || '3AH@me';

      let isPassMatch = false;
      if (inputPass === validPass) {
        isPassMatch = true;
        if (!validPass.startsWith('$2a$') && !validPass.startsWith('$2b$')) {
          const upgradedHash = await bcrypt.hash(inputPass, 10);
          await pool.query('UPDATE locations SET customer_pass = ? WHERE location_id = ?', [upgradedHash, loc.location_id]);
        }
      } else if (validPass.startsWith('$2a$') || validPass.startsWith('$2b$')) {
        isPassMatch = await bcrypt.compare(inputPass, validPass);
      }

      if (!isPassMatch) {
        // 2. Chống Account Enumeration: Thông báo lỗi chung thống nhất
        await recordLoginAudit(inputEmail, 'customer', req, 'FAILED', 'Mật khẩu sai');
        return res.status(401).json({ success: false, message: 'Email hoặc mật khẩu không chính xác.' });
      }

      // Lấy thông tin gateway và devices liên kết với location này
      const [gws] = await pool.query(
        'SELECT gateway_id, gateway_sn, ip_address, status, last_seen FROM gateways WHERE location_id = ? ORDER BY gateway_id ASC',
        [loc.location_id]
      );
      const gateway = gws.length > 0 ? gws[0] : null;
      const gatewayIds = gws.map((g) => g.gateway_id);

      let devices = [];
      if (gatewayIds.length > 0) {
        const placeholders = gatewayIds.map(() => '?').join(',');
        const [devs] = await pool.query(
          `SELECT d.device_id, d.device_code, d.device_name, d.floor,
                  t.\`show\`, t.meter, t.control, t.setup, t.timer, t.device_groups, t.units, t.feedback, t.alarm, t.icon, t.recorded_at
           FROM devices d
           LEFT JOIN telemetry_data t
             ON t.id = (
               SELECT t2.id
               FROM telemetry_data t2
               WHERE t2.device_id = d.device_id
               ORDER BY t2.recorded_at DESC, t2.id DESC
               LIMIT 1
             )
           WHERE d.gateway_id IN (${placeholders})
           ORDER BY d.device_id ASC`,
          gatewayIds
        );
        devices = devs;
      }

      // 3. Cấp JWT Token có thời hạn 30 ngày
      const token = jwt.sign(
        { id: loc.location_id, email: loc.customer_email, role: 'customer' },
        JWT_SECRET,
        { expiresIn: '30d' }
      );

      await recordLoginAudit(loc.customer_email, 'customer', req, 'SUCCESS', 'Đăng nhập khách hàng thành công');

      res.cookie('token', token, {
        path: '/',
        maxAge: 30 * 24 * 3600 * 1000,
        sameSite: 'lax',
        secure: process.env.NODE_ENV === 'production'
      });

      return res.json({
        success: true,
        message: 'Đăng nhập khách hàng thành công',
        role: 'customer',
        token: token,
        data: {
          location_id: loc.location_id,
          location_name: loc.location_name,
          customer_name: loc.customer_name || loc.location_name,
          customer_email: loc.customer_email,
          customer_phone: loc.customer_phone,
          customer_pass: inputPass,
          address: loc.address,
          status: loc.status,
          gateway: gateway,
          devices: devices
        }
      });
    } catch (err) {
      return res.status(500).json({ success: false, message: err.message || 'Lỗi xử lý đăng nhập' });
    }
  });

  // 7.2. API Lấy thông tin tài khoản dự án khách hàng (bắt buộc JWT & cô lập theo đúng tài khoản khách hàng)
  router.get('/customer-profile', authenticateToken, async (req, res) => {
    try {
      await ensureIotTables();
      let query = 'SELECT location_id, location_name, address, customer_name, customer_phone, customer_email, status, created_at FROM locations';
      let params = [];
      if (req.user && req.user.role === 'customer') {
        query += ' WHERE location_id = ? LIMIT 1';
        params.push(Number(req.user.id));
      } else {
        const email = (req.query.email || '').trim().toLowerCase();
        if (email) {
          query += ' WHERE LOWER(customer_email) = ? LIMIT 1';
          params.push(email);
        } else {
          query += ' ORDER BY location_id DESC LIMIT 1';
        }
      }
      const [rows] = await pool.query(query, params);
      if (rows.length === 0) {
        return res.status(404).json({ success: false, message: 'Không tìm thấy thông tin tài khoản.' });
      }
      return res.json({ success: true, data: rows[0] });
    } catch (err) {
      return res.status(500).json({ success: false, message: err.message });
    }
  });

  // 6. API Gửi OTP Xác thực qua Email (Hỗ trợ 2FA & Đổi mật khẩu)
  router.post('/auth/send-otp', authLimiter, async (req, res) => {
    const { email } = req.body;
    if (!email || !email.includes('@')) {
      return res.status(400).json({ success: false, message: 'Email không hợp lệ.' });
    }
    const cleanEmail = email.trim().toLowerCase();
    const otp = Math.floor(100000 + Math.random() * 900000).toString(); // Mã 6 số ngẫu nhiên
    const expiresAt = Date.now() + 5 * 60 * 1000; // Hết hạn sau 5 phút

    otpStore.set(cleanEmail, { otp, expiresAt });

    // Gửi OTP qua Email
    try {
      await sendCustomerAccountMail({
        toEmail: cleanEmail,
        customerName: cleanEmail.split('@')[0],
        projectName: 'Smart IOT 3AHOME',
        email: cleanEmail,
        password: `Mã xác thực OTP của bạn là: [ ${otp} ] (Hiệu lực trong 5 phút)`
      });
      console.log(`[OTP] Đã gửi mã OTP đến ${cleanEmail}`);
      res.json({ success: true, message: 'Mã xác thực OTP đã được gửi đến email của bạn.' });
    } catch (err) {
      console.warn(`[OTP Error] Không thể gửi email:`, err.message);
      res.status(500).json({ success: false, message: 'Hệ thống gửi thư đang bận hoặc gặp sự cố. Vui lòng thử lại sau.' });
    }
  });

  // 6. API Kiểm tra OTP
  router.post('/auth/verify-otp', async (req, res) => {
    const { email, otp } = req.body;
    const cleanEmail = (email || '').trim().toLowerCase();
    const record = otpStore.get(cleanEmail);

    if (!record) {
      return res.status(400).json({ success: false, message: 'Mã OTP chưa được yêu cầu hoặc đã hết hạn.' });
    }
    if (Date.now() > record.expiresAt) {
      otpStore.delete(cleanEmail);
      return res.status(400).json({ success: false, message: 'Mã OTP đã hết hạn. Vui lòng yêu cầu mã mới.' });
    }
    if (record.otp !== String(otp).trim()) {
      return res.status(400).json({ success: false, message: 'Mã OTP không chính xác.' });
    }

    otpStore.delete(cleanEmail);
    res.json({ success: true, message: 'Xác thực OTP thành công!' });
  });

  // 6.1. API Xác thực Đăng nhập Google OAuth 2.0 (Google Identity Services)
  router.post('/auth/google', authLimiter, async (req, res) => {
    const { accessToken } = req.body;
    if (!accessToken) {
      return res.status(400).json({ success: false, message: 'Thiếu mã xác thực Google.' });
    }

    try {
      // 1. Lấy thông tin tài khoản người dùng từ Google UserInfo API
      const googleRes = await fetch(`https://www.googleapis.com/oauth2/v3/userinfo?access_token=${accessToken}`);
      if (!googleRes.ok) {
        return res.status(401).json({ success: false, message: 'Mã xác thực Google không hợp lệ hoặc đã hết hạn.' });
      }
      const googleUser = await googleRes.json();
      const email = (googleUser.email || '').trim().toLowerCase();

      if (!email) {
        return res.status(400).json({ success: false, message: 'Không thể lấy email từ tài khoản Google.' });
      }

      // 2. Tra cứu trong bảng login (nhân viên / admin)
      const [staffRows] = await pool.query(
        'SELECT id, time, full_name, room, position, gmail, phone, authen, state FROM login WHERE LOWER(gmail) = ? LIMIT 1',
        [email]
      );

      if (staffRows.length > 0) {
        const user = staffRows[0];
        if (user.state && user.state.toLowerCase() === 'inactive') {
          await recordLoginAudit(email, 'staff', req, 'FAILED', 'Tài khoản Google đang bị khóa');
          return res.status(403).json({ success: false, message: 'Tài khoản của bạn đang bị khóa.' });
        }

        const token = jwt.sign(
          { id: user.id, email: user.gmail, authen: user.authen, role: 'staff' },
          JWT_SECRET,
          { expiresIn: '30d' }
        );

        try {
          await pool.query('UPDATE login SET last_online = NOW() WHERE id = ?', [user.id]);
          await recordLoginAudit(user.gmail, 'staff', req, 'SUCCESS', 'Đăng nhập Google (Nhân viên) thành công');
        } catch {}

        res.cookie('token', token, {
          path: '/',
          maxAge: 30 * 24 * 3600 * 1000,
          sameSite: 'lax',
          secure: process.env.NODE_ENV === 'production'
        });

        return res.json({
          success: true,
          message: 'Đăng nhập bằng Google thành công',
          role: 'staff',
          token: token,
          user: {
            id: user.id,
            full_name: user.full_name || googleUser.name,
            room: user.room,
            position: user.position,
            gmail: user.gmail,
            phone: user.phone,
            authen: Number(user.authen),
            state: user.state
          }
        });
      }

      // 3. Tra cứu trong bảng locations (khách hàng)
      const [locRows] = await pool.query(
        'SELECT location_id, location_name, address, customer_name, customer_phone, customer_email, status FROM locations WHERE LOWER(customer_email) = ? LIMIT 1',
        [email]
      );

      if (locRows.length > 0) {
        const loc = locRows[0];
        const token = jwt.sign(
          { id: loc.location_id, email: loc.customer_email, role: 'customer' },
          JWT_SECRET,
          { expiresIn: '30d' }
        );

        await recordLoginAudit(loc.customer_email, 'customer', req, 'SUCCESS', 'Đăng nhập Google (Khách hàng) thành công');

        res.cookie('token', token, {
          path: '/',
          maxAge: 30 * 24 * 3600 * 1000,
          sameSite: 'lax',
          secure: process.env.NODE_ENV === 'production'
        });

        return res.json({
          success: true,
          role: 'customer',
          message: 'Đăng nhập khách hàng bằng Google thành công',
          token: token,
          user: {
            id: loc.location_id,
            full_name: loc.customer_name || loc.location_name || googleUser.name,
            gmail: loc.customer_email,
            phone: loc.customer_phone,
            role: 'customer',
            projectName: loc.location_name,
            address: loc.address,
            status: loc.status
          }
        });
      }

      // Nếu email chưa có trong DB
      await recordLoginAudit(email, 'unknown', req, 'FAILED', 'Email Google chưa được cấp tài khoản');
      return res.status(403).json({
        success: false,
        message: `Email "${email}" chưa được cấp tài khoản trong hệ thống 3A Home. Vui lòng liên hệ Quản trị viên để được cấp quyền truy cập.`
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi xác thực Google: ' + err.message });
    }
  });

  // 3. API Xác thực JWT Token (Kiểm tra phiên làm việc)
  router.get('/verify-token', (req, res) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) {
      return res.status(401).json({ success: false, message: 'Không có token xác thực.' });
    }
    jwt.verify(token, JWT_SECRET, (err, user) => {
      if (err) {
        return res.status(403).json({ success: false, message: 'Token đã hết hạn hoặc không hợp lệ.' });
      }
      res.json({ success: true, valid: true, user });
    });
  });

  // 7. API Lấy Audit Log Lịch sử đăng nhập (Dành cho Quản trị viên)
  router.get('/login-logs', requireAdmin, async (req, res) => {
    try {
      const [rows] = await pool.query('SELECT * FROM login_logs ORDER BY id DESC LIMIT 100');
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 8. Lấy toàn bộ danh sách tài khoản từ bảng login (Yêu cầu quyền Admin)
  router.get('/login', requireAdmin, async (req, res) => {
    try {
      // Bảo mật: Không bao giờ trả về trường mật khẩu/hash ra API
      const [rows] = await pool.query(
        'SELECT id, time, full_name, room, position, gmail, phone, authen, state FROM login ORDER BY id ASC'
      );
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi truy vấn danh sách tài khoản' });
    }
  });

  // 9. Cập nhật tài khoản trong bảng login (Yêu cầu quyền Admin)
  router.put('/login/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const { full_name, room, position, gmail, password, phone, authen, state } = req.body;
    try {
      if (password && password.trim()) {
        let hashedPassword = password.trim();
        if (!hashedPassword.startsWith('$2a$') && !hashedPassword.startsWith('$2b$')) {
          hashedPassword = await bcrypt.hash(hashedPassword, 10);
        }
        await pool.query(
          'UPDATE login SET full_name = ?, room = ?, position = ?, gmail = ?, password = ?, phone = ?, authen = ?, state = ? WHERE id = ?',
          [full_name, room, position, gmail, hashedPassword, phone, authen, state, id]
        );
      } else {
        await pool.query(
          'UPDATE login SET full_name = ?, room = ?, position = ?, gmail = ?, phone = ?, authen = ?, state = ? WHERE id = ?',
          [full_name, room, position, gmail, phone, authen, state, id]
        );
      }
      res.json({ success: true, message: 'Đã cập nhật tài khoản thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cập nhật tài khoản' });
    }
  });

  // 10. Xóa tài khoản trong bảng login (Yêu cầu quyền Admin)
  router.delete('/login/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    try {
      await pool.query('DELETE FROM login WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã xóa tài khoản thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi xóa tài khoản' });
    }
  });

  // 11. Thêm tài khoản mới vào bảng login (Yêu cầu quyền Admin)
  router.post('/login/create', requireAdmin, async (req, res) => {
    const { full_name, room, position, gmail, password, phone, authen, state } = req.body;
    if (!full_name || !gmail || !password) {
      return res.status(400).json({ success: false, message: 'Vui lòng điền Họ tên, Gmail và Mật khẩu.' });
    }
    try {
      const hashedPassword = await bcrypt.hash(password, 10);
      const [insertRes] = await pool.query(
        'INSERT INTO login (time, full_name, room, position, gmail, password, phone, authen, state) VALUES (NOW(), ?, ?, ?, ?, ?, ?, ?, ?)',
        [
          full_name.trim(),
          room?.trim() || null,
          position?.trim() || null,
          gmail.trim(),
          hashedPassword,
          phone?.trim() || null,
          Number(authen) || 2,
          state || 'active'
        ]
      );
      const [newRows] = await pool.query(
        'SELECT id, time, full_name, room, position, gmail, password, phone, authen, state FROM login WHERE id = ?',
        [insertRes.insertId]
      );
      res.json({ success: true, message: 'Thêm tài khoản thành công', record: newRows[0] });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi thêm tài khoản' });
    }
  });

  // 12. Reset mật khẩu tài khoản trong bảng login (Yêu cầu quyền Admin)
  router.post('/login/reset-password', requireAdmin, async (req, res) => {
    const { id, password } = req.body;
    if (!id) {
      return res.status(400).json({ success: false, message: 'Thiếu ID tài khoản' });
    }
    const newPassword = password || '3AHome@2026';
    try {
      const hashedPassword = await bcrypt.hash(newPassword, 10);
      await pool.query('UPDATE login SET password = ? WHERE id = ?', [hashedPassword, id]);
      res.json({ success: true, message: `Đã đặt lại mật khẩu về "${newPassword}" thành công!` });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi reset mật khẩu' });
    }
  });

  // 12.0. Đổi mật khẩu tài khoản khách hàng bảng locations (hoặc nhân viên bảng login)
  router.post('/change-password', async (req, res) => {
    const { email, oldPassword, newPassword } = req.body || {};
    const cleanEmail = (email || '').trim();
    const cleanOldPass = (oldPassword || '').trim();
    const cleanNewPass = (newPassword || '').trim();

    if (!cleanEmail || !cleanOldPass || !cleanNewPass) {
      return res.status(400).json({ success: false, message: 'Vui lòng điền đầy đủ Email, Mật khẩu cũ và Mật khẩu mới.' });
    }

    try {
      // 1. Kiểm tra trong bảng locations của database 3ahome (khách hàng dự án)
      const [locRows] = await pool.query(
        'SELECT location_id, customer_pass FROM locations WHERE customer_email = ? LIMIT 1',
        [cleanEmail]
      );

      if (locRows.length > 0) {
        const loc = locRows[0];
        const validPass = loc.customer_pass || '3AH@me';
        let isMatch = false;
        if (validPass.startsWith('$2a$') || validPass.startsWith('$2b$')) {
          isMatch = await bcrypt.compare(cleanOldPass, validPass);
        } else {
          isMatch = (cleanOldPass === validPass);
        }

        // Nếu mật khẩu cũ nhập không trùng với hàng tương ứng với customer_email ở cột customer_pass
        if (!isMatch) {
          return res.status(401).json({ success: false, message: 'Bạn nhập sai password' });
        }

        // Nếu email và password cũ nhập vào cùng hàng trùng với cột customer_email và customer_pass
        // thì lưu đè giá trị mật khẩu mới vào cột customer_pass
        const hashed = await bcrypt.hash(cleanNewPass, 10);
        await pool.query('UPDATE locations SET customer_pass = ? WHERE location_id = ?', [hashed, loc.location_id]);
        return res.json({ success: true, message: 'Đổi mật khẩu thành công!' });
      }

      // 2. Kiểm tra trong bảng login (dành cho nhân viên, quản trị)
      const [loginRows] = await pool.query('SELECT id, password FROM login WHERE gmail = ? LIMIT 1', [cleanEmail]);
      if (loginRows.length > 0) {
        const user = loginRows[0];
        let isMatch = false;
        if (user.password && (user.password.startsWith('$2a$') || user.password.startsWith('$2b$'))) {
          isMatch = await bcrypt.compare(cleanOldPass, user.password);
        } else {
          isMatch = (cleanOldPass === user.password);
        }

        if (!isMatch) {
          return res.status(401).json({ success: false, message: 'Bạn nhập sai password' });
        }

        const hashed = await bcrypt.hash(cleanNewPass, 10);
        await pool.query('UPDATE login SET password = ? WHERE id = ?', [hashed, user.id]);
        return res.json({ success: true, message: 'Đổi mật khẩu thành công!' });
      }

      // Nếu email nhập vào không trùng với bất kỳ hàng nào trong cột customer_email
      return res.status(404).json({ success: false, message: 'Bạn nhập sai email' });
    } catch (err) {
      console.error('Lỗi khi đổi mật khẩu:', err);
      res.status(500).json({ success: false, message: err.message || 'Lỗi xử lý đổi mật khẩu' });
    }
  });

  // 12.1. Ghi nhận hoạt động đăng nhập, ping online và truy cập danh mục
  router.post('/track-activity', async (req, res) => {
    const { loginId, gmail, actionType = 'PING', module = 'overview' } = req.body || {};
    if (!loginId && !gmail) {
      return res.status(400).json({ success: false, message: 'Thiếu loginId hoặc gmail' });
    }

    try {
      let targetId = loginId;
      if (!targetId && gmail) {
        const [rows] = await pool.query('SELECT id FROM login WHERE gmail = ? LIMIT 1', [gmail.trim()]);
        if (rows.length > 0) targetId = rows[0].id;
      }

      if (targetId) {
        // Cập nhật thời điểm online gần nhất trong bảng login
        await pool.query('UPDATE login SET last_online = NOW() WHERE id = ?', [targetId]);

        // Ghi log hoạt động
        await pool.query(
          'INSERT INTO user_activity_logs (login_id, action_type, module, created_at) VALUES (?, ?, ?, NOW())',
          [targetId, actionType, module]
        );
      }

      res.json({ success: true });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi ghi nhận hoạt động' });
    }
  });

  // 12.2. Thống kê toàn diện hoạt động nhân sự (Online thời gian thực, lượt online ngày/tuần/tháng/năm, và mốc thời gian vào 7 danh mục dưới dạng JSON)
  router.get('/user-stats', async (req, res) => {
    try {
      // Đảm bảo bảng user_activity_logs tồn tại
      await pool.query(`
        CREATE TABLE IF NOT EXISTS user_activity_logs (
          id INT AUTO_INCREMENT PRIMARY KEY,
          login_id INT NOT NULL,
          action_type VARCHAR(50) NOT NULL,
          module VARCHAR(50) NOT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_login_act (login_id, action_type, module, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
      `);

      // Lấy danh sách tài khoản kèm tính toán trạng thái Online trực tiếp bằng TIMESTAMPDIFF của MySQL
      const [users] = await pool.query(`
        SELECT id, time, full_name, room, position, gmail, phone, authen, state, last_online,
               CASE
                 WHEN last_online IS NOT NULL AND TIMESTAMPDIFF(SECOND, last_online, NOW()) <= 300 THEN 1
                 ELSE 0
               END AS is_online_db
        FROM login
        ORDER BY id ASC
      `);

      // Lấy nhật ký hoạt động
      const [logs] = await pool.query(`
        SELECT login_id, action_type, module, created_at
        FROM user_activity_logs
        ORDER BY created_at DESC
      `);

      const now = new Date();

      const MODULE_KEYS = [
        { key: 'overview', name: 'Tổng quan' },
        { key: 'projects', name: 'Dự án triển khai' },
        { key: 'news', name: 'Tin tức truyền thông' },
        { key: 'supplies', name: 'Vật tư thiết bị' },
        { key: 'customers', name: 'Khách hàng' },
        { key: 'finance', name: 'Tài chính kế toán' },
        { key: 'tasks', name: 'Quản lý công việc' }
      ];

      const stats = users.map((u) => {
        const userLogs = logs.filter((l) => Number(l.login_id) === Number(u.id));

        // Kiểm tra trạng thái Online chính xác theo MySQL
        const isOnline = Boolean(Number(u.is_online_db) === 1);

        // Lọc các log phiên đăng nhập / hoạt động (LOGIN)
        const loginLogs = userLogs.filter((l) => l.action_type === 'LOGIN');

        const todayCount = loginLogs.filter((l) => {
          const d = new Date(l.created_at);
          return d.toDateString() === now.toDateString();
        }).length;

        // Tính ngày đầu tuần (Thứ 2)
        const startOfWeek = new Date(now);
        const day = startOfWeek.getDay() || 7;
        startOfWeek.setDate(startOfWeek.getDate() - day + 1);
        startOfWeek.setHours(0, 0, 0, 0);

        const weekCount = loginLogs.filter((l) => new Date(l.created_at) >= startOfWeek).length;

        const monthCount = loginLogs.filter((l) => {
          const d = new Date(l.created_at);
          return d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth();
        }).length;

        const yearCount = loginLogs.filter((l) => {
          const d = new Date(l.created_at);
          return d.getFullYear() === now.getFullYear();
        }).length;

        // Thống kê 7 danh mục
        const modulesData = {};
        let totalModuleVisits = 0;

        MODULE_KEYS.forEach(({ key, name }) => {
          const modLogs = userLogs.filter((l) => l.action_type === 'VISIT_PAGE' && l.module === key);
          const count = modLogs.length;
          totalModuleVisits += count;

          const timestamps = modLogs.map((l) => {
            const d = new Date(l.created_at);
            if (!isNaN(d.getTime())) {
              const hh = String(d.getHours()).padStart(2, '0');
              const mm = String(d.getMinutes()).padStart(2, '0');
              const ss = String(d.getSeconds()).padStart(2, '0');
              const dd = String(d.getDate()).padStart(2, '0');
              const MM = String(d.getMonth() + 1).padStart(2, '0');
              const yyyy = d.getFullYear();
              return `${hh}:${mm}:${ss} ${dd}/${MM}/${yyyy}`;
            }
            return String(l.created_at);
          });

          modulesData[key] = {
            module_name: name,
            count,
            last_visited: timestamps.length > 0 ? timestamps[0] : null,
            timestamps: timestamps.slice(0, 20) // Lưu 20 mốc thời gian gần nhất
          };
        });

        const detailJson = {
          user_id: u.id,
          full_name: u.full_name,
          gmail: u.gmail,
          room: u.room || 'Chưa cập nhật',
          position: u.position || 'Nhân viên',
          role: Number(u.authen) === 1 ? 'Quản trị viên' : 'Nhân sự',
          is_online: isOnline,
          last_online: u.last_online ? new Date(u.last_online).toISOString().replace('T', ' ').substring(0, 19) : null,
          online_statistics: {
            today: Math.max(todayCount, isOnline ? 1 : 0),
            this_week: Math.max(weekCount, isOnline ? 1 : 0),
            this_month: Math.max(monthCount, isOnline ? 1 : 0),
            this_year: Math.max(yearCount, isOnline ? 1 : 0)
          },
          total_module_visits: totalModuleVisits,
          modules: modulesData
        };

        return {
          ...u,
          is_online: isOnline,
          online_stats: detailJson.online_statistics,
          modules: modulesData,
          total_module_visits: totalModuleVisits,
          raw_json: detailJson
        };
      });

      res.json({
        success: true,
        data: stats,
        summary: {
          total_users: users.length,
          online_now: stats.filter((s) => s.is_online).length
        }
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi truy vấn thống kê hoạt động nhân sự' });
    }
  });

  // 13. Thu thập và thống kê lượng truy cập thực tế (Bảng site_visits trong 3ahome)
  router.post('/visit', async (req, res) => {
    const { sessionId } = req.body || {};
    const cleanSessionId = (sessionId && String(sessionId).trim()) || 'anonymous_session';
    const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || null;
    const userAgent = req.headers['user-agent'] || null;

    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS site_visits (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          session_id VARCHAR(100) NOT NULL,
          ip_address VARCHAR(100) DEFAULT NULL,
          user_agent TEXT DEFAULT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          last_active DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          INDEX idx_session (session_id),
          INDEX idx_created (created_at),
          INDEX idx_active (last_active)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
      `);

      const [existing] = await pool.query(
        'SELECT id FROM site_visits WHERE session_id = ? AND DATE(created_at) = CURDATE() LIMIT 1',
        [cleanSessionId]
      );

      if (existing.length > 0) {
        await pool.query('UPDATE site_visits SET last_active = NOW() WHERE id = ?', [existing[0].id]);
      } else {
        await pool.query(
          'INSERT INTO site_visits (session_id, ip_address, user_agent, created_at, last_active) VALUES (?, ?, ?, NOW(), NOW())',
          [cleanSessionId, clientIp, userAgent]
        );
      }

      const [statsRows] = await pool.query(`
        SELECT
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE last_active >= NOW() - INTERVAL 5 MINUTE) AS online,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE DATE(created_at) = CURDATE()) AS today,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE YEAR(created_at) = YEAR(CURDATE()) AND MONTH(created_at) = MONTH(CURDATE())) AS month,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE YEAR(created_at) = YEAR(CURDATE())) AS year,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits) AS total,
          (SELECT COALESCE(SUM(count), 0) FROM simu) AS simu_visits,
          (SELECT COUNT(*) FROM simu) AS simu_users
      `);

      const row = statsRows[0] || {};
      res.json({
        success: true,
        stats: {
          online: Math.max(1, Number(row.online || 1)),
          today: Number(row.today || 1),
          month: Number(row.month || 1),
          year: Number(row.year || 1),
          total: Number(row.total || 1),
          simu: Number(row.simu_visits || row.simu_users || 0),
          simuUsers: Number(row.simu_users || 0)
        }
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi xử lý thống kê truy cập' });
    }
  });

  router.get('/visit', async (req, res) => {
    try {
      const [statsRows] = await pool.query(`
        SELECT
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE last_active >= NOW() - INTERVAL 5 MINUTE) AS online,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE DATE(created_at) = CURDATE()) AS today,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE YEAR(created_at) = YEAR(CURDATE()) AND MONTH(created_at) = MONTH(CURDATE())) AS month,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits WHERE YEAR(created_at) = YEAR(CURDATE())) AS year,
          (SELECT COUNT(DISTINCT session_id) FROM site_visits) AS total,
          (SELECT COALESCE(SUM(count), 0) FROM simu) AS simu_visits,
          (SELECT COUNT(*) FROM simu) AS simu_users
      `);
      const row = statsRows[0] || {};
      res.json({
        success: true,
        stats: {
          online: Math.max(1, Number(row.online || 1)),
          today: Number(row.today || 1),
          month: Number(row.month || 1),
          year: Number(row.year || 1),
          total: Number(row.total || 1),
          simu: Number(row.simu_visits || row.simu_users || 0),
          simuUsers: Number(row.simu_users || 0)
        }
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi lấy thống kê truy cập' });
    }
  });

  // 14. Tiếp nhận đăng ký tư vấn miễn phí từ trang chủ (Bảng consult trong database 3ahome)
  router.post('/consult', async (req, res) => {
    const { full_name, email, phone, type, content, notify_emails } = req.body || {};
    if (!full_name || !email || !phone) {
      return res.status(400).json({ success: false, message: 'Vui lòng điền đầy đủ Họ và tên, Email và Số điện thoại.' });
    }

    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS consult (
          id INT AUTO_INCREMENT PRIMARY KEY,
          time DATETIME DEFAULT CURRENT_TIMESTAMP,
          full_name VARCHAR(255) NOT NULL,
          email VARCHAR(255) NOT NULL,
          phone VARCHAR(50) NOT NULL,
          type VARCHAR(100) NOT NULL,
          content TEXT DEFAULT NULL,
          status INT NOT NULL DEFAULT 1
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
      `);

      const [result] = await pool.query(
        'INSERT INTO consult (time, full_name, email, phone, type, content, status) VALUES (NOW(), ?, ?, ?, ?, ?, 1)',
        [full_name.trim(), email.trim(), phone.trim(), (type || 'Tư vấn giải pháp').trim(), content ? content.trim() : null]
      );

      console.log(`[CONSULT] Nhận yêu cầu tư vấn mới từ ${full_name} (${phone}) - Loại: ${type || 'Tư vấn giải pháp'}.`);

      // Tự động gửi email thông báo trực tiếp qua Gmail SMTP tới 3ahomeadmin@gmail.com và CC son.lm@3ahome.vn
      sendConsultNotificationMail({
        full_name: full_name.trim(),
        email: email.trim(),
        phone: phone.trim(),
        type: (type || 'Tư vấn giải pháp').trim(),
        content: content ? content.trim() : '',
        source: (req.headers['user-agent'] && req.headers['user-agent'].includes('Dart')) ? 'Ứng dụng Smart IOT (Mobile)' : 'Website 3AHOME (https://3ahome.vn)'
      }).catch(err => console.error('[CONSULT] Lỗi gửi email nền:', err));

      res.json({
        success: true,
        message: 'Gửi yêu cầu tư vấn thành công',
        id: result.insertId
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi lưu thông tin tư vấn' });
    }
  });

  router.get('/consult', requireStaff, async (req, res) => {
    try {
      const [rows] = await pool.query('SELECT * FROM consult ORDER BY id DESC');
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi truy vấn bảng consult' });
    }
  });

  // 15. Quản lý bảng tin tức (news)
  // Lấy danh sách tin tức
  router.get('/news', async (req, res) => {
    try {
      // Đảm bảo bảng news đã tồn tại
      await pool.query(`
        CREATE TABLE IF NOT EXISTS news (
          id INT AUTO_INCREMENT PRIMARY KEY,
          time DATETIME DEFAULT CURRENT_TIMESTAMP,
          topic VARCHAR(100) NOT NULL,
          title VARCHAR(255) NOT NULL,
          content TEXT NOT NULL,
          image VARCHAR(255) DEFAULT NULL,
          author VARCHAR(255) NOT NULL,
          status INT NOT NULL DEFAULT 1
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
      `);

      let [rows] = await pool.query('SELECT * FROM news ORDER BY id DESC');
      if (rows.length === 0) {
        const seedNews = [
          [
            'Xu hướng công nghệ',
            'Tối ưu hoá năng lượng toà nhà thông minh với giải pháp AI & BMS thế hệ mới',
            'Ứng dụng thuật toán máy học phân tích hành vi tiêu thụ nhiệt và điện thời gian thực, giúp cắt giảm đến 35% chi phí năng lượng vận hành hệ thống Chiller và chiếu sáng toà nhà cao tầng.',
            'https://images.unsplash.com/photo-1518770660439-4636190af475?auto=format&fit=crop&w=1000&q=80',
            'Quản trị viên',
            1
          ],
          [
            'Hợp tác chiến lược',
            '3AHOME ký kết hợp tác chiến lược cung ứng thiết bị BACnet IP chuẩn quốc tế',
            'Mở rộng mạng lưới phân phối thiết bị điều khiển lập trình DDC và cảm biến chuyên dụng cho các đại dự án cao ốc tại Việt Nam.',
            'https://images.unsplash.com/photo-1577495508048-b635879837f1?auto=format&fit=crop&w=600&q=80',
            'Ban giám đốc',
            1
          ],
          [
            'Giải pháp kỹ thuật',
            'Tiêu chuẩn điều áp buồng thang và an toàn PCCC liên động trong nhà cao tầng',
            'Hướng dẫn giải pháp tích hợp cảm biến khói ống gió và van hút khói hành lang theo quy chuẩn an toàn PCCC mới nhất.',
            'https://images.unsplash.com/photo-1486406146926-c627a92ad1ab?auto=format&fit=crop&w=600&q=80',
            'Phòng kỹ thuật',
            1
          ],
          [
            'Hội thảo & Sự kiện',
            'Hội thảo chuyên đề: Chuyển đổi số trong quản lý vận hành toà nhà xanh LEED',
            'Chia sẻ kinh nghiệm thực tiễn từ các chuyên gia hàng đầu về ứng dụng chuẩn giao tiếp mở BACnet MS/TP và Modbus RTU.',
            'https://images.unsplash.com/photo-1545324418-cc1a3fa10c00?auto=format&fit=crop&w=600&q=80',
            'Ban truyền thông',
            1
          ],
          [
            'Công nghệ mới',
            'Ứng dụng IoT & AI trong bảo trì dự đoán hệ thống bơm cấp thoát nước và Chiller',
            'Giảm thiểu 45% thời gian ngừng trệ kỹ thuật nhờ giám sát độ rung, nhiệt độ động cơ và cảnh báo hỏng hóc sớm.',
            'https://images.unsplash.com/photo-1581092160607-ee22621dd758?auto=format&fit=crop&w=600&q=80',
            'Kỹ sư R&D',
            1
          ]
        ];

        for (const n of seedNews) {
          await pool.query(
            'INSERT INTO news (time, topic, title, content, image, author, status) VALUES (NOW(), ?, ?, ?, ?, ?, ?)',
            n
          );
        }
        const [seededRows] = await pool.query('SELECT * FROM news ORDER BY id DESC');
        rows = seededRows;
      }
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi truy vấn bảng news' });
    }
  });

  // Tạo bài đăng mới (Yêu cầu đăng nhập)
  router.post('/news', authenticateToken, async (req, res) => {
    const { topic, title, content, author, imageBase64, imageFileName } = req.body || {};
    if (!topic || !title || !content) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập đầy đủ Chủ đề, Tiêu đề và Nội dung.' });
    }

    try {
      let imageDbPath = '';
      if (imageBase64 && typeof imageBase64 === 'string') {
        // Tên file an toàn: [dd-mm-yyyy][codeimg]
        const filename = generateSafeImageName('', imageFileName);
        const uploadsDir = path.resolve(__dirname, '../../uploads/news');
        if (!fs.existsSync(uploadsDir)) {
          fs.mkdirSync(uploadsDir, { recursive: true });
        }

        const filePath = path.join(uploadsDir, filename);
        const base64Data = imageBase64.replace(/^data:image\/\w+;base64,/, '');
        await fs.promises.writeFile(filePath, Buffer.from(base64Data, 'base64'));

        // Cột image lưu đường dẫn dạng \AAA_Backend\uploads\news\[dd-mm-yyyy][codeimg]
        imageDbPath = `\\AAA_Backend\\uploads\\news\\${filename}`;
      }

      const [result] = await pool.query(
        'INSERT INTO news (time, topic, title, content, image, author, status) VALUES (NOW(), ?, ?, ?, ?, ?, 1)',
        [
          topic.trim(),
          title.trim(),
          content.trim(),
          imageDbPath || null,
          (author || 'Quản trị viên').trim()
        ]
      );

      res.json({
        success: true,
        message: 'Tạo bài đăng thành công',
        id: result.insertId,
        image: imageDbPath
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi lưu bài đăng' });
    }
  });

  // Cập nhật nội dung bài đăng (bao gồm cả thay thế hình ảnh nếu có)
  router.put('/news/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { topic, title, content, author, status, imageBase64, imageFileName } = req.body || {};

    try {
      let imageDbPath = undefined;
      if (imageBase64 && typeof imageBase64 === 'string' && imageBase64.startsWith('data:image')) {
        const filename = generateSafeImageName('', imageFileName);
        const uploadsDir = path.resolve(__dirname, '../../uploads/news');
        if (!fs.existsSync(uploadsDir)) {
          fs.mkdirSync(uploadsDir, { recursive: true });
        }

        const filePath = path.join(uploadsDir, filename);
        const base64Data = imageBase64.replace(/^data:image\/\w+;base64,/, '');
        await fs.promises.writeFile(filePath, Buffer.from(base64Data, 'base64'));

        imageDbPath = `\\AAA_Backend\\uploads\\news\\${filename}`;
      }

      if (imageDbPath !== undefined) {
        await pool.query(
          'UPDATE news SET topic = ?, title = ?, content = ?, author = ?, status = ?, image = ? WHERE id = ?',
          [
            (topic || '').trim(),
            (title || '').trim(),
            (content || '').trim(),
            (author || 'Quản trị viên').trim(),
            Number(status) || 1,
            imageDbPath,
            id
          ]
        );
      } else {
        await pool.query(
          'UPDATE news SET topic = ?, title = ?, content = ?, author = ?, status = ? WHERE id = ?',
          [
            (topic || '').trim(),
            (title || '').trim(),
            (content || '').trim(),
            (author || 'Quản trị viên').trim(),
            Number(status) || 1,
            id
          ]
        );
      }
      res.json({ success: true, message: 'Cập nhật bài đăng thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cập nhật bài đăng' });
    }
  });

  // Cập nhật trạng thái bài viết (status = 1: trình duyệt, 2: đăng bài, 3: đang ẩn)
  router.patch('/news/:id/status', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { status } = req.body || {};
    try {
      await pool.query('UPDATE news SET status = ? WHERE id = ?', [Number(status) || 1, id]);
      res.json({ success: true, message: 'Đã cập nhật trạng thái bài viết' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cập nhật trạng thái bài viết' });
    }
  });

  // Ẩn bài đăng (cột status = 3)
  router.patch('/news/:id/hide', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
      await pool.query('UPDATE news SET status = 3 WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã ẩn bài đăng thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi ẩn bài đăng' });
    }
  });

  // Xoá bài đăng và file hình ảnh tương ứng
  router.delete('/news/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
      const [rows] = await pool.query('SELECT image FROM news WHERE id = ?', [id]);
      if (rows && rows.length > 0 && rows[0].image) {
        const imgPath = rows[0].image;
        const filename = path.basename(imgPath);
        const physicalPath = path.resolve(__dirname, '../../uploads/news', filename);
        if (fs.existsSync(physicalPath)) {
          try {
            await fs.promises.unlink(physicalPath);
          } catch {
            // ignore unlink error
          }
        }
      }

      await pool.query('DELETE FROM news WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã xoá bài đăng và hình ảnh thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi xoá bài đăng' });
    }
  });

  // 16. Quản lý bảng dự án (project)
  // Lấy danh sách dự án
  router.get('/projects', async (req, res) => {
    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS project (
          id INT AUTO_INCREMENT PRIMARY KEY,
          time DATETIME DEFAULT CURRENT_TIMESTAMP,
          type VARCHAR(255) NOT NULL,
          title VARCHAR(500) NOT NULL,
          content TEXT NOT NULL,
          place VARCHAR(255) NOT NULL,
          year VARCHAR(50) DEFAULT NULL,
          start VARCHAR(50) DEFAULT NULL,
          image VARCHAR(500) DEFAULT NULL,
          status INT NOT NULL DEFAULT 1
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
      `);

      let [rows] = await pool.query('SELECT * FROM project ORDER BY id DESC');
      if (rows.length === 0) {
        const seedProjects = [
          [
            'Khu biệt thự cao cấp & Smart Villa',
            'Dự án khu biệt thự sinh thái Danang Pearl - Ngũ Hành Sơn, Đà Nẵng',
            'Triển khai giải pháp Smart Home toàn diện cho quần thể biệt thự sinh thái Danang Pearl: điều khiển chiếu sáng thông minh, điều hoà trung tâm VRV, quản lý năng lượng và an ninh đa lớp.',
            'Đà Nẵng',
            '2023 - 2024',
            '2023 - 2024',
            '/AAA_Backend/uploads/project/proj[25-09-24][DANANG1].webp',
            1
          ],
          [
            'Cao ốc thương mại & Nhà máy',
            'Nhà máy Kim Long Motor Huế',
            'Cung cấp và lắp đặt hệ thống BMS cho nhà máy sản xuất ô tô Kim Long Motor.',
            'Huế',
            '2025',
            '2025',
            '/AAA_Backend/uploads/project/proj[25-09-24][KIMLONG2].webp',
            1
          ],
          [
            'Trung tâm phức hợp',
            'Trung tâm sinh học thành phố Đà Nẵng',
            'Cung cấp và lắp đặt hệ thống BMS cho Trung tâm sinh học Đà Nẵng.',
            'Đà Nẵng',
            '2025',
            '2025',
            '/AAA_Backend/uploads/project/proj[25-09-24][SINHHOC3].webp',
            1
          ],
          [
            'Văn phòng LEED Platinum',
            'Công viên phát triển phần mềm số 2 Đà Nẵng',
            'Cung cấp và lắp đặt hệ thống BMS cho Danang Software Park 2.',
            'Đà Nẵng',
            '2024 - 2025',
            '2024 - 2025',
            '/AAA_Backend/uploads/project/proj[25-09-24][DSPARK4].webp',
            1
          ],
          [
            'Nhà máy & Phòng sạch',
            'Nhà máy Thạch Anh - Huế',
            'Cung cấp thiết bị và lập trình hệ thống quản lý toà nhà BMS.',
            'Huế',
            '2023',
            '2023',
            '/AAA_Backend/uploads/project/proj[25-09-24][THANH5].webp',
            1
          ],
          [
            'Cao ốc biểu tượng',
            'Toà tháp Landmark 81 - Vinhomes Central Park',
            'Cung cấp và tích hợp cảm biến áp suất gió, nước chuyên dụng cùng hệ thống van điều khiển HVAC tải lạnh lớn tầng cao.',
            'Bình Thạnh, TP. Hồ Chí Minh',
            '2022 - 2023',
            '2022 - 2023',
            '/AAA_Backend/uploads/project/proj[25-09-24][LMARK6].webp',
            1
          ]
        ];

        for (const p of seedProjects) {
          await pool.query(
            'INSERT INTO project (type, title, content, place, year, start, image, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            p
          );
        }
        const [seededRows] = await pool.query('SELECT * FROM project ORDER BY id DESC');
        rows = seededRows;
      }
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi truy vấn bảng project' });
    }
  });

  // Tạo dự án mới (Yêu cầu đăng nhập)
  router.post('/projects', authenticateToken, async (req, res) => {
    const { type, title, content, place, start, year, imageBase64, imageFileName } = req.body || {};
    if (!type || !title || !content || !place) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập đầy đủ các trường thông tin dự án.' });
    }

    const projectYear = (start || year || new Date().getFullYear().toString()).trim();

    try {
      let imageDbPath = '';
      if (imageBase64 && typeof imageBase64 === 'string') {
        const filename = generateSafeImageName('proj', imageFileName);
        const uploadsDir = path.resolve(__dirname, '../../uploads/project');
        if (!fs.existsSync(uploadsDir)) {
          fs.mkdirSync(uploadsDir, { recursive: true });
        }

        const filePath = path.join(uploadsDir, filename);
        const base64Data = imageBase64.replace(/^data:image\/\w+;base64,/, '');
        await fs.promises.writeFile(filePath, Buffer.from(base64Data, 'base64'));

        // Cột image lưu đường dẫn của hình ảnh proj[dd-mm-yy][codeimg] trong /AAA_Backend/uploads/project
        imageDbPath = `/AAA_Backend/uploads/project/${filename}`;
      }

      const [result] = await pool.query(
        'INSERT INTO project (time, type, title, content, place, year, start, image, status) VALUES (NOW(), ?, ?, ?, ?, ?, ?, ?, 1)',
        [
          type.trim(),
          title.trim(),
          content.trim(),
          place.trim(),
          projectYear,
          projectYear,
          imageDbPath || null
        ]
      );

      res.json({
        success: true,
        message: 'Tạo dự án mới thành công',
        id: result.insertId,
        image: imageDbPath
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi lưu dự án' });
    }
  });

  // Cập nhật thông tin dự án (Yêu cầu đăng nhập)
  router.put('/projects/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { type, title, content, place, start, year, status } = req.body || {};
    const projectYear = (start || year || '').trim();

    try {
      await pool.query(
        'UPDATE project SET type = ?, title = ?, content = ?, place = ?, start = ?, year = ?, status = ? WHERE id = ?',
        [
          (type || '').trim(),
          (title || '').trim(),
          (content || '').trim(),
          (place || '').trim(),
          projectYear,
          projectYear,
          Number(status) || 1,
          id
        ]
      );
      res.json({ success: true, message: 'Cập nhật thông tin dự án thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cập nhật dự án' });
    }
  });

  // Ẩn / Thay đổi trạng thái dự án (status = 3: đang ẩn, status = 2: đã duyệt xong, status = 1: đang trình duyệt)
  router.patch('/projects/:id/status', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { status } = req.body || {};
    try {
      await pool.query('UPDATE project SET status = ? WHERE id = ?', [Number(status) || 1, id]);
      res.json({ success: true, message: 'Đã cập nhật trạng thái dự án' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cập nhật trạng thái dự án' });
    }
  });

  // Ẩn dự án nhanh (status = 3)
  router.patch('/projects/:id/hide', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
      await pool.query('UPDATE project SET status = 3 WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã ẩn dự án thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi ẩn dự án' });
    }
  });

  // Xoá dự án và file hình ảnh tương ứng
  router.delete('/projects/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
      const [rows] = await pool.query('SELECT image FROM project WHERE id = ?', [id]);
      if (rows && rows.length > 0 && rows[0].image) {
        const imgPath = rows[0].image;
        const filename = path.basename(imgPath);
        const physicalPath = path.resolve(__dirname, '../../uploads/project', filename);
        if (fs.existsSync(physicalPath)) {
          try {
            await fs.promises.unlink(physicalPath);
          } catch {
            // ignore unlink error
          }
        }
      }

      await pool.query('DELETE FROM project WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã xoá dự án và hình ảnh thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi xoá dự án' });
    }
  });

  // 17. Quản lý danh mục thiết bị & vật tư (bảng device)
  // Lấy danh sách thiết bị
  router.get('/device', async (req, res) => {
    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS device (
          id INT AUTO_INCREMENT PRIMARY KEY,
          time DATETIME DEFAULT CURRENT_TIMESTAMP,
          brand VARCHAR(255) NOT NULL,
          name VARCHAR(255) NOT NULL,
          image VARCHAR(500) DEFAULT NULL,
          status INT NOT NULL DEFAULT 1
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
      `);

      const [rows] = await pool.query('SELECT * FROM device ORDER BY id DESC');
      res.json({ success: true, data: rows });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi truy vấn bảng device' });
    }
  });

  // Thêm thiết bị mới (Yêu cầu đăng nhập)
  router.post('/device', authenticateToken, async (req, res) => {
    const { brand, name, imageBase64, imageFileName } = req.body || {};
    if (!brand || !name) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập đầy đủ Hãng sản xuất và Tên thiết bị.' });
    }

    try {
      let imageDbPath = '';
      if (imageBase64 && typeof imageBase64 === 'string') {
        const filename = generateSafeImageName('device', imageFileName);

        // Thư mục lưu ảnh uploads/device
        const uploadsDeviceDir = path.resolve(__dirname, '../../uploads/device');
        if (!fs.existsSync(uploadsDeviceDir)) {
          fs.mkdirSync(uploadsDeviceDir, { recursive: true });
        }
        const filePath = path.join(uploadsDeviceDir, filename);
        const base64Data = imageBase64.replace(/^data:image\/\w+;base64,/, '');
        await fs.promises.writeFile(filePath, Buffer.from(base64Data, 'base64'));

        // Lưu bản sao vào uploads/news để đảm bảo tương thích đường dẫn \AAA_Backend\uploads\news\...
        const uploadsNewsDir = path.resolve(__dirname, '../../uploads/news');
        if (!fs.existsSync(uploadsNewsDir)) {
          fs.mkdirSync(uploadsNewsDir, { recursive: true });
        }
        const newsFilePath = path.join(uploadsNewsDir, filename);
        try {
          await fs.promises.copyFile(filePath, newsFilePath);
        } catch {
          // ignore copy error
        }

        // Cột image lưu đường dẫn /AAA_Backend/uploads/device/device[dd-mm-yy][codeimg]
        imageDbPath = `/AAA_Backend/uploads/device/${filename}`;
      }

      const [result] = await pool.query(
        'INSERT INTO device (time, brand, name, image, status) VALUES (NOW(), ?, ?, ?, 1)',
        [brand.trim(), name.trim(), imageDbPath || null]
      );

      res.json({
        success: true,
        message: 'Đăng thiết bị thành công',
        id: result.insertId,
        image: imageDbPath
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi lưu thiết bị' });
    }
  });

  // Cập nhật thông tin thiết bị (Yêu cầu đăng nhập)
  router.put('/device/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { brand, name, status, imageBase64, imageFileName } = req.body || {};

    if (!brand || !name) {
      return res.status(400).json({ success: false, message: 'Vui lòng nhập đầy đủ Hãng sản xuất và Tên thiết bị.' });
    }

    try {
      let imageDbPath = undefined;
      if (imageBase64 && typeof imageBase64 === 'string' && imageBase64.startsWith('data:image')) {
        const filename = generateSafeImageName('device', imageFileName);
        const uploadsDeviceDir = path.resolve(__dirname, '../../uploads/device');
        if (!fs.existsSync(uploadsDeviceDir)) {
          fs.mkdirSync(uploadsDeviceDir, { recursive: true });
        }
        const filePath = path.join(uploadsDeviceDir, filename);
        const base64Data = imageBase64.replace(/^data:image\/\w+;base64,/, '');
        await fs.promises.writeFile(filePath, Buffer.from(base64Data, 'base64'));

        const uploadsNewsDir = path.resolve(__dirname, '../../uploads/news');
        if (!fs.existsSync(uploadsNewsDir)) {
          fs.mkdirSync(uploadsNewsDir, { recursive: true });
        }
        try {
          await fs.promises.copyFile(filePath, path.join(uploadsNewsDir, filename));
        } catch {
          // ignore
        }

        imageDbPath = `/AAA_Backend/uploads/device/${filename}`;
      }

      if (imageDbPath !== undefined) {
        await pool.query(
          'UPDATE device SET brand = ?, name = ?, status = ?, image = ? WHERE id = ?',
          [brand.trim(), name.trim(), Number(status) || 1, imageDbPath, id]
        );
      } else {
        await pool.query(
          'UPDATE device SET brand = ?, name = ?, status = ? WHERE id = ?',
          [brand.trim(), name.trim(), Number(status) || 1, id]
        );
      }

      res.json({ success: true, message: 'Cập nhật thông tin thiết bị thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cập nhật thiết bị' });
    }
  });

  // Ẩn thiết bị (status = 2)
  router.patch('/device/:id/hide', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
      await pool.query('UPDATE device SET status = 2 WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã ẩn thiết bị thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi ẩn thiết bị' });
    }
  });

  // Thay đổi trạng thái thiết bị linh hoạt (1: Đăng bài, 2: Đang ẩn)
  router.patch('/device/:id/status', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const { status } = req.body || {};
    try {
      await pool.query('UPDATE device SET status = ? WHERE id = ?', [Number(status) || 1, id]);
      res.json({ success: true, message: 'Đã cập nhật trạng thái thiết bị' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cập nhật trạng thái thiết bị' });
    }
  });

  // Xoá thiết bị và hình ảnh tương ứng
  router.delete('/device/:id', authenticateToken, async (req, res) => {
    const { id } = req.params;
    try {
      const [rows] = await pool.query('SELECT image FROM device WHERE id = ?', [id]);
      if (rows && rows.length > 0 && rows[0].image) {
        const imgPath = rows[0].image;
        const filename = path.basename(imgPath);

        const deviceFile = path.resolve(__dirname, '../../uploads/device', filename);
        if (fs.existsSync(deviceFile)) {
          try {
            await fs.promises.unlink(deviceFile);
          } catch {
            // ignore
          }
        }

        const newsFile = path.resolve(__dirname, '../../uploads/news', filename);
        if (fs.existsSync(newsFile)) {
          try {
            await fs.promises.unlink(newsFile);
          } catch {
            // ignore
          }
        }
      }

      await pool.query('DELETE FROM device WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã xoá thiết bị và hình ảnh thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi xoá thiết bị' });
    }
  });

  // =========================================================================
  // API QUẢN LÝ DỰ ÁN & THIẾT BỊ IOT (locations, gateways, devices)
  // =========================================================================

  // Khởi tạo bảng nếu chưa có (chạy 1 lần duy nhất và ghi nhớ trạng thái để không khoá bảng MySQL mỗi 3 giây)
  let iotTablesEnsuredPromise = null;
  async function ensureIotTables() {
    if (iotTablesEnsuredPromise) {
      return iotTablesEnsuredPromise;
    }
    iotTablesEnsuredPromise = (async () => {
    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS locations (
          location_id INT AUTO_INCREMENT PRIMARY KEY,
          location_name VARCHAR(255) NOT NULL DEFAULT 'Dự án mới chưa đặt tên',
          address VARCHAR(255) DEFAULT 'Chưa cập nhật địa chỉ',
          customer_name VARCHAR(255) DEFAULT NULL,
          customer_phone VARCHAR(50) DEFAULT NULL,
          customer_email VARCHAR(255) DEFAULT NULL,
          customer_pass VARCHAR(255) DEFAULT '3AH@me',
          status VARCHAR(50) DEFAULT 'installing',
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
      `);

      try {
        const [locCols] = await pool.query('SHOW COLUMNS FROM locations');
        const locColNames = locCols.map((c) => c.Field);
        if (!locColNames.includes('customer_pass')) {
          await pool.query("ALTER TABLE locations ADD COLUMN customer_pass VARCHAR(255) DEFAULT '3AH@me' AFTER customer_email");
        }
      } catch (e) {
        // Cột customer_pass đã tồn tại
      }

      await pool.query(`
        CREATE TABLE IF NOT EXISTS gateways (
          gateway_id INT AUTO_INCREMENT PRIMARY KEY,
          location_id INT DEFAULT NULL,
          gateway_sn VARCHAR(100) NOT NULL UNIQUE,
          ip_address VARCHAR(50) DEFAULT '192.168.1.250',
          status VARCHAR(50) DEFAULT 'offline',
          last_seen DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          CONSTRAINT fk_gateways_location FOREIGN KEY (location_id) REFERENCES locations (location_id) ON DELETE SET NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS devices (
          device_id INT AUTO_INCREMENT PRIMARY KEY,
          gateway_id INT NOT NULL,
          device_code VARCHAR(100) NOT NULL UNIQUE,
          device_name VARCHAR(255) NOT NULL,
          floor VARCHAR(100) DEFAULT 'Khu vực chính',
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          CONSTRAINT fk_devices_gateway FOREIGN KEY (gateway_id) REFERENCES gateways (gateway_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
      `);

      // Tự động xóa cột device_type và slave_address khỏi bảng devices nếu vẫn còn tồn tại trong DB cũ
      try {
        const [devCols] = await pool.query('SHOW COLUMNS FROM devices');
        if (devCols.some((c) => c.Field === 'device_type')) {
          await pool.query('ALTER TABLE devices DROP COLUMN device_type');
        }
        if (devCols.some((c) => c.Field === 'slave_address')) {
          await pool.query('ALTER TABLE devices DROP COLUMN slave_address');
        }
      } catch { /* ignore */ }

      await pool.query(`
        CREATE TABLE IF NOT EXISTS telemetry_data (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          device_id INT NOT NULL,
          \`show\` TEXT DEFAULT NULL,
          meter TEXT DEFAULT NULL,
          control TEXT DEFAULT NULL,
          setup TEXT DEFAULT NULL,
          timer TEXT DEFAULT NULL,
          device_groups TEXT DEFAULT NULL,
          units TEXT DEFAULT NULL,
          feedback TEXT DEFAULT NULL,
          alarm TEXT DEFAULT NULL,
          icon TEXT DEFAULT NULL,
          recorded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_telemetry_dev_time (device_id, recorded_at),
          INDEX idx_telemetry_time (recorded_at),
          CONSTRAINT fk_telemetry_device FOREIGN KEY (device_id) REFERENCES devices (device_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
      `);

      // Tự động nâng cấp bảng telemetry_data: thêm cột id (nếu chưa có), `show`, meter, control, setup, timer, device_groups và xoá các cột cũ temperature, humidity, power, voltage, current, note, raw_data
      try {
        const [tdCols] = await pool.query('SHOW COLUMNS FROM telemetry_data');
        const tdColNames = tdCols.map((c) => c.Field);
        if (!tdColNames.includes('id')) {
          try { await pool.query('ALTER TABLE telemetry_data DROP FOREIGN KEY fk_telemetry_device'); } catch { /* ignore */ }
          try { await pool.query('ALTER TABLE telemetry_data DROP PRIMARY KEY'); } catch { /* ignore */ }
          try { await pool.query('ALTER TABLE telemetry_data ADD COLUMN id BIGINT AUTO_INCREMENT PRIMARY KEY FIRST'); } catch { /* ignore */ }
          try { await pool.query('ALTER TABLE telemetry_data ADD INDEX idx_telemetry_dev_time (device_id, recorded_at)'); } catch { /* ignore */ }
          try { await pool.query('ALTER TABLE telemetry_data ADD CONSTRAINT fk_telemetry_device FOREIGN KEY (device_id) REFERENCES devices (device_id) ON DELETE CASCADE'); } catch { /* ignore */ }
        }

        const dataColsToAdd = [
          { name: 'show', def: '`show` TEXT DEFAULT NULL' },
          { name: 'meter', def: 'meter TEXT DEFAULT NULL' },
          { name: 'control', def: 'control TEXT DEFAULT NULL' },
          { name: 'setup', def: 'setup TEXT DEFAULT NULL' },
          { name: 'timer', def: 'timer TEXT DEFAULT NULL' },
          { name: 'device_groups', def: 'device_groups TEXT DEFAULT NULL' },
          { name: 'units', def: 'units TEXT DEFAULT NULL' },
          { name: 'feedback', def: 'feedback TEXT DEFAULT NULL' },
          { name: 'alarm', def: 'alarm TEXT DEFAULT NULL' },
          { name: 'icon', def: 'icon TEXT DEFAULT NULL' }
        ];
        for (const col of dataColsToAdd) {
          if (!tdColNames.includes(col.name)) {
            try {
              await pool.query(`ALTER TABLE telemetry_data ADD COLUMN ${col.def}`);
            } catch {
              // Cột đã tồn tại
            }
          }
        }

        // Nếu cột note cũ còn tồn tại, chuyển dữ liệu sang cột meter trước khi xoá cột note
        if (tdColNames.includes('note')) {
          try {
            await pool.query("UPDATE telemetry_data SET meter = note WHERE (meter IS NULL OR meter = '') AND note IS NOT NULL AND note <> ''");
          } catch {
            // ignore
          }
        }

        const oldColsToDrop = ['temperature', 'humidity', 'power', 'voltage', 'current', 'note', 'raw_data'];
        for (const colName of oldColsToDrop) {
          if (tdColNames.includes(colName)) {
            try {
              await pool.query(`ALTER TABLE telemetry_data DROP COLUMN \`${colName}\``);
            } catch {
              // Cột đã được xoá
            }
          }
        }

        // Bỏ ON UPDATE CURRENT_TIMESTAMP ở cột recorded_at (nếu có từ schema cũ) để tránh ghi đè thời gian lịch sử khi UPDATE meter/control
        try {
          await pool.query('ALTER TABLE telemetry_data MODIFY COLUMN recorded_at DATETIME DEFAULT CURRENT_TIMESTAMP');
        } catch {
          // ignore
        }
      } catch {
        // ignore
      }

      // Chuyển dữ liệu (nếu có) từ bảng telemetry_history sang telemetry_data rồi xoá bảng telemetry_history
      try {
        const [thTables] = await pool.query("SHOW TABLES LIKE 'telemetry_history'");
        if (thTables.length > 0) {
          try {
            await pool.query(`
              INSERT INTO telemetry_data (device_id, \`show\`, recorded_at)
              SELECT device_id, \`show\`, recorded_at FROM telemetry_history
            `);
          } catch {
            // ignore
          }
          await pool.query('DROP TABLE IF EXISTS telemetry_history');
        }
      } catch {
        // ignore
      }

      // Nếu bảng locations rỗng, nạp dữ liệu mẫu ban đầu để hệ thống có dữ liệu hiển thị ngay
      const [check] = await pool.query('SELECT COUNT(*) as count FROM locations');
      if (check[0].count === 0) {
        // Dự án 1: Biệt Thự Homeland
        const [l1] = await pool.query(`
          INSERT INTO locations (location_name, address, customer_name, customer_phone, customer_email, status, created_at)
          VALUES ('Biệt Thự Homeland - Nhà 4 Tầng', 'Khu Đô Thị Ecopark, Văn Giang, Hưng Yên', 'Nguyễn Văn An', '0912 345 678', 'nguyenvanan.ecopark@gmail.com', 'active', '2026-10-15 09:30:00')
        `);
        const [g1] = await pool.query(`
          INSERT INTO gateways (location_id, gateway_sn, ip_address, status, last_seen, created_at)
          VALUES (?, 'RCU100_SN_003', '192.168.1.250', 'online', NOW(), '2026-10-15 09:30:00')
        `, [l1.insertId]);
        const g1Id = g1.insertId;
        await pool.query(`
          INSERT INTO devices (gateway_id, device_code, device_name, floor) VALUES
          (?, 'TEMP_T1_01', 'Cảm biến nhiệt độ CB Tầng 1', 'Tầng 1'),
          (?, 'EM_T1_01', 'Công tơ điện thông minh Tầng 1', 'Tầng 1'),
          (?, 'TEMP_T2_01', 'Cảm biến nhiệt độ CB Tầng 2', 'Tầng 2'),
          (?, 'EM_T2_01', 'Công tơ điện thông minh Tầng 2', 'Tầng 2'),
          (?, 'TEMP_T3_01', 'Cảm biến nhiệt độ CB Tầng 3', 'Tầng 3'),
          (?, 'EM_T3_01', 'Công tơ điện thông minh Tầng 3', 'Tầng 3'),
          (?, 'TEMP_T4_01', 'Cảm biến nhiệt độ CB Tầng 4', 'Tầng 4'),
          (?, 'EM_T4_01', 'Công tơ điện thông minh Tầng 4', 'Tầng 4')
        `, [g1Id, g1Id, g1Id, g1Id, g1Id, g1Id, g1Id, g1Id]);

        // Dự án 2: Căn Hộ Duplex Sunshine City
        const [l2] = await pool.query(`
          INSERT INTO locations (location_name, address, customer_name, customer_phone, customer_email, status, created_at)
          VALUES ('Căn Hộ Duplex Sunshine City - P.802', 'KĐT Ciputra, Tây Hồ, Hà Nội', 'Trần Thị Mai', '0988 765 432', 'tranthimai.sunshine@gmail.com', 'active', '2026-10-16 14:15:00')
        `);
        const [g2] = await pool.query(`
          INSERT INTO gateways (location_id, gateway_sn, ip_address, status, last_seen, created_at)
          VALUES (?, 'RCU100_SN_007', '192.168.1.251', 'online', NOW(), '2026-10-16 14:15:00')
        `, [l2.insertId]);
        const g2Id = g2.insertId;
        await pool.query(`
          INSERT INTO devices (gateway_id, device_code, device_name, floor) VALUES
          (?, 'LIGHT_PK_01', 'Hệ thống đèn Phòng Khách', 'Phòng Khách'),
          (?, 'AC_PK_01', 'Điều hòa Phòng Khách', 'Phòng Khách'),
          (?, 'FAN_BEP_01', 'Quạt hút mùi Bếp', 'Bếp'),
          (?, 'AC_PN1_01', 'Điều hòa Phòng Ngủ Master', 'Phòng Ngủ 1'),
          (?, 'LIGHT_PN2_01', 'Đèn chiếu sáng Phòng Ngủ 2', 'Phòng Ngủ 2')
        `, [g2Id, g2Id, g2Id, g2Id, g2Id]);

        // Dự án 3: TechHub Tower
        const [l3] = await pool.query(`
          INSERT INTO locations (location_name, address, customer_name, customer_phone, customer_email, status, created_at)
          VALUES ('Tòa Nhà Văn Phòng TechHub Tower', 'KCN Đại Đồng - Hoàn Sơn, Bắc Ninh', 'BQL TechHub', '0866 57 2388', 'bql.techhub@gmail.com', 'installing', '2026-10-17 11:00:00')
        `);
        const [g3] = await pool.query(`
          INSERT INTO gateways (location_id, gateway_sn, ip_address, status, last_seen, created_at)
          VALUES (?, 'RCU100_SN_012', '192.168.1.252', 'offline', '2026-10-17 11:00:00', '2026-10-17 11:00:00')
        `, [l3.insertId]);
        const g3Id = g3.insertId;
        await pool.query(`
          INSERT INTO devices (gateway_id, device_code, device_name, floor) VALUES
          (?, 'FAN_HVAC_B1', 'Quạt thông gió Tầng Hầm', 'Tầng Hầm'),
          (?, 'EM_SANH_01', 'Công tơ tổng Sảnh Tầng 1', 'Sảnh Tầng 1')
        `, [g3Id, g3Id]);
      }
    } catch (err) {
      iotTablesEnsuredPromise = null;
      console.error('Lỗi khởi tạo bảng IoT:', err.message);
    }
    })();
    return iotTablesEnsuredPromise;
  }

  // Gọi ensureIotTables khi khởi tạo router
  ensureIotTables();

  // 1. Lấy danh sách dự án kèm thông tin Gateway và Devices từ Database (yêu cầu JWT & cô lập theo khách hàng)
  router.get('/customer-projects', authenticateToken, async (req, res) => {
    try {
      await ensureIotTables();
      const isCustomer = req.user && req.user.role === 'customer';
      const locWhere = isCustomer ? 'WHERE l.location_id = ?' : '';
      const locParams = isCustomer ? [Number(req.user.id)] : [];
      const [locations] = await pool.query(`
        SELECT 
          l.location_id AS id,
          l.location_name AS projectName,
          l.address,
          l.customer_name AS customerName,
          COALESCE(l.customer_phone, 'Chưa có SĐT') AS phone,
          COALESCE(l.customer_email, 'Chưa có Email') AS email,
          COALESCE(l.customer_pass, '3AH@me') AS customer_pass,
          l.status,
          DATE_FORMAT(l.created_at, '%Y-%m-%d %H:%i') AS createdAt,
          g.gateway_id AS gatewayId,
          COALESCE(g.gateway_sn, 'CHƯA_GÁN') AS gatewaySn,
          COALESCE(g.ip_address, '192.168.1.250') AS gatewayIp,
          COALESCE(g.status, 'offline') AS gatewayStatus,
          g.last_seen AS lastSeen
        FROM locations l
        LEFT JOIN gateways g ON l.location_id = g.location_id
        ${locWhere}
        ORDER BY l.location_id DESC
      `, locParams);

      const [allDevices] = await pool.query(`
        SELECT 
          device_id AS id,
          gateway_id AS gatewayId,
          device_code,
          device_name,
          COALESCE(floor, 'Khu vực chính') AS location_name,
          DATE_FORMAT(created_at, '%Y-%m-%d') AS created_at
        FROM devices
        ORDER BY device_id ASC
      `);

      // Gộp devices vào từng location
      const result = locations.map(loc => {
        const devList = allDevices.filter(d => d.gatewayId === loc.gatewayId);
        return {
          id: loc.id,
          projectName: loc.projectName,
          address: loc.address,
          phone: loc.phone,
          email: loc.email,
          customer_pass: 'Đã mã hoá (Bcrypt)',
          status: loc.status || 'installing',
          createdAt: loc.createdAt,
          gateway: {
            gateway_sn: loc.gatewaySn,
            ip_address: loc.gatewayIp,
            status: loc.gatewayStatus
          },
          devices: devList.map(d => ({
            id: d.id,
            device_code: d.device_code,
            device_name: d.device_name,
            location_name: d.location_name,
            created_at: d.created_at
          }))
        };
      });

      res.json({ success: true, data: result });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

const CUSTOMER_PASS_PREFIX = '3AH@me';
const CUSTOMER_PASS_CHARSET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
const generatedCustomerPasswords = new Set();

function generateUniqueCustomerPassword() {
  let candidate = '';
  do {
    let suffix = '';
    for (let i = 0; i < 6; i++) {
      suffix += CUSTOMER_PASS_CHARSET[crypto.randomInt(0, CUSTOMER_PASS_CHARSET.length)];
    }
    candidate = `${CUSTOMER_PASS_PREFIX}${suffix}`;
  } while (generatedCustomerPasswords.has(candidate));
  generatedCustomerPasswords.add(candidate);
  return candidate;
}

  // 2. Tạo mới dự án vào Database (locations -> gateways -> devices) (Yêu cầu đăng nhập)
  router.post('/customer-projects', requireStaff, async (req, res) => {
    const { projectName, address, phone, email, customer_pass, customer_raw_pass, gateway, status, devices } = req.body;
    try {
      await ensureIotTables();
      const isPreHashed = typeof customer_pass === 'string' && (customer_pass.startsWith('$2a$') || customer_pass.startsWith('$2b$'));
      let mailPass = '';
      let hashedPass = '';

      if (isPreHashed) {
        hashedPass = customer_pass;
        if (typeof customer_raw_pass === 'string' && customer_raw_pass.trim() && !customer_raw_pass.startsWith('$2a$') && !customer_raw_pass.startsWith('$2b$')) {
          mailPass = customer_raw_pass.trim();
          generatedCustomerPasswords.add(mailPass);
        }
      } else {
        const plainPass = (typeof customer_pass === 'string' && customer_pass.trim())
          ? customer_pass.trim()
          : (typeof customer_raw_pass === 'string' && customer_raw_pass.trim())
            ? customer_raw_pass.trim()
            : generateUniqueCustomerPassword();
        mailPass = plainPass;
        generatedCustomerPasswords.add(plainPass);
        try {
          hashedPass = await bcrypt.hash(plainPass, 10);
        } catch (hashErr) {
          hashedPass = plainPass;
        }
      }
      const [locResult] = await pool.query(`
        INSERT INTO locations (location_name, address, customer_phone, customer_email, customer_pass, status)
        VALUES (?, ?, ?, ?, ?, ?)
      `, [projectName, address, phone, email || null, hashedPass, status || 'installing']);
      const locationId = locResult.insertId;

      let gatewayId = null;
      if (gateway && gateway.gateway_sn) {
        // Kiểm tra gateway_sn đã tồn tại chưa
        const [existingGws] = await pool.query('SELECT gateway_id FROM gateways WHERE gateway_sn = ?', [gateway.gateway_sn.toUpperCase()]);
        if (existingGws.length > 0) {
          gatewayId = existingGws[0].gateway_id;
          await pool.query('UPDATE gateways SET location_id = ?, ip_address = ?, status = ? WHERE gateway_id = ?', 
            [locationId, gateway.ip_address || '192.168.1.250', gateway.status || 'online', gatewayId]);
        } else {
          const [gwResult] = await pool.query(`
            INSERT INTO gateways (location_id, gateway_sn, ip_address, status)
            VALUES (?, ?, ?, ?)
          `, [locationId, gateway.gateway_sn.toUpperCase(), gateway.ip_address || '192.168.1.250', gateway.status || 'online']);
          gatewayId = gwResult.insertId;
        }
      }

      // Thêm danh mục devices nếu có
      if (gatewayId && Array.isArray(devices) && devices.length > 0) {
        for (const dev of devices) {
          const formattedCode = dev.device_code.toUpperCase();
          const [devRes] = await pool.query(`
            INSERT INTO devices (gateway_id, device_code, device_name, floor)
            VALUES (?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE device_name = VALUES(device_name), floor = VALUES(floor)
          `, [gatewayId, formattedCode, dev.device_name, dev.location_name || dev.floor || 'Khu vực chính']);

          // Tự động khởi tạo 1 hàng trống trong telemetry_data để kỹ sư có thể cấu hình kênh ngay trên DashOperate / EmployOperate
          let createdDevId = Number(devRes?.insertId || 0);
          if (!createdDevId) {
            const [lookupDev] = await pool.query(
              'SELECT device_id FROM devices WHERE device_code = ? LIMIT 1',
              [formattedCode]
            );
            if (lookupDev && lookupDev.length > 0) {
              createdDevId = Number(lookupDev[0].device_id);
            }
          }
          if (createdDevId > 0) {
            try {
              await ensureIotTables();
              const [existingTele] = await pool.query(
                'SELECT id FROM telemetry_data WHERE device_id = ? LIMIT 1',
                [createdDevId]
              );
              if (!existingTele || existingTele.length === 0) {
                await pool.query(
                  'INSERT INTO telemetry_data (device_id, `show`, meter, control, setup, timer, recorded_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
                  [createdDevId, '{}', null, null, null, null]
                );
              }
            } catch {
              // ignore init telemetry error
            }
          }
        }
        // Tự động cập nhật quantity_out, quantity_remain, status trong bảng storage
        await pool.query(`
          UPDATE storage s
          SET 
            s.quantity_out = (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code))),
            s.quantity_remain = GREATEST(0, s.quantity - (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code)))),
            s.status = CASE 
              WHEN (s.quantity - (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code)))) > 0 THEN '1' 
              ELSE '2' 
            END
        `);
      }

      // Gửi email thông tin tài khoản đăng nhập cho khách hàng nếu có email hợp lệ
      if (email && email.includes('@') && email !== 'Chưa cập nhật' && mailPass) {
        sendCustomerAccountMail({
          toEmail: email.trim(),
          projectName: projectName || 'Dự án mới',
          username: email.trim(),
          password: mailPass
        }).catch((mailErr) => console.warn('Lỗi khi gửi email tài khoản:', mailErr));
      }

      res.json({ success: true, message: 'Đã tạo dự án thành công vào database', locationId, generated_pass: mailPass || undefined });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 2.1. API gửi email tài khoản khách hàng thủ công (Yêu cầu đăng nhập)
  router.post('/customer-projects/send-account-mail', requireStaff, async (req, res) => {
    const { email, projectName, password } = req.body;
    try {
      const result = await sendCustomerAccountMail({
        toEmail: email,
        projectName: projectName || '3AHOME',
        username: email,
        password: password || '3AH@me'
      });
      res.json(result);
    } catch (err) {
      res.status(500).json({ success: false, error: err.message });
    }
  });

  // 2.2. API cấp lại mật khẩu ngẫu nhiên mới cho dự án khách hàng (Yêu cầu đăng nhập Admin / Nhân sự)
  router.post('/customer-projects/:id/reset-password', requireStaff, async (req, res) => {
    const { id } = req.params;
    try {
      await ensureIotTables();
      const [rows] = await pool.query(
        'SELECT location_id, location_name, customer_email FROM locations WHERE location_id = ? LIMIT 1',
        [id]
      );
      if (!rows || rows.length === 0) {
        return res.status(404).json({ success: false, message: 'Không tìm thấy dự án khách hàng.' });
      }

      const loc = rows[0];
      const newRawPass = generateUniqueCustomerPassword();
      const hashedPass = await bcrypt.hash(newRawPass, 10);

      await pool.query(
        'UPDATE locations SET customer_pass = ? WHERE location_id = ?',
        [hashedPass, loc.location_id]
      );

      const customerEmail = (loc.customer_email || '').trim();
      const hasValidEmail = Boolean(customerEmail && customerEmail.includes('@') && customerEmail !== 'Chưa cập nhật');

      if (hasValidEmail) {
        sendCustomerAccountMail({
          toEmail: customerEmail,
          projectName: loc.location_name || 'Dự án 3AHOME',
          username: customerEmail,
          password: newRawPass,
          isReset: true
        }).catch((mailErr) => console.warn('Lỗi khi gửi email cấp lại mật khẩu:', mailErr));
      }

      res.json({
        success: true,
        message: 'Đã cấp lại mật khẩu mới thành công!',
        generated_pass: newRawPass,
        emailSent: hasValidEmail,
        email: hasValidEmail ? customerEmail : 'Chưa cập nhật',
        projectName: loc.location_name || ''
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message || 'Lỗi cấp lại mật khẩu khách hàng' });
    }
  });

  // 3. Cập nhật thông tin dự án & Gateway (Yêu cầu đăng nhập)
  router.put('/customer-projects/:id', requireStaff, async (req, res) => {
    const { id } = req.params;
    const { projectName, address, phone, email, customer_pass, gateway, status } = req.body;
    try {
      await pool.query(`
        UPDATE locations 
        SET location_name = ?, address = ?, customer_phone = ?, customer_email = ?, customer_pass = COALESCE(?, customer_pass), status = ?
        WHERE location_id = ?
      `, [projectName, address, phone, email, customer_pass || null, status, id]);

      if (gateway && gateway.gateway_sn) {
        await pool.query(`
          UPDATE gateways 
          SET gateway_sn = ?, ip_address = ?, status = ?
          WHERE location_id = ?
        `, [gateway.gateway_sn.toUpperCase(), gateway.ip_address, gateway.status, id]);
      }

      res.json({ success: true, message: 'Đã cập nhật dự án thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 4. Xóa dự án khỏi Database (xóa các hàng liên quan trong devices, gateways và locations) (Yêu cầu đăng nhập)
  router.delete('/customer-projects/:id', requireStaff, async (req, res) => {
    const { id } = req.params;
    try {
      // 1. Tìm các gateway liên quan đến dự án này
      const [gws] = await pool.query('SELECT gateway_id FROM gateways WHERE location_id = ?', [id]);
      if (gws.length > 0) {
        const gwIds = gws.map(g => g.gateway_id);
        // 2. Xóa toàn bộ các thiết bị (devices) thuộc các gateway này
        await pool.query('DELETE FROM devices WHERE gateway_id IN (?)', [gwIds]);
        // 3. Xóa các gateways thuộc dự án này
        await pool.query('DELETE FROM gateways WHERE location_id = ?', [id]);
      }
      // 4. Xóa dự án khỏi bảng locations
      await pool.query('DELETE FROM locations WHERE location_id = ?', [id]);
      // 5. Cập nhật lại số lượng tồn kho bảng storage sau khi xóa devices
      try {
        await pool.query(`
          UPDATE storage s
          SET 
            s.quantity_out = (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code))),
            s.quantity_remain = GREATEST(0, s.quantity - (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code)))),
            s.status = CASE 
              WHEN (s.quantity - (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code)))) > 0 THEN '1' 
              ELSE '2' 
            END
        `);
      } catch {
        // ignore
      }

      res.json({ success: true, message: 'Đã xóa toàn bộ dự án, Gateway và Devices liên quan khỏi database thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 5. Thêm thiết bị mới vào Gateway của Dự án (Yêu cầu đăng nhập)
  router.post('/customer-projects/:id/devices', requireStaff, async (req, res) => {
    const { id } = req.params;
    const { device_code, device_name, floor, location_name } = req.body;
    try {
      const [gws] = await pool.query('SELECT gateway_id FROM gateways WHERE location_id = ?', [id]);
      if (gws.length === 0) {
        return res.status(404).json({ success: false, message: 'Không tìm thấy Gateway của dự án này' });
      }
      const gatewayId = gws[0].gateway_id;
      const [result] = await pool.query(`
        INSERT INTO devices (gateway_id, device_code, device_name, floor)
        VALUES (?, ?, ?, ?)
      `, [gatewayId, device_code.toUpperCase(), device_name, floor || location_name || 'Khu vực chính']);

      const createdDevId = Number(result?.insertId || 0);
      if (createdDevId > 0) {
        try {
          await ensureIotTables();
          const [existingTele] = await pool.query(
            'SELECT id FROM telemetry_data WHERE device_id = ? LIMIT 1',
            [createdDevId]
          );
          if (!existingTele || existingTele.length === 0) {
            await pool.query(
              'INSERT INTO telemetry_data (device_id, `show`, meter, control, setup, timer, recorded_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
              [createdDevId, '{}', null, null, null, null]
            );
          }
        } catch {
          // ignore init telemetry error
        }
      }

      res.json({ success: true, message: 'Đã thêm thiết bị vào database', deviceId: result.insertId });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 6. Xóa thiết bị khỏi database (Yêu cầu đăng nhập)
  router.delete('/customer-devices/:deviceId', requireStaff, async (req, res) => {
    const { deviceId } = req.params;
    try {
      await pool.query('DELETE FROM devices WHERE device_id = ?', [deviceId]);
      res.json({ success: true, message: 'Đã xóa thiết bị thành công' });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 7. Nhận số liệu viễn trắc (Telemetry) từ Gateway / Cảm biến / MQTTX lưu vào bảng telemetry_data (Upsert 1 hàng/device_id)
  router.post('/telemetry-data', authenticateTelemetryIngest, async (req, res) => {
    const { device_code, device_id, gateway_sn, param_name, param_value, measurements } = req.body;
    try {
      let targetDeviceId = device_id;

      // Nếu truyền mã device_code, tự tìm device_id tương ứng trong bảng devices (hỗ trợ gắn theo gateway_sn của từng dự án)
      if (!targetDeviceId && device_code) {
        const cleanDevCode = String(device_code).trim().toUpperCase();
        const [devs] = await pool.query(
          'SELECT device_id, gateway_id FROM devices WHERE device_code = ?',
          [cleanDevCode]
        );
        if (devs.length > 0) {
          targetDeviceId = devs[0].device_id;
          if (devs[0].gateway_id) {
            pool
              .query("UPDATE gateways SET status = 'online', last_seen = NOW() WHERE gateway_id = ?", [
                devs[0].gateway_id
              ])
              .catch(() => {});
          }
        } else {
          let targetGwId = null;
          const cleanGwSn = gateway_sn ? String(gateway_sn).trim().toUpperCase() : '';
          if (cleanGwSn) {
            const [gwRows] = await pool.query(
              'SELECT gateway_id FROM gateways WHERE gateway_sn = ? LIMIT 1',
              [cleanGwSn]
            );
            if (gwRows.length > 0) {
              targetGwId = gwRows[0].gateway_id;
              pool
                .query("UPDATE gateways SET status = 'online', last_seen = NOW() WHERE gateway_id = ?", [
                  targetGwId
                ])
                .catch(() => {});
            } else {
              const [insGw] = await pool.query(
                "INSERT INTO gateways (gateway_sn, status, last_seen) VALUES (?, 'online', NOW())",
                [cleanGwSn]
              );
              targetGwId = insGw.insertId;
            }
          }
          if (!targetGwId) {
            const [fallbackGws] = await pool.query(
              'SELECT gateway_id FROM gateways ORDER BY gateway_id ASC LIMIT 1'
            );
            if (fallbackGws.length > 0) {
              targetGwId = fallbackGws[0].gateway_id;
            } else {
              const [insDefaultGw] = await pool.query(
                "INSERT INTO gateways (gateway_sn, status, last_seen) VALUES ('GW_DEFAULT', 'online', NOW())"
              );
              targetGwId = insDefaultGw.insertId;
            }
          }
          const [insDev] = await pool.query(
            'INSERT INTO devices (gateway_id, device_code, device_name, floor) VALUES (?, ?, ?, ?)',
            [targetGwId, cleanDevCode, `Thiết bị ${cleanDevCode}`, 'Khu vực chính']
          );
          targetDeviceId = insDev.insertId;
        }
      }

      if (!targetDeviceId) {
        return res.status(400).json({ success: false, message: 'Vui lòng cung cấp device_code hoặc device_id' });
      }

      const normalizeDbMeterControl = (val) => {
        if (val === null || val === undefined) return null;
        if (typeof val === 'object') {
          try {
            const s = JSON.stringify(val);
            return s && s !== '{}' && s !== '[]' && s !== 'null' ? s : null;
          } catch {
            return null;
          }
        }
        const trimmed = String(val).trim();
        if (
          !trimmed ||
          trimmed === '[object Object]' ||
          trimmed === 'null' ||
          trimmed === 'undefined' ||
          trimmed === '{}' ||
          trimmed === '[]'
        ) {
          return null;
        }
        return trimmed;
      };

      const parseControlChannelSet = (rawCtrl) => {
        const set = new Set();
        if (!rawCtrl) return set;
        const str = typeof rawCtrl === 'object' ? JSON.stringify(rawCtrl) : String(rawCtrl).trim();
        try {
          const parsed = JSON.parse(str);
          if (Array.isArray(parsed)) {
            parsed.forEach((item) => {
              const k = String(item || '').trim().toLowerCase();
              if (/^m\d+$/i.test(k)) set.add(k);
            });
            return set;
          }
          if (parsed && typeof parsed === 'object') {
            Object.keys(parsed).forEach((k) => {
              const lk = String(k || '').trim().toLowerCase();
              if (/^m\d+$/i.test(lk)) set.add(lk);
            });
            return set;
          }
        } catch {
          // fallback text parsing
        }
        const matches = str.match(/\bm\d+\b/gi) || [];
        matches.forEach((m) => set.add(m.toLowerCase()));
        return set;
      };

      // Giữ lại giá trị meter, control, setup, timer, device_groups và trạng thái kênh điều khiển gần nhất của thiết bị
      let existingMeter = null;
      let existingControl = null;
      let existingSetup = null;
      let existingTimer = null;
      let existingDeviceGroups = null;
      let existingUnits = null;
      let existingFeedback = null;
      let existingAlarm = null;
      let existingIcon = null;
      const mergedHistoricalShow = {};
      try {
        const [prevRows] = await pool.query(
          'SELECT `show`, meter, control, setup, timer, device_groups, units, feedback, alarm, icon FROM telemetry_data WHERE device_id = ? ORDER BY id DESC LIMIT 20',
          [targetDeviceId]
        );
        for (const pr of prevRows) {
          if (!existingMeter) existingMeter = normalizeDbMeterControl(pr.meter);
          if (!existingControl) existingControl = normalizeDbMeterControl(pr.control);
          if (!existingSetup) existingSetup = normalizeDbMeterControl(pr.setup);
          if (!existingTimer) existingTimer = normalizeDbMeterControl(pr.timer);
          if (!existingDeviceGroups) existingDeviceGroups = normalizeDbMeterControl(pr.device_groups);
          if (!existingUnits) existingUnits = normalizeDbMeterControl(pr.units);
          if (!existingFeedback) existingFeedback = normalizeDbMeterControl(pr.feedback);
          if (!existingAlarm) existingAlarm = normalizeDbMeterControl(pr.alarm);
          if (!existingIcon) existingIcon = normalizeDbMeterControl(pr.icon);
          try {
            const rowShow =
              pr.show && typeof pr.show === 'string'
                ? JSON.parse(pr.show)
                : pr.show && typeof pr.show === 'object'
                ? pr.show
                : null;
            if (rowShow && typeof rowShow === 'object') {
              Object.entries(rowShow).forEach(([rk, rv]) => {
                const lk = String(rk || '').trim().toLowerCase();
                if (lk && !(lk in mergedHistoricalShow) && rv !== null && rv !== undefined && String(rv).trim() !== '') {
                  mergedHistoricalShow[lk] = rv;
                }
              });
            }
          } catch {
            // ignore row parse error
          }
        }
      } catch {
        // ignore
      }

      const controlChannelSet = new Set([
        ...parseControlChannelSet(existingControl),
        ...parseControlChannelSet(existingSetup)
      ]);
      const preservedControlState = {};
      controlChannelSet.forEach((ch) => {
        preservedControlState[ch] = ch in mergedHistoricalShow ? mergedHistoricalShow[ch] : 0;
      });

      // Tín hiệu đo lường từ Gateway chỉ cập nhật kênh đo lường, giữ nguyên trạng thái kênh điều khiển (ON chỉ OFF khi có người OFF, OFF chỉ ON khi có người ON)
      const sourceData = measurements && typeof measurements === 'object' ? measurements : req.body;
      const showObj = { ...preservedControlState };
      const ignoredKeys = new Set([
        'device_code',
        'device_id',
        'deviceid',
        'devicecode',
        'device_name',
        'device_type',
        'floor',
        'param_name',
        'param_value',
        'measurements'
      ]);

      Object.keys(sourceData || {}).forEach((k) => {
        const lk = String(k || '').trim().toLowerCase();
        if (!ignoredKeys.has(lk) && sourceData[k] !== undefined) {
          if (controlChannelSet.has(lk)) {
            return;
          }
          showObj[lk] = sourceData[k];
        }
      });

      if (param_name && param_value !== undefined) {
        const lkParam = String(param_name).trim().toLowerCase();
        if (!controlChannelSet.has(lkParam)) {
          showObj[lkParam] = Number(param_value);
        }
      }

      const showJsonStr = JSON.stringify(showObj);

      const [insRes] = await pool.query(`
        INSERT INTO telemetry_data (device_id, \`show\`, meter, control, setup, timer, device_groups, units, feedback, alarm, icon, recorded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
      `, [
        targetDeviceId,
        showJsonStr,
        existingMeter,
        existingControl,
        existingSetup,
        existingTimer,
        existingDeviceGroups,
        existingUnits,
        existingFeedback,
        existingAlarm,
        existingIcon
      ]);

      const nowIso = new Date().toISOString();
      if (broadcastWs) {
        let resolvedLocationId = null;
        try {
          const [locRows] = await pool.query(
            `SELECT g.location_id FROM devices d LEFT JOIN gateways g ON d.gateway_id = g.gateway_id WHERE d.device_id = ? LIMIT 1`,
            [targetDeviceId]
          );
          if (locRows && locRows.length > 0 && locRows[0].location_id != null) {
            resolvedLocationId = Number(locRows[0].location_id);
          }
        } catch {
          // ignore
        }
        broadcastWs({
          type: 'TELEMETRY_DATA_SAVED',
          id: insRes.insertId || Date.now(),
          device_id: targetDeviceId,
          device_code: device_code ? String(device_code).toUpperCase() : `DEV_${targetDeviceId}`,
          location_id: resolvedLocationId,
          is_control_command: false,
          show: showObj,
          measurements: showObj,
          meter: existingMeter,
          control: existingControl,
          setup: existingSetup,
          timer: existingTimer,
          device_groups: existingDeviceGroups,
          units: existingUnits,
          feedback: existingFeedback,
          alarm: existingAlarm,
          icon: existingIcon,
          recorded_at: nowIso
        });
      }

      res.json({ success: true, message: 'Đã lưu số liệu đo đạc vào bảng telemetry_data thành công', device_id: targetDeviceId, show: showObj, meter: existingMeter, control: existingControl, setup: existingSetup, timer: existingTimer, device_groups: existingDeviceGroups, units: existingUnits, feedback: existingFeedback, alarm: existingAlarm, icon: existingIcon });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 8. Lấy danh sách số liệu đo từ bảng telemetry_data (bắt buộc JWT & cô lập tuyệt đối theo location_id của khách hàng)
  router.get('/telemetry-data', authenticateToken, async (req, res) => {
    const { device_code, location_id, gateway_sn, project_name, device_ids, search, order = 'DESC', limit = 500 } = req.query;
    const isCustomer = req.user && req.user.role === 'customer';
    const effectiveLocationId = isCustomer ? Number(req.user.id) : location_id;
    const effectiveProjectName = isCustomer ? undefined : project_name;
    try {
      await ensureIotTables();
      let sql = `
        SELECT 
          t.id,
          t.device_id,
          d.device_code,
          d.device_name,
          d.floor,
          g.gateway_id,
          g.gateway_sn,
          g.ip_address AS gateway_ip,
          COALESCE(g.status, 'offline') AS gateway_status,
          l.location_id,
          COALESCE(l.location_name, 'Dự án nội bộ') AS project_name,
          l.address AS project_address,
          t.\`show\`,
          t.meter,
          t.control,
          t.setup,
          t.timer,
          t.device_groups,
          t.units,
          t.feedback,
          t.alarm,
          t.icon,
          DATE_FORMAT(t.recorded_at, '%Y-%m-%d %H:%i:%s') AS recorded_at,
          DATE_FORMAT(t.recorded_at, '%H:%i %d/%m') AS time_label
        FROM telemetry_data t
        JOIN devices d ON t.device_id = d.device_id
        LEFT JOIN gateways g ON d.gateway_id = g.gateway_id
        LEFT JOIN locations l ON g.location_id = l.location_id
        WHERE 1=1
      `;
      const params = [];
      if (effectiveProjectName && effectiveProjectName !== 'all') {
        sql += ' AND l.location_name = ?';
        params.push(String(effectiveProjectName));
      }
      if (effectiveLocationId && effectiveLocationId !== 'all') {
        sql += ' AND l.location_id = ?';
        params.push(Number(effectiveLocationId));
      }
      if (device_code) {
        sql += ' AND d.device_code = ?';
        params.push(String(device_code).toUpperCase());
      }
      if (gateway_sn) {
        sql += ' AND g.gateway_sn = ?';
        params.push(String(gateway_sn));
      }
      if (search) {
        sql += ' AND (d.device_code LIKE ? OR d.device_name LIKE ? OR l.location_name LIKE ?)';
        const sTerm = `%${search}%`;
        params.push(sTerm, sTerm, sTerm);
      }
      if (device_ids) {
        const idList = String(device_ids).split(',').map(s => Number(s.trim())).filter(n => !isNaN(n));
        if (idList.length > 0) {
          sql += ` AND t.device_id IN (${idList.map(() => '?').join(',')})`;
          params.push(...idList);
        }
      }
      const sortDir = String(order).toUpperCase() === 'ASC' ? 'ASC' : 'DESC';
      sql += ` ORDER BY t.recorded_at ${sortDir}, t.id ${sortDir} LIMIT ?`;
      params.push(Math.min(Number(limit) || 500, 2000));

      const [rows] = await pool.query(sql, params);

      const normalizeColVal = (val) => {
        if (val === null || val === undefined) return null;
        if (typeof val === 'object') {
          try {
            const s = JSON.stringify(val);
            return s && s !== '{}' && s !== '[]' && s !== 'null' ? s : null;
          } catch {
            return null;
          }
        }
        const trimmed = String(val).trim();
        if (
          !trimmed ||
          trimmed === '[object Object]' ||
          trimmed === 'null' ||
          trimmed === 'undefined' ||
          trimmed === '{}' ||
          trimmed === '[]'
        ) {
          return null;
        }
        return trimmed;
      };

      const latestMeterByDev = new Map();
      const latestControlByDev = new Map();
      const latestSetupByDev = new Map();
      const latestTimerByDev = new Map();
      const latestDeviceGroupsByDev = new Map();
      const latestUnitsByDev = new Map();
      const latestFeedbackByDev = new Map();
      const latestAlarmByDev = new Map();
      const latestIconByDev = new Map();
      try {
        const [mcRows] = await pool.query(`
          SELECT device_id, meter, control, setup, timer, device_groups, units, feedback, alarm, icon
          FROM telemetry_data
          WHERE (meter IS NOT NULL AND meter <> '')
             OR (control IS NOT NULL AND control <> '')
             OR (setup IS NOT NULL AND setup <> '')
             OR (timer IS NOT NULL AND timer <> '')
             OR (device_groups IS NOT NULL AND device_groups <> '')
             OR (units IS NOT NULL AND units <> '')
             OR (feedback IS NOT NULL AND feedback <> '')
             OR (alarm IS NOT NULL AND alarm <> '')
             OR (icon IS NOT NULL AND icon <> '')
          ORDER BY id DESC
        `);
        for (const mc of mcRows) {
          const dId = Number(mc.device_id);
          if (!latestMeterByDev.has(dId)) {
            const mVal = normalizeColVal(mc.meter);
            if (mVal) latestMeterByDev.set(dId, mVal);
          }
          if (!latestControlByDev.has(dId)) {
            const cVal = normalizeColVal(mc.control);
            if (cVal) latestControlByDev.set(dId, cVal);
          }
          if (!latestSetupByDev.has(dId)) {
            const sVal = normalizeColVal(mc.setup);
            if (sVal) latestSetupByDev.set(dId, sVal);
          }
          if (!latestTimerByDev.has(dId)) {
            const tVal = normalizeColVal(mc.timer);
            if (tVal) latestTimerByDev.set(dId, tVal);
          }
          if (!latestDeviceGroupsByDev.has(dId)) {
            const gVal = normalizeColVal(mc.device_groups);
            if (gVal) latestDeviceGroupsByDev.set(dId, gVal);
          }
          if (!latestUnitsByDev.has(dId)) {
            const uVal = normalizeColVal(mc.units);
            if (uVal) latestUnitsByDev.set(dId, uVal);
          }
          if (!latestFeedbackByDev.has(dId)) {
            const fVal = normalizeColVal(mc.feedback);
            if (fVal) latestFeedbackByDev.set(dId, fVal);
          }
          if (!latestAlarmByDev.has(dId)) {
            const aVal = normalizeColVal(mc.alarm);
            if (aVal) latestAlarmByDev.set(dId, aVal);
          }
          if (!latestIconByDev.has(dId)) {
            const iVal = normalizeColVal(mc.icon);
            if (iVal) latestIconByDev.set(dId, iVal);
          }
        }
      } catch {
        // ignore
      }

      const normalizedRows = rows.map((r) => {
        const dId = Number(r.device_id);
        const normMeter = normalizeColVal(r.meter) || latestMeterByDev.get(dId) || null;
        const normControl = normalizeColVal(r.control) || latestControlByDev.get(dId) || null;
        const normSetup = normalizeColVal(r.setup) || latestSetupByDev.get(dId) || null;
        const normTimer = normalizeColVal(r.timer) || latestTimerByDev.get(dId) || null;
        const normDeviceGroups = normalizeColVal(r.device_groups) || latestDeviceGroupsByDev.get(dId) || null;
        const normUnits = normalizeColVal(r.units) || latestUnitsByDev.get(dId) || null;
        const normFeedback = normalizeColVal(r.feedback) || latestFeedbackByDev.get(dId) || null;
        const normAlarm = normalizeColVal(r.alarm) || latestAlarmByDev.get(dId) || null;
        const normIcon = normalizeColVal(r.icon) || latestIconByDev.get(dId) || null;
        return {
          ...r,
          meter: normMeter,
          control: normControl,
          setup: normSetup,
          timer: normTimer,
          device_groups: normDeviceGroups,
          units: normUnits,
          feedback: normFeedback,
          alarm: normAlarm,
          icon: normIcon
        };
      });

      res.json({ success: true, count: normalizedRows.length, data: normalizedRows });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 8.1. Cập nhật cột note trong bảng telemetry_data theo device_id
  router.put('/telemetry-data/:deviceId/note', requireStaff, async (req, res) => {
    const { deviceId } = req.params;
    const { note } = req.body;
    try {
      await ensureIotTables();
      await pool.query('UPDATE telemetry_data SET note = ? WHERE device_id = ?', [
        note !== undefined && note !== null ? String(note) : null,
        Number(deviceId)
      ]);
      res.json({ success: true, message: 'Đã lưu ghi chú vào bảng telemetry_data thành công', device_id: Number(deviceId), note });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 8.1b. Cập nhật cột meter, control, setup, timer, alarm, icon và device_groups trong bảng telemetry_data theo device_id
  router.put('/telemetry-data/:deviceId/meter-control', requireStaff, async (req, res) => {
    const { deviceId } = req.params;
    const { meter, control, setup, timer, alarm, icon, device_groups, units, feedback, remove_channels, device_ids } = req.body || {};
    try {
      await ensureIotTables();
      const targetIds = Array.isArray(device_ids) && device_ids.length > 0
        ? device_ids.map((id) => Number(id)).filter((n) => !Number.isNaN(n) && n > 0)
        : [Number(deviceId)].filter((n) => !Number.isNaN(n) && n > 0);
      if (targetIds.length === 0) {
        return res.status(400).json({ success: false, message: 'Thiếu deviceId hợp lệ' });
      }
      const normalizeInputVal = (val) => {
        if (val === null || val === undefined) return null;
        if (typeof val === 'object') {
          try {
            const s = JSON.stringify(val);
            return s && s !== '{}' && s !== '[]' && s !== 'null' ? s : null;
          } catch {
            return null;
          }
        }
        const trimmed = String(val).trim();
        if (
          !trimmed ||
          trimmed === '[object Object]' ||
          trimmed === 'null' ||
          trimmed === 'undefined' ||
          trimmed === '{}' ||
          trimmed === '[]'
        ) {
          return null;
        }
        return trimmed;
      };
      const setClauses = [];
      const values = [];
      if (meter !== undefined) {
        setClauses.push('meter = ?');
        values.push(normalizeInputVal(meter));
      }
      if (control !== undefined) {
        setClauses.push('control = ?');
        values.push(normalizeInputVal(control));
      }
      if (setup !== undefined) {
        setClauses.push('setup = ?');
        values.push(normalizeInputVal(setup));
      }
      if (timer !== undefined) {
        setClauses.push('timer = ?');
        values.push(normalizeInputVal(timer));
      }
      if (device_groups !== undefined) {
        setClauses.push('device_groups = ?');
        values.push(normalizeInputVal(device_groups));
      }
      if (units !== undefined) {
        setClauses.push('units = ?');
        values.push(normalizeInputVal(units));
      }
      if (feedback !== undefined) {
        setClauses.push('feedback = ?');
        values.push(normalizeInputVal(feedback));
      }
      if (alarm !== undefined) {
        setClauses.push('alarm = ?');
        values.push(normalizeInputVal(alarm));
      }
      if (icon !== undefined) {
        setClauses.push('icon = ?');
        values.push(normalizeInputVal(icon));
      }
      if (setClauses.length > 0) {
        // Đảm bảo mỗi thiết bị đều đã có ít nhất 1 hàng khởi tạo trong telemetry_data trước khi UPDATE
        for (const tid of targetIds) {
          const [existingTele] = await pool.query(
            'SELECT id FROM telemetry_data WHERE device_id = ? LIMIT 1',
            [tid]
          );
          if (!existingTele || existingTele.length === 0) {
            await pool.query(
              'INSERT INTO telemetry_data (device_id, `show`, meter, control, setup, timer, device_groups, units, feedback, alarm, icon, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())',
              [tid, '{}', null, null, null, null, null, null, null, null, null]
            );
          }
        }
        setClauses.push('recorded_at = recorded_at');
        const placeholders = targetIds.map(() => '?').join(',');
        await pool.query(
          `UPDATE telemetry_data SET ${setClauses.join(', ')} WHERE device_id IN (${placeholders})`,
          [...values, ...targetIds]
        );
      }
      // Nếu có danh sách kênh cần xoá hẳn khỏi show (VD khi xoá Nhóm kèm toàn bộ thiết bị trong nhóm)
      if (Array.isArray(remove_channels) && remove_channels.length > 0 && targetIds.length > 0) {
        const removeSet = new Set(
          remove_channels
            .map((c) => String(c || '').trim().toLowerCase())
            .filter((c) => /^m\d+$/i.test(c))
        );
        if (removeSet.size > 0) {
          const stripKeys = (rawVal) => {
            if (!rawVal) return rawVal;
            try {
              const obj = typeof rawVal === 'string' ? JSON.parse(rawVal) : { ...rawVal };
              if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return rawVal;
              let changed = false;
              Object.keys(obj).forEach((k) => {
                if (removeSet.has(k.toLowerCase())) {
                  delete obj[k];
                  changed = true;
                }
              });
              if (obj.measurements && typeof obj.measurements === 'object') {
                Object.keys(obj.measurements).forEach((k) => {
                  if (removeSet.has(k.toLowerCase())) {
                    delete obj.measurements[k];
                    changed = true;
                  }
                });
              }
              return changed ? JSON.stringify(obj) : null;
            } catch {
              return null;
            }
          };
          const placeholders = targetIds.map(() => '?').join(',');
          const [teleRows] = await pool.query(
            `SELECT id, \`show\` FROM telemetry_data WHERE device_id IN (${placeholders})`,
            targetIds
          );
          for (const tr of teleRows || []) {
            const nextShow = stripKeys(tr.show);
            if (nextShow !== null) {
              await pool.query(
                'UPDATE telemetry_data SET `show` = ?, recorded_at = recorded_at WHERE id = ?',
                [nextShow, tr.id]
              );
            }
          }
        }
      }
      res.json({
        success: true,
        message: 'Đã lưu cột meter / control / setup / timer / alarm / icon / device_groups / units / feedback vào bảng telemetry_data thành công',
        device_ids: targetIds,
        meter: meter !== undefined ? normalizeInputVal(meter) : undefined,
        control: control !== undefined ? normalizeInputVal(control) : undefined,
        setup: setup !== undefined ? normalizeInputVal(setup) : undefined,
        timer: timer !== undefined ? normalizeInputVal(timer) : undefined,
        alarm: alarm !== undefined ? normalizeInputVal(alarm) : undefined,
        icon: icon !== undefined ? normalizeInputVal(icon) : undefined,
        device_groups: device_groups !== undefined ? normalizeInputVal(device_groups) : undefined,
        units: units !== undefined ? normalizeInputVal(units) : undefined,
        feedback: feedback !== undefined ? normalizeInputVal(feedback) : undefined
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 8.1c. Đồng bộ khởi tạo hàng trống telemetry_data cho các thiết bị đã tồn tại trong bảng devices nhưng chưa có dữ liệu
  router.post('/telemetry-data/init-missing', requireStaff, async (_req, res) => {
    try {
      await ensureIotTables();
      const [missingDevs] = await pool.query(`
        SELECT d.device_id
        FROM devices d
        LEFT JOIN telemetry_data t ON t.device_id = d.device_id
        WHERE t.id IS NULL
      `);
      let created = 0;
      for (const row of missingDevs) {
        const devId = Number(row.device_id);
        if (devId > 0) {
          await pool.query(
            'INSERT INTO telemetry_data (device_id, `show`, meter, control, setup, timer, recorded_at) VALUES (?, ?, ?, ?, ?, ?, NOW())',
            [devId, '{}', null, null, null, null]
          );
          created++;
        }
      }
      res.json({
        success: true,
        created,
        message: created > 0
          ? `Đã đồng bộ khởi tạo ${created} thiết bị chưa có kênh sang bảng vận hành`
          : 'Tất cả thiết bị trong danh mục dự án đều đã có mặt trên bảng vận hành'
      });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 8.2. Xoá hàng dữ liệu trong bảng telemetry_data theo device_id
  router.delete('/telemetry-data/:deviceId', requireStaff, async (req, res) => {
    const { deviceId } = req.params;
    try {
      await ensureIotTables();
      await pool.query('DELETE FROM telemetry_data WHERE device_id = ?', [Number(deviceId)]);
      res.json({ success: true, message: 'Đã xoá hàng tương ứng trong bảng telemetry_data thành công', device_id: Number(deviceId) });
    } catch (err) {
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // ============================================================
  // QUẢN LÝ VẬT TƯ & KHO HÀNG (Bảng storage)
  // ============================================================
  async function ensureStorageTable() {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS storage (
        id INT AUTO_INCREMENT PRIMARY KEY,
        device_code VARCHAR(100) NOT NULL,
        name VARCHAR(255) NOT NULL,
        quantity INT NOT NULL DEFAULT 1,
        quantity_out INT DEFAULT 0,
        quantity_remain INT DEFAULT 0,
        time DATETIME DEFAULT CURRENT_TIMESTAMP,
        time_in DATETIME NULL,
        time_out DATETIME NULL,
        status VARCHAR(50) DEFAULT '1'
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    try {
      const [cols] = await pool.query('SHOW COLUMNS FROM storage');
      const colNames = cols.map((c) => c.Field);
      if (colNames.includes('type')) {
        await pool.query('ALTER TABLE storage DROP COLUMN `type`');
      }
      if (colNames.includes('unit')) {
        await pool.query('ALTER TABLE storage DROP COLUMN `unit`');
      }
      // Đổi tên cột từ dấu gạch nối sang dấu gạch dưới (chuẩn SQL)
      if (colNames.includes('time-in')) {
        await pool.query('ALTER TABLE storage CHANGE COLUMN `time-in` time_in DATETIME NULL');
      } else if (!colNames.includes('time_in')) {
        await pool.query('ALTER TABLE storage ADD COLUMN time_in DATETIME NULL');
      }
      if (colNames.includes('time-out')) {
        await pool.query('ALTER TABLE storage CHANGE COLUMN `time-out` time_out DATETIME NULL');
      } else if (!colNames.includes('time_out')) {
        await pool.query('ALTER TABLE storage ADD COLUMN time_out DATETIME NULL');
      }
      if (colNames.includes('quantity-out')) {
        await pool.query('ALTER TABLE storage CHANGE COLUMN `quantity-out` quantity_out INT DEFAULT 0');
      } else if (!colNames.includes('quantity_out')) {
        await pool.query('ALTER TABLE storage ADD COLUMN quantity_out INT DEFAULT 0');
      }
      if (colNames.includes('quantity-remain')) {
        await pool.query('ALTER TABLE storage CHANGE COLUMN `quantity-remain` quantity_remain INT DEFAULT 0');
      } else if (!colNames.includes('quantity_remain')) {
        await pool.query('ALTER TABLE storage ADD COLUMN quantity_remain INT DEFAULT 0');
      }
      if (colNames.includes('price')) {
        await pool.query('ALTER TABLE storage DROP COLUMN `price`');
      }
      if (colNames.includes('total')) {
        await pool.query('ALTER TABLE storage DROP COLUMN `total`');
      }
      if (colNames.includes('invoice')) {
        await pool.query('ALTER TABLE storage DROP COLUMN `invoice`');
      }
    } catch (migrErr) {
      console.warn('Lỗi kiểm tra cột storage:', migrErr.message);
    }
  }

  // 1. Lấy danh sách vật tư kho (yêu cầu Nhân sự/Admin)
  router.get('/storage', requireStaff, async (req, res) => {
    try {
      await ensureStorageTable();
      await pool.query(`
        UPDATE storage s
        SET 
          s.quantity_out = (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code))),
          s.quantity_remain = GREATEST(0, s.quantity - (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code)))),
          s.status = CASE 
            WHEN (s.quantity - (SELECT COUNT(*) FROM devices d WHERE UPPER(TRIM(d.device_code)) = UPPER(TRIM(s.device_code)))) > 0 THEN '1' 
            ELSE '2' 
          END
      `);
      const [rows] = await pool.query('SELECT *, time_in AS `time-in`, time_out AS `time-out`, quantity_out AS `quantity-out`, quantity_remain AS `quantity-remain` FROM storage ORDER BY id DESC');
      res.json({ success: true, data: rows });
    } catch (err) {
      console.error('Lỗi lấy danh sách storage:', err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 2. Thêm mới vật tư (Yêu cầu đăng nhập)
  router.post('/storage', authenticateToken, async (req, res) => {
    try {
      await ensureStorageTable();
      const { device_code, name, quantity, time } = req.body;
      if (!device_code || !name) {
        return res.status(400).json({ success: false, message: 'Vui lòng nhập Mã thiết bị và Tên vật tư' });
      }
      const devCode = device_code.trim().toUpperCase();
      const [devCountRows] = await pool.query(
        'SELECT COUNT(*) AS cnt FROM devices WHERE UPPER(TRIM(device_code)) = ?',
        [devCode]
      );
      const qtyOut = Number(devCountRows[0]?.cnt || 0);
      const qty = Number(quantity) || 1;
      const qtyRemain = Math.max(0, qty - qtyOut);
      const statusVal = qtyRemain > 0 ? '1' : '2';

      const rawTimeIn = req.body.time_in || req.body['time-in'] || time || null;
      const rawTimeOut = req.body.time_out || req.body['time-out'] || null;
      const parsedTimeIn = rawTimeIn ? new Date(rawTimeIn) : new Date();
      const parsedTimeOut = rawTimeOut ? new Date(rawTimeOut) : null;

      const [result] = await pool.query(`
        INSERT INTO storage (device_code, name, quantity, quantity_out, quantity_remain, time, time_in, time_out, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `, [
        devCode,
        name.trim(),
        qty,
        qtyOut,
        qtyRemain,
        parsedTimeIn,
        parsedTimeIn,
        parsedTimeOut,
        statusVal
      ]);

      res.json({ success: true, message: 'Đã thêm vật tư thành công', id: result.insertId });
    } catch (err) {
      console.error('Lỗi thêm vật tư storage:', err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 3. Sửa thông tin vật tư (Yêu cầu đăng nhập)
  router.put('/storage/:id', authenticateToken, async (req, res) => {
    try {
      await ensureStorageTable();
      const { id } = req.params;
      const { device_code, name, quantity } = req.body;
      const devCode = device_code.trim().toUpperCase();
      const [devCountRows] = await pool.query(
        'SELECT COUNT(*) AS cnt FROM devices WHERE UPPER(TRIM(device_code)) = ?',
        [devCode]
      );
      const qtyOut = Number(devCountRows[0]?.cnt || 0);
      const qty = Number(quantity) || 1;
      const qtyRemain = Math.max(0, qty - qtyOut);
      const statusVal = qtyRemain > 0 ? '1' : '2';

      const rawTimeIn = req.body.time_in !== undefined ? req.body.time_in : req.body['time-in'];
      const rawTimeOut = req.body.time_out !== undefined ? req.body.time_out : req.body['time-out'];
      const parsedTimeIn = rawTimeIn ? new Date(rawTimeIn) : null;
      const parsedTimeOut = rawTimeOut ? new Date(rawTimeOut) : null;

      await pool.query(`
        UPDATE storage SET
          device_code = ?,
          name = ?,
          quantity = ?,
          quantity_out = ?,
          quantity_remain = ?,
          status = ?,
          time_in = ?,
          time_out = ?
        WHERE id = ?
      `, [
        devCode,
        name.trim(),
        qty,
        qtyOut,
        qtyRemain,
        statusVal,
        parsedTimeIn,
        parsedTimeOut,
        id
      ]);

      res.json({ success: true, message: 'Đã cập nhật thông tin vật tư thành công' });
    } catch (err) {
      console.error('Lỗi cập nhật vật tư storage:', err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // 4. Xóa vật tư khỏi kho (Yêu cầu đăng nhập)
  router.delete('/storage/:id', authenticateToken, async (req, res) => {
    try {
      await ensureStorageTable();
      const { id } = req.params;
      await pool.query('DELETE FROM storage WHERE id = ?', [id]);
      res.json({ success: true, message: 'Đã xóa vật tư khỏi kho' });
    } catch (err) {
      console.error('Lỗi xóa vật tư storage:', err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // Kiểm tra phiên bản mới của AAA_Software
  router.get('/software-version', async (req, res) => {
    try {
      const version = readPackageVersion();
      const meta = readBuildMeta();
      const webMtime = getLatestDirMtime(path.join(WEB_ROOT, 'src'));
      const softMtime = getLatestDirMtime(path.join(SOFTWARE_ROOT, 'src'));
      const latestSourceMtime = Math.max(webMtime, softMtime);
      const webGitHead = await getGitHead(WEB_ROOT);

      let hasUpdate = false;
      if (!meta) {
        hasUpdate = true;
      } else {
        const mtimeChanged = latestSourceMtime > (Number(meta.sourceMtime) || 0) + 1500;
        const gitChanged = Boolean(webGitHead && meta.gitHead && webGitHead !== meta.gitHead);
        hasUpdate = mtimeChanged || gitChanged;
      }

      res.json({
        success: true,
        hasUpdate,
        version: meta?.version || version,
        builtAt: meta?.builtAt || null,
        latestSourceMtime,
        webGitHead
      });
    } catch (err) {
      res.status(500).json({ success: false, hasUpdate: false, version: readPackageVersion(), message: err.message });
    }
  });

  // Tự động tải đồng bộ code mới nhất và build lại AAA_Software
  router.post('/software-update', async (req, res) => {
    try {
      const metaBefore = readBuildMeta();
      const webMtimeBefore = getLatestDirMtime(path.join(WEB_ROOT, 'src'));
      const softMtimeBefore = getLatestDirMtime(path.join(SOFTWARE_ROOT, 'src'));
      const latestBefore = Math.max(webMtimeBefore, softMtimeBefore);
      const gitBefore = await getGitHead(WEB_ROOT);
      const hadUpdate =
        !metaBefore ||
        latestBefore > (Number(metaBefore.sourceMtime) || 0) + 1500 ||
        Boolean(gitBefore && metaBefore.gitHead && gitBefore !== metaBefore.gitHead);

      if (fs.existsSync(WEB_ROOT)) {
        try {
          await execAsync('git pull --rebase --autostash', { cwd: WEB_ROOT, timeout: 15000 });
        } catch {
          // ignore offline
        }
        syncDirRecursive(path.join(WEB_ROOT, 'src/pages'), path.join(SOFTWARE_ROOT, 'src/pages'));
        syncDirRecursive(path.join(WEB_ROOT, 'src/components/dashboard'), path.join(SOFTWARE_ROOT, 'src/components/dashboard'));
        syncDirRecursive(path.join(WEB_ROOT, 'src/components/employee'), path.join(SOFTWARE_ROOT, 'src/components/employee'));
      }

      let nextVersion = readPackageVersion();
      try {
        const pkg = JSON.parse(fs.readFileSync(PKG_PATH, 'utf-8'));
        const parts = String(pkg.version || '1.0.0').split('.').map((n) => Number(n) || 0);
        if (hadUpdate) {
          parts[2] = (parts[2] || 0) + 1;
          nextVersion = `${parts[0] || 1}.${parts[1] || 0}.${parts[2]}`;
          pkg.version = nextVersion;
          fs.writeFileSync(PKG_PATH, JSON.stringify(pkg, null, 2) + '\n', 'utf-8');
        }
      } catch {}

      await execAsync('npm run build', { cwd: SOFTWARE_ROOT, timeout: 120000 });

      const webMtimeAfter = getLatestDirMtime(path.join(WEB_ROOT, 'src'));
      const softMtimeAfter = getLatestDirMtime(path.join(SOFTWARE_ROOT, 'src'));
      const latestSourceMtime = Math.max(webMtimeAfter, softMtimeAfter, Date.now());
      const webGitHead = await getGitHead(WEB_ROOT);

      const newMeta = {
        version: nextVersion,
        builtAt: new Date().toISOString(),
        sourceMtime: latestSourceMtime,
        gitHead: webGitHead
      };

      try {
        fs.mkdirSync(path.dirname(PUBLIC_META_PATH), { recursive: true });
        fs.writeFileSync(PUBLIC_META_PATH, JSON.stringify(newMeta, null, 2), 'utf-8');
      } catch {}
      try {
        fs.mkdirSync(path.dirname(DIST_META_PATH), { recursive: true });
        fs.writeFileSync(DIST_META_PATH, JSON.stringify(newMeta, null, 2), 'utf-8');
      } catch {}

      res.json({
        success: true,
        hasUpdate: false,
        version: nextVersion,
        builtAt: newMeta.builtAt,
        message: `Bạn đang sử dụng phiên bản v.${nextVersion} mới nhất`
      });
    } catch (err) {
      res.status(500).json({ success: false, hasUpdate: true, version: readPackageVersion(), message: err.message });
    }
  });

  // =========================================================================
  // API SANDBOX LAB (DashLab / EmployLab): Tương tác MQTT 2 chiều với IoTGateway thật
  // Không tạo dự án, không trừ kho vật tư, không ghi rác vào bảng telemetry_data
  // =========================================================================
  router.get('/lab-sandbox/devices', requireStaff, (_req, res) => {
    res.json({ success: true, data: listSandboxDevices() });
  });

  router.post('/lab-sandbox/register', requireStaff, (req, res) => {
    const code = registerSandboxDevice(req.body?.device_code);
    if (!code) {
      return res.status(400).json({
        success: false,
        message: 'Mã thiết bị Sandbox không hợp lệ (tối thiểu 2 ký tự A-Z, 0-9, _, -)'
      });
    }
    res.json({
      success: true,
      device_code: code,
      devices: listSandboxDevices(),
      topics: {
        publish: `3ahome/telemetry/${code}`,
        publish_lab: `3ahome/lab/${code}`,
        subscribe_cmd: `3ahome/telemetry/${code}/cmd/#`
      }
    });
  });

  router.delete('/lab-sandbox/register/:deviceCode', requireStaff, (req, res) => {
    unregisterSandboxDevice(req.params.deviceCode);
    res.json({ success: true, devices: listSandboxDevices() });
  });

  router.post('/lab-sandbox/command', requireStaff, (req, res) => {
    try {
      const { device_code, channel, value, mqtt_published } = req.body || {};
      const formattedDevCode = registerSandboxDevice(device_code);
      const formattedChannel = String(channel || 'm1')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_]/g, '');
      const numericValue = Number(value);

      if (!formattedDevCode || !formattedChannel || Number.isNaN(numericValue)) {
        return res.status(400).json({
          success: false,
          message: 'Thiếu thông tin device_code, channel hoặc giá trị number không hợp lệ'
        });
      }

      const cmdTopic = `3ahome/telemetry/${formattedDevCode}/cmd/${formattedChannel}`;
      const jsonCmdTopic = `3ahome/telemetry/${formattedDevCode}/cmd`;
      const labCmdTopic = `3ahome/lab/${formattedDevCode}/cmd/${formattedChannel}`;

      if (typeof publishMqttCommand === 'function') {
        publishMqttCommand(cmdTopic, numericValue, Boolean(mqtt_published));
        publishMqttCommand(jsonCmdTopic, { [formattedChannel]: numericValue }, false);
        publishMqttCommand(labCmdTopic, numericValue, true);
      }

      const now = new Date();
      const pad2 = (n) => String(n).padStart(2, '0');
      const recordedAt = `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())} ${pad2(now.getHours())}:${pad2(now.getMinutes())}:${pad2(now.getSeconds())}`;

      if (typeof broadcastWs === 'function') {
        broadcastWs({
          type: 'LAB_SANDBOX_TELEMETRY',
          device_code: formattedDevCode,
          topic: cmdTopic,
          is_control_command: true,
          control_channel: formattedChannel,
          control_value: numericValue,
          show: { [formattedChannel]: numericValue },
          recorded_at: recordedAt
        });
      }

      console.log(
        `🧪 [Lab Sandbox CMD] Xuất lệnh MQTT [${cmdTopic}] = ${numericValue} (không ghi DB)`
      );

      res.json({
        success: true,
        sandbox: true,
        device_code: formattedDevCode,
        channel: formattedChannel,
        value: numericValue,
        topic: cmdTopic,
        recorded_at: recordedAt
      });
    } catch (err) {
      console.error('❌ Lỗi /api/lab-sandbox/command:', err);
      res.status(500).json({ success: false, message: err.message });
    }
  });

  // =========================================================================
  // API ĐIỀU KHIỂN THIẾT BỊ TỪ APP MOBILE (Publish MQTT + Cập nhật telemetry_data)
  // Topic: 3ahome/telemetry/<device_code>/cmd/<channel> | Payload: number (0/1 hoặc 0..50)
  // =========================================================================
  router.post('/device-control', authenticateToken, async (req, res) => {
    try {
      const { device_code, channel, value, mqtt_published } = req.body || {};
      const formattedDevCode = String(device_code || '').trim().toUpperCase().replace(/[^A-Z0-9_\-]/g, '');
      const formattedChannel = String(channel || 'm1').trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
      const numericValue = Number(value);

      if (!formattedDevCode || !formattedChannel || Number.isNaN(numericValue)) {
        return res.status(400).json({
          success: false,
          message: 'Thiếu thông tin device_code, channel hoặc giá trị number không hợp lệ'
        });
      }

      const cmdTopic = `3ahome/telemetry/${formattedDevCode}/cmd/${formattedChannel}`;
      const jsonCmdTopic = `3ahome/telemetry/${formattedDevCode}/cmd`;

      // 1. Tra cứu thiết bị & Gateway quản lý thiết bị này trong bảng devices / gateways
      const [devRows] = await pool.query(
        `SELECT d.device_id, g.gateway_sn, g.location_id
         FROM devices d
         LEFT JOIN gateways g ON d.gateway_id = g.gateway_id
         WHERE d.device_code = ?
         LIMIT 1`,
        [formattedDevCode]
      );

      let devId = devRows.length > 0 ? devRows[0].device_id : null;
      const targetLocationId =
        devRows.length > 0 && devRows[0].location_id != null ? Number(devRows[0].location_id) : null;

      // Bảo vệ đa khách hàng: tài khoản khách hàng chỉ được điều khiển thiết bị thuộc dự án của chính mình
      if (req.user && req.user.role === 'customer') {
        if (!devId || targetLocationId === null || targetLocationId !== Number(req.user.id)) {
          return res.status(403).json({
            success: false,
            message: 'Bạn không có quyền điều khiển thiết bị thuộc dự án khác.'
          });
        }
      }
      const gatewaySn =
        devRows.length > 0 && devRows[0].gateway_sn
          ? String(devRows[0].gateway_sn).trim().toUpperCase()
          : '';

      // 2. Publish lệnh điều khiển xuống Gateway:
      // - Topic đơn kênh dạng số: 3ahome/telemetry/<DEVICE_CODE>/cmd/<mX>
      // - Topic JSON theo thiết bị: 3ahome/telemetry/<DEVICE_CODE>/cmd
      // - Topic JSON gộp theo Gateway (nếu Gateway quản lý nhiều Slave trên 1 kết nối): 3ahome/gw/<GATEWAY_SN>/cmd
      if (typeof publishMqttCommand === 'function') {
        publishMqttCommand(cmdTopic, numericValue, Boolean(mqtt_published));
        publishMqttCommand(jsonCmdTopic, { [formattedChannel]: numericValue }, false);
        if (gatewaySn && gatewaySn !== 'CHƯA_GÁN') {
          publishMqttCommand(
            `3ahome/gw/${gatewaySn}/cmd`,
            {
              device_code: formattedDevCode,
              channel: formattedChannel,
              value: numericValue,
              [formattedChannel]: numericValue
            },
            false
          );
        }
      }

      if (!devId) {
        let targetGwId = null;
        const [fallbackGws] = await pool.query(
          'SELECT gateway_id FROM gateways ORDER BY gateway_id ASC LIMIT 1'
        );
        if (fallbackGws.length > 0) {
          targetGwId = fallbackGws[0].gateway_id;
        } else {
          const [insDefaultGw] = await pool.query(
            "INSERT INTO gateways (gateway_sn, status, last_seen) VALUES ('GW_DEFAULT', 'online', NOW())"
          );
          targetGwId = insDefaultGw.insertId;
        }
        const [insDev] = await pool.query(
          'INSERT INTO devices (gateway_id, device_code, device_name, floor) VALUES (?, ?, ?, ?)',
          [targetGwId, formattedDevCode, `Thiết bị ${formattedDevCode}`, 'Khu vực chính']
        );
        devId = insDev.insertId;
      }

      if (devId) {
        const [latestRows] = await pool.query(
          'SELECT id, `show`, meter, control, setup, timer, device_groups, units, feedback, alarm, icon, recorded_at FROM telemetry_data WHERE device_id = ? ORDER BY id DESC LIMIT 20',
          [devId]
        );

        let showObj = {};
        let existingMeter = null;
        let existingControl = null;
        let existingSetup = null;
        let existingTimer = null;
        let existingDeviceGroups = null;
        let existingUnits = null;
        let existingFeedback = null;
        let existingAlarm = null;
        let existingIcon = null;

        if (latestRows.length > 0) {
          for (const row of latestRows) {
            if (!existingMeter && row.meter !== null && row.meter !== undefined) {
              const s = typeof row.meter === 'object' ? JSON.stringify(row.meter) : String(row.meter).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingMeter = s;
            }
            if (!existingControl && row.control !== null && row.control !== undefined) {
              const s = typeof row.control === 'object' ? JSON.stringify(row.control) : String(row.control).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingControl = s;
            }
            if (!existingSetup && row.setup !== null && row.setup !== undefined) {
              const s = typeof row.setup === 'object' ? JSON.stringify(row.setup) : String(row.setup).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingSetup = s;
            }
            if (!existingTimer && row.timer !== null && row.timer !== undefined) {
              const s = typeof row.timer === 'object' ? JSON.stringify(row.timer) : String(row.timer).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingTimer = s;
            }
            if (!existingDeviceGroups && row.device_groups !== null && row.device_groups !== undefined) {
              const s = typeof row.device_groups === 'object' ? JSON.stringify(row.device_groups) : String(row.device_groups).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingDeviceGroups = s;
            }
            if (!existingUnits && row.units !== null && row.units !== undefined) {
              const s = typeof row.units === 'object' ? JSON.stringify(row.units) : String(row.units).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingUnits = s;
            }
            if (!existingFeedback && row.feedback !== null && row.feedback !== undefined) {
              const s = typeof row.feedback === 'object' ? JSON.stringify(row.feedback) : String(row.feedback).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingFeedback = s;
            }
            if (!existingAlarm && row.alarm !== null && row.alarm !== undefined) {
              const s = typeof row.alarm === 'object' ? JSON.stringify(row.alarm) : String(row.alarm).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingAlarm = s;
            }
            if (!existingIcon && row.icon !== null && row.icon !== undefined) {
              const s = typeof row.icon === 'object' ? JSON.stringify(row.icon) : String(row.icon).trim();
              if (s && s !== '{}' && s !== '[]' && s !== 'null') existingIcon = s;
            }
            try {
              const parsedShow =
                row.show && typeof row.show === 'string'
                  ? JSON.parse(row.show)
                  : row.show && typeof row.show === 'object'
                  ? row.show
                  : null;
              if (parsedShow && typeof parsedShow === 'object') {
                Object.entries(parsedShow).forEach(([rk, rv]) => {
                  const lk = String(rk || '').trim().toLowerCase();
                  if (lk && !(lk in showObj) && rv !== null && rv !== undefined && String(rv).trim() !== '') {
                    showObj[lk] = rv;
                  }
                });
              }
            } catch {}
          }
        }

        showObj[formattedChannel] = numericValue;

        const showJsonStr = JSON.stringify(showObj);

        if (latestRows.length > 0) {
          await pool.query(
            'UPDATE telemetry_data SET `show` = ?, recorded_at = recorded_at WHERE id = ?',
            [showJsonStr, latestRows[0].id]
          );
        } else {
          await pool.query(
            'INSERT INTO telemetry_data (device_id, `show`, meter, control, setup, timer, device_groups, units, feedback, alarm, icon, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())',
            [devId, showJsonStr, existingMeter, existingControl, existingSetup, existingTimer, existingDeviceGroups, existingUnits, existingFeedback, existingAlarm, existingIcon]
          );
        }

        if (typeof broadcastWs === 'function') {
          broadcastWs({
            type: 'TELEMETRY_DATA_SAVED',
            device_id: devId,
            device_code: formattedDevCode,
            location_id: targetLocationId,
            topic: cmdTopic,
            is_control_command: true,
            control_channel: formattedChannel,
            control_value: numericValue,
            show: showObj,
            measurements: showObj,
            meter: existingMeter,
            control: existingControl,
            setup: existingSetup,
            timer: existingTimer,
            device_groups: existingDeviceGroups,
            units: existingUnits,
            feedback: existingFeedback,
            alarm: existingAlarm,
            icon: existingIcon,
            recorded_at: latestRows.length > 0 && latestRows[0].recorded_at
              ? latestRows[0].recorded_at
              : new Date().toISOString()
          });
        }
      }

      console.log(`🎛️ [Device Control] Đã xuất lệnh MQTT [${cmdTopic}] & [${jsonCmdTopic}] = ${numericValue}`);
      return res.json({
        success: true,
        topic: cmdTopic,
        json_topic: jsonCmdTopic,
        device_code: formattedDevCode,
        channel: formattedChannel,
        value: numericValue
      });
    } catch (err) {
      console.error('❌ Lỗi API /api/device-control:', err.message);
      return res.status(500).json({
        success: false,
        message: 'Không thể gửi lệnh điều khiển thiết bị',
        error: err.message
      });
    }
  });

  // Tiếp nhận yêu cầu xóa tài khoản & dữ liệu cá nhân (Tuân thủ Apple App Store 5.1.1(v) & Google Play Account Deletion Policy)
  let isAccountDeletionTableReady = false;
  async function ensureAccountDeletionTable() {
    if (isAccountDeletionTableReady) return;
    try {
      await pool.query(`
        CREATE TABLE IF NOT EXISTS account_deletion_requests (
          id INT AUTO_INCREMENT PRIMARY KEY,
          email VARCHAR(150) NOT NULL,
          customer_name VARCHAR(150) DEFAULT '',
          location_name VARCHAR(200) DEFAULT '',
          platform VARCHAR(50) DEFAULT 'Mobile',
          reason VARCHAR(255) DEFAULT 'Người dùng gửi yêu cầu xóa tài khoản từ ứng dụng Smart IOT',
          status VARCHAR(50) DEFAULT 'PENDING',
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
      `);
      isAccountDeletionTableReady = true;
    } catch (err) {
      console.warn('Lỗi kiểm tra bảng account_deletion_requests:', err.message);
    }
  }

  router.post('/account-deletion-request', async (req, res) => {
    const email = String(req.body?.email || '').trim();
    const customerName = String(req.body?.customer_name || req.body?.customerName || 'Khách hàng Smart IOT').trim();
    const locationName = String(req.body?.location_name || req.body?.locationName || '').trim();
    const platform = String(req.body?.platform || 'Mobile').trim();
    const reason = String(
      req.body?.reason || 'Người dùng gửi yêu cầu xóa tài khoản trực tiếp trên ứng dụng di động Smart IOT'
    ).trim();

    if (!email) {
      return res.status(400).json({
        success: false,
        message: 'Thiếu email tài khoản cần xóa'
      });
    }

    try {
      await ensureAccountDeletionTable();
      await pool.query(
        `INSERT INTO account_deletion_requests (email, customer_name, location_name, platform, reason, status)
         VALUES (?, ?, ?, ?, ?, 'PENDING')`,
        [email, customerName, locationName, platform, reason]
      );

      sendConsultNotificationMail({
        full_name: customerName,
        email,
        phone: 'N/A',
        type: `Yêu cầu xóa tài khoản (${platform})`,
        content: `Tài khoản: ${email} | Công trình: ${locationName || 'Chưa rõ'} | Lý do: ${reason}`,
        source: `Smart IOT App (${platform})`
      }).catch(() => {});

      return res.json({
        success: true,
        message: 'Đã ghi nhận yêu cầu xóa tài khoản trên máy chủ 3AHOME. Toàn bộ dữ liệu sẽ được xóa vĩnh viễn trong vòng 48 giờ làm việc.'
      });
    } catch (err) {
      return res.status(500).json({
        success: false,
        message: 'Lỗi ghi nhận yêu cầu xóa tài khoản',
        error: err.message
      });
    }
  });

  // Quản lý cấp phát & phê duyệt Offline License (Ed25519)
  router.use('/licenses', createLicenseRouter({ pool, requireStaff, requireAdmin }));

  return router;
}

