import express from 'express';
import {
  SUPPORTED_PROJECTS,
  buildLicFileObject,
  generateLicenseCode,
  getPublicKeyPem,
  inferProjectCodeFromMachineId,
  normalizeMachineId,
  normalizeProjectCode,
  signOfflineLicense,
  verifyOfflineLicense
} from '../services/licenseService.js';

function toMysqlDateTime(dateInput) {
  if (!dateInput) return null;
  const d = dateInput instanceof Date ? dateInput : new Date(dateInput);
  if (Number.isNaN(d.getTime())) return null;
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function computeExpiresAt(planType, durationDays, explicitExpiresAt) {
  if (planType === 'perpetual') return null;

  if (explicitExpiresAt) {
    const raw = String(explicitExpiresAt).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
      return new Date(`${raw}T23:59:59.000+07:00`);
    }
    const parsed = new Date(raw);
    if (!Number.isNaN(parsed.getTime())) return parsed;
  }

  const days = Math.max(1, Number(durationDays) || (planType === 'trial' ? 14 : 365));
  const d = new Date(Date.now() + days * 24 * 60 * 60 * 1000);
  d.setHours(23, 59, 59, 0);
  return d;
}

function sanitizeRowForRole(row, isAdmin) {
  const canExposeKey = isAdmin || row.status === 'active';
  const now = Date.now();
  const expiresMs = row.expires_at ? new Date(row.expires_at).getTime() : null;
  const isExpired = Boolean(row.status === 'active' && expiresMs && now > expiresMs);
  const remainingDays = expiresMs ? Math.ceil((expiresMs - now) / (24 * 60 * 60 * 1000)) : null;

  let features = {};
  try {
    features = row.features_json ? JSON.parse(row.features_json) : {};
  } catch {
    features = {};
  }

  return {
    id: row.id,
    license_code: row.license_code,
    project_code: row.project_code,
    project_name: row.project_name,
    customer_name: row.customer_name || '',
    customer_phone: row.customer_phone || '',
    machine_id: row.machine_id,
    plan_type: row.plan_type,
    duration_days: row.duration_days,
    issued_at: row.issued_at,
    expires_at: row.expires_at,
    features,
    license_key: canExposeKey ? row.license_key || '' : '',
    lic_file: canExposeKey && row.license_key ? buildLicFileObject(row) : null,
    status: row.status,
    effective_status: isExpired ? 'expired' : row.status,
    is_expired: isExpired,
    remaining_days: remainingDays,
    requested_by: row.requested_by || '',
    requested_by_id: row.requested_by_id || null,
    approved_by: row.approved_by || '',
    approved_by_id: row.approved_by_id || null,
    approved_at: row.approved_at || null,
    rejected_reason: row.rejected_reason || '',
    note: row.note || '',
    created_at: row.created_at,
    updated_at: row.updated_at
  };
}

export function createLicenseRouter({ pool, requireStaff, requireAdmin }) {
  const router = express.Router();
  let tableReady = false;

  async function ensureLicensesTable() {
    if (tableReady) return;
    await pool.query(`
      CREATE TABLE IF NOT EXISTS licenses (
        id INT AUTO_INCREMENT PRIMARY KEY,
        license_code VARCHAR(80) NOT NULL UNIQUE,
        project_code VARCHAR(80) NOT NULL,
        project_name VARCHAR(255) NOT NULL,
        customer_name VARCHAR(255) DEFAULT '',
        customer_phone VARCHAR(50) DEFAULT '',
        machine_id VARCHAR(120) NOT NULL,
        plan_type VARCHAR(30) NOT NULL DEFAULT 'term',
        duration_days INT DEFAULT NULL,
        issued_at DATETIME DEFAULT NULL,
        expires_at DATETIME DEFAULT NULL,
        features_json TEXT DEFAULT NULL,
        license_key TEXT DEFAULT NULL,
        status VARCHAR(30) NOT NULL DEFAULT 'pending',
        requested_by VARCHAR(255) DEFAULT '',
        requested_by_id INT DEFAULT NULL,
        approved_by VARCHAR(255) DEFAULT '',
        approved_by_id INT DEFAULT NULL,
        approved_at DATETIME DEFAULT NULL,
        rejected_reason VARCHAR(500) DEFAULT '',
        note TEXT DEFAULT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_licenses_project (project_code),
        INDEX idx_licenses_status (status),
        INDEX idx_licenses_machine (machine_id)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
    tableReady = true;
  }

  function isAdminUser(user) {
    return Boolean(user && (Number(user.authen) === 1 || user.role === 'admin'));
  }

  function getActorName(user) {
    return String(user?.full_name || user?.name || user?.gmail || user?.email || 'Nhân sự 3AHOME').trim();
  }

  // GET /api/licenses/meta — Thông tin dự án hỗ trợ & Public Key xác thực offline
  router.get('/meta', requireStaff, async (_req, res) => {
    try {
      await ensureLicensesTable();
      const [statsRows] = await pool.query(`
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_count,
          SUM(CASE WHEN status = 'active' AND (expires_at IS NULL OR expires_at >= NOW()) THEN 1 ELSE 0 END) AS active_count,
          SUM(CASE WHEN status = 'active' AND expires_at IS NOT NULL AND expires_at < NOW() THEN 1 ELSE 0 END) AS expired_count,
          SUM(CASE WHEN status = 'revoked' THEN 1 ELSE 0 END) AS revoked_count,
          SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) AS rejected_count
        FROM licenses
      `);

      const stats = statsRows[0] || {};
      res.json({
        success: true,
        projects: SUPPORTED_PROJECTS,
        publicKeyPem: getPublicKeyPem(),
        stats: {
          total: Number(stats.total) || 0,
          pending: Number(stats.pending_count) || 0,
          active: Number(stats.active_count) || 0,
          expired: Number(stats.expired_count) || 0,
          revoked: Number(stats.revoked_count) || 0,
          rejected: Number(stats.rejected_count) || 0
        }
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi tải thông tin license', error: err.message });
    }
  });

  // GET /api/licenses — Danh sách tất cả license / yêu cầu cấp license
  router.get('/', requireStaff, async (req, res) => {
    try {
      await ensureLicensesTable();
      const isAdmin = isAdminUser(req.user);
      const { status, project_code, q } = req.query;

      const conditions = [];
      const params = [];

      if (status && status !== 'all') {
        if (status === 'expired') {
          conditions.push(`status = 'active' AND expires_at IS NOT NULL AND expires_at < NOW()`);
        } else if (status === 'active') {
          conditions.push(`status = 'active' AND (expires_at IS NULL OR expires_at >= NOW())`);
        } else {
          conditions.push('status = ?');
          params.push(String(status));
        }
      }

      if (project_code && project_code !== 'all') {
        conditions.push('project_code = ?');
        params.push(normalizeProjectCode(project_code));
      }

      if (q && String(q).trim()) {
        const kw = `%${String(q).trim()}%`;
        conditions.push(
          '(license_code LIKE ? OR project_code LIKE ? OR project_name LIKE ? OR customer_name LIKE ? OR machine_id LIKE ? OR requested_by LIKE ?)'
        );
        params.push(kw, kw, kw, kw, kw, kw);
      }

      const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
      const [rows] = await pool.query(
        `SELECT * FROM licenses ${whereSql} ORDER BY FIELD(status, 'pending', 'active', 'rejected', 'revoked'), created_at DESC`,
        params
      );

      res.json({
        success: true,
        role: isAdmin ? 'admin' : 'employee',
        data: rows.map((r) => sanitizeRowForRole(r, isAdmin))
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi truy vấn danh sách license', error: err.message });
    }
  });

  // POST /api/licenses — Admin tạo & ký trực tiếp; Nhân viên tạo yêu cầu chờ duyệt (Hướng A)
  router.post('/', requireStaff, async (req, res) => {
    try {
      await ensureLicensesTable();
      const isAdmin = isAdminUser(req.user);
      const actorName = getActorName(req.user);
      const actorId = Number(req.user?.id) || null;

      const machineId = normalizeMachineId(req.body?.machine_id || req.body?.machineId);
      const rawProjectCode = req.body?.project_code || req.body?.projectCode || '';
      const projectCode = normalizeProjectCode(rawProjectCode) || inferProjectCodeFromMachineId(machineId);
      const matchedProject = SUPPORTED_PROJECTS.find((p) => p.code === projectCode);
      const projectName = String(
        req.body?.project_name || req.body?.projectName || matchedProject?.name || projectCode
      ).trim();
      const customerName = String(req.body?.customer_name || req.body?.customerName || '').trim();
      const customerPhone = String(req.body?.customer_phone || req.body?.customerPhone || '').trim();
      const rawPlan = String(req.body?.plan_type || req.body?.planType || 'term').trim().toLowerCase();
      const planType = ['trial', 'term', 'perpetual'].includes(rawPlan) ? rawPlan : 'term';
      const durationDays =
        planType === 'perpetual'
          ? null
          : Math.max(1, Number(req.body?.duration_days ?? req.body?.durationDays) || (planType === 'trial' ? 14 : 365));
      const explicitExpiresAt = req.body?.expires_at || req.body?.expiresAt || null;
      const note = String(req.body?.note || '').trim();
      const features =
        req.body?.features && typeof req.body.features === 'object'
          ? req.body.features
          : { fullHmi: true, schedule: true, energyReport: true };

      if (!projectCode) {
        return res.status(400).json({ success: false, message: 'Vui lòng chọn hoặc nhập mã dự án.' });
      }
      if (!machineId || machineId.length < 6) {
        return res.status(400).json({
          success: false,
          message: 'Vui lòng nhập Mã máy (Machine ID) hợp lệ lấy từ màn hình kích hoạt của dự án.'
        });
      }

      const licenseCode = generateLicenseCode(projectCode);
      const now = new Date();
      const expiresDate = computeExpiresAt(planType, durationDays, explicitExpiresAt);

      // Hướng A: Admin ký & cấp trực tiếp; Nhân viên tạo yêu cầu trạng thái pending (chưa ký key)
      if (isAdmin && req.body?.as_request !== true) {
        const { licenseKey } = signOfflineLicense({
          licenseCode,
          projectCode,
          projectName,
          customerName,
          machineId,
          planType,
          issuedAt: now,
          expiresAt: expiresDate,
          features
        });

        const [result] = await pool.query(
          `INSERT INTO licenses (
            license_code, project_code, project_name, customer_name, customer_phone,
            machine_id, plan_type, duration_days, issued_at, expires_at,
            features_json, license_key, status,
            requested_by, requested_by_id, approved_by, approved_by_id, approved_at, note
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)`,
          [
            licenseCode,
            projectCode,
            projectName,
            customerName,
            customerPhone,
            machineId,
            planType,
            durationDays,
            toMysqlDateTime(now),
            toMysqlDateTime(expiresDate),
            JSON.stringify(features),
            licenseKey,
            actorName,
            actorId,
            actorName,
            actorId,
            toMysqlDateTime(now),
            note
          ]
        );

        const [rows] = await pool.query('SELECT * FROM licenses WHERE id = ?', [result.insertId]);
        return res.status(201).json({
          success: true,
          message: `Đã tạo và ký License ${licenseCode} thành công!`,
          data: sanitizeRowForRole(rows[0], true)
        });
      }

      // Nhân viên gửi yêu cầu chờ Admin duyệt
      const [result] = await pool.query(
        `INSERT INTO licenses (
          license_code, project_code, project_name, customer_name, customer_phone,
          machine_id, plan_type, duration_days, issued_at, expires_at,
          features_json, license_key, status,
          requested_by, requested_by_id, note
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, NULL, 'pending', ?, ?, ?)`,
        [
          licenseCode,
          projectCode,
          projectName,
          customerName,
          customerPhone,
          machineId,
          planType,
          durationDays,
          toMysqlDateTime(expiresDate),
          JSON.stringify(features),
          actorName,
          actorId,
          note
        ]
      );

      const [rows] = await pool.query('SELECT * FROM licenses WHERE id = ?', [result.insertId]);
      return res.status(201).json({
        success: true,
        message: `Đã gửi yêu cầu cấp License ${licenseCode} thành công. Vui lòng chờ Quản trị viên duyệt!`,
        data: sanitizeRowForRole(rows[0], isAdmin)
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi tạo license', error: err.message });
    }
  });

  // POST /api/licenses/:id/approve — Admin duyệt yêu cầu & ký số Ed25519
  router.post('/:id/approve', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
    if (!id) return res.status(400).json({ success: false, message: 'ID không hợp lệ.' });

    try {
      await ensureLicensesTable();
      const [rows] = await pool.query('SELECT * FROM licenses WHERE id = ?', [id]);
      if (!rows.length) {
        return res.status(404).json({ success: false, message: 'Không tìm thấy yêu cầu license.' });
      }
      const item = rows[0];
      if (item.status === 'active' && item.license_key) {
        return res.status(400).json({ success: false, message: 'License này đã được duyệt và cấp khóa trước đó.' });
      }

      const rawPlan = String(req.body?.plan_type || item.plan_type || 'term').toLowerCase();
      const planType = ['trial', 'term', 'perpetual'].includes(rawPlan) ? rawPlan : 'term';
      const durationDays =
        planType === 'perpetual'
          ? null
          : Math.max(1, Number(req.body?.duration_days ?? item.duration_days) || (planType === 'trial' ? 14 : 365));
      const expiresDate = computeExpiresAt(
        planType,
        durationDays,
        req.body?.expires_at !== undefined ? req.body.expires_at : item.expires_at
      );
      const machineId = normalizeMachineId(req.body?.machine_id || item.machine_id);
      const note = req.body?.note !== undefined ? String(req.body.note).trim() : item.note || '';

      let features = {};
      try {
        features = item.features_json ? JSON.parse(item.features_json) : {};
      } catch {
        features = {};
      }

      const now = new Date();
      const { licenseKey } = signOfflineLicense({
        licenseCode: item.license_code,
        projectCode: item.project_code,
        projectName: item.project_name,
        customerName: item.customer_name,
        machineId,
        planType,
        issuedAt: now,
        expiresAt: expiresDate,
        features
      });

      const approverName = getActorName(req.user);
      const approverId = Number(req.user?.id) || null;

      await pool.query(
        `UPDATE licenses
         SET machine_id = ?, plan_type = ?, duration_days = ?,
             issued_at = ?, expires_at = ?, license_key = ?,
             status = 'active', approved_by = ?, approved_by_id = ?,
             approved_at = ?, rejected_reason = '', note = ?
         WHERE id = ?`,
        [
          machineId,
          planType,
          durationDays,
          toMysqlDateTime(now),
          toMysqlDateTime(expiresDate),
          licenseKey,
          approverName,
          approverId,
          toMysqlDateTime(now),
          note,
          id
        ]
      );

      const [updated] = await pool.query('SELECT * FROM licenses WHERE id = ?', [id]);
      res.json({
        success: true,
        message: `Đã duyệt và ký số thành công cho License ${item.license_code}!`,
        data: sanitizeRowForRole(updated[0], true)
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi duyệt license', error: err.message });
    }
  });

  // POST /api/licenses/:id/reject — Admin từ chối yêu cầu cấp license
  router.post('/:id/reject', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
    if (!id) return res.status(400).json({ success: false, message: 'ID không hợp lệ.' });

    try {
      await ensureLicensesTable();
      const reason = String(req.body?.reason || req.body?.rejected_reason || 'Không đủ điều kiện cấp phát').trim();
      const approverName = getActorName(req.user);
      const approverId = Number(req.user?.id) || null;

      const [result] = await pool.query(
        `UPDATE licenses
         SET status = 'rejected', rejected_reason = ?, approved_by = ?, approved_by_id = ?, approved_at = NOW()
         WHERE id = ? AND status = 'pending'`,
        [reason, approverName, approverId, id]
      );

      if (!result.affectedRows) {
        return res.status(404).json({ success: false, message: 'Không tìm thấy yêu cầu đang chờ duyệt.' });
      }

      const [updated] = await pool.query('SELECT * FROM licenses WHERE id = ?', [id]);
      res.json({
        success: true,
        message: 'Đã từ chối yêu cầu cấp license.',
        data: sanitizeRowForRole(updated[0], true)
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi từ chối license', error: err.message });
    }
  });

  // POST /api/licenses/:id/revoke — Admin thu hồi license đã cấp
  router.post('/:id/revoke', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
    if (!id) return res.status(400).json({ success: false, message: 'ID không hợp lệ.' });

    try {
      await ensureLicensesTable();
      const reason = String(req.body?.reason || 'Thu hồi bởi Quản trị viên').trim();
      const [result] = await pool.query(
        `UPDATE licenses SET status = 'revoked', rejected_reason = ? WHERE id = ?`,
        [reason, id]
      );
      if (!result.affectedRows) {
        return res.status(404).json({ success: false, message: 'Không tìm thấy license.' });
      }
      const [updated] = await pool.query('SELECT * FROM licenses WHERE id = ?', [id]);
      res.json({
        success: true,
        message: 'Đã thu hồi trạng thái license trên hệ thống quản lý.',
        data: sanitizeRowForRole(updated[0], true)
      });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi thu hồi license', error: err.message });
    }
  });

  // DELETE /api/licenses/:id — Admin xóa bản ghi license
  router.delete('/:id', requireAdmin, async (req, res) => {
    const id = Number(req.params.id);
    if (!id) return res.status(400).json({ success: false, message: 'ID không hợp lệ.' });

    try {
      await ensureLicensesTable();
      const [result] = await pool.query('DELETE FROM licenses WHERE id = ?', [id]);
      if (!result.affectedRows) {
        return res.status(404).json({ success: false, message: 'Không tìm thấy license cần xóa.' });
      }
      res.json({ success: true, message: 'Đã xóa bản ghi license.' });
    } catch (err) {
      res.status(500).json({ success: false, message: 'Lỗi xóa license', error: err.message });
    }
  });

  // POST /api/licenses/verify — Kiểm tra & giải mã nhanh 1 chuỗi license hoặc file .lic
  router.post('/verify', requireStaff, (req, res) => {
    const raw = req.body?.license_key || req.body?.licenseKey || req.body?.content || '';
    const result = verifyOfflineLicense(raw);
    res.json({ success: true, result });
  });

  return router;
}
