import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Duplex } from 'node:stream';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

import { pool } from '../src/config/db.js';
import { mailTransporter } from '../src/services/mailService.js';
import { createApiRouter } from '../src/routes/api.js';
import {
  authenticateMqttClient,
  authorizeMqttSubscribe,
  authorizeMqttPublish,
  shouldProcessBrokerPacket,
  handleIncomingMqttTelemetry
} from '../src/services/mqttIngestService.js';

const JWT_SECRET = process.env.JWT_SECRET || '3ahome_smart_iot_secret_jwt_key_2026';

/**
 * Bộ giả lập MySQL Stateful chuẩn thương mại cho kiểm thử tích hợp không phụ thuộc DB thật
 */
function createStatefulMysqlMock() {
  let seq = 100;
  const nextId = () => ++seq;
  const nowStr = () => '2026-11-09 00:30:00';

  const state = {
    forceOffline: false,
    executedSql: [],
    login: [
      {
        id: 1,
        time: nowStr(),
        full_name: 'Quản trị viên 3AHOME',
        room: 'Ban Giám Đốc',
        position: 'Admin',
        gmail: 'admin@3ahome.vn',
        password: bcrypt.hashSync('Admin@2026', 8),
        phone: '0901000111',
        authen: 1,
        state: 'active',
        last_online: nowStr()
      },
      {
        id: 2,
        time: nowStr(),
        full_name: 'Kỹ sư Vận hành',
        room: 'Phòng Kỹ thuật',
        position: 'Nhân viên',
        gmail: 'staff@3ahome.vn',
        password: 'StaffPlainPass',
        phone: '0902000222',
        authen: 2,
        state: 'active',
        last_online: nowStr()
      },
      {
        id: 3,
        time: nowStr(),
        full_name: 'Tài khoản Khóa',
        room: 'Phòng Kỹ thuật',
        position: 'Nhân viên',
        gmail: 'locked@3ahome.vn',
        password: 'LockedPass',
        phone: '0903000333',
        authen: 2,
        state: 'inactive',
        last_online: null
      }
    ],
    login_logs: [],
    locations: [
      {
        location_id: 10,
        location_name: 'Dự Án Biệt Thự A',
        address: 'Đà Nẵng',
        customer_name: 'Khách Hàng A',
        customer_phone: '0911111111',
        customer_email: 'khach.a@3ahome.vn',
        customer_pass: 'PlainPassA',
        status: 'active',
        created_at: '2026-11-01 08:00:00'
      },
      {
        location_id: 20,
        location_name: 'Dự Án Nhà Máy B',
        address: 'Huế',
        customer_name: 'Khách Hàng B',
        customer_phone: '0922222222',
        customer_email: 'khach.b@3ahome.vn',
        customer_pass: bcrypt.hashSync('SecretPassB', 8),
        status: 'active',
        created_at: '2026-11-02 09:00:00'
      }
    ],
    gateways: [
      {
        gateway_id: 101,
        location_id: 10,
        gateway_sn: 'GW_ALPHA_01',
        ip_address: '192.168.1.101',
        status: 'offline',
        last_seen: '2026-11-01 08:00:00'
      },
      {
        gateway_id: 102,
        location_id: 10,
        gateway_sn: 'GW_ALPHA_02',
        ip_address: '192.168.1.102',
        status: 'online',
        last_seen: '2026-11-01 08:05:00'
      },
      {
        gateway_id: 201,
        location_id: 20,
        gateway_sn: 'GW_BETA_01',
        ip_address: '192.168.2.201',
        status: 'offline',
        last_seen: '2026-11-02 09:00:00'
      }
    ],
    devices: [
      {
        device_id: 1001,
        gateway_id: 101,
        device_code: 'DEV_ALPHA_T1',
        device_name: 'Tủ điều khiển Tầng 1',
        device_type: 'controller',
        slave_address: 1,
        floor: 'Tầng 1',
        created_at: '2026-11-01'
      },
      {
        device_id: 1002,
        gateway_id: 102,
        device_code: 'DEV_ALPHA_T2',
        device_name: 'Cảm biến Tầng 2',
        device_type: 'sensor',
        slave_address: 2,
        floor: 'Tầng 2',
        created_at: '2026-11-01'
      },
      {
        device_id: 2001,
        gateway_id: 201,
        device_code: 'DEV_BETA_M1',
        device_name: 'Công tơ Nhà Máy B',
        device_type: 'sensor',
        slave_address: 1,
        floor: 'Xưởng 1',
        created_at: '2026-11-02'
      }
    ],
    telemetry_data: [
      {
        id: 5001,
        device_id: 1001,
        show: JSON.stringify({ m1: 24.5, m2: 60, m3: 1 }),
        meter: JSON.stringify({ m1: 'Nhiệt độ', m2: 'Độ ẩm' }),
        control: JSON.stringify({ m3: 'Đèn sảnh' }),
        note: null,
        recorded_at: '2026-11-08 10:00:00'
      },
      {
        id: 5002,
        device_id: 2001,
        show: JSON.stringify({ m1: 380.2 }),
        meter: JSON.stringify({ m1: 'Điện áp 3 pha' }),
        control: null,
        note: null,
        recorded_at: '2026-11-08 10:05:00'
      }
    ],
    storage: [
      {
        id: 1,
        device_code: 'DEV_NEW_STOCK',
        name: 'Cảm biến nhiệt độ RS485',
        type: 'sensor',
        unit: 'Cái',
        quantity: 5,
        quantity_out: 0,
        quantity_remain: 5,
        time: nowStr(),
        time_in: nowStr(),
        time_out: null,
        status: '1'
      }
    ],
    news: [
      {
        id: 1,
        time: nowStr(),
        topic: 'Công nghệ BMS',
        title: 'Giải pháp toà nhà thông minh 3AHOME',
        content: 'Nội dung tin tức mẫu',
        image: null,
        author: 'Admin',
        status: 1
      }
    ],
    project: [
      {
        id: 1,
        time: nowStr(),
        type: 'Smart Factory',
        title: 'Nhà máy thông minh miền Trung',
        content: 'Hệ thống SCADA & BMS',
        place: 'Đà Nẵng',
        year: '2026',
        start: '2026',
        image: null,
        status: 1
      }
    ],
    device: [],
    consult: [],
    simu: [],
    site_visits: [],
    account_deletion_requests: []
  };

  function recomputeStorage() {
    for (const s of state.storage) {
      const out = state.devices.filter(
        (d) => String(d.device_code).trim().toUpperCase() === String(s.device_code).trim().toUpperCase()
      ).length;
      s.quantity_out = out;
      s.quantity_remain = Math.max(0, Number(s.quantity) - out);
      s.status = s.quantity_remain > 0 ? '1' : '2';
    }
  }

  async function query(rawSql, params = []) {
    if (state.forceOffline) {
      throw new Error('ECONNREFUSED 127.0.0.1:3306');
    }
    const sql = String(rawSql).replace(/\s+/g, ' ').trim();
    const upper = sql.toUpperCase();
    state.executedSql.push({ sql, params });

    if (upper === 'SELECT 1 AS TEST') {
      return [[{ test: 1 }], []];
    }
    if (
      upper.startsWith('CREATE TABLE') ||
      upper.startsWith('ALTER TABLE') ||
      upper.startsWith('DROP TABLE')
    ) {
      return [{ affectedRows: 0 }, []];
    }
    if (upper.startsWith('SHOW COLUMNS FROM LOCATIONS')) {
      return [[{ Field: 'location_id' }, { Field: 'customer_pass' }], []];
    }
    if (upper.startsWith('SHOW COLUMNS FROM TELEMETRY_DATA')) {
      return [
        [
          { Field: 'id' },
          { Field: 'device_id' },
          { Field: 'show' },
          { Field: 'meter' },
          { Field: 'control' },
          { Field: 'recorded_at' }
        ],
        []
      ];
    }
    if (upper.startsWith('SHOW COLUMNS FROM STORAGE')) {
      return [
        [
          { Field: 'id' },
          { Field: 'device_code' },
          { Field: 'type' },
          { Field: 'time_in' },
          { Field: 'time_out' },
          { Field: 'quantity_out' },
          { Field: 'quantity_remain' }
        ],
        []
      ];
    }
    if (upper.startsWith('SHOW TABLES')) {
      return [[], []];
    }

    // --- LOGIN & LOGIN_LOGS ---
    if (upper.includes('FROM LOGIN WHERE LOWER(GMAIL) = ?')) {
      const email = String(params[0] || '').toLowerCase();
      return [state.login.filter((u) => u.gmail.toLowerCase() === email).slice(0, 1), []];
    }
    if (upper.includes('FROM LOGIN WHERE GMAIL = ?')) {
      const email = String(params[0] || '');
      return [state.login.filter((u) => u.gmail === email).slice(0, 1), []];
    }
    if (upper.startsWith('SELECT ID, TIME, FULL_NAME, ROOM, POSITION, GMAIL, PHONE, AUTHEN, STATE FROM LOGIN')) {
      const rows = state.login.map(({ password, last_online, ...safe }) => safe);
      return [rows, []];
    }
    if (upper.startsWith('UPDATE LOGIN SET PASSWORD = ? WHERE ID = ?')) {
      const u = state.login.find((item) => Number(item.id) === Number(params[1]));
      if (u) u.password = params[0];
      return [{ affectedRows: u ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE LOGIN SET LAST_ONLINE = NOW() WHERE ID = ?')) {
      const u = state.login.find((item) => Number(item.id) === Number(params[0]));
      if (u) u.last_online = nowStr();
      return [{ affectedRows: u ? 1 : 0 }, []];
    }
    if (upper.startsWith('INSERT INTO LOGIN_LOGS')) {
      const id = nextId();
      state.login_logs.push({
        id,
        email: params[0],
        role: params[1],
        ip_address: params[2],
        user_agent: params[3],
        status: params[4],
        reason: params[5],
        created_at: nowStr()
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('SELECT * FROM LOGIN_LOGS')) {
      return [[...state.login_logs].reverse(), []];
    }

    // --- LOCATIONS ---
    if (upper === 'SELECT COUNT(*) AS COUNT FROM LOCATIONS') {
      return [[{ count: state.locations.length }], []];
    }
    if (upper.includes('FROM LOCATIONS WHERE LOWER(CUSTOMER_EMAIL) = ?')) {
      const email = String(params[0] || '').toLowerCase();
      return [
        state.locations.filter((l) => String(l.customer_email || '').toLowerCase() === email).slice(0, 1),
        []
      ];
    }
    if (upper.includes('FROM LOCATIONS WHERE CUSTOMER_EMAIL = ?')) {
      const email = String(params[0] || '');
      return [state.locations.filter((l) => l.customer_email === email).slice(0, 1), []];
    }
    if (upper.startsWith('UPDATE LOCATIONS SET CUSTOMER_PASS = ? WHERE LOCATION_ID = ?')) {
      const loc = state.locations.find((l) => Number(l.location_id) === Number(params[1]));
      if (loc) loc.customer_pass = params[0];
      return [{ affectedRows: loc ? 1 : 0 }, []];
    }
    if (upper.startsWith('SELECT L.LOCATION_ID AS ID') && upper.includes('FROM LOCATIONS L')) {
      const rows = [];
      let sortedLocs = [...state.locations].sort((a, b) => b.location_id - a.location_id);
      if (upper.includes('WHERE L.LOCATION_ID = ?') && params.length > 0) {
        sortedLocs = sortedLocs.filter((l) => Number(l.location_id) === Number(params[0]));
      }
      for (const l of sortedLocs) {
        const gws = state.gateways.filter((g) => Number(g.location_id) === Number(l.location_id));
        if (gws.length === 0) {
          rows.push({
            id: l.location_id,
            projectName: l.location_name,
            address: l.address,
            customerName: l.customer_name,
            phone: l.customer_phone || 'Chưa có SĐT',
            email: l.customer_email || 'Chưa có Email',
            customer_pass: l.customer_pass || '3AH@me',
            status: l.status,
            createdAt: String(l.created_at).slice(0, 16),
            gatewayId: null,
            gatewaySn: 'CHƯA_GÁN',
            gatewayIp: '192.168.1.250',
            gatewayStatus: 'offline',
            lastSeen: null
          });
        } else {
          for (const g of gws) {
            rows.push({
              id: l.location_id,
              projectName: l.location_name,
              address: l.address,
              customerName: l.customer_name,
              phone: l.customer_phone || 'Chưa có SĐT',
              email: l.customer_email || 'Chưa có Email',
              customer_pass: l.customer_pass || '3AH@me',
              status: l.status,
              createdAt: String(l.created_at).slice(0, 16),
              gatewayId: g.gateway_id,
              gatewaySn: g.gateway_sn,
              gatewayIp: g.ip_address || '192.168.1.250',
              gatewayStatus: g.status || 'offline',
              lastSeen: g.last_seen
            });
          }
        }
      }
      return [rows, []];
    }
    if (upper.startsWith('INSERT INTO LOCATIONS')) {
      const location_id = nextId();
      state.locations.push({
        location_id,
        location_name: params[0],
        address: params[1],
        customer_name: params[0],
        customer_phone: params[2],
        customer_email: params[3],
        customer_pass: params[4],
        status: params[5] || 'installing',
        created_at: nowStr()
      });
      return [{ insertId: location_id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('UPDATE LOCATIONS SET LOCATION_NAME = ?')) {
      const loc = state.locations.find((l) => Number(l.location_id) === Number(params[6]));
      if (loc) {
        loc.location_name = params[0];
        loc.address = params[1];
        loc.customer_phone = params[2];
        loc.customer_email = params[3];
        if (params[4]) loc.customer_pass = params[4];
        loc.status = params[5];
      }
      return [{ affectedRows: loc ? 1 : 0 }, []];
    }
    if (upper.startsWith('DELETE FROM LOCATIONS WHERE LOCATION_ID = ?')) {
      const beforeLen = state.locations.length;
      state.locations = state.locations.filter((l) => Number(l.location_id) !== Number(params[0]));
      return [{ affectedRows: beforeLen - state.locations.length }, []];
    }

    // --- GATEWAYS ---
    if (upper.startsWith('SELECT GATEWAY_ID, GATEWAY_SN') && upper.includes('WHERE LOCATION_ID = ?')) {
      const gws = state.gateways
        .filter((g) => Number(g.location_id) === Number(params[0]))
        .sort((a, b) => a.gateway_id - b.gateway_id);
      return [gws, []];
    }
    if (upper.startsWith('SELECT GATEWAY_ID FROM GATEWAYS WHERE LOCATION_ID = ?')) {
      return [
        state.gateways
          .filter((g) => Number(g.location_id) === Number(params[0]))
          .map((g) => ({ gateway_id: g.gateway_id })),
        []
      ];
    }
    if (upper.startsWith('SELECT GATEWAY_ID FROM GATEWAYS WHERE GATEWAY_SN = ?')) {
      const sn = String(params[0] || '').toUpperCase();
      return [
        state.gateways
          .filter((g) => String(g.gateway_sn).toUpperCase() === sn)
          .slice(0, 1)
          .map((g) => ({ gateway_id: g.gateway_id })),
        []
      ];
    }
    if (upper.startsWith('SELECT LOCATION_ID FROM GATEWAYS WHERE GATEWAY_ID = ?')) {
      const gw = state.gateways.find((g) => Number(g.gateway_id) === Number(params[0]));
      return [gw ? [{ location_id: gw.location_id }] : [], []];
    }
    if (upper.startsWith('SELECT GATEWAY_ID FROM GATEWAYS ORDER BY GATEWAY_ID ASC LIMIT 1')) {
      const sorted = [...state.gateways].sort((a, b) => a.gateway_id - b.gateway_id);
      return [sorted.length > 0 ? [{ gateway_id: sorted[0].gateway_id }] : [], []];
    }
    if (upper.startsWith("INSERT INTO GATEWAYS (GATEWAY_SN, STATUS, LAST_SEEN) VALUES ('GW_DEFAULT'")) {
      const gateway_id = nextId();
      state.gateways.push({
        gateway_id,
        location_id: null,
        gateway_sn: 'GW_DEFAULT',
        ip_address: '192.168.1.250',
        status: 'online',
        last_seen: nowStr()
      });
      return [{ insertId: gateway_id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('INSERT INTO GATEWAYS (GATEWAY_SN, STATUS, LAST_SEEN) VALUES (?, ')) {
      const gateway_id = nextId();
      state.gateways.push({
        gateway_id,
        location_id: null,
        gateway_sn: String(params[0]).toUpperCase(),
        ip_address: '192.168.1.250',
        status: 'online',
        last_seen: nowStr()
      });
      return [{ insertId: gateway_id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('INSERT INTO GATEWAYS (LOCATION_ID, GATEWAY_SN, IP_ADDRESS, STATUS)')) {
      const gateway_id = nextId();
      state.gateways.push({
        gateway_id,
        location_id: Number(params[0]),
        gateway_sn: String(params[1]).toUpperCase(),
        ip_address: params[2],
        status: params[3] || 'online',
        last_seen: nowStr()
      });
      return [{ insertId: gateway_id, affectedRows: 1 }, []];
    }
    if (upper.startsWith("UPDATE GATEWAYS SET STATUS = 'ONLINE', LAST_SEEN = NOW() WHERE GATEWAY_ID = ?")) {
      const gw = state.gateways.find((g) => Number(g.gateway_id) === Number(params[0]));
      if (gw) {
        gw.status = 'online';
        gw.last_seen = '2026-11-09 00:38:00';
      }
      return [{ affectedRows: gw ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE GATEWAYS SET LOCATION_ID = ?, IP_ADDRESS = ?, STATUS = ? WHERE GATEWAY_ID = ?')) {
      const gw = state.gateways.find((g) => Number(g.gateway_id) === Number(params[3]));
      if (gw) {
        gw.location_id = Number(params[0]);
        gw.ip_address = params[1];
        gw.status = params[2];
      }
      return [{ affectedRows: gw ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE GATEWAYS SET GATEWAY_SN = ?, IP_ADDRESS = ?, STATUS = ? WHERE LOCATION_ID = ?')) {
      let count = 0;
      for (const gw of state.gateways) {
        if (Number(gw.location_id) === Number(params[3])) {
          gw.gateway_sn = String(params[0]).toUpperCase();
          gw.ip_address = params[1];
          gw.status = params[2];
          count++;
        }
      }
      return [{ affectedRows: count }, []];
    }
    if (upper.startsWith('DELETE FROM GATEWAYS WHERE LOCATION_ID = ?')) {
      const beforeLen = state.gateways.length;
      state.gateways = state.gateways.filter((g) => Number(g.location_id) !== Number(params[0]));
      return [{ affectedRows: beforeLen - state.gateways.length }, []];
    }

    // --- DEVICES ---
    if (upper.startsWith('SELECT DEVICE_ID AS ID, GATEWAY_ID AS GATEWAYID')) {
      const rows = [...state.devices]
        .sort((a, b) => a.slave_address - b.slave_address || a.device_id - b.device_id)
        .map((d) => ({
          id: d.device_id,
          gatewayId: d.gateway_id,
          device_code: d.device_code,
          device_name: d.device_name,
          device_type: d.device_type,
          slave_address: d.slave_address,
          location_name: d.floor || 'Khu vực chính',
          created_at: d.created_at || '2026-11-09'
        }));
      return [rows, []];
    }
    if (upper.includes('FROM DEVICES D LEFT JOIN TELEMETRY_DATA T') && upper.includes('WHERE D.GATEWAY_ID IN')) {
      const gwSet = new Set(params.map((p) => Number(p)));
      const devs = state.devices
        .filter((d) => gwSet.has(Number(d.gateway_id)))
        .sort((a, b) => a.slave_address - b.slave_address || a.device_id - b.device_id)
        .map((d) => {
          const latestT = [...state.telemetry_data]
            .filter((t) => Number(t.device_id) === Number(d.device_id))
            .sort((a, b) => b.id - a.id)[0];
          return {
            device_id: d.device_id,
            device_code: d.device_code,
            device_name: d.device_name,
            device_type: d.device_type,
            slave_address: d.slave_address,
            floor: d.floor,
            show: latestT ? latestT.show : null,
            meter: latestT ? latestT.meter : null,
            control: latestT ? latestT.control : null,
            setup: latestT ? latestT.setup ?? null : null,
            timer: latestT ? latestT.timer ?? null : null,
            recorded_at: latestT ? latestT.recorded_at : null
          };
        });
      return [devs, []];
    }
    if (upper.startsWith('SELECT DEVICE_ID, GATEWAY_ID FROM DEVICES WHERE DEVICE_CODE = ?')) {
      const code = String(params[0] || '').toUpperCase();
      return [
        state.devices
          .filter((d) => String(d.device_code).toUpperCase() === code)
          .map((d) => ({ device_id: d.device_id, gateway_id: d.gateway_id })),
        []
      ];
    }
    if (upper.startsWith('SELECT D.DEVICE_ID, G.GATEWAY_SN') && upper.includes('FROM DEVICES D LEFT JOIN GATEWAYS G')) {
      const code = String(params[0] || '').toUpperCase();
      const d = state.devices.find((item) => String(item.device_code).toUpperCase() === code);
      if (!d) return [[], []];
      const gw = state.gateways.find((g) => Number(g.gateway_id) === Number(d.gateway_id));
      return [[{ device_id: d.device_id, gateway_sn: gw ? gw.gateway_sn : null, location_id: gw ? gw.location_id : null }], []];
    }
    if (upper.startsWith('SELECT G.LOCATION_ID FROM DEVICES D LEFT JOIN GATEWAYS G')) {
      const d = state.devices.find((item) => Number(item.device_id) === Number(params[0]));
      const gw = d ? state.gateways.find((g) => Number(g.gateway_id) === Number(d.gateway_id)) : null;
      return [gw ? [{ location_id: gw.location_id }] : [], []];
    }
    if (upper.startsWith('SELECT COUNT(*) AS CNT FROM DEVICES WHERE UPPER(TRIM(DEVICE_CODE)) = ?')) {
      const code = String(params[0] || '').trim().toUpperCase();
      const cnt = state.devices.filter((d) => String(d.device_code).trim().toUpperCase() === code).length;
      return [[{ cnt }], []];
    }
    if (upper.startsWith('INSERT INTO DEVICES')) {
      const code = String(params[1]).toUpperCase();
      const existing = state.devices.find((d) => d.device_code.toUpperCase() === code);
      if (existing && upper.includes('ON DUPLICATE KEY UPDATE')) {
        existing.device_name = params[2];
        existing.floor = params[3] || 'Khu vực chính';
        return [{ insertId: existing.device_id, affectedRows: 1 }, []];
      }
      const device_id = nextId();
      state.devices.push({
        device_id,
        gateway_id: Number(params[0]),
        device_code: code,
        device_name: params[2],
        floor: params[3] || 'Khu vực chính',
        created_at: '2026-11-09'
      });
      return [{ insertId: device_id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('DELETE FROM DEVICES WHERE GATEWAY_ID IN')) {
      const rawIds = Array.isArray(params[0]) ? params[0] : params;
      const gwSet = new Set(rawIds.map((x) => Number(x)));
      const beforeLen = state.devices.length;
      state.devices = state.devices.filter((d) => !gwSet.has(Number(d.gateway_id)));
      return [{ affectedRows: beforeLen - state.devices.length }, []];
    }
    if (upper.startsWith('DELETE FROM DEVICES WHERE DEVICE_ID = ?')) {
      const beforeLen = state.devices.length;
      state.devices = state.devices.filter((d) => Number(d.device_id) !== Number(params[0]));
      return [{ affectedRows: beforeLen - state.devices.length }, []];
    }

    // --- STORAGE ---
    if (upper.startsWith('UPDATE STORAGE S SET')) {
      recomputeStorage();
      return [{ affectedRows: state.storage.length }, []];
    }
    if (upper.startsWith('SELECT *, TIME_IN AS')) {
      return [[...state.storage].sort((a, b) => b.id - a.id), []];
    }
    if (upper.startsWith('INSERT INTO STORAGE')) {
      const id = nextId();
      state.storage.push({
        id,
        device_code: params[0],
        name: params[1],
        quantity: params[2],
        quantity_out: params[3],
        quantity_remain: params[4],
        time: params[5],
        time_in: params[6],
        time_out: params[7],
        status: params[8]
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('UPDATE STORAGE SET DEVICE_CODE = ?')) {
      const item = state.storage.find((s) => Number(s.id) === Number(params[8]));
      if (item) {
        item.device_code = params[0];
        item.name = params[1];
        item.quantity = params[2];
        item.quantity_out = params[3];
        item.quantity_remain = params[4];
        item.status = params[5];
      }
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('DELETE FROM STORAGE WHERE ID = ?')) {
      const beforeLen = state.storage.length;
      state.storage = state.storage.filter((s) => Number(s.id) !== Number(params[0]));
      return [{ affectedRows: beforeLen - state.storage.length }, []];
    }

    // --- TELEMETRY_DATA ---
    if (upper.startsWith('SELECT ID FROM TELEMETRY_DATA WHERE DEVICE_ID = ? LIMIT 1')) {
      const found = state.telemetry_data.find((t) => Number(t.device_id) === Number(params[0]));
      return [found ? [{ id: found.id }] : [], []];
    }
    if (upper.includes('FROM TELEMETRY_DATA WHERE DEVICE_ID = ? ORDER BY ID DESC LIMIT 20')) {
      const rows = state.telemetry_data
        .filter((t) => Number(t.device_id) === Number(params[0]))
        .sort((a, b) => b.id - a.id)
        .slice(0, 20);
      return [rows, []];
    }
    if (upper.startsWith('INSERT INTO TELEMETRY_DATA (DEVICE_ID')) {
      const id = nextId();
      state.telemetry_data.push({
        id,
        device_id: Number(params[0]),
        show: params[1],
        meter: params[2] ?? null,
        control: params[3] ?? null,
        setup: params[4] ?? null,
        timer: params[5] ?? null,
        device_groups: params[6] ?? null,
        units: params[7] ?? null,
        feedback: params[8] ?? null,
        alarm: params[9] ?? null,
        icon: params[10] ?? null,
        note: null,
        recorded_at: nowStr()
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (
      upper.startsWith('UPDATE TELEMETRY_DATA SET `SHOW` = ?, RECORDED_AT = RECORDED_AT WHERE ID = ?') ||
      upper.startsWith('UPDATE TELEMETRY_DATA SET `SHOW` = ?, RECORDED_AT = NOW() WHERE ID = ?')
    ) {
      const row = state.telemetry_data.find((t) => Number(t.id) === Number(params[1]));
      if (row) {
        row.show = params[0];
        if (upper.includes('RECORDED_AT = NOW()')) {
          row.recorded_at = nowStr();
        }
      }
      return [{ affectedRows: row ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE TELEMETRY_DATA SET') && upper.includes('WHERE DEVICE_ID IN')) {
      const setMeter = upper.includes('METER = ?');
      const setControl = upper.includes('CONTROL = ?');
      const setSetup = upper.includes('SETUP = ?');
      const setTimer = upper.includes('TIMER = ?');
      const setDeviceGroups = upper.includes('DEVICE_GROUPS = ?');
      const setUnits = upper.includes('UNITS = ?');
      const setFeedback = upper.includes('FEEDBACK = ?');
      const setAlarm = upper.includes('ALARM = ?');
      const setIcon = upper.includes('ICON = ?');
      let pIdx = 0;
      const newMeter = setMeter ? params[pIdx++] : undefined;
      const newControl = setControl ? params[pIdx++] : undefined;
      const newSetup = setSetup ? params[pIdx++] : undefined;
      const newTimer = setTimer ? params[pIdx++] : undefined;
      const newDeviceGroups = setDeviceGroups ? params[pIdx++] : undefined;
      const newUnits = setUnits ? params[pIdx++] : undefined;
      const newFeedback = setFeedback ? params[pIdx++] : undefined;
      const newAlarm = setAlarm ? params[pIdx++] : undefined;
      const newIcon = setIcon ? params[pIdx++] : undefined;
      const devIdSet = new Set(params.slice(pIdx).map((n) => Number(n)));
      let count = 0;
      for (const row of state.telemetry_data) {
        if (devIdSet.has(Number(row.device_id))) {
          if (setMeter) row.meter = newMeter;
          if (setControl) row.control = newControl;
          if (setSetup) row.setup = newSetup;
          if (setTimer) row.timer = newTimer;
          if (setDeviceGroups) row.device_groups = newDeviceGroups;
          if (setUnits) row.units = newUnits;
          if (setFeedback) row.feedback = newFeedback;
          if (setAlarm) row.alarm = newAlarm;
          if (setIcon) row.icon = newIcon;
          count++;
        }
      }
      return [{ affectedRows: count }, []];
    }
    if (upper.startsWith('UPDATE TELEMETRY_DATA SET NOTE = ? WHERE DEVICE_ID = ?')) {
      let count = 0;
      for (const row of state.telemetry_data) {
        if (Number(row.device_id) === Number(params[1])) {
          row.note = params[0];
          count++;
        }
      }
      return [{ affectedRows: count }, []];
    }
    if (upper.startsWith('DELETE FROM TELEMETRY_DATA WHERE DEVICE_ID = ?')) {
      const beforeLen = state.telemetry_data.length;
      state.telemetry_data = state.telemetry_data.filter((t) => Number(t.device_id) !== Number(params[0]));
      return [{ affectedRows: beforeLen - state.telemetry_data.length }, []];
    }
    if (upper.startsWith('SELECT DEVICE_ID, METER, CONTROL')) {
      const rows = state.telemetry_data
        .filter((t) => (t.meter && t.meter !== '') || (t.control && t.control !== '') || (t.setup && t.setup !== '') || (t.timer && t.timer !== ''))
        .sort((a, b) => b.id - a.id)
        .map((t) => ({ device_id: t.device_id, meter: t.meter, control: t.control, setup: t.setup ?? null, timer: t.timer ?? null }));
      return [rows, []];
    }
    if (upper.startsWith('SELECT T.ID, T.DEVICE_ID, D.DEVICE_CODE')) {
      let pIdx = 0;
      const filterProjectName = upper.includes('AND L.LOCATION_NAME = ?') ? String(params[pIdx++]) : null;
      const filterLocationId = upper.includes('AND L.LOCATION_ID = ?') ? Number(params[pIdx++]) : null;
      const filterDeviceCode = upper.includes('AND D.DEVICE_CODE = ?') ? String(params[pIdx++]).toUpperCase() : null;
      const filterGatewaySn = upper.includes('AND G.GATEWAY_SN = ?') ? String(params[pIdx++]) : null;
      let filterSearch = null;
      if (upper.includes('AND (D.DEVICE_CODE LIKE ?')) {
        filterSearch = String(params[pIdx]).replace(/%/g, '').toLowerCase();
        pIdx += 3;
      }
      let filterDevIds = null;
      const inMatch = sql.match(/t\.device_id IN \(([^)]+)\)/i);
      if (inMatch) {
        const countMarks = inMatch[1].split(',').length;
        filterDevIds = new Set(params.slice(pIdx, pIdx + countMarks).map((n) => Number(n)));
        pIdx += countMarks;
      }
      const limitVal = Number(params[pIdx]) || 500;
      const isAsc = upper.includes('ORDER BY T.RECORDED_AT ASC');

      let joined = state.telemetry_data
        .map((t) => {
          const d = state.devices.find((dv) => Number(dv.device_id) === Number(t.device_id));
          if (!d) return null;
          const g = state.gateways.find((gw) => Number(gw.gateway_id) === Number(d.gateway_id)) || null;
          const l = g
            ? state.locations.find((lc) => Number(lc.location_id) === Number(g.location_id)) || null
            : null;
          return {
            id: t.id,
            device_id: t.device_id,
            device_code: d.device_code,
            device_name: d.device_name,
            device_type: d.device_type,
            slave_address: d.slave_address,
            floor: d.floor,
            gateway_id: g ? g.gateway_id : null,
            gateway_sn: g ? g.gateway_sn : null,
            gateway_ip: g ? g.ip_address : null,
            gateway_status: g && g.status ? g.status : 'offline',
            location_id: l ? l.location_id : null,
            project_name: l ? l.location_name : 'Dự án nội bộ',
            project_address: l ? l.address : null,
            show: t.show,
            meter: t.meter,
            control: t.control,
            setup: t.setup ?? null,
            timer: t.timer ?? null,
            recorded_at: t.recorded_at,
            time_label: String(t.recorded_at).slice(11, 16)
          };
        })
        .filter(Boolean);

      if (filterProjectName !== null) {
        joined = joined.filter((r) => r.project_name === filterProjectName);
      }
      if (filterLocationId !== null) {
        joined = joined.filter((r) => Number(r.location_id) === filterLocationId);
      }
      if (filterDeviceCode !== null) {
        joined = joined.filter((r) => String(r.device_code).toUpperCase() === filterDeviceCode);
      }
      if (filterGatewaySn !== null) {
        joined = joined.filter((r) => r.gateway_sn === filterGatewaySn);
      }
      if (filterSearch !== null) {
        joined = joined.filter(
          (r) =>
            r.device_code.toLowerCase().includes(filterSearch) ||
            r.device_name.toLowerCase().includes(filterSearch) ||
            r.project_name.toLowerCase().includes(filterSearch)
        );
      }
      if (filterDevIds !== null) {
        joined = joined.filter((r) => filterDevIds.has(Number(r.device_id)));
      }

      joined.sort((a, b) => (isAsc ? a.id - b.id : b.id - a.id));
      return [joined.slice(0, limitVal), []];
    }

    // --- CMS: NEWS ---
    if (upper === 'SELECT * FROM NEWS ORDER BY ID DESC') {
      return [[...state.news].sort((a, b) => b.id - a.id), []];
    }
    if (upper.startsWith('INSERT INTO NEWS')) {
      const id = nextId();
      state.news.push({
        id,
        time: nowStr(),
        topic: params[0],
        title: params[1],
        content: params[2],
        image: params[3],
        author: params[4],
        status: params[5] ?? 1
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('UPDATE NEWS SET TOPIC = ?')) {
      const idVal = params[params.length - 1];
      const item = state.news.find((n) => Number(n.id) === Number(idVal));
      if (item) {
        item.topic = params[0];
        item.title = params[1];
        item.content = params[2];
        item.author = params[3];
        item.status = params[4];
      }
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE NEWS SET STATUS = 3 WHERE ID = ?')) {
      const item = state.news.find((n) => Number(n.id) === Number(params[0]));
      if (item) item.status = 3;
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE NEWS SET STATUS = ? WHERE ID = ?')) {
      const item = state.news.find((n) => Number(n.id) === Number(params[1]));
      if (item) item.status = params[0];
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('SELECT IMAGE FROM NEWS WHERE ID = ?')) {
      const item = state.news.find((n) => Number(n.id) === Number(params[0]));
      return [item ? [{ image: item.image }] : [], []];
    }
    if (upper.startsWith('DELETE FROM NEWS WHERE ID = ?')) {
      state.news = state.news.filter((n) => Number(n.id) !== Number(params[0]));
      return [{ affectedRows: 1 }, []];
    }

    // --- CMS: PROJECT ---
    if (upper === 'SELECT * FROM PROJECT ORDER BY ID DESC') {
      return [[...state.project].sort((a, b) => b.id - a.id), []];
    }
    if (upper.startsWith('INSERT INTO PROJECT')) {
      const id = nextId();
      state.project.push({
        id,
        time: nowStr(),
        type: params[0],
        title: params[1],
        content: params[2],
        place: params[3],
        year: params[4],
        start: params[5],
        image: params[6],
        status: params[7] ?? 1
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('UPDATE PROJECT SET TYPE = ?')) {
      const item = state.project.find((p) => Number(p.id) === Number(params[7]));
      if (item) {
        item.type = params[0];
        item.title = params[1];
        item.content = params[2];
        item.place = params[3];
        item.start = params[4];
        item.year = params[5];
        item.status = params[6];
      }
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE PROJECT SET STATUS = 3 WHERE ID = ?')) {
      const item = state.project.find((p) => Number(p.id) === Number(params[0]));
      if (item) item.status = 3;
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE PROJECT SET STATUS = ? WHERE ID = ?')) {
      const item = state.project.find((p) => Number(p.id) === Number(params[1]));
      if (item) item.status = params[0];
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('SELECT IMAGE FROM PROJECT WHERE ID = ?')) {
      const item = state.project.find((p) => Number(p.id) === Number(params[0]));
      return [item ? [{ image: item.image }] : [], []];
    }
    if (upper.startsWith('DELETE FROM PROJECT WHERE ID = ?')) {
      state.project = state.project.filter((p) => Number(p.id) !== Number(params[0]));
      return [{ affectedRows: 1 }, []];
    }

    // --- CMS: DEVICE ---
    if (upper === 'SELECT * FROM DEVICE ORDER BY ID DESC') {
      return [[...state.device].sort((a, b) => b.id - a.id), []];
    }
    if (upper.startsWith('INSERT INTO DEVICE (')) {
      const id = nextId();
      state.device.push({
        id,
        time: nowStr(),
        brand: params[0],
        name: params[1],
        image: params[2],
        status: 1
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('UPDATE DEVICE SET BRAND = ?')) {
      const idVal = params[params.length - 1];
      const item = state.device.find((d) => Number(d.id) === Number(idVal));
      if (item) {
        item.brand = params[0];
        item.name = params[1];
        item.status = params[2];
        if (params.length === 5) item.image = params[3];
      }
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('UPDATE DEVICE SET STATUS = 2 WHERE ID = ?')) {
      const item = state.device.find((d) => Number(d.id) === Number(params[0]));
      if (item) item.status = 2;
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('SELECT IMAGE FROM DEVICE WHERE ID = ?')) {
      const item = state.device.find((d) => Number(d.id) === Number(params[0]));
      return [item ? [{ image: item.image }] : [], []];
    }
    if (upper.startsWith('DELETE FROM DEVICE WHERE ID = ?')) {
      state.device = state.device.filter((d) => Number(d.id) !== Number(params[0]));
      return [{ affectedRows: 1 }, []];
    }

    // --- CONSULT ---
    if (upper.startsWith('INSERT INTO CONSULT')) {
      const id = nextId();
      state.consult.push({
        id,
        time: nowStr(),
        full_name: params[0],
        email: params[1],
        phone: params[2],
        type: params[3],
        content: params[4],
        status: 1
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper === 'SELECT * FROM CONSULT ORDER BY ID DESC') {
      return [[...state.consult].sort((a, b) => b.id - a.id), []];
    }

    // --- ACCOUNT DELETION REQUESTS ---
    if (upper.startsWith('INSERT INTO ACCOUNT_DELETION_REQUESTS')) {
      const id = nextId();
      state.account_deletion_requests.push({
        id,
        email: params[0],
        customer_name: params[1],
        location_name: params[2],
        platform: params[3],
        reason: params[4],
        status: 'PENDING'
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }

    // --- SIMU ---
    if (upper.startsWith('SELECT * FROM SIMU WHERE FULL_NAME = ?')) {
      const found = state.simu.find(
        (s) => s.full_name === params[0] && s.email === params[1] && s.phone === params[2]
      );
      return [found ? [found] : [], []];
    }
    if (upper.startsWith('INSERT INTO SIMU')) {
      const id = nextId();
      state.simu.push({
        id,
        time: nowStr(),
        full_name: params[0],
        email: params[1],
        phone: params[2],
        count: 1
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('UPDATE SIMU SET COUNT = COUNT + 1')) {
      const item = state.simu.find((s) => Number(s.id) === Number(params[0]));
      if (item) item.count += 1;
      return [{ affectedRows: item ? 1 : 0 }, []];
    }
    if (upper.startsWith('SELECT * FROM SIMU WHERE ID = ?')) {
      const item = state.simu.find((s) => Number(s.id) === Number(params[0]));
      return [item ? [item] : [], []];
    }
    if (upper === 'SELECT * FROM SIMU ORDER BY ID DESC') {
      return [[...state.simu].sort((a, b) => b.id - a.id), []];
    }

    // --- SITE_VISITS ---
    if (upper.startsWith('SELECT ID FROM SITE_VISITS WHERE SESSION_ID = ?')) {
      const found = state.site_visits.find((v) => v.session_id === params[0]);
      return [found ? [{ id: found.id }] : [], []];
    }
    if (upper.startsWith('INSERT INTO SITE_VISITS')) {
      const id = nextId();
      state.site_visits.push({
        id,
        session_id: params[0],
        ip_address: params[1],
        user_agent: params[2],
        created_at: nowStr(),
        last_active: nowStr()
      });
      return [{ insertId: id, affectedRows: 1 }, []];
    }
    if (upper.startsWith('UPDATE SITE_VISITS SET LAST_ACTIVE = NOW() WHERE ID = ?')) {
      return [{ affectedRows: 1 }, []];
    }
    if (upper.includes('FROM SITE_VISITS WHERE LAST_ACTIVE >=')) {
      const uniqueSessions = new Set(state.site_visits.map((v) => v.session_id)).size;
      const simuVisits = state.simu.reduce((sum, s) => sum + Number(s.count || 0), 0);
      return [
        [
          {
            online: uniqueSessions,
            today: uniqueSessions,
            month: uniqueSessions,
            year: uniqueSessions,
            total: uniqueSessions,
            simu_visits: simuVisits,
            simu_users: state.simu.length
          }
        ],
        []
      ];
    }

    return [[], []];
  }

  return { state, query };
}

/**
 * Helper gửi HTTP Request trực tiếp qua Express App trong bộ nhớ (không cần mở cổng mạng TCP)
 */
async function invokeApp(app, { method = 'GET', url = '/', headers = {}, body, ip = '10.0.0.1' } = {}) {
  return new Promise((resolve, reject) => {
    const reqSocket = new Duplex({
      read() {},
      write(_chunk, _enc, cb) {
        cb();
      }
    });
    reqSocket.remoteAddress = ip;

    const req = new http.IncomingMessage(reqSocket);
    req.method = method.toUpperCase();
    req.url = url;
    req.headers = {
      host: 'localhost:5000',
      'x-forwarded-for': ip,
      ...Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]))
    };

    if (body !== undefined) {
      const raw = typeof body === 'string' ? body : JSON.stringify(body);
      if (!req.headers['content-type']) {
        req.headers['content-type'] = 'application/json';
      }
      req.headers['content-length'] = String(Buffer.byteLength(raw));
      req.push(Buffer.from(raw));
    }
    req.push(null);

    const res = new http.ServerResponse(req);
    const resSocket = new Duplex({
      read() {},
      write(_chunk, _enc, cb) {
        cb();
      }
    });
    res.assignSocket(resSocket);

    const bodyChunks = [];
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    res.write = (chunk, encoding, cb) => {
      if (chunk) {
        bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), encoding));
      }
      return origWrite(chunk, encoding, cb);
    };
    res.end = (chunk, encoding, cb) => {
      if (chunk && typeof chunk !== 'function') {
        const enc = typeof encoding === 'string' ? encoding : undefined;
        bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), enc));
      }
      return origEnd(chunk, encoding, cb);
    };

    res.on('finish', () => {
      const text = Buffer.concat(bodyChunks).toString('utf8');
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
      resolve({
        status: res.statusCode,
        headers: res.getHeaders(),
        text,
        json
      });
    });
    res.on('error', reject);

    app(req, res);
  });
}

let mockDb;
let app;
const wsEvents = [];
const mqttPublished = [];
const sentMails = [];

let adminToken = '';
let staffToken = '';

before(async () => {
  mockDb = createStatefulMysqlMock();
  pool.query = mockDb.query;

  mailTransporter.sendMail = async (mailOptions) => {
    sentMails.push(mailOptions);
    return { messageId: `<mock-${sentMails.length}@3ahome.vn>`, accepted: [mailOptions.to] };
  };

  app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(helmet());
  app.use(
    cors({
      origin: (origin, cb) => {
        if (!origin || origin === 'https://3ahome.vn' || origin.startsWith('file://')) {
          cb(null, true);
        } else {
          cb(new Error('CORS blocked'));
        }
      },
      credentials: true
    })
  );
  app.use(express.json({ limit: '5mb' }));
  app.use(
    '/api',
    createApiRouter(
      (payload) => wsEvents.push(payload),
      (topic, payload, skipExternal) => mqttPublished.push({ topic, payload, skipExternal })
    )
  );

  adminToken = jwt.sign({ id: 1, email: 'admin@3ahome.vn', authen: 1, role: 'staff' }, JWT_SECRET, {
    expiresIn: '1h'
  });
  staffToken = jwt.sign({ id: 2, email: 'staff@3ahome.vn', authen: 2, role: 'staff' }, JWT_SECRET, {
    expiresIn: '1h'
  });
});

after(async () => {
  await pool.end().catch(() => {});
});

// ============================================================================
// NHÓM 1: XÁC THỰC, PHÂN QUYỀN RBAC & AN NINH BẢO MẬT (6 BÀI TEST)
// ============================================================================

test('01. [Auth-01] Đăng nhập Admin & Nhân sự (/api/login) phân quyền authen chuẩn và khoá tài khoản inactive', async () => {
  const adminRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/login',
    ip: '10.1.0.1',
    body: { gmail: 'admin@3ahome.vn', password: 'Admin@2026' }
  });
  assert.equal(adminRes.status, 200);
  assert.equal(adminRes.json.success, true);
  assert.equal(adminRes.json.user.authen, 1);
  assert.ok(adminRes.json.token);

  const staffRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/login',
    ip: '10.1.0.2',
    body: { gmail: 'staff@3ahome.vn', password: 'StaffPlainPass' }
  });
  assert.equal(staffRes.status, 200);
  assert.equal(staffRes.json.user.authen, 2);
  // Mật khẩu nhân sự plaintext tự động nâng cấp sang bcrypt sau lần đăng nhập đầu
  const staffRecord = mockDb.state.login.find((u) => u.id === 2);
  assert.match(staffRecord.password, /^\$2[ab]\$/);

  const lockedRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/login',
    ip: '10.1.0.3',
    body: { gmail: 'locked@3ahome.vn', password: 'LockedPass' }
  });
  assert.equal(lockedRes.status, 403);
});

test('02. [Auth-02] Đăng nhập Khách hàng (/api/customer-login) cấp JWT và tự động nâng cấp mật khẩu sang bcrypt', async () => {
  const res = await invokeApp(app, {
    method: 'POST',
    url: '/api/customer-login',
    ip: '10.1.0.4',
    body: { email: 'khach.a@3ahome.vn', password: 'PlainPassA' }
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.success, true);
  assert.equal(res.json.role, 'customer');
  assert.equal(res.json.data.location_id, 10);
  assert.ok(res.json.token);

  const locA = mockDb.state.locations.find((l) => l.location_id === 10);
  assert.match(locA.customer_pass, /^\$2[ab]\$/);
});

test('03. [Auth-03] Chống dò mật khẩu Brute-force (authLimiter) chặn IP bằng mã 429 khi vượt ngưỡng 15 lần/5 phút', async () => {
  const attackerIp = '10.99.99.99';
  let lastStatus = 200;
  for (let i = 1; i <= 16; i++) {
    const r = await invokeApp(app, {
      method: 'POST',
      url: '/api/login',
      ip: attackerIp,
      body: { gmail: 'admin@3ahome.vn', password: 'WrongPassword!' }
    });
    lastStatus = r.status;
  }
  assert.equal(lastStatus, 429);
});

test('04. [Auth-04] Đổi mật khẩu (/api/change-password) xác minh mật khẩu cũ và băm bcrypt mật khẩu mới an toàn', async () => {
  const wrongOld = await invokeApp(app, {
    method: 'POST',
    url: '/api/change-password',
    body: { email: 'khach.b@3ahome.vn', oldPassword: 'WrongOldPassword', newPassword: 'NewPass@2026' }
  });
  assert.equal(wrongOld.status, 401);

  const okRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/change-password',
    body: { email: 'khach.b@3ahome.vn', oldPassword: 'SecretPassB', newPassword: 'NewPass@2026' }
  });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.json.success, true);

  const locB = mockDb.state.locations.find((l) => l.location_id === 20);
  assert.equal(await bcrypt.compare('NewPass@2026', locB.customer_pass), true);
});

test('05. [Auth-05] Bảo vệ tuyến nhạy cảm: từ chối không Token (401), Token giả (403) và Nhân sự truy cập API Admin (403)', async () => {
  const noTokenRes = await invokeApp(app, { method: 'GET', url: '/api/login' });
  assert.equal(noTokenRes.status, 401);

  const fakeTokenRes = await invokeApp(app, {
    method: 'GET',
    url: '/api/verify-token',
    headers: { Authorization: 'Bearer token_gia_mao_khong_hop_le' }
  });
  assert.equal(fakeTokenRes.status, 403);

  const staffAccessAdminRes = await invokeApp(app, {
    method: 'GET',
    url: '/api/login',
    headers: { Authorization: `Bearer ${staffToken}` }
  });
  assert.equal(staffAccessAdminRes.status, 403);

  const adminAccessRes = await invokeApp(app, {
    method: 'GET',
    url: '/api/login',
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(adminAccessRes.status, 200);
  // Đảm bảo API quản trị không bao giờ trả lộ trường password/hash
  assert.equal('password' in adminAccessRes.json.data[0], false);
});

test('06. [Auth-06] Bảo mật HTTP Security Headers (Helmet), ẩn X-Powered-By và chống SQL Injection qua tham số hoá', async () => {
  const sqliEmail = "' OR '1'='1' -- ";
  const res = await invokeApp(app, {
    method: 'POST',
    url: '/api/customer-login',
    ip: '10.1.0.6',
    body: { email: sqliEmail, password: "' OR '1'='1" }
  });
  assert.equal(res.status, 401);
  assert.equal(res.headers['x-powered-by'], undefined);
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
});

// ============================================================================
// NHÓM 2: QUẢN LÝ ĐA DỰ ÁN, ĐA IOT GATEWAY & CÔ LẬP KHÁCH HÀNG (6 BÀI TEST)
// ============================================================================

test('07. [Tenant-01] Chu trình CRUD Dự án khách hàng (/api/customer-projects) liên kết chuẩn locations -> gateways -> devices', async () => {
  const createRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/customer-projects',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: {
      projectName: 'Resort biển Lăng Cô',
      address: 'Phú Lộc, Huế',
      phone: '0933444555',
      email: 'langco@3ahome.vn',
      customer_pass: 'Resort@2026',
      status: 'active',
      gateway: { gateway_sn: 'gw_langco_01', ip_address: '10.10.0.10', status: 'online' },
      devices: [
        { device_code: 'lc_ac_01', device_name: 'Chiller Trung tâm', device_type: 'ac', slave_address: 1, floor: 'Phòng máy' }
      ]
    }
  });
  assert.equal(createRes.status, 200);
  const newLocId = createRes.json.locationId;
  assert.ok(newLocId);

  const updateRes = await invokeApp(app, {
    method: 'PUT',
    url: `/api/customer-projects/${newLocId}`,
    headers: { Authorization: `Bearer ${adminToken}` },
    body: {
      projectName: 'Resort biển Lăng Cô (Giai đoạn 2)',
      address: 'Phú Lộc, Huế',
      phone: '0933444555',
      email: 'langco@3ahome.vn',
      status: 'active',
      gateway: { gateway_sn: 'GW_LANGCO_01', ip_address: '10.10.0.11', status: 'online' }
    }
  });
  assert.equal(updateRes.status, 200);

  const listRes = await invokeApp(app, {
    method: 'GET',
    url: '/api/customer-projects',
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(listRes.status, 200);
  const found = listRes.json.data.find((p) => p.id === newLocId);
  assert.equal(found.projectName, 'Resort biển Lăng Cô (Giai đoạn 2)');
  assert.equal(found.gateway.gateway_sn, 'GW_LANGCO_01');
  assert.equal(found.devices.length, 1);

  const delRes = await invokeApp(app, {
    method: 'DELETE',
    url: `/api/customer-projects/${newLocId}`,
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(delRes.status, 200);
});

test('08. [Tenant-02] Một dự án khách hàng (location_id) gắn nhiều IoT Gateway đều gom đủ toàn bộ thiết bị khi đăng nhập', async () => {
  // Dự án A (location_id = 10) có 2 Gateway: GW_ALPHA_01 (DEV_ALPHA_T1) & GW_ALPHA_02 (DEV_ALPHA_T2)
  const loginRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/customer-login',
    ip: '10.2.0.1',
    body: { email: 'khach.a@3ahome.vn', password: 'PlainPassA' }
  });
  assert.equal(loginRes.status, 200);
  const codes = loginRes.json.data.devices.map((d) => d.device_code);
  assert.deepEqual(codes, ['DEV_ALPHA_T1', 'DEV_ALPHA_T2']);
});

test('09. [Tenant-03] Gán thêm thiết bị vào dự án (/api/customer-projects/:id/devices) & tự động khấu trừ tồn kho (/api/storage)', async () => {
  const addDevRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/customer-projects/10/devices',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: {
      device_code: 'dev_new_stock',
      device_name: 'Cảm biến nhiệt kho lạnh',
      device_type: 'sensor',
      slave_address: 5,
      floor: 'Kho lạnh'
    }
  });
  assert.equal(addDevRes.status, 200);
  assert.ok(addDevRes.json.deviceId);

  const storageRes = await invokeApp(app, {
    method: 'GET',
    url: '/api/storage',
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(storageRes.status, 200);
  const stockItem = storageRes.json.data.find((s) => s.device_code === 'DEV_NEW_STOCK');
  assert.equal(stockItem.quantity_out, 1);
  assert.equal(stockItem.quantity_remain, 4);
});

test('10. [Tenant-04] Tự động đăng ký thiết bị mới theo gateway_sn và tạo GW_DEFAULT an toàn kể cả khi DB chưa có gateway_id = 1', async () => {
  // Trong mockDb, gateway_id bắt đầu từ 101 (không hề có gateway_id = 1)
  assert.equal(mockDb.state.gateways.some((g) => g.gateway_id === 1), false);

  await handleIncomingMqttTelemetry(
    '3ahome/telemetry/GW_PROJECT_C99/DEV_AUTO_C01',
    JSON.stringify({ m1: 27.8, m2: 65 }),
    'MQTT:gw_GW_PROJECT_C99',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );

  const createdGw = mockDb.state.gateways.find((g) => g.gateway_sn === 'GW_PROJECT_C99');
  assert.ok(createdGw);
  assert.equal(createdGw.status, 'online');

  const createdDev = mockDb.state.devices.find((d) => d.device_code === 'DEV_AUTO_C01');
  assert.ok(createdDev);
  assert.equal(createdDev.gateway_id, createdGw.gateway_id);
});

test('11. [Tenant-05] Cô lập dữ liệu đa khách hàng: GET /api/telemetry-data?location_id=10 tuyệt đối không lộ dữ liệu location_id=20', async () => {
  const resA = await invokeApp(app, {
    method: 'GET',
    url: '/api/telemetry-data?location_id=10',
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(resA.status, 200);
  assert.ok(resA.json.data.length >= 1);
  for (const row of resA.json.data) {
    assert.equal(row.location_id, 10);
    assert.notEqual(row.device_code, 'DEV_BETA_M1');
  }
});

test('12. [Tenant-06] Tự động chuyển trạng thái Gateway từ offline -> online và cập nhật last_seen khi nhận số liệu thiết bị', async () => {
  const gwBetaBefore = mockDb.state.gateways.find((g) => g.gateway_sn === 'GW_BETA_01');
  assert.equal(gwBetaBefore.status, 'offline');

  await handleIncomingMqttTelemetry(
    '3ahome/telemetry/DEV_BETA_M1',
    JSON.stringify({ m1: 381.5 }),
    'MQTT:gw_GW_BETA_01',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );

  assert.equal(gwBetaBefore.status, 'online');
  assert.equal(gwBetaBefore.last_seen, '2026-11-09 00:38:00');
});

// ============================================================================
// NHÓM 3: GIAO THỨC MQTT BROKER & ĐIỀU KHIỂN THỜI GIAN THỰC 2 CHIỀU (8 BÀI TEST)
// ============================================================================

test('13. [MQTT-01] Định tuyến chuẩn Topic đơn thiết bị 3ahome/telemetry/<DEVICE_CODE> lưu vào bảng telemetry_data', async () => {
  const wsResult = await handleIncomingMqttTelemetry(
    '3ahome/telemetry/DEV_ALPHA_T2',
    JSON.stringify({ m1: 23.4, m2: 58.2 }),
    'MQTT:sensor_t2',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );
  assert.ok(wsResult);
  assert.equal(wsResult.device_code, 'DEV_ALPHA_T2');
  assert.deepEqual(wsResult.show, { m1: 23.4, m2: 58.2 });
});

test('14. [MQTT-02] Định tuyến chuẩn Topic Gateway gộp 3ahome/gw/<GW_SN>/telemetry bóc tách chính xác device_code và gateway_sn', async () => {
  const wsResult = await handleIncomingMqttTelemetry(
    '3ahome/gw/GW_ALPHA_01/telemetry',
    JSON.stringify({
      device_code: 'DEV_ALPHA_GW_SLAVE',
      slave_address: 9,
      measurements: { m1: 229.8, m2: 4.5 }
    }),
    'MQTT:gw_GW_ALPHA_01',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );
  assert.ok(wsResult);
  assert.equal(wsResult.device_code, 'DEV_ALPHA_GW_SLAVE');
  assert.deepEqual(wsResult.show, { m1: 229.8, m2: 4.5 });

  const dev = mockDb.state.devices.find((d) => d.device_code === 'DEV_ALPHA_GW_SLAVE');
  assert.equal(dev.gateway_id, 101);
});

test('15. [MQTT-03] HTTP Webhook Fallback POST /api/telemetry-data nhận dữ liệu từ IoT Gateway chỉ hỗ trợ HTTP/HTTPS', async () => {
  const res = await invokeApp(app, {
    method: 'POST',
    url: '/api/telemetry-data',
    body: {
      gateway_sn: 'GW_ALPHA_02',
      device_code: 'DEV_HTTP_GW_01',
      measurements: { m1: 19.6, m2: 71.0 }
    }
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.success, true);
  assert.deepEqual(res.json.show, { m1: 19.6, m2: 71.0 });
});

test('16. [MQTT-04] Điều khiển 2 chiều POST /api/device-control phát đồng thời 3 cấu trúc Topic lệnh xuống Gateway', async () => {
  mqttPublished.length = 0;
  const res = await invokeApp(app, {
    method: 'POST',
    url: '/api/device-control',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { device_code: 'DEV_ALPHA_T1', channel: 'm3', value: 1 }
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.success, true);

  const topics = mqttPublished.map((p) => p.topic);
  assert.deepEqual(topics, [
    '3ahome/telemetry/DEV_ALPHA_T1/cmd/m3',
    '3ahome/telemetry/DEV_ALPHA_T1/cmd',
    '3ahome/gw/GW_ALPHA_01/cmd'
  ]);
  assert.equal(mqttPublished[0].payload, 1);
  assert.deepEqual(mqttPublished[1].payload, { m3: 1 });
  assert.equal(mqttPublished[2].payload.device_code, 'DEV_ALPHA_T1');
});

test('17. [MQTT-05] Chốt giữ trạng thái điều khiển (Control State Latching): gói đo lường định kỳ không tự tắt kênh control đang ON', async () => {
  // DEV_ALPHA_T1 có control = {"m3": "Đèn sảnh"} và m3 đang = 1 (ON)
  // Giả lập Gateway gửi gói đo lường định kỳ chứa m3: 0 (nhiễu / mặc định thanh ghi đo)
  const periodicPacket = await handleIncomingMqttTelemetry(
    '3ahome/telemetry/DEV_ALPHA_T1',
    JSON.stringify({ m1: 25.9, m2: 61.5, m3: 0 }),
    'MQTT:gw_GW_ALPHA_01',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );
  // m1, m2 phải cập nhật mới nhưng m3 bắt buộc giữ nguyên = 1 (ON)!
  assert.equal(periodicPacket.show.m1, 25.9);
  assert.equal(periodicPacket.show.m2, 61.5);
  assert.equal(periodicPacket.show.m3, 1);

  // Khi người dùng chủ động gửi lệnh OFF qua topic /cmd/m3 -> m3 chuyển sang 0 (OFF)
  const offCmdPacket = await handleIncomingMqttTelemetry(
    '3ahome/telemetry/DEV_ALPHA_T1/cmd/m3',
    '0',
    'MQTT:web_client',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );
  assert.equal(offCmdPacket.show.m3, 0);
  assert.equal(offCmdPacket.is_control_command, true);
});

test('18. [MQTT-06] Bảo mật MQTT Broker: xác thực tài khoản, chặn Topic trái phép và bỏ qua gói tin retained = true', async () => {
  let authOk = false;
  authenticateMqttClient(
    { id: 'gw_01' },
    '3ahome_gateway',
    Buffer.from('3ahome@2026'),
    (err, ok) => {
      authOk = !err && ok === true;
    },
    { requireAuth: true }
  );
  assert.equal(authOk, true);

  let badAuthErr = null;
  authenticateMqttClient(
    { id: 'hacker' },
    'wrong_user',
    Buffer.from('wrong_pass'),
    (err) => {
      badAuthErr = err;
    },
    { requireAuth: true }
  );
  assert.ok(badAuthErr);
  assert.equal(badAuthErr.returnCode, 4);

  // Chặn tuyệt đối kẽ hở bypass username === client.id
  let spoofedClientIdErr = null;
  authenticateMqttClient(
    { id: 'spoof_gw' },
    'spoof_gw',
    Buffer.from('any_random_pass'),
    (err) => {
      spoofedClientIdErr = err;
    },
    { requireAuth: true }
  );
  assert.ok(spoofedClientIdErr);
  assert.equal(spoofedClientIdErr.returnCode, 4);

  let unauthSubErr = null;
  authorizeMqttSubscribe({ id: 'gw_01' }, { topic: 'othercompany/secret/#' }, (err) => {
    unauthSubErr = err;
  });
  assert.ok(unauthSubErr);

  let unauthPubErr = null;
  authorizeMqttPublish({ id: 'gw_01' }, { topic: 'othercompany/cmd' }, (err) => {
    unauthPubErr = err;
  });
  assert.ok(unauthPubErr);

  assert.equal(shouldProcessBrokerPacket({ topic: '3ahome/telemetry/DEV1', retain: true }, { id: 'c1' }), false);
  assert.equal(shouldProcessBrokerPacket({ topic: '3ahome/telemetry/DEV1', retain: false }, { id: 'c1' }), true);
});

test('19. [MQTT-07] Lọc sạch các khoá siêu dữ liệu (gateway_sn, device_code, timestamp, floor) khỏi JSON hiển thị show', async () => {
  const wsResult = await handleIncomingMqttTelemetry(
    '3ahome/telemetry/DEV_ALPHA_T2',
    JSON.stringify({
      gateway_sn: 'GW_ALPHA_02',
      device_code: 'DEV_ALPHA_T2',
      device_name: 'Cảm biến Tầng 2',
      slave_address: 2,
      floor: 'Tầng 2',
      timestamp: 1762620000,
      m1: 26.2,
      m4: 415
    }),
    'MQTT:gw_GW_ALPHA_02',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );
  assert.deepEqual(Object.keys(wsResult.show).sort(), ['m1', 'm4']);
});

test('20. [MQTT-08] Phát sự kiện WebSocket TELEMETRY_DATA_SAVED phân biệt rõ cờ is_control_command cho App & Web', async () => {
  wsEvents.length = 0;

  await invokeApp(app, {
    method: 'POST',
    url: '/api/telemetry-data',
    body: { device_code: 'DEV_ALPHA_T1', measurements: { m1: 24.8 } }
  });
  assert.equal(wsEvents.at(-1).type, 'TELEMETRY_DATA_SAVED');
  assert.equal(wsEvents.at(-1).is_control_command, false);

  await invokeApp(app, {
    method: 'POST',
    url: '/api/device-control',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { device_code: 'DEV_ALPHA_T1', channel: 'm3', value: 1 }
  });
  assert.equal(wsEvents.at(-1).type, 'TELEMETRY_DATA_SAVED');
  assert.equal(wsEvents.at(-1).is_control_command, true);
  assert.equal(wsEvents.at(-1).control_channel, 'm3');
});

// ============================================================================
// NHÓM 4: DỮ LIỆU ĐỘNG (METER / CONTROL), LỊCH SỬ & TRUY VẤN LỚN (5 BÀI TEST)
// ============================================================================

test('21. [Data-01] Thêm & xoá cột động (/api/telemetry-data/:deviceId/meter-control) không làm trôi mốc thời gian recorded_at', async () => {
  const rowBefore = mockDb.state.telemetry_data.find((t) => t.id === 5001);
  const originalRecordedAt = rowBefore.recorded_at;

  const addColRes = await invokeApp(app, {
    method: 'PUT',
    url: '/api/telemetry-data/1001/meter-control',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: {
      meter: { m1: 'Nhiệt độ phòng', m2: 'Độ ẩm phòng', m5: 'Công suất kW' },
      control: { m3: 'Đèn sảnh', m6: 'Máy lạnh sảnh' }
    }
  });
  assert.equal(addColRes.status, 200);
  assert.equal(rowBefore.recorded_at, originalRecordedAt);
  assert.deepEqual(JSON.parse(rowBefore.control), { m3: 'Đèn sảnh', m6: 'Máy lạnh sảnh' });

  // Khi xoá hết các kênh -> chuẩn hoá về null thay vì '{}'
  const clearColRes = await invokeApp(app, {
    method: 'PUT',
    url: '/api/telemetry-data/2001/meter-control',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { control: {} }
  });
  assert.equal(clearColRes.status, 200);
  assert.equal(clearColRes.json.control, null);
});

test('22. [Data-02] Hợp nhất trạng thái điều khiển từ 20 bản ghi gần nhất khi thiết bị gửi gói tin khuyết kênh', async () => {
  // Bật kênh m6 = 24 độ trên thiết bị 1001
  await invokeApp(app, {
    method: 'POST',
    url: '/api/device-control',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { device_code: 'DEV_ALPHA_T1', channel: 'm6', value: 24 }
  });

  // Gói đo lường tiếp theo chỉ gửi riêng m5 = 3.2 kW -> phải giữ được cả m3 = 1 và m6 = 24
  const nextPacket = await handleIncomingMqttTelemetry(
    '3ahome/telemetry/DEV_ALPHA_T1',
    JSON.stringify({ m5: 3.2 }),
    'MQTT:gw_GW_ALPHA_01',
    { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
  );
  assert.equal(nextPacket.show.m5, 3.2);
  assert.equal(nextPacket.show.m3, 1);
  assert.equal(nextPacket.show.m6, 24);
});

test('23. [Data-03] Truy vấn lọc & phân trang GET /api/telemetry-data theo project_name, gateway_sn, search và limit', async () => {
  const byGw = await invokeApp(app, {
    method: 'GET',
    url: '/api/telemetry-data?gateway_sn=GW_ALPHA_01&limit=2',
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(byGw.status, 200);
  assert.ok(byGw.json.data.length <= 2);
  assert.ok(byGw.json.data.every((r) => r.gateway_sn === 'GW_ALPHA_01'));

  const bySearch = await invokeApp(app, {
    method: 'GET',
    url: `/api/telemetry-data?search=${encodeURIComponent('Nhà Máy B')}`,
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(bySearch.status, 200);
  assert.ok(bySearch.json.data.every((r) => r.project_name === 'Dự Án Nhà Máy B'));
});

test('24. [Data-04] Quản lý ghi chú & xoá dữ liệu viễn trắc theo thiết bị (PUT /note & DELETE /telemetry-data/:deviceId)', async () => {
  const tempDev = mockDb.state.devices.find((d) => d.device_code === 'DEV_HTTP_GW_01');
  assert.ok(tempDev);

  const noteRes = await invokeApp(app, {
    method: 'PUT',
    url: `/api/telemetry-data/${tempDev.device_id}/note`,
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { note: 'Đã hiệu chuẩn cảm biến định kỳ' }
  });
  assert.equal(noteRes.status, 200);

  const delRes = await invokeApp(app, {
    method: 'DELETE',
    url: `/api/telemetry-data/${tempDev.device_id}`,
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(delRes.status, 200);
  assert.equal(
    mockDb.state.telemetry_data.some((t) => Number(t.device_id) === Number(tempDev.device_id)),
    false
  );
});

test('25. [Data-05] Kiểm thử hiệu năng chuẩn hoá 1,000 bản ghi lịch sử telemetry_data hoàn tất dưới 150ms', async () => {
  const insertedIds = [];
  for (let i = 0; i < 1000; i++) {
    const id = 90000 + i;
    insertedIds.push(id);
    mockDb.state.telemetry_data.push({
      id,
      device_id: 1001,
      show: JSON.stringify({ m1: 24 + (i % 5), m3: 1 }),
      meter: i % 3 === 0 ? '[object Object]' : null,
      control: null,
      note: null,
      recorded_at: '2026-11-09 00:10:00'
    });
  }

  const startMs = performance.now();
  const res = await invokeApp(app, {
    method: 'GET',
    url: '/api/telemetry-data?device_code=DEV_ALPHA_T1&limit=1000',
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  const elapsedMs = performance.now() - startMs;

  // Dọn dẹp dữ liệu benchmark sau khi đo
  const idSet = new Set(insertedIds);
  mockDb.state.telemetry_data = mockDb.state.telemetry_data.filter((t) => !idSet.has(t.id));

  assert.equal(res.status, 200);
  assert.equal(res.json.count, 1000);
  // Mọi hàng bị lỗi '[object Object]' đều được khôi phục về cấu hình meter chuẩn gần nhất
  assert.ok(res.json.data[0].meter.includes('Nhiệt độ'));
  assert.ok(elapsedMs < 150, `Thời gian xử lý thực tế ${elapsedMs.toFixed(1)}ms vượt ngưỡng 150ms`);
});

// ============================================================================
// NHÓM 5: QUẢN TRỊ CMS THƯƠNG MẠI, SỨC KHOẺ VPS & CHỊU TẢI ĐỒNG THỜI (7 BÀI TEST)
// ============================================================================

test('26. [CMS-01] Endpoint giám sát sức khoẻ VPS (/api/health) báo chuẩn trạng thái online (200) và degraded (500)', async () => {
  const okRes = await invokeApp(app, { method: 'GET', url: '/api/health' });
  assert.equal(okRes.status, 200);
  assert.equal(okRes.json.status, 'online');
  assert.equal(okRes.json.database, 'connected');

  mockDb.state.forceOffline = true;
  try {
    const downRes = await invokeApp(app, { method: 'GET', url: '/api/health' });
    assert.equal(downRes.status, 500);
    assert.equal(downRes.json.status, 'degraded');
  } finally {
    mockDb.state.forceOffline = false;
  }
});

test('27. [CMS-02] Quản trị Tin tức thương mại (/api/news): tạo mới, cập nhật, ẩn bài và xoá hoàn chỉnh', async () => {
  const createRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/news',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: {
      topic: 'Tin công nghệ',
      title: 'Ra mắt giải pháp AI BMS 2026',
      content: 'Tối ưu 35% điện năng HVAC cho toà nhà thương mại.',
      author: 'Ban Công Nghệ'
    }
  });
  assert.equal(createRes.status, 200);
  const newsId = createRes.json.id;

  const hideRes = await invokeApp(app, {
    method: 'PATCH',
    url: `/api/news/${newsId}/hide`,
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(hideRes.status, 200);

  const listRes = await invokeApp(app, { method: 'GET', url: '/api/news' });
  const hiddenItem = listRes.json.data.find((n) => n.id === newsId);
  assert.equal(hiddenItem.status, 3);

  const delRes = await invokeApp(app, {
    method: 'DELETE',
    url: `/api/news/${newsId}`,
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(delRes.status, 200);
});

test('28. [CMS-03] Quản trị Dự án tiêu biểu (/api/projects): tạo mới, cập nhật, đổi trạng thái và xoá hoàn chỉnh', async () => {
  const createRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/projects',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: {
      type: 'Cao ốc thương mại',
      title: 'Tổ hợp văn phòng xanh 3AHOME Tower',
      content: 'Tích hợp hệ thống điều khiển chiếu sáng DALI & HVAC BACnet IP.',
      place: 'TP. Hồ Chí Minh',
      year: '2026'
    }
  });
  assert.equal(createRes.status, 200);
  const projId = createRes.json.id;

  const statusRes = await invokeApp(app, {
    method: 'PATCH',
    url: `/api/projects/${projId}/status`,
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { status: 2 }
  });
  assert.equal(statusRes.status, 200);

  const delRes = await invokeApp(app, {
    method: 'DELETE',
    url: `/api/projects/${projId}`,
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(delRes.status, 200);
});

test('29. [CMS-04] Quản trị Sản phẩm thương mại (/api/device) & Nhập kho vật tư (/api/storage) hoạt động đồng bộ', async () => {
  const devRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/device',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { brand: '3AHOME', name: 'Bộ điều khiển DDC 16 kênh' }
  });
  assert.equal(devRes.status, 200);

  const stockRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/storage',
    headers: { Authorization: `Bearer ${adminToken}` },
    body: { device_code: 'DDC_16CH_01', name: 'Bộ điều khiển DDC 16 kênh', type: 'controller', unit: 'Bộ', quantity: 10 }
  });
  assert.equal(stockRes.status, 200);
  assert.ok(stockRes.json.id);

  const delDevRes = await invokeApp(app, {
    method: 'DELETE',
    url: `/api/device/${devRes.json.id}`,
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(delDevRes.status, 200);
});

test('30. [CMS-05] Tiếp nhận biểu mẫu Tư vấn khách hàng (/api/consult) lưu DB và kích hoạt gửi Email thông báo', async () => {
  const beforeMailCount = sentMails.length;
  const res = await invokeApp(app, {
    method: 'POST',
    url: '/api/consult',
    body: {
      full_name: 'Lê Minh Sơn',
      email: 'khachhang@doanhnghiep.vn',
      phone: '0905123456',
      type: 'Tư vấn BMS Nhà máy',
      content: 'Cần báo giá tủ điều khiển và giám sát năng lượng 5 xưởng.'
    }
  });
  assert.equal(res.status, 200);
  assert.equal(res.json.success, true);

  // Chờ promise gửi mail bất đồng bộ hoàn tất trong vòng lặp sự kiện
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(sentMails.length, beforeMailCount + 1);
});

test('31. [CMS-06] Đăng ký Phòng mô phỏng 3D (/api/simu) nhận diện khách mới (count=1) và khách quay lại (count=2)', async () => {
  const firstVisit = await invokeApp(app, {
    method: 'POST',
    url: '/api/simu',
    body: { full_name: 'Phạm Hoàng Nam', email: 'nam.ph@3ahome.vn', phone: '0988112233' }
  });
  assert.equal(firstVisit.status, 200);
  assert.equal(firstVisit.json.isReturning, false);
  assert.equal(firstVisit.json.record.count, 1);

  const secondVisit = await invokeApp(app, {
    method: 'POST',
    url: '/api/simu',
    body: { full_name: 'Phạm Hoàng Nam', email: 'nam.ph@3ahome.vn', phone: '0988112233' }
  });
  assert.equal(secondVisit.status, 200);
  assert.equal(secondVisit.json.isReturning, true);
  assert.equal(secondVisit.json.record.count, 2);

  // Kiểm thử thêm luồng xóa tài khoản chuẩn Apple App Store 5.1.1(v) & Google Play Policy
  const delAccRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/account-deletion-request',
    body: {
      email: 'nam.ph@3ahome.vn',
      customer_name: 'Phạm Hoàng Nam',
      location_name: 'Biệt thự Nam Hòa Xuân',
      platform: 'iOS'
    }
  });
  assert.equal(delAccRes.status, 200);
  assert.equal(delAccRes.json.success, true);
});

test('32. [CMS-07] Thống kê truy cập (/api/visit) & Chịu tải đồng thời 50 gói tin từ 10 IoT Gateway cùng lúc không rớt gói', async () => {
  const visitRes = await invokeApp(app, {
    method: 'POST',
    url: '/api/visit',
    body: { sessionId: 'sess_commercial_2026' }
  });
  assert.equal(visitRes.status, 200);
  assert.ok(visitRes.json.stats.online >= 1);

  // Bắn đồng thời 50 gói tin MQTT từ 10 IoT Gateway khác nhau vào VPS
  const burstTasks = Array.from({ length: 50 }, (_, idx) => {
    const gwIdx = (idx % 10) + 1;
    const gwSn = `GW_LOAD_${String(gwIdx).padStart(2, '0')}`;
    const devCode = `DEV_LOAD_${String(gwIdx).padStart(2, '0')}_S1`;
    return handleIncomingMqttTelemetry(
      `3ahome/telemetry/${gwSn}/${devCode}`,
      JSON.stringify({ m1: 20 + (idx % 10), m2: 50 + (idx % 20) }),
      `MQTT:gw_${gwSn}`,
      { dbPool: pool, broadcastWs: (e) => wsEvents.push(e), silent: true }
    );
  });

  const results = await Promise.all(burstTasks);
  assert.equal(results.filter(Boolean).length, 50);
});

test('33. [Law-01] Tuân thủ Luật BVDLCN 91/2025 & Luật ANM 116/2025: chặn truy cập không JWT, chặn giả mạo auth_ và cô lập chéo giữa các khách hàng', async () => {
  // 1. Từ chối không có JWT trên các tuyến nhạy cảm
  for (const [method, url] of [
    ['GET', '/api/customer-projects'],
    ['GET', '/api/telemetry-data'],
    ['GET', '/api/consult'],
    ['GET', '/api/simu'],
    ['POST', '/api/device-control']
  ]) {
    const r = await invokeApp(app, { method, url, body: { device_code: 'DEV_ALPHA_T1', channel: 'm3', value: 1 } });
    assert.equal(r.status, 401, `${method} ${url} phải trả 401 khi thiếu token`);
  }

  // 2. Từ chối tuyệt đối token giả dạng legacy auth_*
  const fakeLegacy = await invokeApp(app, {
    method: 'GET',
    url: '/api/customer-projects',
    headers: { Authorization: 'Bearer auth_1700000000000' }
  });
  assert.equal(fakeLegacy.status, 403);

  // 3. Ẩn mật khẩu khách hàng trong phản hồi danh sách dự án
  const adminProjRes = await invokeApp(app, {
    method: 'GET',
    url: '/api/customer-projects',
    headers: { Authorization: `Bearer ${adminToken}` }
  });
  assert.equal(adminProjRes.status, 200);
  assert.ok(adminProjRes.json.data.every((p) => p.customer_pass === 'Đã mã hoá (Bcrypt)'));

  // 4. Cô lập tuyệt đối giữa Khách hàng A (location_id=10) và Khách hàng B (location_id=20)
  const custLogin = await invokeApp(app, {
    method: 'POST',
    url: '/api/customer-login',
    ip: '10.9.9.1',
    body: { email: 'khach.a@3ahome.vn', password: 'PlainPassA' }
  });
  assert.equal(custLogin.status, 200);
  const custAToken = custLogin.json.token;

  // Khách hàng A cố tình truyền ?location_id=20 -> vẫn chỉ thấy location_id=10
  const spoofTele = await invokeApp(app, {
    method: 'GET',
    url: '/api/telemetry-data?location_id=20',
    headers: { Authorization: `Bearer ${custAToken}` }
  });
  assert.equal(spoofTele.status, 200);
  assert.ok(spoofTele.json.data.every((r) => Number(r.location_id) === 10));

  // Khách hàng A chỉ thấy đúng dự án của mình trong /api/customer-projects
  const custAProj = await invokeApp(app, {
    method: 'GET',
    url: '/api/customer-projects',
    headers: { Authorization: `Bearer ${custAToken}` }
  });
  assert.equal(custAProj.status, 200);
  assert.ok(custAProj.json.data.length >= 1);
  assert.ok(custAProj.json.data.every((p) => Number(p.id) === 10));

  // Khách hàng A cố điều khiển thiết bị thuộc Khách hàng B -> bị chặn 403
  const crossCtrl = await invokeApp(app, {
    method: 'POST',
    url: '/api/device-control',
    headers: { Authorization: `Bearer ${custAToken}` },
    body: { device_code: 'DEV_BETA_M1', channel: 'm3', value: 1 }
  });
  assert.equal(crossCtrl.status, 403);

  // Khách hàng A điều khiển thiết bị của chính mình -> hợp lệ 200
  const ownCtrl = await invokeApp(app, {
    method: 'POST',
    url: '/api/device-control',
    headers: { Authorization: `Bearer ${custAToken}` },
    body: { device_code: 'DEV_ALPHA_T1', channel: 'm3', value: 1 }
  });
  assert.equal(ownCtrl.status, 200);

  // Khách hàng A không thể truy cập API quản trị nhân sự (GET /api/consult) -> 403
  const custConsult = await invokeApp(app, {
    method: 'GET',
    url: '/api/consult',
    headers: { Authorization: `Bearer ${custAToken}` }
  });
  assert.equal(custConsult.status, 403);
});

