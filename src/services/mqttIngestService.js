import crypto from 'crypto';
import { pool as defaultPool } from '../config/db.js';
import { isSandboxDevice } from './labSandboxRegistry.js';

function safeTimingEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Xác thực kết nối MQTT Client (Username & Password nghiêm ngặt, hỗ trợ mật khẩu riêng theo từng Gateway)
 */
export function authenticateMqttClient(
  client,
  username,
  password,
  callback,
  options = {}
) {
  const requireAuth =
    options.requireAuth !== undefined
      ? Boolean(options.requireAuth)
      : process.env.MQTT_REQUIRE_AUTH !== 'false';
  const isProd = process.env.NODE_ENV === 'production';
  const mqttUser = options.mqttUser || process.env.MQTT_USER || (isProd ? '' : '3ahome_gateway');
  const mqttPassword = options.mqttPassword || process.env.MQTT_PASSWORD || (isProd ? '' : '3ahome@2026');

  if (!requireAuth) {
    return callback(null, true);
  }
  const userStr = username ? String(username) : '';
  const passStr = password ? password.toString() : '';

  let isMatch = Boolean(mqttUser && mqttPassword) &&
    safeTimingEqual(userStr, mqttUser) &&
    safeTimingEqual(passStr, mqttPassword);

  // Hỗ trợ cấp tài khoản / mật khẩu riêng cho từng IoT Gateway qua biến môi trường MQTT_GATEWAY_CREDENTIALS (JSON map)
  if (!isMatch && process.env.MQTT_GATEWAY_CREDENTIALS && userStr && passStr) {
    try {
      const gwCreds = JSON.parse(process.env.MQTT_GATEWAY_CREDENTIALS);
      if (gwCreds && typeof gwCreds === 'object' && typeof gwCreds[userStr] === 'string') {
        isMatch = safeTimingEqual(passStr, gwCreds[userStr]);
      }
    } catch {
      // ignore invalid JSON
    }
  }

  if (isMatch) {
    callback(null, true);
    return true;
  }
  const error = new Error('Auth error: Invalid username or password');
  error.returnCode = 4;
  callback(error, null);
  return false;
}

/**
 * Phân quyền Subscribe Topic MQTT
 */
export function authorizeMqttSubscribe(client, sub, callback) {
  if (
    !sub ||
    typeof sub.topic !== 'string' ||
    (!sub.topic.startsWith('$SYS/') &&
      !sub.topic.startsWith('3ahome/') &&
      !sub.topic.startsWith('gateway/'))
  ) {
    return callback(new Error('Topic subscription unauthorized'));
  }
  return callback(null, sub);
}

/**
 * Phân quyền Publish Topic MQTT
 */
export function authorizeMqttPublish(client, packet, callback) {
  if (!client) return callback(null);
  if (
    !packet ||
    typeof packet.topic !== 'string' ||
    (!packet.topic.startsWith('3ahome/') && !packet.topic.startsWith('gateway/'))
  ) {
    return callback(new Error('Topic publish unauthorized'));
  }
  return callback(null);
}

/**
 * Kiểm tra gói tin MQTT có hợp lệ để xử lý hay không (bỏ qua gói retained cũ)
 */
export function shouldProcessBrokerPacket(packet, client) {
  return Boolean(client && packet && !packet.retain);
}

/**
 * Bộ xử lý trung tâm nhận dữ liệu MQTT đa dự án / đa IoT Gateway và đồng bộ MySQL + WebSocket
 */
export async function handleIncomingMqttTelemetry(
  topic,
  msgStr,
  sourceLabel = 'MQTT',
  deps = {}
) {
  const dbPool = deps.dbPool || defaultPool;
  const broadcastWs = typeof deps.broadcastWs === 'function' ? deps.broadcastWs : () => {};
  const silent = Boolean(deps.silent);

  if (!silent) {
    console.log(`📩 [${sourceLabel}] Nhận tin - Topic: ${topic} - Data: ${msgStr}`);
  }

  try {
    let data;
    try {
      data = JSON.parse(msgStr);
    } catch {
      const numVal = Number(msgStr);
      if (!Number.isNaN(numVal) && msgStr !== '') {
        data = numVal;
      } else {
        return null;
      }
    }

    const parts = String(topic || '').split('/').filter(Boolean);
    const isTelemetryPrefix =
      parts.length >= 3 &&
      parts[0].toLowerCase() === '3ahome' &&
      parts[1].toLowerCase() === 'telemetry';
    const isLabPrefix =
      parts.length >= 3 &&
      parts[0].toLowerCase() === '3ahome' &&
      parts[1].toLowerCase() === 'lab';
    const isGwPrefix =
      parts.length >= 3 &&
      parts[0].toLowerCase() === '3ahome' &&
      parts[1].toLowerCase() === 'gw';

    const cmdIdx =
      isTelemetryPrefix || isLabPrefix
        ? parts.findIndex((p, idx) => idx >= 3 && p.toLowerCase() === 'cmd')
        : isGwPrefix && parts.length >= 4 && parts[3].toLowerCase() === 'cmd'
          ? 3
          : -1;
    const isCmdTopic = cmdIdx !== -1;
    const cmdChannel =
      isCmdTopic && (isTelemetryPrefix || isLabPrefix) && parts.length > cmdIdx + 1
        ? String(parts[cmdIdx + 1]).toLowerCase()
        : null;

    let topicGwSn = null;
    let topicDevCode = null;
    if (isTelemetryPrefix || isLabPrefix) {
      if (isCmdTopic) {
        if (cmdIdx === 3) {
          topicDevCode = parts[2];
        } else if (cmdIdx >= 4) {
          topicGwSn = parts[2];
          topicDevCode = parts[cmdIdx - 1];
        }
      } else if (parts.length === 3) {
        topicDevCode = parts[2];
      } else if (parts.length >= 4) {
        topicGwSn = parts[2];
        topicDevCode = parts[3];
      }
    } else if (isGwPrefix) {
      topicGwSn = parts[2];
      if (!isCmdTopic && parts.length >= 5 && parts[3].toLowerCase() === 'telemetry') {
        topicDevCode = parts[4];
      }
    }

    let rawGwSn =
      (typeof data === 'object' && data !== null
        ? data.gateway_sn || data.gatewaySn || data.gw_sn
        : null) || topicGwSn;
    if (!rawGwSn && typeof sourceLabel === 'string' && /^MQTT:gw[_-]/i.test(sourceLabel)) {
      rawGwSn = sourceLabel.replace(/^MQTT:gw[_-]/i, '').trim();
    }
    const formattedGwSn = rawGwSn
      ? String(rawGwSn)
          .trim()
          .toUpperCase()
          .replace(/[^A-Z0-9_\-]/g, '')
          .slice(0, 100)
      : '';

    let devCode =
      typeof data === 'object' && data !== null
        ? data.device_code || data.deviceId || data.deviceCode
        : null;
    if (!devCode) {
      if (topicDevCode) {
        devCode = topicDevCode;
      } else if (parts.length > 0 && !isGwPrefix) {
        devCode = parts[parts.length - 1];
      }
    }

    if (!devCode) return null;

    const formattedDevCode = String(devCode)
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9_\-]/g, '');
    if (!formattedDevCode || formattedDevCode.length < 2 || formattedDevCode.length > 50) {
      return null;
    }

    // Chế độ Sandbox Lab (DashLab / EmployLab): phát thẳng realtime qua WebSocket cho Staff/Admin,
    // tuyệt đối không ghi vào bảng devices / gateways / telemetry_data / storage
    if (isLabPrefix || isSandboxDevice(formattedDevCode)) {
      const ignoredMetaKeys = new Set([
        'device_code',
        'devicecode',
        'device_id',
        'deviceid',
        'gateway_sn',
        'gatewaysn',
        'gw_sn',
        'gateway',
        'timestamp',
        'time',
        'floor',
        'status'
      ]);
      const sandboxShow = {};
      if (isCmdTopic && cmdChannel && (typeof data === 'number' || typeof data === 'boolean')) {
        sandboxShow[cmdChannel] = typeof data === 'boolean' ? (data ? 1 : 0) : data;
      } else if (typeof data === 'object' && data !== null && !Array.isArray(data)) {
        const sources = [
          data.values && typeof data.values === 'object' ? data.values : null,
          data.measurements && typeof data.measurements === 'object' ? data.measurements : null,
          data.data && typeof data.data === 'object' ? data.data : null,
          data
        ];
        sources.forEach((src) => {
          if (!src) return;
          Object.entries(src).forEach(([k, v]) => {
            const lk = String(k || '').trim().toLowerCase();
            if (
              lk &&
              !ignoredMetaKeys.has(lk) &&
              v !== null &&
              v !== undefined &&
              typeof v !== 'object'
            ) {
              sandboxShow[lk] = v;
            }
          });
        });
      }
      const now = new Date();
      const pad2 = (n) => String(n).padStart(2, '0');
      const recordedAt = `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())} ${pad2(now.getHours())}:${pad2(now.getMinutes())}:${pad2(now.getSeconds())}`;

      broadcastWs({
        type: 'LAB_SANDBOX_TELEMETRY',
        device_code: formattedDevCode,
        topic: String(topic || ''),
        source: sourceLabel,
        is_control_command: isCmdTopic,
        control_channel: cmdChannel,
        control_value:
          isCmdTopic && cmdChannel && sandboxShow[cmdChannel] !== undefined
            ? sandboxShow[cmdChannel]
            : undefined,
        show: sandboxShow,
        recorded_at: recordedAt
      });

      if (!silent) {
        console.log(
          `🧪 [Lab Sandbox] Nhận MQTT [${formattedDevCode}] (${topic}) -> WS realtime (không ghi DB)`
        );
      }
      return {
        sandbox: true,
        device_code: formattedDevCode,
        show: sandboxShow,
        recorded_at: recordedAt
      };
    }

    const [devRows] = await dbPool.query(
      'SELECT device_id, gateway_id FROM devices WHERE device_code = ?',
      [formattedDevCode]
    );
    let devId;
    let resolvedGatewayId = null;
    if (devRows.length > 0) {
      devId = devRows[0].device_id;
      resolvedGatewayId = devRows[0].gateway_id || null;
      if (!isCmdTopic && devRows[0].gateway_id) {
        dbPool
          .query("UPDATE gateways SET status = 'online', last_seen = NOW() WHERE gateway_id = ?", [
            devRows[0].gateway_id
          ])
          .catch(() => {});
      }
    } else {
      let targetGatewayId = null;
      if (formattedGwSn && formattedGwSn.length >= 2) {
        const [gwRows] = await dbPool.query(
          'SELECT gateway_id FROM gateways WHERE gateway_sn = ? LIMIT 1',
          [formattedGwSn]
        );
        if (gwRows.length > 0) {
          targetGatewayId = gwRows[0].gateway_id;
          dbPool
            .query("UPDATE gateways SET status = 'online', last_seen = NOW() WHERE gateway_id = ?", [
              targetGatewayId
            ])
            .catch(() => {});
        } else {
          const [insGw] = await dbPool.query(
            "INSERT INTO gateways (gateway_sn, status, last_seen) VALUES (?, 'online', NOW())",
            [formattedGwSn]
          );
          targetGatewayId = insGw.insertId;
        }
      }
      if (!targetGatewayId) {
        const [fallbackGws] = await dbPool.query(
          'SELECT gateway_id FROM gateways ORDER BY gateway_id ASC LIMIT 1'
        );
        if (fallbackGws.length > 0) {
          targetGatewayId = fallbackGws[0].gateway_id;
        } else {
          const [insDefaultGw] = await dbPool.query(
            "INSERT INTO gateways (gateway_sn, status, last_seen) VALUES ('GW_DEFAULT', 'online', NOW())"
          );
          targetGatewayId = insDefaultGw.insertId;
        }
      }

      const devName =
        typeof data === 'object' && data !== null && data.device_name
          ? data.device_name
          : `Thiết bị ${formattedDevCode}`;
      const devFloor =
        typeof data === 'object' && data !== null && data.floor
          ? data.floor
          : 'Khu vực chính';
      const [insDev] = await dbPool.query(
        'INSERT INTO devices (gateway_id, device_code, device_name, floor) VALUES (?, ?, ?, ?)',
        [
          targetGatewayId,
          formattedDevCode,
          String(devName).slice(0, 100),
          String(devFloor).slice(0, 50)
        ]
      );
      devId = insDev.insertId;
      resolvedGatewayId = targetGatewayId;
      if (!silent) {
        console.log(
          `✨ [MQTT Auto-Register] Đã tạo thiết bị mới [${formattedDevCode}] thuộc gateway_id=${targetGatewayId} (device_id: ${devId})!`
        );
      }
    }

    if (!devId) return null;

    let prevShowObj = {};
    let existingMeter = null;
    let existingControl = null;
    let existingSetup = null;
    let existingTimer = null;
    let existingDeviceGroups = null;
    let existingUnits = null;
    let existingFeedback = null;
    let existingAlarm = null;
    let existingIcon = null;
    let latestRowId = null;
    let prevRowCount = 0;
    const normalizeMeterControl = (val) => {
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

    const mergedHistoricalShow = {};
    try {
      const [prevRows] = await dbPool.query(
        'SELECT id, `show`, meter, control, setup, timer, device_groups, units, feedback, alarm, icon FROM telemetry_data WHERE device_id = ? ORDER BY id DESC LIMIT 20',
        [devId]
      );
      if (prevRows.length > 0) {
        prevRowCount = prevRows.length;
        latestRowId = prevRows[0].id;
        for (const pr of prevRows) {
          if (!existingMeter) existingMeter = normalizeMeterControl(pr.meter);
          if (!existingControl) existingControl = normalizeMeterControl(pr.control);
          if (!existingSetup) existingSetup = normalizeMeterControl(pr.setup);
          if (!existingTimer) existingTimer = normalizeMeterControl(pr.timer);
          if (!existingDeviceGroups) existingDeviceGroups = normalizeMeterControl(pr.device_groups);
          if (!existingUnits) existingUnits = normalizeMeterControl(pr.units);
          if (!existingFeedback) existingFeedback = normalizeMeterControl(pr.feedback);
          if (!existingAlarm) existingAlarm = normalizeMeterControl(pr.alarm);
          if (!existingIcon) existingIcon = normalizeMeterControl(pr.icon);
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
                if (
                  lk &&
                  !(lk in mergedHistoricalShow) &&
                  rv !== null &&
                  rv !== undefined &&
                  String(rv).trim() !== ''
                ) {
                  mergedHistoricalShow[lk] = rv;
                }
              });
            }
          } catch {
            // ignore row parse error
          }
        }
        prevShowObj = mergedHistoricalShow;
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
      if (ch in prevShowObj) {
        preservedControlState[ch] = prevShowObj[ch];
      } else {
        preservedControlState[ch] = 0;
      }
    });

    // Nếu là gói đo lường từ Gateway (!isCmdTopic): giữ nguyên trạng thái kênh điều khiển (ON chỉ OFF khi có người OFF, OFF chỉ ON khi có người ON)
    const showObj = isCmdTopic ? { ...(prevShowObj || {}) } : { ...preservedControlState };

    if (typeof data === 'object' && data !== null) {
      const sourceData =
        data.measurements && typeof data.measurements === 'object'
          ? data.measurements
          : data;
      const ignoredKeys = new Set([
        'device_code',
        'device_id',
        'deviceid',
        'devicecode',
        'device_name',
        'device_type',
        'slave_address',
        'gateway_sn',
        'gatewaysn',
        'gw_sn',
        'timestamp',
        'ts',
        'time',
        'floor',
        'measurements'
      ]);
      Object.keys(sourceData || {}).forEach((k) => {
        const lk = String(k || '').trim().toLowerCase();
        if (!ignoredKeys.has(lk) && sourceData[k] !== undefined) {
          if (!isCmdTopic && controlChannelSet.has(lk)) {
            // Không cho gói đo lường định kỳ từ Gateway tự ý bật/tắt kênh điều khiển
            return;
          }
          showObj[lk] = sourceData[k];
        }
      });
    } else if (cmdChannel) {
      showObj[cmdChannel] = data;
    }

    const showJsonStr = JSON.stringify(showObj);

    const isPlaceholderOnly =
      !isCmdTopic &&
      Boolean(latestRowId) &&
      prevRowCount === 1 &&
      Object.keys(prevShowObj).length === 0;

    let recordId = latestRowId;
    if (isCmdTopic && latestRowId) {
      await dbPool.query(
        'UPDATE telemetry_data SET `show` = ?, recorded_at = recorded_at WHERE id = ?',
        [showJsonStr, latestRowId]
      );
    } else if (isPlaceholderOnly && latestRowId) {
      await dbPool.query(
        'UPDATE telemetry_data SET `show` = ?, recorded_at = NOW() WHERE id = ?',
        [showJsonStr, latestRowId]
      );
    } else {
      const [insRes] = await dbPool.query(
        `
        INSERT INTO telemetry_data (device_id, \`show\`, meter, control, setup, timer, device_groups, units, feedback, alarm, icon, recorded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())
      `,
        [devId, showJsonStr, existingMeter, existingControl, existingSetup, existingTimer, existingDeviceGroups, existingUnits, existingFeedback, existingAlarm, existingIcon]
      );
      recordId = insRes.insertId;
    }

    if (!silent) {
      console.log(
        `✅ [${sourceLabel} -> MySQL] Đã cập nhật cho thiết bị [${formattedDevCode}] (device_id: ${devId}) - show: ${showJsonStr}`
      );
    }

    let resolvedLocationId = null;
    if (resolvedGatewayId) {
      try {
        const [gwLocRows] = await dbPool.query(
          'SELECT location_id FROM gateways WHERE gateway_id = ? LIMIT 1',
          [resolvedGatewayId]
        );
        if (gwLocRows && gwLocRows.length > 0 && gwLocRows[0].location_id != null) {
          resolvedLocationId = Number(gwLocRows[0].location_id);
        }
      } catch {
        // ignore if schema/mock omits location_id lookup
      }
    }

    const wsPayload = {
      type: 'TELEMETRY_DATA_SAVED',
      id: recordId || Date.now(),
      device_id: devId,
      device_code: formattedDevCode,
      location_id: resolvedLocationId,
      topic,
      is_control_command: Boolean(isCmdTopic),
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
      recorded_at: new Date().toISOString()
    };
    broadcastWs(wsPayload);
    return wsPayload;
  } catch {
    // Bỏ qua nếu tin nhắn không phải JSON/number hợp lệ
    return null;
  }
}

