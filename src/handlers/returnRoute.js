import { createSuccessResponse, createBadRequestResponse, createUnauthorizedResponse, createNotFoundResponse, createErrorResponse } from '../utils/errors.js';
import { debug } from '../utils/settings.js';

const MAX_ROUTE_PAYLOAD_BYTES = 32 * 1024;
const ALLOWED_CARRIERS = ['ct', 'cu', 'cm'];
const MAX_HOPS_PER_CARRIER = 30;
const MAX_AS_PATH_LEN = 16;
const ROUTE_CACHE_TTL_MS = 120 * 1000;
const MIN_UPDATE_INTERVAL_MS = 10 * 1000;

let routeTableEnsured = false;
let routeSummaryCache = null; // { map: Map<string, object>, time: number }
const routeDetailCache = new Map(); // serverId -> { data: object|null, time: number }
const lastUpdateByServer = new Map(); // serverId -> timestamp (per-isolate rate guard)

function timingSafeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

function sanitizeText(value, maxLen = 64) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .trim()
    .slice(0, maxLen);
}

function sanitizeAsn(value) {
  const raw = sanitizeText(value, 24).toUpperCase();
  if (!raw) return '';
  if (/^AS\d{1,10}$/.test(raw)) return raw;
  if (/^\d{1,10}$/.test(raw)) return `AS${raw}`;
  return '';
}

function sanitizeIp(value) {
  const raw = sanitizeText(value, 45);
  if (!raw) return '';
  return /^[0-9a-fA-F:.]+$/.test(raw) ? raw : '';
}

function sanitizeFiniteNumber(value, min = 0, max = 100000, decimals = 1) {
  if (value === null || value === undefined || value === '') return null;
  const num = Number(value);
  if (!Number.isFinite(num)) return null;
  const clamped = Math.max(min, Math.min(max, num));
  const factor = 10 ** decimals;
  return Math.round(clamped * factor) / factor;
}

function normalizeTimestamp(value, fallback = Date.now()) {
  const num = Number(value);
  if (!Number.isFinite(num) || num <= 0) return fallback;
  return num < 10000000000 ? Math.round(num * 1000) : Math.round(num);
}

function sanitizeCarrierPayload(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;

  const line = sanitizeText(raw.line, 80);
  const backbone = sanitizeText(raw.backbone, 40);
  const backboneAsn = sanitizeAsn(raw.backbone_asn);
  const transit = sanitizeText(raw.transit, 40);
  const transitAsn = sanitizeAsn(raw.transit_asn);
  const detour = raw.detour === true;
  const detourReason = sanitizeText(raw.detour_reason, 64);
  const rtt = sanitizeFiniteNumber(raw.rtt, 0, 10000, 1);
  const target = sanitizeText(raw.target, 64);

  const asPath = Array.isArray(raw.as_path)
    ? raw.as_path.slice(0, MAX_AS_PATH_LEN).map(item => {
        if (!item || typeof item !== 'object') return null;
        const asn = sanitizeAsn(item.asn);
        const name = sanitizeText(item.name, 48);
        if (!asn && !name) return null;
        return {
          asn,
          name: name || asn,
          rtt: sanitizeFiniteNumber(item.rtt, 0, 10000, 1)
        };
      }).filter(Boolean)
    : [];

  const hops = Array.isArray(raw.hops)
    ? raw.hops.slice(0, MAX_HOPS_PER_CARRIER).map(item => {
        if (!item || typeof item !== 'object') return null;
        const hopNum = Number(item.hop);
        if (!Number.isInteger(hopNum) || hopNum < 1 || hopNum > 64) return null;
        const ip = sanitizeIp(item.ip);
        const asn = sanitizeAsn(item.asn);
        const name = sanitizeText(item.name, 48);
        return {
          hop: hopNum,
          ip: ip || '*',
          asn,
          name: name || asn || '',
          rtt: sanitizeFiniteNumber(item.rtt, 0, 10000, 1),
          loss: sanitizeFiniteNumber(item.loss, 0, 100, 1) ?? 0
        };
      }).filter(Boolean)
    : [];

  if (!line && !backbone && hops.length === 0) return null;

  const summary = {
    line: line || backbone || (asPath.length ? asPath.map(a => a.name).join(' → ').slice(0, 80) : ''),
    backbone,
    backbone_asn: backboneAsn,
    transit,
    transit_asn: transitAsn,
    detour,
    ...(detourReason ? { detour_reason: detourReason } : {}),
    rtt
  };

  const detail = {
    ...summary,
    target,
    as_path: asPath,
    hops
  };

  return { summary, detail };
}

export function sanitizeReturnRoutePayload(rawRoutes) {
  if (!rawRoutes || typeof rawRoutes !== 'object' || Array.isArray(rawRoutes)) {
    return null;
  }

  const summaryRoutes = {};
  const detailRoutes = {};
  let validCount = 0;

  for (const carrier of ALLOWED_CARRIERS) {
    if (!Object.prototype.hasOwnProperty.call(rawRoutes, carrier)) continue;
    const normalized = sanitizeCarrierPayload(rawRoutes[carrier]);
    if (normalized) {
      summaryRoutes[carrier] = normalized.summary;
      detailRoutes[carrier] = normalized.detail;
      validCount++;
    }
  }

  if (validCount === 0) return null;
  return { summaryRoutes, detailRoutes };
}

async function ensureRouteTable(db) {
  if (routeTableEnsured) return;
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS server_routes (
      server_id TEXT PRIMARY KEY,
      summary_json TEXT DEFAULT '',
      detail_json TEXT DEFAULT '',
      updated_at INTEGER DEFAULT 0
    )
  `).run();
  routeTableEnsured = true;
}

export function clearReturnRouteCaches(serverId = null) {
  routeTableEnsured = false;
  if (serverId) {
    routeDetailCache.delete(String(serverId));
    if (routeSummaryCache?.map) {
      routeSummaryCache.map.delete(String(serverId));
    }
    return;
  }
  routeSummaryCache = null;
  routeDetailCache.clear();
  lastUpdateByServer.clear();
}

function safeJsonParse(raw) {
  if (!raw || typeof raw !== 'string') return null;
  try {
    return JSON.parse(raw);
  } catch (_) {
    return null;
  }
}

export async function getAllRouteSummaries(db) {
  const result = new Map();
  if (!db || typeof db.prepare !== 'function') return result;

  const now = Date.now();
  if (routeSummaryCache && now - routeSummaryCache.time < ROUTE_CACHE_TTL_MS) {
    return routeSummaryCache.map;
  }

  try {
    const queryResult = await db.prepare(
      'SELECT server_id, summary_json, updated_at FROM server_routes'
    ).all();
    const rows = Array.isArray(queryResult?.results) ? queryResult.results : [];
    for (const row of rows) {
      const serverId = sanitizeText(row?.server_id, 128);
      const routes = safeJsonParse(row?.summary_json);
      if (!serverId || !routes) continue;
      result.set(serverId, {
        updated_at: Number(row.updated_at) || 0,
        routes
      });
    }
    routeSummaryCache = { map: result, time: now };
  } catch (e) {
    // 首次未上报前表可能尚不存在，静默返回空 Map 避免影响正常仪表盘读取
    if (!/no such table/i.test(e?.message || '')) {
      debug('[ReturnRoute] 读取汇总失败:', e?.message || e);
    }
    return routeSummaryCache?.map || result;
  }

  return result;
}

export async function getServerRouteDetail(db, serverId) {
  const id = sanitizeText(serverId, 128);
  if (!id || !db || typeof db.prepare !== 'function') return null;

  const now = Date.now();
  const cached = routeDetailCache.get(id);
  if (cached && now - cached.time < ROUTE_CACHE_TTL_MS) {
    return cached.data;
  }

  try {
    const row = await db.prepare(
      'SELECT detail_json, updated_at FROM server_routes WHERE server_id = ?'
    ).bind(id).first();
    if (!row) {
      routeDetailCache.set(id, { data: null, time: now });
      return null;
    }
    const routes = safeJsonParse(row.detail_json);
    const data = routes ? { updated_at: Number(row.updated_at) || 0, routes } : null;
    routeDetailCache.set(id, { data, time: now });
    return data;
  } catch (e) {
    if (!/no such table/i.test(e?.message || '')) {
      debug('[ReturnRoute] 读取详情失败:', id, e?.message || e);
    }
    return cached?.data || null;
  }
}

export async function handleUpdateRoute(request, env) {
  const securityHeaders = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  };

  try {
    const declaredLen = Number(request.headers.get('Content-Length') || 0);
    if (Number.isFinite(declaredLen) && declaredLen > MAX_ROUTE_PAYLOAD_BYTES) {
      return new Response(JSON.stringify({ error: 'Payload too large', code: 413 }), {
        status: 413,
        headers: { 'Content-Type': 'application/json', ...securityHeaders }
      });
    }

    const rawText = await request.text();
    if (new TextEncoder().encode(rawText).byteLength > MAX_ROUTE_PAYLOAD_BYTES) {
      return new Response(JSON.stringify({ error: 'Payload too large', code: 413 }), {
        status: 413,
        headers: { 'Content-Type': 'application/json', ...securityHeaders }
      });
    }

    let body;
    try {
      body = JSON.parse(rawText);
    } catch (_) {
      return createBadRequestResponse('Invalid JSON payload');
    }

    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return createBadRequestResponse('Invalid payload');
    }

    if (!env.API_SECRET || !timingSafeEqualString(String(body.secret || ''), String(env.API_SECRET))) {
      return createUnauthorizedResponse('Invalid API secret');
    }

    const serverId = sanitizeText(body.id, 128);
    if (!serverId) {
      return createBadRequestResponse('Missing server id');
    }

    const now = Date.now();
    const lastTs = lastUpdateByServer.get(serverId) || 0;
    if (now - lastTs < MIN_UPDATE_INTERVAL_MS) {
      return new Response(JSON.stringify({ error: 'Too many requests', code: 429 }), {
        status: 429,
        headers: { 'Content-Type': 'application/json', 'Retry-After': '10', ...securityHeaders }
      });
    }

    const sanitized = sanitizeReturnRoutePayload(body.routes);
    if (!sanitized) {
      return createBadRequestResponse('Missing or invalid routes payload');
    }

    const serverExists = await env.DB.prepare('SELECT id FROM servers WHERE id = ?').bind(serverId).first();
    if (!serverExists) {
      return createNotFoundResponse('Server not found');
    }

    await ensureRouteTable(env.DB);

    const updatedAt = normalizeTimestamp(body.updated_at, now);
    const summaryJson = JSON.stringify(sanitized.summaryRoutes);
    const detailJson = JSON.stringify(sanitized.detailRoutes);

    await env.DB.prepare(`
      INSERT INTO server_routes (server_id, summary_json, detail_json, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(server_id) DO UPDATE SET
        summary_json = excluded.summary_json,
        detail_json = excluded.detail_json,
        updated_at = excluded.updated_at
    `).bind(serverId, summaryJson, detailJson, updatedAt).run();

    lastUpdateByServer.set(serverId, now);

    // 同步刷新当前 Worker isolate 内存缓存，确保前端立即看到最新回程
    const summaryEntry = { updated_at: updatedAt, routes: sanitized.summaryRoutes };
    const detailEntry = { updated_at: updatedAt, routes: sanitized.detailRoutes };
    if (routeSummaryCache?.map) {
      routeSummaryCache.map.set(serverId, summaryEntry);
      routeSummaryCache.time = now;
    }
    routeDetailCache.set(serverId, { data: detailEntry, time: now });

    return createSuccessResponse({
      success: true,
      id: serverId,
      updated_at: updatedAt,
      carriers: Object.keys(sanitized.summaryRoutes)
    }, securityHeaders);
  } catch (e) {
    console.error('[ReturnRoute] 处理上报失败:', e?.message || e);
    return createErrorResponse(new Error('Failed to save return route'));
  }
}
