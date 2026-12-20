import test from 'node:test';
import assert from 'node:assert/strict';

import {
  clearReturnRouteCaches,
  getAllRouteSummaries,
  getServerRouteDetail,
  handleUpdateRoute,
  sanitizeReturnRoutePayload
} from '../src/handlers/returnRoute.js';

function createMockDb(serverIds = ['srv-1']) {
  const servers = new Set(serverIds);
  const routeStore = new Map();
  let tableCreated = false;

  return {
    routeStore,
    prepare(sql) {
      return {
        _args: [],
        bind(...args) {
          this._args = args;
          return this;
        },
        async run() {
          if (/CREATE TABLE IF NOT EXISTS server_routes/i.test(sql)) {
            tableCreated = true;
            return { success: true };
          }
          if (/INSERT INTO server_routes/i.test(sql)) {
            const [serverId, summaryJson, detailJson, updatedAt] = this._args;
            routeStore.set(serverId, {
              server_id: serverId,
              summary_json: summaryJson,
              detail_json: detailJson,
              updated_at: updatedAt
            });
            return { success: true };
          }
          return { success: true };
        },
        async first() {
          if (/SELECT id FROM servers WHERE id = \?/i.test(sql)) {
            const [id] = this._args;
            return servers.has(id) ? { id } : null;
          }
          if (/SELECT detail_json, updated_at FROM server_routes WHERE server_id = \?/i.test(sql)) {
            if (!tableCreated) throw new Error('no such table: server_routes');
            const [id] = this._args;
            return routeStore.get(id) || null;
          }
          return null;
        },
        async all() {
          if (/SELECT server_id, summary_json, updated_at FROM server_routes/i.test(sql)) {
            if (!tableCreated) throw new Error('no such table: server_routes');
            return { results: Array.from(routeStore.values()) };
          }
          return { results: [] };
        }
      };
    }
  };
}

function makeRequest(body, headers = {}) {
  return new Request('https://example.com/update-route', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body)
  });
}

test('sanitizeReturnRoutePayload keeps concrete transit/backbone names and strips invalid fields', () => {
  const sanitized = sanitizeReturnRoutePayload({
    ct: {
      target: '14.22.119.34',
      line: 'Cogent → 电信163',
      backbone: '电信163',
      backbone_asn: '4134',
      transit: 'Cogent',
      transit_asn: 'AS174',
      detour: true,
      detour_reason: 'Cogent 跨洲绕路 (+107ms)',
      rtt: 162.45,
      as_path: [
        { asn: '174', name: 'Cogent', rtt: 109.1 },
        { asn: 'AS4134', name: '电信163', rtt: 162.4 }
      ],
      hops: [
        { hop: 4, ip: '154.54.86.137', asn: 'AS174', name: 'Cogent', rtt: 109.1, loss: 0 },
        { hop: 8, ip: '202.97.83.134', asn: 'AS4134', name: '电信163', rtt: 156.4, loss: 75 }
      ]
    },
    evil_carrier: { line: 'ignored' }
  });

  assert.ok(sanitized);
  assert.deepEqual(Object.keys(sanitized.summaryRoutes), ['ct']);
  assert.equal(sanitized.summaryRoutes.ct.line, 'Cogent → 电信163');
  assert.equal(sanitized.summaryRoutes.ct.backbone_asn, 'AS4134');
  assert.equal(sanitized.summaryRoutes.ct.transit, 'Cogent');
  assert.equal(sanitized.summaryRoutes.ct.detour, true);
  assert.equal(sanitized.summaryRoutes.ct.rtt, 162.5);
  assert.equal(sanitized.summaryRoutes.ct.hops, undefined);
  assert.equal(sanitized.detailRoutes.ct.hops.length, 2);
  assert.equal(sanitized.detailRoutes.ct.as_path.length, 2);
});

test('handleUpdateRoute authenticates, persists, caches, and rate-limits properly', async () => {
  clearReturnRouteCaches();
  const db = createMockDb(['srv-1']);
  const env = { API_SECRET: 'super-secret-token', DB: db };

  // 未建表时读取应安全返回空结果而非抛错
  const emptySummaries = await getAllRouteSummaries(db);
  assert.equal(emptySummaries.size, 0);
  const emptyDetail = await getServerRouteDetail(db, 'srv-1');
  assert.equal(emptyDetail, null);

  // 1. 密钥错误 -> 401
  const badAuth = await handleUpdateRoute(makeRequest({
    id: 'srv-1',
    secret: 'wrong',
    routes: { ct: { line: 'NTT → 电信163' } }
  }), env);
  assert.equal(badAuth.status, 401);

  // 2. 未知服务器 -> 404
  const unknownSrv = await handleUpdateRoute(makeRequest({
    id: 'srv-missing',
    secret: 'super-secret-token',
    routes: { ct: { line: 'NTT → 电信163' } }
  }), env);
  assert.equal(unknownSrv.status, 404);

  // 3. 合法上报 -> 200 并写入 D1
  const okResp = await handleUpdateRoute(makeRequest({
    id: 'srv-1',
    secret: 'super-secret-token',
    updated_at: 1797770000000,
    routes: {
      ct: {
        target: '14.22.119.34',
        line: 'NTT → 电信163',
        backbone: '电信163',
        backbone_asn: 'AS4134',
        transit: 'NTT',
        transit_asn: 'AS2914',
        detour: false,
        rtt: 104.2,
        hops: [{ hop: 3, ip: '129.250.6.126', asn: 'AS2914', name: 'NTT', rtt: 1.7, loss: 0 }]
      },
      cu: {
        target: '122.13.24.8',
        line: '联通4837直连',
        backbone: '联通4837',
        backbone_asn: 'AS4837',
        detour: false,
        rtt: 84.3,
        hops: [{ hop: 4, ip: '219.158.112.237', asn: 'AS4837', name: '联通4837', rtt: 84.3, loss: 0 }]
      }
    }
  }), env);
  assert.equal(okResp.status, 200);
  const okJson = await okResp.json();
  assert.equal(okJson.success, true);
  assert.deepEqual(okJson.carriers, ['ct', 'cu']);

  // 4. 立即重复上报触发限流 -> 429
  const rateLimited = await handleUpdateRoute(makeRequest({
    id: 'srv-1',
    secret: 'super-secret-token',
    routes: { ct: { line: 'NTT → 电信163' } }
  }), env);
  assert.equal(rateLimited.status, 429);

  // 5. 校验汇总与详情读取
  const summaries = await getAllRouteSummaries(db);
  assert.equal(summaries.get('srv-1').routes.ct.line, 'NTT → 电信163');
  assert.equal(summaries.get('srv-1').routes.ct.hops, undefined);

  const detail = await getServerRouteDetail(db, 'srv-1');
  assert.equal(detail.routes.ct.hops.length, 1);
  assert.equal(detail.routes.cu.line, '联通4837直连');
});
