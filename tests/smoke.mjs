import assert from 'node:assert/strict';
import { pbkdf2Sync, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import worker from '../src/worker.js';

const b64url = (value) => Buffer.from(value).toString('base64url');
const salt = randomBytes(16);
const passwordHash = `pbkdf2$100000$${b64url(salt)}$${b64url(pbkdf2Sync('1414', salt, 100000, 32, 'sha256'))}`;

class FakeDB {
  constructor() {
    this.reports = new Map();
    this.attachments = new Map();
    this.audits = [];
    this.loginAttempts = new Map();
    this.staffAuth = new Map();
  }
  prepare(sql) {
    const db = this;
    let args = [];
    return {
      bind(...values) { args = values; return this; },
      async first() {
        if (/SELECT password_hash FROM staff_auth WHERE username = \?/.test(sql)) {
          const passwordHash = db.staffAuth.get(args[0]);
          return passwordHash ? { password_hash: passwordHash } : null;
        }
        if (/SELECT 1 AS ok/.test(sql)) return { ok: 1 };
        if (/SELECT report_no, status, created_at, updated_at FROM reports WHERE report_no = \?/.test(sql)) {
          const row = [...db.reports.values()].find(item => item.report_no === args[0]);
          return row ? { report_no: row.report_no, status: row.status, created_at: row.created_at, updated_at: row.updated_at } : null;
        }
        if (/SELECT id, report_no FROM reports WHERE id = \?/.test(sql)) {
          const row = db.reports.get(args[0]);
          return row ? { id: row.id, report_no: row.report_no } : null;
        }
        if (/SELECT id FROM reports WHERE id = \?/.test(sql)) return db.reports.has(args[0]) ? { id: args[0] } : null;
        if (/SELECT object_key, content_type, filename FROM report_attachments/.test(sql)) return db.attachments.get(args[0]) || null;
        if (/SELECT id, report_no, status, payload, staff_data, created_at, updated_at FROM reports WHERE id = \?/.test(sql)) return db.reports.get(args[0]) || null;
        if (/SELECT COUNT\(\*\) AS total FROM reports/.test(sql)) return { total: db.reports.size };
        if (/SELECT COUNT\(\*\) AS total, SUM/.test(sql)) {
          const values = [...db.reports.values()];
          return {
            total: values.length,
            new_count: values.filter(r => r.status === 'new').length,
            reviewing_count: values.filter(r => r.status === 'reviewing').length,
            closed_count: values.filter(r => r.status === 'closed').length
          };
        }
        return null;
      },
      async all() {
        if (/SELECT id, report_no, status, payload, staff_data, created_at, updated_at FROM reports/.test(sql)) {
          return { results: [...db.reports.values()].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 100) };
        }
        if (/SELECT object_key FROM report_attachments WHERE report_id = \?/.test(sql)) {
          return { results: [...db.attachments.values()].filter(a => a.report_id === args[0]).map(a => ({ object_key: a.object_key })) };
        }
        if (/SELECT id, filename, content_type, size_bytes FROM report_attachments/.test(sql)) {
          return { results: [...db.attachments.values()].filter(a => a.report_id === args[0]).map(a => ({ id: a.id, filename: a.filename, content_type: a.content_type, size_bytes: a.size_bytes })) };
        }
        return { results: [] };
      },
      async run() {
        if (/DELETE FROM report_attachments WHERE report_id = \?/.test(sql)) {
          for (const [id, attachment] of db.attachments) if (attachment.report_id === args[0]) db.attachments.delete(id);
        }
        if (/DELETE FROM report_audit WHERE report_id = \?/.test(sql)) {
          db.audits = db.audits.filter(audit => audit.report_id !== args[0]);
        }
        if (/DELETE FROM reports WHERE id = \?/.test(sql)) {
          db.reports.delete(args[0]);
        }
        if (/DELETE FROM login_attempts WHERE window_start/.test(sql)) {
          for (const [key] of db.loginAttempts) if (Number(key.split(':')[1]) < args[0]) db.loginAttempts.delete(key);
        }
        if (/DELETE FROM login_attempts WHERE ip_hash/.test(sql)) {
          for (const [key] of db.loginAttempts) if (key.startsWith(`${args[0]}:`)) db.loginAttempts.delete(key);
        }
        if (/INSERT INTO login_attempts/.test(sql)) {
          const key = `${args[0]}:${args[1]}`;
          db.loginAttempts.set(key, (db.loginAttempts.get(key) || 0) + 1);
        }
        if (/INSERT INTO reports/.test(sql)) {
          db.reports.set(args[0], { id: args[0], report_no: args[1], status: 'new', payload: args[2], staff_data: '{}', created_at: args[3], updated_at: args[4] });
        }
        if (/INSERT INTO report_attachments/.test(sql)) {
          db.attachments.set(args[0], { id: args[0], report_id: args[1], object_key: args[2], filename: args[3], content_type: args[4], size_bytes: args[5], created_at: args[6] });
        }
        if (/INSERT INTO report_audit/.test(sql)) {
          db.audits.push({ id: args[0], report_id: args[1], action: sql.includes("'created'") ? 'created' : 'staff_update', detail: args[2], created_at: args[3] });
        }
        if (/UPDATE reports SET staff_data = \?, status = \?, updated_at = \? WHERE id = \?/.test(sql)) {
          const report = db.reports.get(args[3]);
          if (report) { report.staff_data = args[0]; report.status = args[1]; report.updated_at = args[2]; }
        }
        if (/UPDATE reports SET staff_data = \?, updated_at = \? WHERE id = \?/.test(sql)) {
          const report = db.reports.get(args[2]);
          if (report) { report.staff_data = args[0]; report.updated_at = args[1]; }
        }
        return { meta: { changes: 1 } };
      }
    };
  }
  async batch(statements) {
    for (const statement of statements) await statement.run();
    return [];
  }
}

const db = new FakeDB();
db.staffAuth.set('admin', passwordHash);
const bucket = new Map();
const env = {
  DB: db,
  UPLOADS: {
    async put(key, bytes, options) { bucket.set(key, { bytes: new Uint8Array(bytes), contentType: options?.httpMetadata?.contentType }); },
    async get(key) { const item = bucket.get(key); return item ? { body: new Blob([item.bytes]).stream(), size: item.bytes.length } : null; },
    async delete(key) { bucket.delete(key); }
  },
  ADMIN_PASSWORD_HASH: passwordHash,
  SESSION_SECRET: randomBytes(32).toString('base64url')
};
const calls = [];
const request = async (path, init = {}) => {
  const headers = new Headers(init.headers || {});
  if (!headers.has('Origin')) headers.set('Origin', 'https://resrs.mywebapp.website');
  const response = await worker.fetch(new Request(`https://resrs.mywebapp.website${path}`, { ...init, headers }), env);
  const type = response.headers.get('Content-Type') || '';
  const body = type.includes('application/json') ? await response.json() : await response.text();
  calls.push({ path, status: response.status });
  return { response, body };
};

let assertions = 0;
const eq = (a, b, message) => { assert.equal(a, b, message); assertions++; };
const match = (a, b, message) => { assert.match(a, b, message); assertions++; };

const health = await request('/api/health');
eq(health.response.status, 200);
eq(health.body.status, 'ok');
const publicPage = await request('/');
eq(publicPage.response.status, 200);
match(publicPage.body, /ส่งรายงานเหตุการณ์/);
match(publicPage.body, /name="classification"/);
match(publicPage.body, /11\. ภาพ\/วิดีโอประกอบ/);
match(publicPage.body, /video\/mp4/);
assert.ok(!publicPage.body.includes('ข้อ 16–19 เป็นส่วนสำหรับเจ้าหน้าที่ผู้รับผิดชอบเท่านั้น'));
assert.ok(!publicPage.body.includes('ข้อมูลจะถูกส่งไปยังระบบรายงานความปลอดภัยของ Reignwood'));
assert.ok(publicPage.body.includes('public-topnav'));
assert.ok(publicPage.body.includes('public-sidebar'));
const guidePage = await request('/guide');
eq(guidePage.response.status, 200);
match(guidePage.body, /คู่มือการใช้งานระบบ RESRA/);
match(guidePage.body, /ขั้นตอนการแจ้งเหตุ/);
const trackingPage = await request('/track');
eq(trackingPage.response.status, 200);
match(trackingPage.body, /ติดตามสถานะรายงาน/);
match(publicPage.body, /สูงสุด 10 ไฟล์/);
match(publicPage.body, /photos.length>10/);
writeFileSync(new URL('./public-page.html', import.meta.url), publicPage.body);
const loginPage = await request('/dashboard');
match(loginPage.body, /เข้าสู่ระบบเจ้าหน้าที่/);
writeFileSync(new URL('./login-page.html', import.meta.url), loginPage.body);
const invalidLogin = await request('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'wrong' }) });
eq(invalidLogin.response.status, 401);
for (let attempt = 0; attempt < 8; attempt++) {
  const repeatedInvalidLogin = await request('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'wrong' }) });
  eq(repeatedInvalidLogin.response.status, 401, 'Wrong passwords remain retryable without a lockout');
}
const login = await request('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: '1414', remember: false }) });
eq(login.response.status, 200);
match(login.response.headers.get('Set-Cookie') || '', /HttpOnly/);
const cookie = login.response.headers.get('Set-Cookie').split(';')[0];
const dashboard = await request('/dashboard', { headers: { Cookie: cookie } });
eq(dashboard.response.status, 200);
match(dashboard.body, /ศูนย์จัดการรายงานอุบัติเหตุ/);
match(dashboard.body, /id="monthlyChart"/);
match(dashboard.body, /id="categoryChart"/);
match(dashboard.body, /id="filterFrom"/);
match(dashboard.body, /id="filterType"/);
match(dashboard.body, /id="prevPage"/);
match(dashboard.body, /id="deleteBtn"/);
match(dashboard.body, /Page 1 of report/);
writeFileSync(new URL('./dashboard-page.html', import.meta.url), dashboard.body);
for (const [name, html] of [['public', publicPage.body], ['login', loginPage.body], ['dashboard', dashboard.body]]) {
  const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)].map(m => m[1]).filter(x => x.trim());
  for (let i = 0; i < scripts.length; i++) {
    const file = new URL(`./${name}-${i}.js`, import.meta.url);
    writeFileSync(file, scripts[i]);
    execFileSync(process.execPath, ['--check', file.pathname]);
    assertions++;
  }
}
const missingClassForm = new FormData();
missingClassForm.set('payload', JSON.stringify({ companyType: 'main', companyName: 'A', projectName: 'P', location: 'L', department: 'S', incidentDate: '2026-12-22', incidentTime: '10:00', reportedBy: 'Tester', description: 'Details' }));
const missingClassification = await request('/api/reports', { method: 'POST', body: missingClassForm });
eq(missingClassification.response.status, 400);
const payload = {
  companyType: 'main', companyName: 'Test Company', projectName: 'Test Project', location: 'Zone A', department: 'Safety',
  incidentDate: '2026-12-22', incidentTime: '10:30', classification: ['nearmiss'],
  nearmiss: { description: 'Near miss test event', estimatedCost: '0' }, description: 'Test details', immediateCorrectiveAction: 'Area secured',
  reportedBy: 'QA Tester', reportedDate: '2026-12-22', supervisor: 'Site Supervisor', supervisorDate: '2026-12-22',
  investigationRequired: 'necessary', basicCauses: ['Poor housekeeping']
};
const form = new FormData();
form.set('payload', JSON.stringify(payload));
const png = Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 0]);
form.append('photos', new File([png], 'test.png', { type: 'image/png' }));
const mp4 = Uint8Array.from([0,0,0,24,102,116,121,112,105,115,111,109,0,0,0,0]);
form.append('photos', new File([mp4], 'evidence.mp4', { type: 'video/mp4' }));
const created = await request('/api/reports', { method: 'POST', body: form });
eq(created.response.status, 201, JSON.stringify(created.body));
match(created.body.reportNo, /^RESRA-\d{8}-/);
eq(db.reports.size, 1);
eq(bucket.size, 2);
const id = created.body.id;
const list = await request('/api/admin/reports?status=all', { headers: { Cookie: cookie } });
eq(list.response.status, 200);
eq(list.body.reports.length, 1);
const detail = await request(`/api/admin/reports/${id}`, { headers: { Cookie: cookie } });
eq(detail.response.status, 200);
eq(detail.body.report.attachments.length, 2);
const photoId = detail.body.report.attachments[0].id;
const videoId = detail.body.report.attachments[1].id;
eq(detail.body.report.attachments[1].content_type, 'video/mp4');
const photo = await request(`/api/admin/photos/${photoId}`, { headers: { Cookie: cookie } });
eq(photo.response.status, 200);
const video = await request(`/api/admin/photos/${videoId}`, { headers: { Cookie: cookie } });
eq(video.response.status, 200);
eq(video.response.headers.get('Content-Type'), 'video/mp4');
const update = await request(`/api/admin/reports/${id}`, {
  method: 'PATCH', headers: { Cookie: cookie, 'Content-Type': 'application/json' },
  body: JSON.stringify({ status: 'reviewing', staff: { correctiveActions: [{ action: 'Install warning signs', responsible: 'Safety', targetDate: '2026-12-25', completionDate: '' }], investigationTeam: ['A', 'B'], investigationDate: '2026-12-22', investigationTime: '11:00', managerRecommendation: 'Follow up' } })
});
eq(update.response.status, 200, JSON.stringify(update.body));
const updatedDetail = await request(`/api/admin/reports/${id}`, { headers: { Cookie: cookie } });
eq(updatedDetail.body.report.status, 'reviewing');
eq(updatedDetail.body.report.staff.correctiveActions[0].action, 'Install warning signs');
const tracked = await request('/api/track?reportNo='+encodeURIComponent(created.body.reportNo));
eq(tracked.response.status, 200);
eq(tracked.body.reportNo, created.body.reportNo);
eq(tracked.body.status, 'reviewing');
eq(Object.keys(tracked.body).sort().join(','), 'createdAt,reportNo,status,statusLabel,updatedAt');
const invalidTracking = await request('/api/track?reportNo=not-a-report');
eq(invalidTracking.response.status, 400);
const forbidden = await request('/api/admin/reports');
eq(forbidden.response.status, 401);
const forbiddenDelete = await request(`/api/admin/reports/${id}`, { method: 'DELETE' });
eq(forbiddenDelete.response.status, 401);
const deleted = await request(`/api/admin/reports/${id}`, { method: 'DELETE', headers: { Cookie: cookie } });
eq(deleted.response.status, 200, JSON.stringify(deleted.body));
eq(deleted.body.success, true);
eq(deleted.body.deletedPhotos, 2);
eq(deleted.body.cleanupPending, 0);
eq(db.reports.size, 0);
eq(db.attachments.size, 0);
eq(db.audits.length, 0);
eq(bucket.size, 0);
const afterDelete = await request(`/api/admin/reports/${id}`, { headers: { Cookie: cookie } });
eq(afterDelete.response.status, 404);
const logout = await request('/api/logout', { method: 'POST' });
eq(logout.response.status, 200);
console.log(JSON.stringify({ ok: true, assertions, calls, reports: db.reports.size, uploads: bucket.size, audits: db.audits.length }, null, 2));
