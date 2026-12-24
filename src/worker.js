const APP_NAME = "RESRA";
const COOKIE_NAME = "RESRS_SESSION";
const REMEMBER_SECONDS = 60 * 60 * 24 * 30;
const SESSION_SECONDS = 60 * 60 * 8;
const LOGIN_WINDOW_SECONDS = 15 * 60;
const MAX_PHOTOS = 10; // maximum total attachments
const MAX_PHOTO_BYTES = 5 * 1024 * 1024;
const MAX_VIDEO_BYTES = 20 * 1024 * 1024;
const MAX_ATTACHMENT_BYTES = 50 * 1024 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; font-src 'self' data: https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};

function responseJson(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS,
      ...extraHeaders
    }
  });
}

function responseHtml(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS
    }
  });
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

function base64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function fromBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function verifyPassword(password, encodedHash) {
  try {
    const parts = encodedHash.split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
    const iterations = Number(parts[1]);
    if (!Number.isInteger(iterations) || iterations !== 100000) return false;
    const salt = fromBase64Url(parts[2]);
    const expected = fromBase64Url(parts[3]);
    const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" }, material, 256
    ));
    return constantTimeEqual(bits, expected);
  } catch {
    return false;
  }
}

function parseCookies(header) {
  const result = {};
  for (const part of (header || "").split(";")) {
    const index = part.indexOf("=");
    if (index > 0) result[part.slice(0, index).trim()] = part.slice(index + 1).trim();
  }
  return result;
}

async function createSessionCookie(remember, env) {
  const ttl = remember ? REMEMBER_SECONDS : SESSION_SECONDS;
  const payload = {
    role: "staff",
    issuedAt: Date.now(),
    expiresAt: Date.now() + ttl * 1000,
    nonce: base64Url(crypto.getRandomValues(new Uint8Array(18)))
  };
  const encoded = base64Url(encoder.encode(JSON.stringify(payload)));
  const signature = base64Url(await hmac(encoded, env.SESSION_SECRET));
  return `${COOKIE_NAME}=${encoded}.${signature}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${ttl}`;
}

async function readSession(request, env) {
  const token = parseCookies(request.headers.get("Cookie"))[COOKIE_NAME];
  if (!token || !env.SESSION_SECRET) return null;
  const [encoded, signature, extra] = token.split(".");
  if (!encoded || !signature || extra) return null;
  try {
    const expected = await hmac(encoded, env.SESSION_SECRET);
    if (!constantTimeEqual(expected, fromBase64Url(signature))) return null;
    const payload = JSON.parse(decoder.decode(fromBase64Url(encoded)));
    if (payload.role !== "staff" || !Number.isFinite(payload.expiresAt) || payload.expiresAt <= Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try { return new URL(origin).origin === new URL(request.url).origin; }
  catch { return false; }
}

function cleanString(value, max = 500) {
  if (value === null || value === undefined) return "";
  return String(value).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").trim().slice(0, max);
}

function isDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}
function isTime(value) { return /^([01]\d|2[0-3]):[0-5]\d$/.test(value); }

function normalizePublicPayload(input) {
  const classifications = ["injury", "property", "nearmiss"];
  const injuryTypes = ["Slip/Fall", "Bump/Hit", "High level falling", "Cut/Tear", "Object into eyes", "Struck by falling object", "Caught between", "Others"];
  const causeTypes = [
    "Failure to communicate / misunderstanding",
    "Inadequate warning sign or safety device",
    "Failure to follow rules or established procedures",
    "Improper manual handling",
    "Failure to properly use personal protective equipment",
    "Poor housekeeping",
    "Failure to properly use tools or equipments",
    "Inadequate or improper guards",
    "Lack of skill",
    "A narrow working area",
    "Others"
  ];
  const classification = Array.isArray(input.classification) ? input.classification.filter(x => classifications.includes(x)) : [];
  if (!classification.length) throw new Error("กรุณาเลือกประเภทเหตุการณ์อย่างน้อย 1 รายการ");
  const companyType = ["main", "sub"].includes(input.companyType) ? input.companyType : "";
  const payload = {
    companyType,
    companyName: cleanString(input.companyName, 180),
    projectName: cleanString(input.projectName, 180),
    location: cleanString(input.location, 240),
    department: cleanString(input.department, 180),
    incidentDate: cleanString(input.incidentDate, 10),
    incidentTime: cleanString(input.incidentTime, 5),
    classification,
    injury: {
      personName: cleanString(input.injury?.personName, 180),
      gender: ["Male", "Female"].includes(input.injury?.gender) ? input.injury.gender : "",
      age: cleanString(input.injury?.age, 3),
      position: cleanString(input.injury?.position, 180),
      workYears: cleanString(input.injury?.workYears, 3),
      workMonths: cleanString(input.injury?.workMonths, 3),
      lossDays: cleanString(input.injury?.lossDays, 5),
      bodyPart: cleanString(input.injury?.bodyPart, 240),
      injuryTypes: Array.isArray(input.injury?.injuryTypes) ? input.injury.injuryTypes.filter(x => injuryTypes.includes(x)) : [],
      otherType: cleanString(input.injury?.otherType, 240),
      source: cleanString(input.injury?.source, 1000),
      firstAid: cleanString(input.injury?.firstAid, 1000)
    },
    property: {
      type: cleanString(input.property?.type, 240),
      description: cleanString(input.property?.description, 1200),
      estimatedCost: cleanString(input.property?.estimatedCost, 80)
    },
    nearmiss: {
      description: cleanString(input.nearmiss?.description, 1200),
      estimatedCost: cleanString(input.nearmiss?.estimatedCost, 80)
    },
    description: cleanString(input.description, 5000),
    immediateCorrectiveAction: cleanString(input.immediateCorrectiveAction, 3000),
    reportedBy: cleanString(input.reportedBy, 180),
    reportedDate: cleanString(input.reportedDate, 10),
    supervisor: cleanString(input.supervisor, 180),
    supervisorDate: cleanString(input.supervisorDate, 10),
    investigationRequired: ["necessary", "not-necessary"].includes(input.investigationRequired) ? input.investigationRequired : "",
    basicCauses: Array.isArray(input.basicCauses) ? input.basicCauses.filter(x => causeTypes.includes(x)) : [],
    otherCause: cleanString(input.otherCause, 500)
  };
  if (!payload.companyType || !payload.companyName || !payload.projectName || !payload.location || !payload.department || !isDate(payload.incidentDate) || !isTime(payload.incidentTime) || !payload.reportedBy) {
    throw new Error("กรุณากรอกข้อมูลที่จำเป็นให้ครบถ้วน");
  }
  if (!payload.description) throw new Error("กรุณาระบุรายละเอียดการเกิดเหตุ");
  if (classification.includes("injury") && !payload.injury.personName) throw new Error("กรุณาระบุชื่อผู้ประสบอุบัติเหตุ");
  if (classification.includes("property") && !payload.property.type) throw new Error("กรุณาระบุประเภททรัพย์สินที่เสียหาย");
  if (classification.includes("nearmiss") && !payload.nearmiss.description) throw new Error("กรุณาระบุรายละเอียดเหตุการณ์เกือบเกิดอุบัติเหตุ");
  if (payload.reportedDate && !isDate(payload.reportedDate)) throw new Error("รูปแบบวันที่ผู้รายงานไม่ถูกต้อง");
  if (payload.supervisorDate && !isDate(payload.supervisorDate)) throw new Error("รูปแบบวันที่หัวหน้างานไม่ถูกต้อง");
  return payload;
}

function parseReportRow(row, attachments = []) {
  return {
    id: row.id,
    reportNo: row.report_no,
    status: row.status,
    payload: JSON.parse(row.payload || "{}"),
    staff: JSON.parse(row.staff_data || "{}"),
    attachments,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

async function handleLogin(request, env) {
  if (!sameOrigin(request)) return responseJson({ error: "คำขอไม่ถูกต้อง" }, 403);
  let body;
  try { body = await request.json(); } catch { return responseJson({ error: "ข้อมูลเข้าสู่ระบบไม่ถูกต้อง" }, 400); }
  if (!env.SESSION_SECRET) return responseJson({ error: "ระบบเข้าสู่ระบบยังไม่ได้ตั้งค่าความปลอดภัย" }, 503);
  const password = cleanString(body.password, 100);
  const remember = body.remember === true;
  if (!password) return responseJson({ error: "กรุณากรอกรหัสเข้าใช้งาน" }, 400);
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = base64Url(await hmac(ip, env.SESSION_SECRET));
  await env.DB.prepare("DELETE FROM login_attempts WHERE window_start < ?").bind(Math.floor(Date.now() / 1000) - 3600).run();
  const windowStart = Math.floor(Date.now() / (LOGIN_WINDOW_SECONDS * 1000)) * LOGIN_WINDOW_SECONDS;
  const authRow = await env.DB.prepare(
    "SELECT password_hash FROM staff_auth WHERE username = ?"
  ).bind("admin").first();
  const configuredPasswordHash = authRow?.password_hash || env.ADMIN_PASSWORD_HASH || "";
  if (!configuredPasswordHash) return responseJson({ error: "ยังไม่ได้ตั้งค่ารหัสเจ้าหน้าที่ กรุณาติดต่อผู้ดูแลระบบ" }, 503);
  const valid = await verifyPassword(password, configuredPasswordHash);
  if (!valid) {
    await env.DB.prepare(
      "INSERT INTO login_attempts (ip_hash, window_start, attempts) VALUES (?, ?, 1) ON CONFLICT(ip_hash, window_start) DO UPDATE SET attempts = attempts + 1"
    ).bind(ipHash, windowStart).run();
    return responseJson({ error: "รหัสเข้าใช้งานไม่ถูกต้อง" }, 401);
  }
  await env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash = ?").bind(ipHash).run();
  return responseJson({ success: true }, 200, { "Set-Cookie": await createSessionCookie(remember, env) });
}

async function handleCreateReport(request, env) {
  if (!sameOrigin(request)) return responseJson({ error: "คำขอไม่ถูกต้อง" }, 403);
  const length = Number(request.headers.get("Content-Length") || "0");
  if (length > 55 * 1024 * 1024) return responseJson({ error: "ไฟล์แนบมีขนาดใหญ่เกินไป (สูงสุด 50 MB รวมข้อมูลแบบฟอร์ม)" }, 413);
  let form;
  try { form = await request.formData(); }
  catch { return responseJson({ error: "ไม่สามารถอ่านข้อมูลแบบฟอร์มได้" }, 400); }
  const payloadText = String(form.get("payload") || "{}");
  if (payloadText.length > 24000) return responseJson({ error: "ข้อมูลรายงานมีขนาดใหญ่เกินไป" }, 413);
  let input;
  try { input = JSON.parse(payloadText); }
  catch { return responseJson({ error: "ข้อมูลแบบฟอร์มไม่ถูกต้อง" }, 400); }
  let payload;
  try { payload = normalizePublicPayload(input); }
  catch (error) { return responseJson({ error: errorMessage(error) }, 400); }

  const files = form.getAll("photos").filter(file => file && typeof file.arrayBuffer === "function" && file.size > 0);
  if (files.length > MAX_PHOTOS) return responseJson({ error: `แนบภาพ/วิดีโอได้ไม่เกิน ${MAX_PHOTOS} ไฟล์` }, 400);
  const allowedTypes = new Set(["image/jpeg", "image/png", "image/webp", "video/mp4", "video/webm", "video/quicktime"]);
  let totalBytes = 0;
  const fileBuffers = [];
  for (const file of files) {
    totalBytes += file.size;
    if (!allowedTypes.has(file.type)) return responseJson({ error: "รองรับภาพ JPG, PNG, WEBP และวิดีโอ MP4, WEBM, MOV เท่านั้น" }, 400);
    const isVideo = file.type.startsWith("video/");
    if (isVideo && file.size > MAX_VIDEO_BYTES) return responseJson({ error: "วิดีโอแต่ละไฟล์ต้องมีขนาดไม่เกิน 20 MB" }, 400);
    if (!isVideo && file.size > MAX_PHOTO_BYTES) return responseJson({ error: "รูปภาพแต่ละไฟล์ต้องมีขนาดไม่เกิน 5 MB" }, 400);
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    const jpeg = file.type === "image/jpeg" && bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
    const png = file.type === "image/png" && bytes.length >= 8 && [137,80,78,71,13,10,26,10].every((value, index) => bytes[index] === value);
    const webp = file.type === "image/webp" && bytes.length >= 12 && String.fromCharCode(...bytes.slice(0,4)) === "RIFF" && String.fromCharCode(...bytes.slice(8,12)) === "WEBP";
    const mp4 = (file.type === "video/mp4" || file.type === "video/quicktime") && bytes.length >= 12 && String.fromCharCode(...bytes.slice(4,8)) === "ftyp";
    const webm = file.type === "video/webm" && bytes.length >= 4 && [0x1a,0x45,0xdf,0xa3].every((value,index)=>bytes[index]===value);
    if (!jpeg && !png && !webp && !mp4 && !webm) return responseJson({ error: "เนื้อหาไฟล์ไม่ตรงกับประเภทภาพหรือวิดีโอที่รองรับ" }, 400);
    fileBuffers.push(buffer);
  }
  if (totalBytes > MAX_ATTACHMENT_BYTES) return responseJson({ error: "ขนาดภาพและวิดีโอรวมต้องไม่เกิน 50 MB" }, 400);

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const datePart = now.slice(0, 10).replace(/-/g, "");
  const reportNo = `RESRA-${datePart}-${id.replace(/-/g, "").slice(0, 6).toUpperCase()}`;
  const uploaded = [];
  try {
    for (let index = 0; index < files.length; index++) {
      const file = files[index];
      const extension = file.type === "image/jpeg" ? "jpg"
        : file.type === "image/png" ? "png"
        : file.type === "image/webp" ? "webp"
        : file.type === "video/mp4" ? "mp4"
        : file.type === "video/webm" ? "webm" : "mov";
      const objectKey = `reports/${id}/${crypto.randomUUID()}.${extension}`;
      await env.UPLOADS.put(objectKey, fileBuffers[index], {
        httpMetadata: { contentType: file.type, cacheControl: "private, no-store" },
        customMetadata: { reportId: id }
      });
      uploaded.push({
        id: crypto.randomUUID(),
        reportId: id,
        objectKey,
        filename: cleanString(file.name, 160) || `attachment.${extension}`,
        contentType: file.type,
        sizeBytes: file.size
      });
    }
    const statements = [env.DB.prepare(
      "INSERT INTO reports (id, report_no, status, payload, staff_data, created_at, updated_at) VALUES (?, ?, 'new', ?, '{}', ?, ?)"
    ).bind(id, reportNo, JSON.stringify(payload), now, now)];
    for (const item of uploaded) {
      statements.push(env.DB.prepare(
        "INSERT INTO report_attachments (id, report_id, object_key, filename, content_type, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
      ).bind(item.id, item.reportId, item.objectKey, item.filename, item.contentType, item.sizeBytes, now));
    }
    statements.push(env.DB.prepare(
      "INSERT INTO report_audit (id, report_id, action, detail, created_at) VALUES (?, ?, 'created', '{}', ?)"
    ).bind(crypto.randomUUID(), id, now));
    await env.DB.batch(statements);
    return responseJson({ success: true, reportNo, id }, 201);
  } catch (error) {
    await Promise.all(uploaded.map(item => env.UPLOADS.delete(item.objectKey).catch(() => {})));
    console.error("Create report failed:", errorMessage(error));
    return responseJson({ error: "บันทึกรายงานไม่สำเร็จ กรุณาลองใหม่อีกครั้ง" }, 500);
  }
}

async function handleListReports(request, env) {
  const url = new URL(request.url);
  const status = url.searchParams.get("status") || "all";
  const query = cleanString(url.searchParams.get("q"), 100);
  const from = cleanString(url.searchParams.get("from"), 10);
  const to = cleanString(url.searchParams.get("to"), 10);
  const type = cleanString(url.searchParams.get("type"), 20);
  const requestedLimit = Number(url.searchParams.get("limit") || 50);
  const requestedOffset = Number(url.searchParams.get("offset") || 0);
  const limit = Math.max(1, Math.min(100, Number.isFinite(requestedLimit) ? Math.floor(requestedLimit) : 50));
  const offset = Math.max(0, Math.min(10000, Number.isFinite(requestedOffset) ? Math.floor(requestedOffset) : 0));
  const clauses = [];
  const params = [];
  if (["new", "reviewing", "closed"].includes(status)) { clauses.push("status = ?"); params.push(status); }
  if (query) {
    clauses.push("(report_no LIKE ? OR json_extract(payload, '$.projectName') LIKE ? OR json_extract(payload, '$.companyName') LIKE ? OR json_extract(payload, '$.reportedBy') LIKE ? OR json_extract(payload, '$.location') LIKE ? OR json_extract(payload, '$.department') LIKE ? OR json_extract(payload, '$.description') LIKE ?)");
    const like = \`%\${query}%\`;
    params.push(like, like, like, like, like, like, like);
  }
  if (isDate(from)) { clauses.push("json_extract(payload, '$.incidentDate') >= ?"); params.push(from); }
  if (isDate(to)) { clauses.push("json_extract(payload, '$.incidentDate') <= ?"); params.push(to); }
  if (["injury","property","nearmiss"].includes(type)) {
    clauses.push("EXISTS (SELECT 1 FROM json_each(json_extract(payload, '$.classification')) WHERE value = ?)");
    params.push(type);
  }
  const where = clauses.length ? \`WHERE \${clauses.join(" AND ")}\` : "";
  const rows = await env.DB.prepare(
    \`SELECT id, report_no, status, payload, staff_data, created_at, updated_at FROM reports \${where} ORDER BY created_at DESC LIMIT ? OFFSET ?\`
  ).bind(...params, limit, offset).all();
  const count = await env.DB.prepare(\`SELECT COUNT(*) AS total FROM reports \${where}\`).bind(...params).first();
  const summary = await env.DB.prepare(
    "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END) AS new_count, SUM(CASE WHEN status = 'reviewing' THEN 1 ELSE 0 END) AS reviewing_count, SUM(CASE WHEN status = 'closed' THEN 1 ELSE 0 END) AS closed_count FROM reports"
  ).first();
  const trendStart = new Date();
  trendStart.setMonth(trendStart.getMonth() - 5, 1);
  const trends = await env.DB.prepare(
    "SELECT substr(created_at, 1, 7) AS month, COUNT(*) AS total, SUM(CASE WHEN status = 'closed' THEN 1 ELSE 0 END) AS closed_count FROM reports WHERE created_at >= ? GROUP BY substr(created_at, 1, 7) ORDER BY month ASC"
  ).bind(trendStart.toISOString().slice(0,10)).all();
  const categories = await env.DB.prepare(
    "SELECT value AS category, COUNT(*) AS total FROM reports, json_each(json_extract(payload, '$.classification')) GROUP BY value"
  ).all();
  return responseJson({
    reports: (rows.results || []).map(row => parseReportRow(row)),
    total: Number(count?.total || 0),
    summary: {
      total: Number(summary?.total || 0),
      new: Number(summary?.new_count || 0),
      reviewing: Number(summary?.reviewing_count || 0),
      closed: Number(summary?.closed_count || 0)
    },
    analytics: {
      monthly: (trends.results || []).map(row => ({ month: row.month, total: Number(row.total || 0), closed: Number(row.closed_count || 0) })),
      categories: (categories.results || []).map(row => ({ category: row.category, total: Number(row.total || 0) }))
    }
  });
}

async function handleGetReport(id, env) {
  const row = await env.DB.prepare(
    "SELECT id, report_no, status, payload, staff_data, created_at, updated_at FROM reports WHERE id = ?"
  ).bind(id).first();
  if (!row) return responseJson({ error: "ไม่พบรายงานนี้" }, 404);
  const attachments = await env.DB.prepare(
    "SELECT id, filename, content_type, size_bytes FROM report_attachments WHERE report_id = ? ORDER BY created_at ASC"
  ).bind(id).all();
  return responseJson({ report: parseReportRow(row, attachments.results || []) });
}

function normalizeStaffData(input) {
  const actions = Array.isArray(input.correctiveActions) ? input.correctiveActions.slice(0, 12).map((item, index) => ({
    no: String(index + 1),
    action: cleanString(item.action, 700),
    responsible: cleanString(item.responsible, 180),
    targetDate: cleanString(item.targetDate, 10),
    completionDate: cleanString(item.completionDate, 10)
  })).filter(item => item.action || item.responsible || item.targetDate || item.completionDate) : [];
  const team = Array.isArray(input.investigationTeam) ? input.investigationTeam.slice(0, 4).map(name => cleanString(name, 180)) : [];
  while (team.length < 4) team.push("");
  const investigationDate = cleanString(input.investigationDate, 10);
  if (investigationDate && !isDate(investigationDate)) throw new Error("วันที่สอบสวนไม่ถูกต้อง");
  const investigationTime = cleanString(input.investigationTime, 5);
  if (investigationTime && !isTime(investigationTime)) throw new Error("เวลาสอบสวนไม่ถูกต้อง");
  for (const action of actions) {
    if ((action.targetDate && !isDate(action.targetDate)) || (action.completionDate && !isDate(action.completionDate))) {
      throw new Error("รูปแบบวันที่ในตารางการแก้ไขไม่ถูกต้อง");
    }
  }
  return {
    correctiveActions: actions,
    investigationTeam: team,
    investigationDate,
    investigationTime,
    managerRecommendation: cleanString(input.managerRecommendation, 3000)
  };
}

async function handleDeleteReport(request, id, env) {
  if (!sameOrigin(request)) return responseJson({ error: "คำขอไม่ถูกต้อง" }, 403);
  const report = await env.DB.prepare(
    "SELECT id, report_no FROM reports WHERE id = ?"
  ).bind(id).first();
  if (!report) return responseJson({ error: "ไม่พบรายงานนี้" }, 404);

  const attachments = await env.DB.prepare(
    "SELECT object_key FROM report_attachments WHERE report_id = ?"
  ).bind(id).all();
  const objectKeys = (attachments.results || []).map(row => row.object_key).filter(Boolean);

  await env.DB.batch([
    env.DB.prepare("DELETE FROM report_attachments WHERE report_id = ?").bind(id),
    env.DB.prepare("DELETE FROM report_audit WHERE report_id = ?").bind(id),
    env.DB.prepare("DELETE FROM reports WHERE id = ?").bind(id)
  ]);

  const cleanup = await Promise.allSettled(objectKeys.map(key => env.UPLOADS.delete(key)));
  const cleanupPending = cleanup.filter(result => result.status === "rejected").length;
  if (cleanupPending) console.error("RESRA photo cleanup pending:", cleanupPending, "for", report.report_no);

  return responseJson({
    success: true,
    reportNo: report.report_no,
    deletedPhotos: objectKeys.length - cleanupPending,
    cleanupPending
  });
}

async function handleUpdateReport(request, id, env) {
  if (!sameOrigin(request)) return responseJson({ error: "คำขอไม่ถูกต้อง" }, 403);
  let input;
  try { input = await request.json(); } catch { return responseJson({ error: "ข้อมูลไม่ถูกต้อง" }, 400); }
  let staff;
  try { staff = normalizeStaffData(input.staff || {}); }
  catch (error) { return responseJson({ error: errorMessage(error) }, 400); }
  const status = ["new", "reviewing", "closed"].includes(input.status) ? input.status : null;
  const now = new Date().toISOString();
  const exists = await env.DB.prepare("SELECT id FROM reports WHERE id = ?").bind(id).first();
  if (!exists) return responseJson({ error: "ไม่พบรายงานนี้" }, 404);
  const update = status
    ? await env.DB.prepare("UPDATE reports SET staff_data = ?, status = ?, updated_at = ? WHERE id = ?").bind(JSON.stringify(staff), status, now, id).run()
    : await env.DB.prepare("UPDATE reports SET staff_data = ?, updated_at = ? WHERE id = ?").bind(JSON.stringify(staff), now, id).run();
  await env.DB.prepare(
    "INSERT INTO report_audit (id, report_id, action, detail, created_at) VALUES (?, ?, 'staff_update', ?, ?)"
  ).bind(crypto.randomUUID(), id, JSON.stringify({ status: status || "unchanged" }), now).run();
  return responseJson({ success: true, changes: update.meta?.changes || 0 });
}

async function handlePhoto(id, env) {
  const row = await env.DB.prepare(
    "SELECT object_key, content_type, filename FROM report_attachments WHERE id = ?"
  ).bind(id).first();
  if (!row) return new Response("Not found", { status: 404, headers: SECURITY_HEADERS });
  const object = await env.UPLOADS.get(row.object_key);
  if (!object) return new Response("Not found", { status: 404, headers: SECURITY_HEADERS });
  return new Response(object.body, {
    headers: {
      "Content-Type": row.content_type,
      "Content-Length": String(object.size),
      "Content-Disposition": `inline; filename*=UTF-8''${encodeURIComponent(row.filename)}`,
      "Cache-Control": "private, no-store",
      ...SECURITY_HEADERS
    }
  });
}

const FONT_CSS = `
@font-face{font-family:THSarabunPSK;src:url('https://cdn.jsdelivr.net/gh/SarabunConsortium/TH-Sarabun-PSK@master/THSarabunPSK%20Regular.ttf') format('truetype');font-style:normal;font-weight:400;font-display:swap}
@font-face{font-family:THSarabunPSK;src:url('https://cdn.jsdelivr.net/gh/SarabunConsortium/TH-Sarabun-PSK@master/THSarabunPSK%20Bold.ttf') format('truetype');font-style:normal;font-weight:700;font-display:swap}
@font-face{font-family:THSarabunPSK;src:url('https://cdn.jsdelivr.net/gh/SarabunConsortium/TH-Sarabun-PSK@master/THSarabunPSK%20Italic.ttf') format('truetype');font-style:italic;font-weight:400;font-display:swap}
@font-face{font-family:THSarabunPSK;src:url('https://cdn.jsdelivr.net/gh/SarabunConsortium/TH-Sarabun-PSK@master/THSarabunPSK%20BoldItalic.ttf') format('truetype');font-style:italic;font-weight:700;font-display:swap}
:root{font-family:THSarabunPSK,'Sarabun',Tahoma,sans-serif;color:#17313a;font-synthesis:none}
`;

const SHARED_CSS = `
${FONT_CSS}
@import url('https://fonts.googleapis.com/css2?family=Sarabun:wght@300;400;500;600;700&display=swap');
:root{--ink:#17313a;--muted:#667a80;--green:#17634d;--green-2:#e7f2ed;--line:#d9e3df;--bg:#f4f7f5;--paper:#fff;--gold:#c39b4a;--red:#b5473e;--shadow:0 18px 50px rgba(22,48,52,.08)}
*{box-sizing:border-box}html{min-width:320px}body{margin:0;background:var(--bg);color:var(--ink);font-family:THSarabunPSK,'Sarabun',Tahoma,sans-serif;font-size:20px;line-height:1.35}button,input,select,textarea{font:inherit}button{cursor:pointer}.fa-solid,.fa-regular,.fa-brands{line-height:1}
.topbar{background:#12383a;color:#fff;padding:16px 22px;box-shadow:0 4px 24px rgba(12,37,39,.14)}.topbar-inner{max-width:1180px;margin:auto;display:flex;align-items:center;justify-content:space-between;gap:16px}.brand{display:flex;align-items:center;gap:12px}.brand-mark{width:44px;height:44px;border-radius:12px;background:#e7f2ed;color:#17634d;display:grid;place-items:center;font-size:24px}.brand-name{font-weight:700;font-size:24px;letter-spacing:.3px}.brand-sub{font-size:15px;color:#c5d7d1;line-height:1.1}.top-meta{font-size:16px;color:#d8e4df;text-align:right}.container{max-width:1120px;margin:28px auto;padding:0 20px 48px}.hero{margin:12px 0 22px;display:flex;align-items:flex-end;justify-content:space-between;gap:18px}.eyebrow{font-size:15px;font-weight:700;letter-spacing:1.4px;color:var(--green);text-transform:uppercase}.hero h1{margin:2px 0 0;font-size:34px;line-height:1.12;color:#14383a}.hero p{margin:4px 0 0;color:var(--muted);font-size:18px}.official-chip{display:inline-flex;align-items:center;gap:8px;border:1px solid #cfe0d8;background:#f6fbf8;color:#27634f;border-radius:99px;padding:7px 13px;font-size:16px;white-space:nowrap}.card{background:var(--paper);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow);margin-bottom:18px;overflow:hidden}.card-head{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:12px}.card-head .step{width:32px;height:32px;display:grid;place-items:center;background:var(--green-2);color:var(--green);border-radius:10px;font-weight:700}.card-head h2{margin:0;font-size:23px;font-weight:700}.card-head p{margin:0 0 0 auto;color:var(--muted);font-size:15px}.card-body{padding:20px}.grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:14px}.field{grid-column:span 6;min-width:0}.field.wide{grid-column:span 12}.field.third{grid-column:span 4}.field.quarter{grid-column:span 3}.field label,.label{display:block;color:#29454b;font-weight:700;font-size:18px;margin:0 0 5px}.en{font-size:14px;color:#819197;font-weight:400;margin-left:4px}.req{color:#b5473e}.control{width:100%;border:1px solid #cfdbd6;border-radius:9px;padding:9px 12px;background:#fff;color:#19373d;min-height:42px;outline:none;transition:border-color .16s,box-shadow .16s}.control:focus{border-color:#37856e;box-shadow:0 0 0 3px rgba(55,133,110,.12)}textarea.control{min-height:90px;resize:vertical}.hint{font-size:15px;color:#7a8b90;margin-top:4px}.choice-row{display:flex;flex-wrap:wrap;gap:10px 18px}.choice{display:inline-flex;align-items:center;gap:8px;font-size:18px;color:#29454b;cursor:pointer}.choice input{accent-color:#17634d;width:17px;height:17px}.classification{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.class-option{display:flex;align-items:center;gap:10px;border:1px solid var(--line);border-radius:11px;padding:13px;background:#fbfdfb;cursor:pointer}.class-option:has(input:checked){border-color:#3a8a70;background:#f0f8f3;box-shadow:0 0 0 2px rgba(40,128,96,.08)}.class-option input{accent-color:#17634d;width:18px;height:18px}.class-option strong{display:block;font-size:19px}.class-option small{display:block;color:var(--muted);font-size:14px}.subpanel{background:#fafcfb;border:1px solid #e1e9e5;border-radius:12px;padding:15px;margin-top:14px}.subpanel h3{font-size:20px;margin:0 0 12px;color:#1b5748}.subpanel.hidden{display:none}.upload{border:1.5px dashed #adc8bc;border-radius:12px;background:#f8fcf9;padding:18px;text-align:center}.upload i{font-size:24px;color:var(--green)}.upload p{margin:4px 0;color:var(--muted);font-size:16px}.file-list{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}.file-pill{border-radius:8px;background:#e8f1ec;padding:5px 10px;font-size:15px;color:#285b49}.form-footer{display:flex;justify-content:space-between;align-items:center;gap:14px;margin-top:20px}.btn{border:0;border-radius:10px;padding:10px 18px;font-weight:700;font-size:18px;display:inline-flex;align-items:center;gap:9px;justify-content:center;transition:transform .15s,background .15s}.btn:hover{transform:translateY(-1px)}.btn-primary{background:var(--green);color:white;box-shadow:0 6px 16px rgba(23,99,77,.18)}.btn-primary:hover{background:#0f503d}.btn-light{background:#edf3ef;color:#285c49}.btn-danger{background:#faecea;color:#a43e36}.btn:disabled{opacity:.5;cursor:not-allowed;transform:none}.privacy-note{font-size:15px;color:#71848a;display:flex;gap:8px;align-items:flex-start}.footnote{text-align:center;color:#829197;font-size:15px;margin-top:22px}
/* staff login */
.login-wrap{max-width:470px;margin:7vh auto;padding:20px}.login-card{background:#fff;border:1px solid var(--line);border-radius:18px;box-shadow:var(--shadow);padding:30px}.login-logo{width:56px;height:56px;border-radius:16px;background:#e7f2ed;color:var(--green);display:grid;place-items:center;font-size:28px;margin-bottom:16px}.login-card h1{font-size:30px;margin:0}.login-card p{color:var(--muted);font-size:17px;margin:4px 0 22px}.remember{display:flex;align-items:center;gap:9px;font-size:17px;color:#52686d;margin:13px 0 18px}.remember input{accent-color:var(--green);width:17px;height:17px}.login-card .btn{width:100%;min-height:46px}.login-foot{text-align:center;color:#89969a;font-size:15px;margin-top:18px}
.public-topnav{display:flex;justify-content:center;gap:10px;background:#fff;border-bottom:1px solid var(--line);padding:8px 16px}.public-topnav a{display:inline-flex;align-items:center;gap:8px;text-decoration:none;color:#385b57;padding:8px 16px;border-radius:9px;font-size:17px;font-weight:600}.public-topnav a:hover,.public-topnav a.active{background:#eaf3ee;color:var(--green)}.public-layout{max-width:1440px;display:grid;grid-template-columns:205px minmax(0,1120px);gap:24px;align-items:start}.public-main{min-width:0}.public-sidebar{position:sticky;top:20px;background:#fff;border:1px solid var(--line);border-radius:14px;padding:13px;box-shadow:var(--shadow);margin-top:15px}.side-title{font-weight:700;color:#385a53;font-size:16px;padding:5px 10px 10px}.side-link{display:flex;align-items:center;gap:10px;padding:11px 10px;text-decoration:none;color:#526a68;font-size:17px;border-radius:9px;margin-bottom:4px}.side-link:hover,.side-link.active{background:#eaf3ee;color:var(--green);font-weight:700}.side-help{border-top:1px solid var(--line);margin-top:12px;padding:13px 10px 5px;color:#38705b;display:grid;grid-template-columns:24px 1fr;align-items:center;gap:2px 7px}.side-help i{grid-row:span 2}.side-help small{grid-column:2;color:#83928d;font-size:12px}.guide-intro{display:flex;gap:18px;align-items:flex-start;background:linear-gradient(120deg,#12383a,#1c5d4f);color:white;padding:24px;border-radius:16px;margin-bottom:24px;box-shadow:var(--shadow)}.guide-intro h2{margin:0 0 5px;font-size:24px}.guide-intro p{margin:0;color:#dcebe4;font-size:17px}.guide-icon{width:52px;height:52px;border-radius:14px;background:#ffffff1c;display:grid;place-items:center;font-size:25px;flex:none}.guide-section-title{display:flex;align-items:center;gap:13px;margin:26px 0 14px}.guide-section-title>span{width:38px;height:38px;background:#e6f1eb;color:var(--green);border-radius:11px;display:grid;place-items:center;font-weight:700}.guide-section-title h2{margin:0;font-size:25px}.guide-section-title p{margin:0;color:var(--muted);font-size:15px}.guide-steps{display:grid;gap:10px}.guide-steps article{display:flex;gap:15px;padding:17px;background:#fff;border:1px solid var(--line);border-radius:13px}.guide-step-no{width:34px;height:34px;flex:none;display:grid;place-items:center;background:#eaf3ee;color:var(--green);border-radius:50%;font-weight:700}.guide-steps h3{font-size:20px;margin:0 0 3px}.guide-steps p{margin:0;color:#52686a;font-size:16px}.guide-steps small{display:block;color:#8b6926;font-size:14px;margin-top:5px}.guide-status-grid,.guide-principles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.guide-status-grid>div,.guide-principles>div{background:#fff;border:1px solid var(--line);border-radius:13px;padding:16px}.guide-status-grid h3{font-size:18px;margin:10px 0 2px}.guide-status-grid p,.guide-principles p{font-size:15px;color:var(--muted);margin:0}.guide-principles i{color:var(--green);font-size:22px}.guide-principles b{display:block;margin:8px 0 3px}.guide-callout{display:flex;gap:12px;background:#f1f6f3;border:1px solid #d6e5dc;border-left:4px solid var(--green);border-radius:12px;padding:15px;margin:22px 0;color:#355d50}.guide-callout>i{font-size:20px;margin-top:2px}.guide-callout p{margin:3px 0 0;font-size:15px;color:#58716a}.guide-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:20px}.track-form{display:flex;gap:12px;align-items:end}.track-form .field{flex:1}.track-form .btn{min-height:44px}.track-card{border:1px solid var(--line);border-radius:13px;padding:18px;margin-top:20px;background:#fff}.track-card-head{display:flex;justify-content:space-between;align-items:center;gap:12px}.track-card-head small{color:var(--muted)}.track-card-head h3{margin:0;font-size:22px}.track-timeline{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:22px 0 16px}.track-stage{display:grid;justify-items:center;text-align:center;gap:5px;padding:12px 7px;border-radius:10px;background:#f6f8f7;color:#8b9994}.track-stage.done{background:#edf5f0;color:var(--green)}.track-dot{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;background:#dce5df;color:#71817a;font-weight:700}.track-stage.done .track-dot{background:var(--green);color:#fff}.track-stage b{font-size:16px}.track-stage small{font-size:13px}.track-dates{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;border-top:1px solid var(--line);padding-top:12px;font-size:15px;color:var(--muted)}.track-error{background:#fff4f1;color:#9f3d32;border:1px solid #f0d2cb;border-radius:10px;padding:12px;margin-top:14px}.track-loading{color:var(--muted);padding:10px}.analytics-grid{display:grid;grid-template-columns:1.4fr 1fr;gap:14px;margin:0 0 18px}.analytics-panel{background:#fff;border:1px solid var(--line);border-radius:14px;padding:16px;box-shadow:var(--shadow);min-width:0}.analytics-heading{display:flex;justify-content:space-between;align-items:center;color:#255947}.analytics-heading b{display:block;font-size:19px}.analytics-heading small{display:block;color:var(--muted);font-size:13px}.analytics-heading>i{font-size:22px;color:#8eaa9b}.monthly-chart{display:flex;align-items:stretch;gap:12px;min-height:155px;padding:14px 4px 0}.month-bar{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;gap:4px;min-width:0}.bar-track{height:94px;width:100%;max-width:48px;background:#edf3ef;border-radius:8px 8px 2px 2px;display:flex;align-items:flex-end;overflow:hidden}.bar-fill{width:100%;background:linear-gradient(180deg,#6ba58a,#1c624e);border-radius:7px 7px 0 0}.month-bar small{font-size:13px;color:#72827b}.category-chart{display:grid;gap:14px;padding-top:15px}.category-row>div:first-child{display:flex;justify-content:space-between;gap:8px;font-size:15px}.category-row span{color:var(--muted);font-size:13px}.category-track{height:9px;background:#edf2ef;border-radius:99px;overflow:hidden;margin-top:5px}.category-track i{display:block;height:100%;background:#377b62;border-radius:99px}.chart-empty{text-align:center;color:#96a39d;padding:38px 10px;font-size:15px}.filter-row{display:flex;align-items:end;gap:10px;flex-wrap:wrap;padding:12px 16px;border-bottom:1px solid var(--line);background:#fbfcfb}.filter-row label{font-size:14px;color:var(--muted);min-width:145px;flex:1}.filter-row .control{display:block;min-height:36px;padding:5px 8px;font-size:15px}.filter-row .btn{font-size:15px;padding:7px 12px}.pagination{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 16px;border-top:1px solid #edf1ef}.pagination>div{display:flex;align-items:center;gap:10px}.pagination .btn{font-size:15px;padding:6px 12px}.pagination .btn:disabled{opacity:.35}.attachment video{background:#0d2622}
@media(max-width:900px){.public-layout{grid-template-columns:1fr}.public-sidebar{position:static;display:flex;flex-wrap:wrap;align-items:center;gap:4px;margin:12px 0 0;padding:8px}.public-sidebar .side-title{width:100%;padding:2px 8px}.public-sidebar .side-link{flex:1;justify-content:center;margin:0;font-size:15px;padding:8px 6px}.side-help{display:none}.analytics-grid{grid-template-columns:1fr}.guide-status-grid,.guide-principles{grid-template-columns:1fr}.track-form{align-items:stretch;flex-direction:column}.track-timeline{gap:4px}.track-stage small{display:none}}
/* dashboard */
.dashboard{max-width:1400px;margin:0 auto;padding:24px 22px 50px}.dash-head{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:20px}.dash-head h1{margin:0;font-size:31px}.dash-head p{margin:0;color:var(--muted);font-size:16px}.dash-actions{display:flex;gap:10px;align-items:center}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}.stat{background:#fff;border:1px solid var(--line);border-radius:13px;padding:15px 18px;display:flex;align-items:center;gap:13px}.stat-icon{width:42px;height:42px;border-radius:12px;background:#eff5f1;color:var(--green);display:grid;place-items:center;font-size:20px}.stat-label{font-size:15px;color:var(--muted)}.stat-value{font-size:28px;font-weight:700;line-height:1.05}.list-card{background:#fff;border:1px solid var(--line);border-radius:15px;box-shadow:var(--shadow);overflow:hidden}.list-toolbar{padding:14px 16px;display:flex;justify-content:space-between;align-items:center;gap:12px;border-bottom:1px solid var(--line)}.searchbox{position:relative;max-width:420px;flex:1}.searchbox i{position:absolute;left:12px;top:13px;color:#829399}.searchbox input{padding-left:37px}.tabs{display:flex;gap:6px;flex-wrap:wrap}.tab{border:1px solid transparent;background:transparent;color:#62767b;border-radius:8px;padding:7px 12px;font-size:16px}.tab.active{background:#e8f2ec;color:#1b624d;border-color:#d4e5dc;font-weight:700}.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:760px}th{text-align:left;color:#73858a;background:#f8faf9;font-size:15px;font-weight:700;padding:11px 14px;white-space:nowrap}td{padding:12px 14px;border-top:1px solid #edf1ef;font-size:17px;vertical-align:middle}tr.clickable{cursor:pointer}tr.clickable:hover td{background:#f8fbf9}.report-number{font-weight:700;color:#185744}.muted{color:var(--muted);font-size:15px}.status{display:inline-flex;align-items:center;border-radius:99px;padding:4px 10px;font-size:14px;font-weight:700;white-space:nowrap}.status-new{background:#fff3dc;color:#8b5c0d}.status-reviewing{background:#e7f1fb;color:#235e93}.status-closed{background:#e8f4ed;color:#226646}.empty{text-align:center;padding:45px 20px;color:#819197}.empty i{font-size:28px;display:block;margin-bottom:8px}.modal-backdrop{position:fixed;inset:0;background:rgba(12,35,38,.52);z-index:20;display:none;align-items:flex-start;justify-content:center;padding:24px;overflow:auto}.modal-backdrop.open{display:flex}.detail-modal{width:min(1050px,100%);background:#fff;border-radius:16px;box-shadow:0 24px 80px rgba(0,0,0,.22);overflow:hidden;margin:auto}.modal-head{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;gap:12px}.modal-head h2{margin:0;font-size:25px}.modal-close{border:0;background:#f0f4f2;border-radius:9px;width:36px;height:36px;color:#486067}.modal-content{padding:18px 20px}.detail-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.detail-item{background:#f8faf9;border:1px solid #e7eeea;border-radius:9px;padding:9px 11px;min-width:0}.detail-item small{display:block;color:#829197;font-size:14px}.detail-item strong{font-size:17px;white-space:pre-wrap;word-break:break-word}.detail-section{margin-top:18px}.detail-section h3{font-size:20px;color:#1c5d49;border-bottom:1px solid #e2ebe6;padding-bottom:6px;margin:0 0 10px}.staff-edit{background:#f7faf8;border:1px solid #dfe9e3;border-radius:12px;padding:15px;margin-top:20px}.staff-edit h3{margin:0 0 12px;font-size:21px}.staff-actions-table{min-width:660px}.staff-actions-table input{width:100%;min-width:90px;border:1px solid #d7e1dc;padding:6px;border-radius:6px;font-size:15px}.staff-actions-table td{padding:5px}.staff-actions-table th{padding:7px}.team-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}.attachment-grid{display:flex;flex-wrap:wrap;gap:10px}.attachment{width:130px}.attachment img,.attachment video{width:130px;height:95px;object-fit:cover;border-radius:8px;border:1px solid var(--line)}.attachment span{display:block;font-size:14px;color:var(--muted);overflow-wrap:anywhere}.modal-actions{display:flex;flex-wrap:wrap;gap:9px;justify-content:flex-end;padding:14px 20px;border-top:1px solid var(--line);background:#fbfcfb}.mobile-only{display:none}
@media(max-width:760px){.topbar{padding:12px 14px}.topbar-inner{align-items:flex-start}.brand-name{font-size:21px}.top-meta{display:none}.container{padding:0 12px 30px;margin:18px auto}.hero{align-items:flex-start;flex-direction:column}.hero h1{font-size:28px}.official-chip{font-size:14px}.card-head{padding:13px 14px}.card-body{padding:14px}.field,.field.third,.field.quarter{grid-column:span 12}.classification{grid-template-columns:1fr}.form-footer{align-items:stretch;flex-direction:column}.form-footer .btn{width:100%}.dashboard{padding:17px 12px 35px}.dash-head{align-items:flex-start;flex-direction:column}.dash-actions{width:100%}.stats{grid-template-columns:repeat(2,1fr);gap:9px}.stat{padding:12px}.stat-value{font-size:24px}.list-toolbar{align-items:stretch;flex-direction:column}.searchbox{max-width:none}.modal-backdrop{padding:8px}.modal-content{padding:13px}.detail-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.team-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.modal-actions{justify-content:stretch}.modal-actions .btn{flex:1}.mobile-only{display:block}}
`;

function publicNavigation(active = "report") {
  const items = [
    ["report","/","fa-file-circle-plus","แจ้งเหตุการณ์"],
    ["guide","/guide","fa-book-open","วิธีใช้งาน"],
    ["track","/track","fa-magnifying-glass-chart","ติดตามสถานะ"]
  ];
  return '<nav class="public-topnav">'+items.map(([key,url,icon,label])=>'<a class="'+(active===key?'active':'')+'" href="'+url+'"><i class="fa-solid '+icon+'"></i> '+label+'</a>').join('')+'<a href="/dashboard"><i class="fa-solid fa-user-shield"></i> เจ้าหน้าที่</a></nav>';
}
function publicSidebar(active = "report") {
  const items = [
    ["report","/","fa-file-circle-plus","แจ้งเหตุการณ์"],
    ["guide","/guide","fa-book-open","วิธีใช้งาน"],
    ["track","/track","fa-magnifying-glass-chart","ติดตามสถานะ"]
  ];
  return '<aside class="public-sidebar"><div class="side-title">เมนูบริการ</div>'+items.map(([key,url,icon,label])=>'<a class="side-link '+(active===key?'active':'')+'" href="'+url+'"><i class="fa-solid '+icon+'"></i> '+label+'</a>').join('')+'<div class="side-help"><i class="fa-solid fa-shield-halved"></i><b>RESRA</b><small>Reignwood Safety Reporting</small></div></aside>';
}

function guidePage() {
  return \`<!doctype html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RESRA | วิธีใช้งาน</title><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css"><style>\${SHARED_CSS}</style></head><body>
  <header class="topbar"><div class="topbar-inner"><div class="brand"><div class="brand-mark"><i class="fa-solid fa-shield-halved"></i></div><div><div class="brand-name">REIGNWOOD <span style="color:#a8d2be">RESRA</span></div><div class="brand-sub">Emergency &amp; Safety Reporting System</div></div></div><div class="top-meta"><i class="fa-solid fa-book-open"></i> คู่มือการใช้งานระบบ</div></div></header>
  \${publicNavigation("guide")}
  <main class="container public-layout">\${publicSidebar("guide")}<div class="public-main">
    <div class="hero"><div><div class="eyebrow">Official user guide · FM-SHE-FO-13</div><h1>คู่มือการใช้งานระบบ RESRA</h1><p>แนวทางการแจ้งเหตุ การแนบหลักฐาน และการติดตามความคืบหน้าอย่างเป็นทางการ</p></div><div class="official-chip"><i class="fa-solid fa-book-open"></i> คู่มือสำหรับผู้ใช้งาน</div></div>
    <section class="guide-intro"><div class="guide-icon"><i class="fa-solid fa-shield-halved"></i></div><div><h2>วัตถุประสงค์ของระบบ</h2><p>RESRA ใช้สำหรับแจ้งอุบัติเหตุ อุบัติการณ์ และเหตุการณ์เกือบเกิดอุบัติเหตุ เพื่อให้ข้อมูลเข้าสู่กระบวนการตรวจสอบ ประเมินสาเหตุ กำหนดมาตรการแก้ไขและป้องกัน และติดตามผลโดยเจ้าหน้าที่ผู้รับผิดชอบ</p></div></section>
    <div class="guide-section-title"><span>01</span><div><h2>ขั้นตอนการแจ้งเหตุ</h2><p>กรอกข้อมูลตามลำดับเพื่อให้ตรวจสอบได้ครบถ้วน</p></div></div>
    <div class="guide-steps">
      <article><div class="guide-step-no">1</div><div><h3>ระบุข้อมูลทั่วไป</h3><p>เลือกประเภทบริษัท ระบุชื่อบริษัท โครงการ สถานที่เกิดเหตุ หน่วยงาน วันที่และเวลาที่เกิดเหตุให้ตรงกับข้อเท็จจริง</p><small>ควรตรวจสอบชื่อโครงการและจุดเกิดเหตุให้ชัดเจนก่อนส่ง</small></div></article>
      <article><div class="guide-step-no">2</div><div><h3>จำแนกประเภทเหตุการณ์</h3><p>เลือกได้มากกว่าหนึ่งประเภท ได้แก่ การบาดเจ็บ/เจ็บป่วย ทรัพย์สินเสียหาย หรือเหตุการณ์เกือบเกิดอุบัติเหตุ จากนั้นกรอกรายละเอียดเฉพาะของประเภทที่เลือก</p></div></article>
      <article><div class="guide-step-no">3</div><div><h3>บรรยายเหตุการณ์และการแก้ไขเบื้องต้น</h3><p>อธิบายลำดับเหตุการณ์ สิ่งที่เกิดขึ้น สภาพแวดล้อม และการควบคุมความเสี่ยงที่ดำเนินการแล้ว โดยใช้ข้อความชัดเจนและตรวจสอบได้</p></div></article>
      <article><div class="guide-step-no">4</div><div><h3>แนบภาพหรือวิดีโอหลักฐาน</h3><p>เลือกไฟล์ที่ช่วยให้เข้าใจสถานที่ สภาพความเสียหาย หรือเหตุการณ์ หลีกเลี่ยงไฟล์ซ้ำ และตรวจสอบว่าไฟล์ไม่เสียหายก่อนส่ง</p><small>ภาพ JPG/PNG/WEBP ไม่เกิน 5 MB ต่อไฟล์ · วิดีโอ MP4/WEBM/MOV ไม่เกิน 20 MB ต่อไฟล์ · รวมไม่เกิน 10 ไฟล์และ 50 MB</small></div></article>
      <article><div class="guide-step-no">5</div><div><h3>ตรวจทานและส่งรายงาน</h3><p>ตรวจข้อมูลที่จำเป็น โดยเฉพาะผู้รายงาน วันที่ และรายละเอียดเหตุการณ์ จากนั้นกด “ส่งรายงานเหตุการณ์” และจดเลขที่รายงานที่ระบบแสดงไว้</p></div></article>
      <article><div class="guide-step-no">6</div><div><h3>ติดตามสถานะ</h3><p>เปิดเมนู “ติดตามสถานะ” และกรอกเลขที่รายงานเพื่อดูว่าระบบได้รับรายงานแล้ว อยู่ระหว่างตรวจสอบ หรือปิดรายงานแล้ว</p></div></article>
    </div>
    <div class="guide-section-title"><span>02</span><div><h2>ความหมายของสถานะรายงาน</h2><p>สถานะจะแสดงตามการดำเนินงานของเจ้าหน้าที่ผู้รับผิดชอบ</p></div></div>
    <div class="guide-status-grid"><div><b class="status status-new">รายการใหม่</b><h3>ได้รับรายงานแล้ว</h3><p>ระบบบันทึกข้อมูลสำเร็จและรอเจ้าหน้าที่รับเรื่อง</p></div><div><b class="status status-reviewing">กำลังดำเนินการ</b><h3>อยู่ระหว่างตรวจสอบ</h3><p>เจ้าหน้าที่กำลังตรวจสอบข้อเท็จจริง สาเหตุ หรือมาตรการที่เกี่ยวข้อง</p></div><div><b class="status status-closed">ปิดรายงานแล้ว</b><h3>ปิดรายงานแล้ว</h3><p>เจ้าหน้าที่บันทึกผลและปิดรายงานในระบบแล้ว</p></div></div>
    <div class="guide-section-title"><span>03</span><div><h2>ข้อแนะนำในการให้ข้อมูล</h2><p>ช่วยให้เจ้าหน้าที่ตรวจสอบและดำเนินการได้รวดเร็วขึ้น</p></div></div>
    <section class="guide-principles"><div><i class="fa-solid fa-clipboard-check"></i><b>ให้ข้อเท็จจริงครบถ้วน</b><p>ระบุวัน เวลา สถานที่ ผู้เกี่ยวข้อง และสิ่งที่พบเห็นตามจริง ไม่คาดเดาสาเหตุหากยังไม่มีข้อมูลยืนยัน</p></div><div><i class="fa-solid fa-camera"></i><b>แนบหลักฐานที่เกี่ยวข้อง</b><p>เลือกภาพ/วิดีโอที่ชัดเจนและเกี่ยวข้องโดยตรง ไม่ตัดต่อจนทำให้ข้อเท็จจริงเปลี่ยนแปลง</p></div><div><i class="fa-solid fa-key"></i><b>เก็บเลขที่รายงานไว้</b><p>ใช้เลขที่รายงานเมื่อต้องการติดตามสถานะหรือสอบถามเจ้าหน้าที่</p></div></section>
    <div class="guide-callout"><i class="fa-solid fa-circle-info"></i><div><b>ข้อควรทราบด้านความปลอดภัย</b><p>หากพบเหตุที่มีอันตรายเร่งด่วน ให้ดำเนินการตามแผนฉุกเฉินและแจ้งผู้บังคับบัญชาหรือเจ้าหน้าที่ความปลอดภัยทันที ไม่ควรรอการส่งแบบฟอร์มออนไลน์</p></div></div>
    <div class="guide-actions"><a class="btn btn-primary" href="/"><i class="fa-solid fa-file-circle-plus"></i> เริ่มแจ้งเหตุ</a><a class="btn btn-light" href="/track"><i class="fa-solid fa-magnifying-glass-chart"></i> ติดตามสถานะรายงาน</a></div>
  </div></main></body></html>\`;
}
function trackPage() {
  return \`<!doctype html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RESRA | ติดตามสถานะ</title><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css"><style>\${SHARED_CSS}</style></head><body>
  <header class="topbar"><div class="topbar-inner"><div class="brand"><div class="brand-mark"><i class="fa-solid fa-shield-halved"></i></div><div><div class="brand-name">REIGNWOOD <span style="color:#a8d2be">RESRA</span></div><div class="brand-sub">Emergency &amp; Safety Reporting System</div></div></div><div class="top-meta"><i class="fa-solid fa-magnifying-glass-chart"></i> Report Tracking</div></div></header>
  \${publicNavigation("track")}
  <main class="container public-layout">\${publicSidebar("track")}<div class="public-main">
    <div class="hero"><div><div class="eyebrow">Report status inquiry</div><h1>ติดตามสถานะรายงาน</h1><p>ตรวจสอบความคืบหน้าด้วยเลขที่รายงานที่ได้รับหลังส่งแบบฟอร์ม</p></div><div class="official-chip"><i class="fa-solid fa-magnifying-glass-chart"></i> Report Tracking</div></div>
    <section class="card"><div class="card-head"><span class="step">01</span><h2>ค้นหารายงาน <span class="en">Find your report</span></h2></div><div class="card-body"><form id="trackForm" class="track-form"><div class="field wide"><label for="reportNo">เลขที่รายงาน / Report Number</label><input id="reportNo" class="control" required maxlength="40" placeholder="ตัวอย่าง RESRA-20261224-ABC123"></div><button class="btn btn-primary" type="submit"><i class="fa-solid fa-magnifying-glass"></i> ตรวจสอบสถานะ</button></form><div id="trackResult" aria-live="polite"></div></div></section>
    <div class="guide-callout"><i class="fa-solid fa-shield-halved"></i><div><b>การรักษาความเป็นส่วนตัว</b><p>ระบบจะแสดงเฉพาะสถานะและวันเวลาของรายงาน ไม่เปิดเผยชื่อผู้แจ้ง รายละเอียดเหตุการณ์ หรือไฟล์หลักฐานแก่บุคคลทั่วไป</p></div></div>
  </div></main>
  <script>
  const form=document.getElementById('trackForm'),input=document.getElementById('reportNo'),result=document.getElementById('trackResult');
  const safeText=value=>String(value||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
  form.addEventListener('submit',async e=>{
    e.preventDefault();const no=input.value.trim().toUpperCase();if(!no)return;
    result.innerHTML='<p class="track-loading"><i class="fa-solid fa-spinner fa-spin"></i> กำลังตรวจสอบ...</p>';
    try{
      const response=await fetch('/api/track?reportNo='+encodeURIComponent(no));const data=await response.json();
      if(!response.ok)throw new Error(data.error||'ไม่พบรายงาน');
      const stages=[['new','ได้รับรายงานแล้ว'],['reviewing','อยู่ระหว่างตรวจสอบ'],['closed','ปิดรายงานแล้ว']];
      const current=stages.findIndex(stage=>stage[0]===data.status);
      result.innerHTML='<section class="track-card"><div class="track-card-head"><div><small>เลขที่รายงาน</small><h3>'+safeText(data.reportNo)+'</h3></div><span class="status '+(data.status==='closed'?'status-closed':data.status==='reviewing'?'status-reviewing':'status-new')+'">'+safeText(data.statusLabel)+'</span></div><div class="track-timeline">'+stages.map((stage,index)=>'<div class="track-stage '+(index<=current?'done':'')+'"><span class="track-dot">'+(index<current?'✓':index+1)+'</span><b>'+stage[1]+'</b><small>'+(index===0?'ระบบรับรายงาน':index===1?'เจ้าหน้าที่ตรวจสอบ':'ดำเนินการเสร็จสิ้น')+'</small></div>').join('')+'</div><div class="track-dates"><span>วันที่รับแจ้ง: <b>'+safeText(data.createdAt.slice(0,10))+'</b></span><span>ปรับปรุงล่าสุด: <b>'+safeText(data.updatedAt.slice(0,10))+'</b></span></div></section>';
    }catch(error){result.innerHTML='<div class="track-error"><i class="fa-solid fa-circle-exclamation"></i> '+safeText(error.message)+'</div>';}
  });
  </script></body></html>\`;
}
async function handleTrackReport(request, env) {
  const reportNo = cleanString(new URL(request.url).searchParams.get("reportNo"), 40).toUpperCase();
  if (!/^RESRA-\d{8}-[A-F0-9]{6}$/.test(reportNo)) return responseJson({ error: "กรุณาตรวจสอบรูปแบบเลขที่รายงาน" }, 400);
  const row = await env.DB.prepare("SELECT report_no, status, created_at, updated_at FROM reports WHERE report_no = ?").bind(reportNo).first();
  if (!row) return responseJson({ error: "ไม่พบเลขที่รายงานนี้ กรุณาตรวจสอบเลขที่อีกครั้ง" }, 404);
  const labels = { new: "ได้รับรายงานแล้ว", reviewing: "อยู่ระหว่างตรวจสอบ", closed: "ปิดรายงานแล้ว" };
  return responseJson({ reportNo: row.report_no, status: row.status, statusLabel: labels[row.status] || "อยู่ระหว่างดำเนินการ", createdAt: row.created_at, updatedAt: row.updated_at });
}

function publicPage() {
  return `<!doctype html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RESRA | แจ้งรายงานอุบัติเหตุ</title><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css"><script src="https://cdn.jsdelivr.net/npm/sweetalert2@11.22.0"></script><style>${SHARED_CSS}</style></head><body>
<header class="topbar"><div class="topbar-inner"><div class="brand"><div class="brand-mark"><i class="fa-solid fa-shield-halved"></i></div><div><div class="brand-name">REIGNWOOD <span style="color:#a8d2be">RESRA</span></div><div class="brand-sub">Emergency &amp; Safety Reporting System</div></div></div><div class="top-meta"><i class="fa-solid fa-lock"></i> ระบบรับแจ้งเหตุและความปลอดภัย</div></div></header>
${publicNavigation("report")}
<main class="container public-layout">${publicSidebar("report")}<div class="public-main"><div class="hero"><div><div class="eyebrow">Safety first · Report promptly</div><h1>แบบฟอร์มแจ้งอุบัติเหตุ / เหตุการณ์เกือบเกิดอุบัติเหตุ</h1><p>Accident / Incident or Nearmiss Report · FM-SHE-FO-13</p></div><div class="official-chip"><i class="fa-solid fa-file-circle-check"></i> แบบฟอร์มรายงานอย่างเป็นทางการ</div></div>
<form id="reportForm" novalidate>
<section class="card"><div class="card-head"><span class="step">01</span><h2>ข้อมูลทั่วไป <span class="en">General Information</span></h2><p>กรอกข้อมูลให้ครบถ้วน</p></div><div class="card-body"><div class="grid">
<div class="field"><label>1. บริษัท <span class="en">Company</span> <b class="req">*</b></label><div class="choice-row" style="margin-bottom:8px"><label class="choice"><input type="radio" name="companyType" value="main" required> Main Contractor / ผู้รับเหมาหลัก</label><label class="choice"><input type="radio" name="companyType" value="sub"> Sub-Contractor / ผู้รับเหมาช่วง</label></div><input class="control" id="companyName" placeholder="ชื่อบริษัท" required maxlength="180"></div>
<div class="field"><label>2. ชื่อโครงการ <span class="en">Project Name</span> <b class="req">*</b></label><input class="control" id="projectName" required maxlength="180"></div>
<div class="field"><label>4. สถานที่เกิดเหตุ <span class="en">Incident Location</span> <b class="req">*</b></label><input class="control" id="location" required maxlength="240"></div>
<div class="field"><label>5. ฝ่าย / แผนก <span class="en">Department / Section</span> <b class="req">*</b></label><input class="control" id="department" required maxlength="180"></div>
<div class="field third"><label>6. วันที่เกิดเหตุ <span class="en">Date of Incident</span> <b class="req">*</b></label><input class="control" type="date" id="incidentDate" required></div>
<div class="field third"><label>7. เวลาเกิดเหตุ <span class="en">Time of Incident</span> <b class="req">*</b></label><input class="control" type="time" id="incidentTime" required></div>
<div class="field third"><label>เลขที่รายงาน <span class="en">Report No.</span></label><input class="control" value="ระบบกำหนดให้อัตโนมัติ" disabled></div>
</div></div></section>
<section class="card"><div class="card-head"><span class="step">02</span><h2>การจำแนกเหตุการณ์ <span class="en">Accident / Incident or Nearmiss Classification</span></h2></div><div class="card-body"><div class="classification">
<label class="class-option"><input type="checkbox" name="classification" value="injury"><span><strong>8. การบาดเจ็บ / เจ็บป่วย</strong><small>Injury / illness</small></span></label>
<label class="class-option"><input type="checkbox" name="classification" value="property"><span><strong>9. ทรัพย์สินเสียหาย</strong><small>Property Damage</small></span></label>
<label class="class-option"><input type="checkbox" name="classification" value="nearmiss"><span><strong>10. เหตุการณ์เกือบเกิดอุบัติเหตุ</strong><small>Nearmiss</small></span></label>
</div>
<div id="injuryPanel" class="subpanel hidden"><h3>8. รายละเอียดการบาดเจ็บ / เจ็บป่วย <span class="en">Injury / Illness Details</span></h3><div class="grid">
<div class="field"><label>8.1 ชื่อผู้ประสบอุบัติเหตุ <span class="en">Injured Person Name</span></label><input class="control" id="injuryName"></div>
<div class="field third"><label>8.2 เพศ <span class="en">Gender</span></label><select class="control" id="gender"><option value="">เลือก</option><option value="Male">ชาย / Male</option><option value="Female">หญิง / Female</option></select></div>
<div class="field third"><label>8.3 อายุ <span class="en">Age (ปี)</span></label><input class="control" id="age" type="number" min="0" max="120"></div>
<div class="field third"><label>8.4 ตำแหน่ง <span class="en">Position</span></label><input class="control" id="position"></div>
<div class="field third"><label>8.5 อายุงาน (ปี) <span class="en">Period of Work - Years</span></label><input class="control" id="workYears" type="number" min="0" max="80"></div>
<div class="field third"><label>8.5 อายุงาน (เดือน) <span class="en">Months</span></label><input class="control" id="workMonths" type="number" min="0" max="11"></div>
<div class="field third"><label>8.6 จำนวนวันที่หยุดงาน <span class="en">Loss Day Time</span></label><input class="control" id="lossDays" type="number" min="0" max="10000"></div>
<div class="field"><label>8.7 ส่วนของร่างกายที่ได้รับบาดเจ็บ <span class="en">Body Part Injured</span></label><input class="control" id="bodyPart"></div>
<div class="field wide"><label>8.8 ลักษณะของการบาดเจ็บ <span class="en">Injured Type</span></label><div class="choice-row">
${["Slip/Fall|ลื่น / หกล้ม","Bump/Hit|กระแทก / ชน","High level falling|ตกจากที่สูง","Cut/Tear|ตัด / ฉีก","Object into eyes|วัตถุเข้าตา","Struck by falling object|วัตถุตก / หล่น","Caught between|หนีบ","Others|อื่น ๆ"].map(x=>{const [v,l]=x.split("|");return `<label class="choice"><input type="checkbox" name="injuryTypes" value="${v}">${l}</label>`}).join("")}
</div><input class="control" id="injuryOther" style="margin-top:8px" placeholder="ระบุกรณีอื่น ๆ (ถ้ามี)"></div>
<div class="field"><label>8.9 แหล่ง หรือสิ่งที่ทำให้เกิดการบาดเจ็บ <span class="en">Source of Injury</span></label><textarea class="control" id="source"></textarea></div>
<div class="field"><label>8.10 การปฐมพยาบาลเบื้องต้น <span class="en">First Aid</span></label><textarea class="control" id="firstAid"></textarea></div>
</div></div>
<div id="propertyPanel" class="subpanel hidden"><h3>9. รายละเอียดทรัพย์สินเสียหาย <span class="en">Property Damage</span></h3><div class="grid"><div class="field"><label>9.1 ประเภททรัพย์สินที่เสียหาย <span class="en">Type of Property Damage</span></label><input class="control" id="propertyType"></div><div class="field"><label>9.3 ค่าความเสียหายโดยประมาณ (บาท) <span class="en">Estimate Cost of Property Damage</span></label><input class="control" id="propertyCost" placeholder="ระบุตัวเลขหรือประมาณการ"></div><div class="field wide"><label>9.2 ลักษณะความเสียหาย <span class="en">Description of Property Damage</span></label><textarea class="control" id="propertyDescription"></textarea></div></div></div>
<div id="nearmissPanel" class="subpanel hidden"><h3>10. รายละเอียดเหตุการณ์เกือบเกิดอุบัติเหตุ <span class="en">Nearmiss</span></h3><div class="grid"><div class="field"><label>10.2 ค่าความเสียหายหากเกิดอุบัติเหตุ (โดยประมาณ) <span class="en">Estimate Cost if Incident Occurred</span></label><input class="control" id="nearCost" placeholder="ระบุตัวเลขหรือประมาณการ"></div><div class="field wide"><label>10.1 รายละเอียดของเหตุการณ์ <span class="en">Nearmiss Description</span></label><textarea class="control" id="nearDescription"></textarea></div></div></div>
</div></section>
<section class="card"><div class="card-head"><span class="step">03</span><h2>รายละเอียดและการดำเนินการ <span class="en">Description &amp; Immediate Action</span></h2></div><div class="card-body"><div class="grid">
<div class="field wide"><label>10. รายละเอียดของการเกิดอุบัติเหตุ <span class="en">Description How the Incident Occurred</span></label><textarea class="control" id="description" required style="min-height:130px" placeholder="อธิบายลำดับเหตุการณ์ สภาพแวดล้อม และข้อมูลที่เกี่ยวข้อง"></textarea></div>
<div class="field wide"><label>11. ภาพ/วิดีโอประกอบ <span class="en">Photographs / Video Evidence</span></label><div class="upload"><i class="fa-solid fa-cloud-arrow-up"></i><p>อัปโหลดภาพและวิดีโอประกอบเหตุการณ์ได้สูงสุด 10 ไฟล์</p><p class="hint">ภาพไม่เกิน 5 MB/ไฟล์ · วิดีโอไม่เกิน 20 MB/ไฟล์ · รวมไม่เกิน 50 MB</p><p class="hint">รองรับ JPG, PNG, WEBP, MP4, WEBM และ MOV</p><input class="control" type="file" id="photos" accept="image/jpeg,image/png,image/webp,video/mp4,video/webm,video/quicktime" multiple style="max-width:520px;margin:8px auto 0"><div class="file-list" id="fileList"></div></div></div>
<div class="field wide"><label>12. การดำเนินการแก้ไขเบื้องต้น <span class="en">Immediately Corrective Action</span></label><textarea class="control" id="immediateAction"></textarea></div>
<div class="field"><label>13. ผู้รายงาน <span class="en">Reported By</span> <b class="req">*</b></label><input class="control" id="reportedBy" required></div>
<div class="field"><label>วันที่ <span class="en">Date</span></label><input class="control" type="date" id="reportedDate"></div>
<div class="field"><label>14. หัวหน้างาน <span class="en">Supervisor</span></label><input class="control" id="supervisor"></div>
<div class="field"><label>วันที่ <span class="en">Date</span></label><input class="control" type="date" id="supervisorDate"></div>
<div class="field wide"><label>14. ความจำเป็นในการสอบสวน <span class="en">Investigation Requirement</span></label><div class="choice-row"><label class="choice"><input type="radio" name="investigationRequired" value="necessary"> จำเป็น / Necessary</label><label class="choice"><input type="radio" name="investigationRequired" value="not-necessary"> ไม่จำเป็น / Not Necessary</label></div></div>
</div></div></section>
<section class="card"><div class="card-head"><span class="step">04</span><h2>สาเหตุเบื้องต้นของการเกิดอุบัติเหตุ <span class="en">Basic Causes of Accident / Incident</span></h2></div><div class="card-body"><div class="grid"><div class="field wide"><div class="choice-row" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 20px">
${["Failure to communicate / misunderstanding|เกิดความผิดพลาดจากการสื่อสาร / ความเข้าใจไม่ถูกต้อง","Inadequate warning sign or safety device|สัญญาณการเตือน หรืออุปกรณ์ความปลอดภัยไม่เพียงพอ","Failure to follow rules or established procedures|ไม่ปฏิบัติตามกฎระเบียบ","Improper manual handling|คู่มือการปฏิบัติงานไม่เหมาะสม","Failure to properly use personal protective equipment|ใช้อุปกรณ์ป้องกันอันตรายไม่เหมาะสมกับงาน","Poor housekeeping|ขาดความเป็นระเบียบเรียบร้อย","Failure to properly use tools or equipments|ใช้อุปกรณ์และเครื่องมือไม่เหมาะสมกับงาน","Inadequate or improper guards|ไม่มีเครื่องกำบัง หรือเครื่องกำบังไม่เหมาะสม","Lack of skill|ขาดทักษะในการปฏิบัติงาน","A narrow working area|สถานที่ทำงานคับแคบ","Others|อื่น ๆ"].map(x=>{const [v,l]=x.split("|");return `<label class="choice"><input type="checkbox" name="basicCauses" value="${v}">${l}<span class="en">${v}</span></label>`}).join("")}
</div><input class="control" id="otherCause" style="margin-top:12px" placeholder="ระบุสาเหตุอื่น ๆ (ถ้ามี)"></div></div></div></section>
<div class="form-footer"><button class="btn btn-primary" type="submit" id="submitBtn"><i class="fa-solid fa-paper-plane"></i> ส่งรายงานเหตุการณ์</button></div>
</form><div class="footnote">RESRA · Reignwood Emergency &amp; Safety Reporting System · FM-SHE-FO-13</div></div></main>
<script>
const form=document.getElementById('reportForm');
const byId=id=>document.getElementById(id);
const checked=name=>Array.from(document.querySelectorAll('input[name="'+name+'"]:checked')).map(x=>x.value);
const value=id=>byId(id)?.value?.trim()||'';
function togglePanels(){byId('injuryPanel').classList.toggle('hidden',!checked('classification').includes('injury'));byId('propertyPanel').classList.toggle('hidden',!checked('classification').includes('property'));byId('nearmissPanel').classList.toggle('hidden',!checked('classification').includes('nearmiss'));}
document.querySelectorAll('input[name="classification"]').forEach(el=>el.addEventListener('change',togglePanels));
byId('photos').addEventListener('change',()=>{const files=Array.from(byId('photos').files||[]);byId('fileList').innerHTML=files.map(f=>'<span class="file-pill"><i class="fa-solid '+(f.type.startsWith('video/')?'fa-film':'fa-image')+'"></i> '+f.name.replace(/[&<>"]/g,'')+' <small>('+(f.size/1024/1024).toFixed(1)+' MB)</small></span>').join('');});
form.addEventListener('submit',async e=>{e.preventDefault();if(!form.reportValidity())return;if(!checked('classification').length){await Swal.fire({icon:'warning',title:'กรุณาเลือกประเภทเหตุการณ์',text:'เลือกอย่างน้อยหนึ่งรายการจากข้อ 8–10'});return;}const photos=Array.from(byId('photos').files||[]);if(photos.length>10||photos.reduce((sum,f)=>sum+f.size,0)>50*1024*1024||photos.some(f=>f.type.startsWith('video/')?(!['video/mp4','video/webm','video/quicktime'].includes(f.type)||f.size>20*1024*1024):(!['image/jpeg','image/png','image/webp'].includes(f.type)||f.size>5*1024*1024))){await Swal.fire({icon:'warning',title:'ไฟล์ภาพ/วิดีโอไม่ถูกต้อง',text:'แนบได้สูงสุด 10 ไฟล์ ภาพไม่เกิน 5 MB/ไฟล์ วิดีโอไม่เกิน 20 MB/ไฟล์ และรวมไม่เกิน 50 MB'});return;}
const payload={companyType:document.querySelector('input[name="companyType"]:checked')?.value||'',companyName:value('companyName'),projectName:value('projectName'),location:value('location'),department:value('department'),incidentDate:value('incidentDate'),incidentTime:value('incidentTime'),classification:checked('classification'),injury:{personName:value('injuryName'),gender:value('gender'),age:value('age'),position:value('position'),workYears:value('workYears'),workMonths:value('workMonths'),lossDays:value('lossDays'),bodyPart:value('bodyPart'),injuryTypes:checked('injuryTypes'),otherType:value('injuryOther'),source:value('source'),firstAid:value('firstAid')},property:{type:value('propertyType'),description:value('propertyDescription'),estimatedCost:value('propertyCost')},nearmiss:{description:value('nearDescription'),estimatedCost:value('nearCost')},description:value('description'),immediateCorrectiveAction:value('immediateAction'),reportedBy:value('reportedBy'),reportedDate:value('reportedDate'),supervisor:value('supervisor'),supervisorDate:value('supervisorDate'),investigationRequired:document.querySelector('input[name="investigationRequired"]:checked')?.value||'',basicCauses:checked('basicCauses'),otherCause:value('otherCause')};
const fd=new FormData();fd.append('payload',JSON.stringify(payload));photos.forEach(f=>fd.append('photos',f));const btn=byId('submitBtn');btn.disabled=true;btn.innerHTML='<i class="fa-solid fa-spinner fa-spin"></i> กำลังส่งรายงาน';
try{const res=await fetch('/api/reports',{method:'POST',body:fd});const data=await res.json();if(!res.ok)throw new Error(data.error||'ไม่สามารถส่งรายงานได้');await Swal.fire({icon:'success',title:'ส่งรายงานสำเร็จ',html:'เลขที่รายงานของคุณคือ<br><strong style="font-size:24px;color:#17634d">'+data.reportNo+'</strong><br><span style="color:#6b7c80">โปรดบันทึกเลขที่รายงานนี้ไว้สำหรับอ้างอิง</span>',confirmButtonText:'รับทราบ',confirmButtonColor:'#17634d'});form.reset();togglePanels();byId('fileList').innerHTML='';window.scrollTo({top:0,behavior:'smooth'});}catch(err){await Swal.fire({icon:'error',title:'ส่งรายงานไม่สำเร็จ',text:err.message||'กรุณาลองใหม่อีกครั้ง',confirmButtonColor:'#17634d'});}finally{btn.disabled=false;btn.innerHTML='<i class="fa-solid fa-paper-plane"></i> ส่งรายงานเหตุการณ์';}});
togglePanels();
</script></body></html>`;
}

function loginPage() {
  return `<!doctype html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RESRA | เจ้าหน้าที่</title><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css"><script src="https://cdn.jsdelivr.net/npm/sweetalert2@11.22.0"></script><style>${SHARED_CSS}</style></head><body><header class="topbar"><div class="topbar-inner"><div class="brand"><div class="brand-mark"><i class="fa-solid fa-shield-halved"></i></div><div><div class="brand-name">REIGNWOOD <span style="color:#a8d2be">RESRA</span></div><div class="brand-sub">Staff Control Center</div></div></div><div class="top-meta">Emergency &amp; Safety Reporting System</div></div></header><main class="login-wrap"><div class="login-card"><div class="login-logo"><i class="fa-solid fa-user-shield"></i></div><div class="eyebrow">Staff access</div><h1>เข้าสู่ระบบเจ้าหน้าที่</h1><p>กรุณากรอกรหัสเข้าใช้งานเพื่อจัดการรายงานอุบัติเหตุ</p><form id="loginForm"><label class="label" for="password">รหัสเข้าใช้งาน</label><div style="position:relative"><input class="control" id="password" type="password" inputmode="numeric" autocomplete="current-password" required autofocus placeholder="กรอกรหัสเข้าใช้งาน" style="padding-right:45px"><button type="button" id="togglePassword" aria-label="แสดงรหัส" style="position:absolute;right:9px;top:7px;border:0;background:transparent;color:#829197;padding:5px"><i class="fa-regular fa-eye"></i></button></div><label class="remember"><input type="checkbox" id="remember"> จดจำการเข้าสู่ระบบ</label><button class="btn btn-primary" id="loginBtn" type="submit"><i class="fa-solid fa-right-to-bracket"></i> เข้าสู่ระบบ</button></form><div class="login-foot"><i class="fa-solid fa-lock"></i> ระบบนี้สำหรับเจ้าหน้าที่ที่ได้รับอนุญาตเท่านั้น</div></div><div class="footnote"><a href="/" style="color:#467360;text-decoration:none"><i class="fa-solid fa-arrow-left"></i> กลับไปหน้าแจ้งเหตุ</a></div></main><script>const form=document.getElementById('loginForm');const pass=document.getElementById('password');document.getElementById('togglePassword').addEventListener('click',()=>{pass.type=pass.type==='password'?'text':'password';});form.addEventListener('submit',async e=>{e.preventDefault();if(!form.reportValidity())return;const btn=document.getElementById('loginBtn');btn.disabled=true;btn.innerHTML='<i class="fa-solid fa-spinner fa-spin"></i> กำลังตรวจสอบ';try{const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pass.value,remember:document.getElementById('remember').checked})});const d=await r.json();if(!r.ok)throw new Error(d.error||'เข้าสู่ระบบไม่สำเร็จ');location.href='/dashboard';}catch(err){await Swal.fire({icon:'error',title:'ไม่สามารถเข้าสู่ระบบได้',text:err.message,confirmButtonColor:'#17634d'});pass.focus();pass.select();}finally{btn.disabled=false;btn.innerHTML='<i class="fa-solid fa-right-to-bracket"></i> เข้าสู่ระบบ';}});</script></body></html>`;
}

function dashboardPage() {
  return `<!doctype html><html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RESRA | Dashboard</title><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css"><script src="https://cdn.jsdelivr.net/npm/sweetalert2@11.22.0"></script><style>${SHARED_CSS}</style></head><body><header class="topbar"><div class="topbar-inner"><div class="brand"><div class="brand-mark"><i class="fa-solid fa-shield-halved"></i></div><div><div class="brand-name">REIGNWOOD <span style="color:#a8d2be">RESRA</span></div><div class="brand-sub">Emergency &amp; Safety Reporting System</div></div></div><div class="top-meta"><i class="fa-solid fa-user-shield"></i> Staff Control Center</div></div></header>
<main class="dashboard"><div class="dash-head"><div><div class="eyebrow">Management console</div><h1>ศูนย์จัดการรายงานอุบัติเหตุ</h1><p>Accident / Incident &amp; Nearmiss Report Management</p></div><div class="dash-actions"><a href="/" class="btn btn-light" style="text-decoration:none"><i class="fa-solid fa-file-circle-plus"></i> หน้าแจ้งเหตุ</a><button class="btn btn-light" id="logoutBtn"><i class="fa-solid fa-arrow-right-from-bracket"></i> ออกจากระบบ</button></div></div>
<section class="stats"><div class="stat"><div class="stat-icon"><i class="fa-solid fa-folder-open"></i></div><div><div class="stat-label">รายงานทั้งหมด</div><div class="stat-value" id="statTotal">–</div></div></div><div class="stat"><div class="stat-icon" style="background:#fff5e4;color:#9a6714"><i class="fa-solid fa-inbox"></i></div><div><div class="stat-label">รายการใหม่</div><div class="stat-value" id="statNew">–</div></div></div><div class="stat"><div class="stat-icon" style="background:#e9f2fb;color:#346c9c"><i class="fa-solid fa-magnifying-glass-chart"></i></div><div><div class="stat-label">อยู่ระหว่างตรวจสอบ</div><div class="stat-value" id="statReviewing">–</div></div></div><div class="stat"><div class="stat-icon" style="background:#eaf5ee;color:#2e7650"><i class="fa-solid fa-circle-check"></i></div><div><div class="stat-label">ปิดรายงานแล้ว</div><div class="stat-value" id="statClosed">–</div></div></div></section>
<section class="analytics-grid"><div class="analytics-panel"><div class="analytics-heading"><div><b>แนวโน้มรายงานรายเดือน</b><small>Monthly report trend · 6 เดือนล่าสุด</small></div><i class="fa-solid fa-chart-column"></i></div><div id="monthlyChart" class="monthly-chart"></div></div><div class="analytics-panel"><div class="analytics-heading"><div><b>ประเภทเหตุการณ์</b><small>Incident classification breakdown</small></div><i class="fa-solid fa-chart-pie"></i></div><div id="categoryChart" class="category-chart"></div></div></section>
<section class="list-card"><div class="list-toolbar"><div class="searchbox"><i class="fa-solid fa-magnifying-glass"></i><input id="search" class="control" placeholder="ค้นหาเลขที่รายงาน โครงการ บริษัท สถานที่ แผนก หรือผู้รายงาน"></div><div class="tabs"><button class="tab active" data-status="all">ทั้งหมด</button><button class="tab" data-status="new">รายการใหม่</button><button class="tab" data-status="reviewing">กำลังตรวจสอบ</button><button class="tab" data-status="closed">ปิดแล้ว</button></div></div><div class="filter-row"><label>ตั้งแต่ <input type="date" id="filterFrom" class="control"></label><label>ถึง <input type="date" id="filterTo" class="control"></label><label>ประเภท <select id="filterType" class="control"><option value="">ทุกประเภท</option><option value="injury">บาดเจ็บ / เจ็บป่วย</option><option value="property">ทรัพย์สินเสียหาย</option><option value="nearmiss">Nearmiss</option></select></label><button id="clearFilters" class="btn btn-light"><i class="fa-solid fa-rotate-left"></i> ล้างตัวกรอง</button></div><div class="table-wrap"><table><thead><tr><th>เลขที่รายงาน</th><th>วันที่เกิดเหตุ</th><th>โครงการ / บริษัท</th><th>ประเภทเหตุการณ์</th><th>สถานที่ / แผนก</th><th>ผู้รายงาน</th><th>สถานะ</th><th>วันที่รับแจ้ง</th></tr></thead><tbody id="reportRows"><tr><td colspan="8" class="empty"><i class="fa-solid fa-spinner fa-spin"></i>กำลังโหลดรายงาน...</td></tr></tbody></table></div><div class="pagination"><span class="muted" id="resultCount">–</span><div><button class="btn btn-light" id="prevPage">ก่อนหน้า</button><span id="pageLabel" class="muted">หน้า 1</span><button class="btn btn-light" id="nextPage">ถัดไป</button></div></div></section>
</main>
<div class="modal-backdrop" id="detailBackdrop"><section class="detail-modal"><div class="modal-head"><div><h2 id="detailTitle">รายละเอียดรายงาน</h2><div class="muted" id="detailSubtitle"></div></div><button class="modal-close" id="closeDetail"><i class="fa-solid fa-xmark"></i></button></div><div class="modal-content" id="detailContent"></div><div class="modal-actions"><button class="btn btn-danger" id="deleteBtn" style="background:#b42318;color:#fff;border:1px solid #b42318"><i class="fa-solid fa-trash"></i> ลบรายงาน</button><button class="btn btn-light" id="printBtn"><i class="fa-solid fa-file-pdf"></i> พิมพ์ PDF</button><button class="btn btn-primary" id="saveBtn"><i class="fa-solid fa-floppy-disk"></i> บันทึกข้อมูลเจ้าหน้าที่</button></div></section></div>
<script>
const $=id=>document.getElementById(id);let currentStatus='all',currentReport=null,searchTimer=null;
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const statusLabel=s=>s==='closed'?'ปิดรายงานแล้ว':s==='reviewing'?'อยู่ระหว่างตรวจสอบ':'รายการใหม่';
const statusClass=s=>s==='closed'?'status-closed':s==='reviewing'?'status-reviewing':'status-new';
const classificationLabel=p=>(p||[]).map(x=>x==='injury'?'บาดเจ็บ':x==='property'?'ทรัพย์สินเสียหาย':'Nearmiss').join(', ')||'–';
async function api(url,options={}){const r=await fetch(url,{...options,headers:{...(options.headers||{})}});let d={};try{d=await r.json()}catch{}if(r.status===401){location.href='/dashboard';throw new Error('กรุณาเข้าสู่ระบบใหม่')}if(!r.ok)throw new Error(d.error||'เกิดข้อผิดพลาด');return d;}
let currentPage=0;
const pageSize=50;
function updateAnalytics(a){const months=a?.monthly||[];const max=Math.max(1,...months.map(x=>x.total||0));$('monthlyChart').innerHTML=months.length?months.map(x=>'<div class="month-bar"><b>'+x.total+'</b><div class="bar-track"><div class="bar-fill" style="height:'+Math.max(5,Math.round(x.total/max*100))+'%"></div></div><small>'+x.month.slice(5)+'</small></div>').join(''):'<div class="chart-empty">ยังไม่มีข้อมูลรายเดือน</div>';const cats=a?.categories||[];const sum=cats.reduce((n,x)=>n+x.total,0)||1;const names={injury:'บาดเจ็บ / เจ็บป่วย',property:'ทรัพย์สินเสียหาย',nearmiss:'Nearmiss'};$('categoryChart').innerHTML=cats.length?cats.map(x=>'<div class="category-row"><div><b>'+esc(names[x.category]||x.category)+'</b><span>'+x.total+' รายการ · '+Math.round(x.total/sum*100)+'%</span></div><div class="category-track"><i style="width:'+Math.round(x.total/sum*100)+'%"></i></div></div>').join(''):'<div class="chart-empty">ยังไม่มีข้อมูลประเภทเหตุการณ์</div>';}
async function loadReports(){const q=$('search').value.trim(),from=$('filterFrom').value,to=$('filterTo').value,type=$('filterType').value,offset=currentPage*pageSize;$('reportRows').innerHTML='<tr><td colspan="8" class="empty">กำลังโหลดรายงาน...</td></tr>';try{const params=new URLSearchParams({status:currentStatus,q,from,to,type,limit:String(pageSize),offset:String(offset)});const d=await api('/api/admin/reports?'+params.toString());$('statTotal').textContent=d.summary.total;$('statNew').textContent=d.summary.new;$('statReviewing').textContent=d.summary.reviewing;$('statClosed').textContent=d.summary.closed;updateAnalytics(d.analytics);$('resultCount').textContent='แสดง '+(d.total?offset+1:0)+'–'+Math.min(offset+d.reports.length,d.total)+' จาก '+d.total+' รายการ';$('pageLabel').textContent='หน้า '+(currentPage+1);$('prevPage').disabled=currentPage===0;$('nextPage').disabled=offset+d.reports.length>=d.total;if(!d.reports.length){$('reportRows').innerHTML='<tr><td colspan="8" class="empty">ยังไม่มีรายงานในเงื่อนไขนี้</td></tr>';return;}$('reportRows').innerHTML=d.reports.map(r=>'<tr class="clickable" data-id="'+esc(r.id)+'"><td><span class="report-number">'+esc(r.reportNo)+'</span></td><td>'+esc(r.payload.incidentDate||'–')+'<div class="muted">'+esc(r.payload.incidentTime||'')+'</div></td><td>'+esc(r.payload.projectName||'–')+'<div class="muted">'+esc(r.payload.companyName||'')+'</div></td><td>'+esc(classificationLabel(r.payload.classification))+'</td><td>'+esc((r.payload.location||'–')+' / '+(r.payload.department||'–'))+'</td><td>'+esc(r.payload.reportedBy||'–')+'</td><td><span class="status '+statusClass(r.status)+'">'+statusLabel(r.status)+'</span></td><td>'+esc((r.createdAt||'').slice(0,10))+'</td></tr>').join('');document.querySelectorAll('#reportRows tr[data-id]').forEach(row=>row.addEventListener('click',()=>openReport(row.dataset.id)));}catch(e){$('reportRows').innerHTML='<tr><td colspan="8" class="empty">'+esc(e.message)+'</td></tr>';}}
function detailItem(label,value){return \`<div class="detail-item"><small>\${esc(label)}</small><strong>\${esc(value||'–')}</strong></div>\`;}
function sectionHtml(title,items){return \`<div class="detail-section"><h3>\${title}</h3><div class="detail-grid">\${items.join('')}</div></div>\`;}
function staffForm(staff,status){const actions=Array.isArray(staff.correctiveActions)?staff.correctiveActions:[];const rows=Array.from({length:5},(_,i)=>actions[i]||{});return \`<div class="staff-edit" id="staffEditor"><h3><i class="fa-solid fa-clipboard-check"></i> ส่วนเจ้าหน้าที่ (ข้อ 16–19)</h3><div class="field" style="max-width:260px;margin-bottom:12px"><label for="statusSelect">สถานะรายงาน</label><select class="control" id="statusSelect"><option value="new" \${status==='new'?'selected':''}>รับแจ้งใหม่</option><option value="reviewing" \${status==='reviewing'?'selected':''}>กำลังดำเนินการ</option><option value="closed" \${status==='closed'?'selected':''}>ปิดรายงานแล้ว</option></select></div><div class="detail-section"><h3>16. การแก้ไขและป้องกัน / Corrective and Preventive Action</h3><div class="table-wrap"><table class="staff-actions-table"><thead><tr><th style="width:42px">ลำดับ</th><th>การแก้ไขและป้องกัน</th><th>ผู้รับผิดชอบ</th><th>กำหนดเสร็จ</th><th>วันที่เสร็จ</th></tr></thead><tbody>\${rows.map((a,i)=>\`<tr><td>\${i+1}</td><td><input data-action="action" data-index="\${i}" value="\${esc(a.action||'')}" placeholder="รายละเอียดการแก้ไข"></td><td><input data-action="responsible" data-index="\${i}" value="\${esc(a.responsible||'')}" placeholder="ผู้รับผิดชอบ"></td><td><input type="date" data-action="targetDate" data-index="\${i}" value="\${esc(a.targetDate||'')}"></td><td><input type="date" data-action="completionDate" data-index="\${i}" value="\${esc(a.completionDate||'')}"></td></tr>\`).join('')}</tbody></table></div></div><div class="detail-section"><h3>17. ทีมสอบสวน / Investigation Team</h3><div class="team-grid">\${Array.from({length:4},(_,i)=>\`<div><label class="label">17.\${i+1}</label><input class="control" data-team="\${i}" value="\${esc(staff.investigationTeam?.[i]||'')}" placeholder="ชื่อ-นามสกุล"></div>\`).join('')}</div></div><div class="detail-section"><h3>18. วันที่สอบสวน / Investigation Date &amp; 19. เวลา / Investigation Time</h3><div class="grid"><div class="field"><label>วันที่สอบสวน</label><input type="date" class="control" id="staffInvestigationDate" value="\${esc(staff.investigationDate||'')}"></div><div class="field"><label>เวลาสอบสวน</label><input type="time" class="control" id="staffInvestigationTime" value="\${esc(staff.investigationTime||'')}"></div></div></div><div class="detail-section"><h3>19. ความคิดเห็นหรือข้อเสนอแนะจากผู้จัดการโครงการ / Recommendation or Suggestion from Site Manager</h3><textarea class="control" id="managerRecommendation" style="min-height:100px">\${esc(staff.managerRecommendation||'')}</textarea></div></div>\`;}
async function openReport(id){try{const d=await api('/api/admin/reports/'+encodeURIComponent(id));currentReport=d.report;renderDetail();$('detailBackdrop').classList.add('open');document.body.style.overflow='hidden';}catch(e){Swal.fire({icon:'error',title:'เปิดรายงานไม่ได้',text:e.message,confirmButtonColor:'#17634d'});}}
function renderDetail(){const r=currentReport,p=r.payload,s=r.staff||{};$('detailTitle').textContent=r.reportNo;$('detailSubtitle').textContent='สร้างเมื่อ '+(r.createdAt||'').replace('T',' ').slice(0,16);const items=[detailItem('1. บริษัท / Company',(p.companyType==='sub'?'Sub-Contractor · ':'Main Contractor · ')+p.companyName),detailItem('2. ชื่อโครงการ / Project Name',p.projectName),detailItem('4. สถานที่เกิดเหตุ / Incident Location',p.location),detailItem('5. ฝ่าย / แผนก / Department',p.department),detailItem('6. วันที่เกิดเหตุ / Date',p.incidentDate),detailItem('7. เวลาเกิดเหตุ / Time',p.incidentTime),detailItem('ประเภทเหตุการณ์',classificationLabel(p.classification))];let html=sectionHtml('ข้อมูลทั่วไป / General Information',items);if(p.classification?.includes('injury')){const i=p.injury||{};html+=sectionHtml('8. การบาดเจ็บ / เจ็บป่วย · Injury / Illness',[detailItem('8.1 ผู้ประสบเหตุ',i.personName),detailItem('8.2 เพศ / อายุ',(i.gender||'')+' '+(i.age||'')),detailItem('8.4 ตำแหน่ง',i.position),detailItem('8.5 อายุงาน',(i.workYears||'0')+' ปี '+(i.workMonths||'0')+' เดือน'),detailItem('8.6 วันที่หยุดงาน',i.lossDays),detailItem('8.7 ส่วนของร่างกาย',i.bodyPart),detailItem('8.8 ลักษณะการบาดเจ็บ',(i.injuryTypes||[]).join(', ')+(i.otherType?' · '+i.otherType:'')),detailItem('8.9 แหล่งที่ทำให้บาดเจ็บ',i.source),detailItem('8.10 การปฐมพยาบาล',i.firstAid)]);}if(p.classification?.includes('property')){const x=p.property||{};html+=sectionHtml('9. ทรัพย์สินเสียหาย · Property Damage',[detailItem('9.1 ประเภททรัพย์สิน',x.type),detailItem('9.2 ลักษณะความเสียหาย',x.description),detailItem('9.3 ค่าความเสียหาย (บาท)',x.estimatedCost)]);}if(p.classification?.includes('nearmiss')){const x=p.nearmiss||{};html+=sectionHtml('10. เหตุการณ์เกือบเกิดอุบัติเหตุ · Nearmiss',[detailItem('10.1 รายละเอียด',x.description),detailItem('10.2 ค่าเสียหายหากเกิดอุบัติเหตุ',x.estimatedCost)]);}html+=sectionHtml('รายละเอียดและการดำเนินการ',[detailItem('10. รายละเอียดการเกิดเหตุ',p.description),detailItem('12. การแก้ไขเบื้องต้น',p.immediateCorrectiveAction),detailItem('13. ผู้รายงาน / วันที่',(p.reportedBy||'')+' · '+(p.reportedDate||'')),detailItem('14. หัวหน้างาน / วันที่',(p.supervisor||'')+' · '+(p.supervisorDate||'')),detailItem('14. การสอบสวน',p.investigationRequired==='necessary'?'จำเป็น / Necessary':p.investigationRequired==='not-necessary'?'ไม่จำเป็น / Not Necessary':'–'),detailItem('15. สาเหตุเบื้องต้น',(p.basicCauses||[]).join(', ')+(p.otherCause?' · '+p.otherCause:''))]);if(r.attachments?.length){html+=\`<div class="detail-section"><h3>11. ภาพ/วิดีโอประกอบ / Photographs &amp; Video Evidence</h3><div class="attachment-grid">\${r.attachments.map(a=>a.content_type?.startsWith('video/')?\`<div class="attachment"><video src="/api/admin/photos/\${encodeURIComponent(a.id)}" controls preload="metadata"></video><span><i class="fa-solid fa-film"></i> \${esc(a.filename)}</span></div>\`:\`<div class="attachment"><img src="/api/admin/photos/\${encodeURIComponent(a.id)}" alt="ภาพประกอบ"><span>\${esc(a.filename)}</span></div>\`).join('')}</div></div>\`;}html+=staffForm(s,r.status);$('detailContent').innerHTML=html;}
function collectStaff(){const actions=[];for(let i=0;i<5;i++){const get=key=>document.querySelector('[data-action="'+key+'"][data-index="'+i+'"]')?.value?.trim()||'';actions.push({action:get('action'),responsible:get('responsible'),targetDate:get('targetDate'),completionDate:get('completionDate')});}return {correctiveActions:actions,investigationTeam:Array.from({length:4},(_,i)=>document.querySelector('[data-team="'+i+'"]').value.trim()),investigationDate:$('staffInvestigationDate').value,investigationTime:$('staffInvestigationTime').value,managerRecommendation:$('managerRecommendation').value.trim()};}

function printDocument(){
  if(!currentReport){Swal.fire({icon:'warning',title:'ยังไม่ได้เลือกรายงาน',text:'กรุณาปิดหน้าต่างนี้แล้วเปิดรายงานที่ต้องการพิมพ์อีกครั้ง'});return;}
  const r=currentReport,p=r.payload||{},s=r.staff||{};
  const safe=v=>esc(v===undefined||v===null||v===''?'':String(v));
  const line=v=>'<div class="entry">'+safe(v)+'</div>';
  const cell=(n,th,en,v,cls)=>'<div class="cell '+(cls||'')+'"><div class="cell-label"><b>'+n+'. '+th+'</b><small>'+en+'</small></div>'+line(v)+'</div>';
  const tick=(label,on)=>'<span class="tick">'+(on?'☑':'□')+' '+esc(label)+'</span>';
  const attachments=Array.isArray(r.attachments)?r.attachments:[];
  const photos=attachments.map((a,i)=>a.content_type?.startsWith("video/")?'<figure class="photo video-photo"><div class="video-print-icon">▶</div><figcaption>'+(i+1)+'. วิดีโอ / Video · '+safe(a.filename||'Video')+'</figcaption></figure>':'<figure class="photo"><img src="/api/admin/photos/'+encodeURIComponent(a.id)+'" alt="Photograph '+(i+1)+'"><figcaption>'+(i+1)+'. '+safe(a.filename||'Photograph')+'</figcaption></figure>').join('');
  const causes=[
    ['Failure to communicate / misunderstanding','เกิดความผิดพลาดจากการสื่อสาร / ความเข้าใจไม่ถูกต้อง'],
    ['Failure to follow rules or established procedures','ไม่ปฏิบัติตามกฎระเบียบ'],
    ['Failure to properly use personal protective equipment','ใช้อุปกรณ์ป้องกันอันตรายไม่เหมาะสมกับงาน'],
    ['Failure to properly use tools or equipments','ใช้อุปกรณ์และเครื่องมือไม่เหมาะสมกับงาน'],
    ['Lack of skill','ขาดทักษะในการปฏิบัติงาน'],
    ['Inadequate warning sign or safety device','สัญญาณการเตือนหรืออุปกรณ์ความปลอดภัยไม่เพียงพอ'],
    ['Improper manual handling','คู่มือการปฏิบัติงานไม่เหมาะสม'],
    ['Poor housekeeping','ขาดความเป็นระเบียบเรียบร้อย'],
    ['Inadequate or improper guards','ไม่มีเครื่องกำบัง หรือเครื่องกำบังไม่เหมาะสม'],
    ['A narrow working area','สถานที่ทำงานคับแคบ'],
    ['Others','อื่น ๆ']
  ];
  const causeHtml=causes.map(x=>'<div class="cause">'+tick(x[1]+' / '+x[0],(p.basicCauses||[]).includes(x[0]))+'</div>').join('');
  const actions=Array.isArray(s.correctiveActions)?s.correctiveActions:[];
  const actionRows=Array.from({length:Math.max(5,actions.length)},(_,i)=>{const a=actions[i]||{};return '<tr><td>'+(i+1)+'</td><td>'+safe(a.action)+'</td><td>'+safe(a.responsible)+'</td><td>'+safe(a.targetDate)+'</td><td>'+safe(a.completionDate)+'</td></tr>';}).join('');
  const teamRows=Array.from({length:4},(_,i)=>'<div class="team-item"><b>17.'+(i+1)+'</b><div class="team-line">'+safe((s.investigationTeam||[])[i])+'</div><small>(　　　　　　　　　)</small></div>').join('');
  const injury=(p.injury||{}),property=(p.property||{}),near=(p.nearmiss||{});
  const classes=p.classification||[];
  const style='@page{size:Letter portrait;margin:5mm}*{box-sizing:border-box}html,body{margin:0;padding:0;font-family:THSarabunPSK,Sarabun,Tahoma,sans-serif;color:#111;font-size:10pt;line-height:1.08;-webkit-print-color-adjust:exact;print-color-adjust:exact}body{background:#ddd}.sheet{width:202mm;min-height:267mm;margin:0 auto 5mm;background:#fff;position:relative;page-break-after:always;break-after:page}.sheet:last-child{page-break-after:auto;break-after:auto}.head{height:20mm;border:1px solid #222;display:grid;grid-template-columns:22% 56% 22%}.logo{border-right:1px solid #222;display:flex;align-items:center;justify-content:center;gap:2mm;padding:2mm;font-family:Arial,sans-serif;font-weight:bold;color:#60666a;font-size:12pt;line-height:1.02}.logo .brand-logo{width:95%;max-height:15mm;object-fit:contain}.heading{display:flex;flex-direction:column;justify-content:center;align-items:center;text-align:center;font-family:Georgia,serif;font-size:12pt;font-weight:bold;padding:1mm}.heading small{font-family:THSarabunPSK,Sarabun,Tahoma,sans-serif;font-size:10pt;margin-top:1mm}.code{border-left:1px solid #222;display:flex;align-items:center;justify-content:center;font-weight:bold;font-size:10pt}.row{display:grid;border-left:1px solid #222;border-right:1px solid #222;border-bottom:1px solid #222}.row.three{grid-template-columns:46% 28% 26%}.row.two{grid-template-columns:60% 40%}.row.date{grid-template-columns:54% 46%}.row>*{border-right:1px solid #222}.row>*:last-child{border-right:0}.cell{padding:1.6mm 2mm;min-height:15mm;min-width:0}.cell-label{font-size:10pt;font-weight:bold;line-height:1.02}.cell-label small{display:block;font-size:9pt;font-weight:normal;font-style:italic;margin-top:.6mm}.entry{min-height:6mm;border-bottom:1px solid #999;margin-top:1mm;padding:0 1mm;white-space:pre-wrap;overflow-wrap:anywhere}.entry.tall{min-height:19mm}.class-head{display:grid;grid-template-columns:46% 28% 26%;border-left:1px solid #222;border-right:1px solid #222;border-bottom:1px solid #222}.class-head>div{text-align:center;padding:1.5mm;border-right:1px solid #222;font-weight:bold}.class-head>div:last-child{border-right:0}.class-head small{display:block;font-weight:normal;font-style:italic}.tick{font-size:9pt}.classification{display:grid;grid-template-columns:6mm 1fr;border-left:1px solid #222;border-right:1px solid #222;border-bottom:1px solid #222}.vertical{writing-mode:vertical-rl;transform:rotate(180deg);display:flex;align-items:center;justify-content:center;text-align:center;border-right:1px solid #222;padding:1mm;font-size:8.5pt;font-weight:bold}.three-cols{display:grid;grid-template-columns:46% 28% 26%;min-width:0}.form-col{border-right:1px solid #222;min-width:0}.form-col:last-child{border-right:0}.subcell{padding:1.4mm 1.8mm;border-bottom:1px solid #aaa;min-height:12mm;break-inside:avoid}.subcell:last-child{border-bottom:0}.subcell b{display:block;font-size:9.6pt;line-height:1.04}.subcell small{display:block;font-size:8.7pt;font-style:italic;margin:.5mm 0}.subcell .entry{min-height:6mm}.subcell .entry.tall{min-height:20mm}.pair{display:grid;grid-template-columns:1fr 1fr}.pair>div:first-child{border-right:1px solid #222}.pair .subcell{min-width:0}.injury-types{display:grid;grid-template-columns:1fr 1fr;gap:1mm 2mm;padding-top:1mm}.desc-area{display:grid;grid-template-columns:6mm 1fr;border-left:1px solid #222;border-right:1px solid #222;border-bottom:1px solid #222;min-height:40mm}.desc-columns{display:grid;grid-template-columns:70% 30%}.desc-box{padding:1.8mm 2mm;border-right:1px solid #222;min-width:0}.desc-box:last-child{border-right:0}.desc-box b{display:block;font-size:10pt}.desc-box small{font-style:italic;font-size:9pt}.desc-lines{margin-top:1.5mm}.desc-lines i{display:block;min-height:7mm;border-bottom:1px solid #aaa;font-style:normal;overflow-wrap:anywhere}.placeholder{font-size:9pt;text-align:center;padding-top:5mm}.section{border:1px solid #222;border-top:0;display:grid;grid-template-columns:6mm 1fr}.section-content{padding:1.8mm 2mm;min-width:0}.section-title{font-weight:bold;font-size:10pt;border-bottom:1px solid #222;padding-bottom:1mm;margin-bottom:1.5mm}.section-title small{font-style:italic;font-weight:normal}.signatures{display:grid;grid-template-columns:1fr 1fr;border:1px solid #222;border-top:0}.signature{padding:1.5mm 2mm;min-height:12mm;border-right:1px solid #222}.signature:last-child{border-right:0}.investigation-line{border:1px solid #222;border-top:0;padding:1.5mm 2mm}.causes{display:grid;grid-template-columns:1fr 1fr;gap:1mm 4mm}.cause{font-size:8.6pt}.action-table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:9pt}.action-table th,.action-table td{border:1px solid #222;padding:1.1mm;text-align:center;overflow-wrap:anywhere}.action-table td{height:9mm}.action-table td:nth-child(2){text-align:left}.team{display:grid;grid-template-columns:repeat(4,1fr);gap:2mm}.team-item{text-align:center;font-size:9pt}.team-line{min-height:6mm;border-bottom:1px solid #999}.team-item small{font-size:8pt}.recommend{min-height:17mm}.photo-gallery{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1.8mm}.photo{margin:0;border:1px solid #777;padding:1mm;min-width:0;break-inside:avoid;page-break-inside:avoid}.photo img{display:block;width:100%;height:18mm;object-fit:contain}.photo figcaption{font-size:8pt;text-align:center;overflow-wrap:anywhere;margin-top:.5mm}.video-print-icon{height:18mm;display:grid;place-items:center;background:#eef4f0;color:#2d7357;font-size:23pt}.photo-empty{min-height:24mm;text-align:center;padding:8mm;border:1px dashed #777}.photo-note{font-size:8.5pt;font-style:italic;margin-bottom:1mm}.page-no{position:absolute;bottom:0;left:0;right:0;text-align:center;border-top:1px solid #999;padding:1mm;font-size:8pt}@media screen{body{padding:8mm 0}.sheet{box-shadow:0 2mm 8mm #888}}@media print{body{background:#fff}.sheet{margin:0;width:auto;min-height:267mm;box-shadow:none}.page-no{position:static;margin-top:2mm}}';
  const photoGallery=photos?'<div class="photo-gallery">'+photos+'</div>':'<div class="photo-empty">ไม่มีภาพ/วิดีโอประกอบ / No evidence attached</div>';
  const html=[];
  html.push('<!doctype html><html lang="th"><head><meta charset="utf-8"><title>'+safe(r.reportNo)+'</title><style>'+${JSON.stringify(FONT_CSS)}+style+'</style></head><body>');
  html.push('<section class="sheet"><header class="head"><div class="logo"><img class="brand-logo" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAIwAAAAlBAMAAABi/RwrAAAAGFBMVEX6+vpeY2gCYiiYnp56kIZUlG+lxrMmd0e4j4cBAAADKElEQVR42q2WwWskRRTGf1U1ExhWkq7NZcWdTJEgiR7Gys7qRRDx4GVBgnvwIgiyy548+z/oxT/Bs17m4m11A3teLNSLK4QahoXAKt0GNImxqj1UT7p7TVrZpC5NVff75tX3ve+9gUtcfXNBAAnQG3IZMBHevhiMAhCZyIvWsdCDK4dsHw8GWy9e2xd6cMT2tX119a+rh2rlSGRH28dXDlHZYGt/+3iwtS/hnFRihgfIUBms4j0CIlEBwhMtyzDHw8xKoO9JEXcal80NMMpzB5H8IEIPCEDAYsvceJXOX8vxEvgE+m8A976rYQI/iAaBAQgWwFoBxhucCpKApaBQEpamcPI78PQ8AgPkpIwNGdZXBLaUCgDcNcDGM/HzyaTeFKoEnAPc6aGpYebAybeSaZI/KTh5S0Lc2wMsSmu4EQG3ipn/S24hGxsDS3ah054LINfX698ORQSidFHVQQ4glBKWUg33BYTrfy4ue4CB4aNHCSEnaZ/yLWuY7BlueGXBZnoGfLtGKwiCXHxUtiiuCN98rxFRk1eZpTwtGgJgPDaoiMIBNkiI6duvHcCr9a17MNPagiTTNbIFcEJ7E9DLEmbaG8k7zSYxy+o8q9SLLBiREH4ETIExlAbpOIAhgHSC9aZ0T0aPzzRw+D+Nol4vnVvG/wXj2x3i5efqN72mM4CT+Pzdr9WWq7altUVpQGu9ilhNm/NhPqoiadt2whyBBZSNFhjLTpiC0U69v10pVd4vIqmSf31QeMAPuymevTCtigpuft687sKnFhCN7nAWzE83Hax9A8DaV62XbqP2hi27KS6forLdWwByt+HGqMi+j4DFQ/TdSi0N6b/pMMC4ORd09rdKZTfTmJZpz4L5EAZfwhcwnrbylkVUFT3SwaizoKRn7IAdxlNUPbPK/DcIGg95AZTulPAzYXZ709c/Nbf/WJ4CcK8xPa1KDV1GUJgudmR8/P7Bnh351CHurjRk9dfvF6qab+BUp6c+fvjLzzL2bj1Z23jwwcpnzfHukIkRX+XUsTYrZ93ZYfPdUwgLagJMmICyysKkixxsbdCNy/iXc3GA3kVh/gFADPuAG+DZogAAAABJRU5ErkJggg==" alt="REIGNWOOD PARK"></div><div class="heading">Accident/Incident or Nearmiss Report<small>รายงานการเกิดอุบัติเหตุ/อุบัติการณ์ หรือเหตุการณ์เกือบเกิดอุบัติเหตุ</small></div><div class="code">FM-SHE-FO-13</div></header>');
  html.push('<div class="row three"><div class="cell"><div class="cell-label"><b>1. บริษัท</b><small>Company</small></div><div class="entry">'+tick('Main Contractor',p.companyType==='main')+'　'+tick('ผู้รับเหมาช่วง / Sub-Contractor',p.companyType==='sub')+'　'+safe(p.companyName)+'</div></div>'+cell(2,'ชื่อโครงการ','Project Name',p.projectName)+cell(3,'เลขที่รายงาน','Report No.',r.reportNo)+'</div>');
  html.push('<div class="row two">'+cell(4,'สถานที่เกิดเหตุ','Incident Location',p.location)+cell(5,'ฝ่าย / แผนก','Department / Section',p.department)+'</div>');
  html.push('<div class="row date">'+cell(6,'วันที่เกิดเหตุ','Date of Incident',p.incidentDate)+cell(7,'เวลาเกิดเหตุ','Time of Incident',p.incidentTime)+'</div>');
  html.push('<div class="class-head"><div>8. '+tick('การบาดเจ็บ / เจ็บป่วย',classes.includes('injury'))+'<small>Injury / Illness</small></div><div>9. '+tick('ทรัพย์สินเสียหาย',classes.includes('property'))+'<small>Property Damage</small></div><div>10. '+tick('เหตุการณ์เกือบเกิดอุบัติเหตุ',classes.includes('nearmiss'))+'<small>Nearmiss</small></div></div>');
  html.push('<div class="classification"><div class="vertical">การจําแนกการเกิดอุบัติเหตุ / อุบัติการณ์ / Accident / Incident Classification</div><div class="three-cols">');
  html.push('<div class="form-col"><div class="subcell"><b>8.1 ชื่อผู้ประสบอุบัติเหตุ</b><small>Injured person name</small><div class="entry">'+safe(injury.personName)+'</div></div>');
  html.push('<div class="pair"><div class="subcell"><b>8.2 เพศ / Gender</b><div class="entry">'+tick('ชาย / Male',injury.gender==='Male')+'　'+tick('หญิง / Female',injury.gender==='Female')+'</div></div><div class="subcell"><b>8.3 อายุ / Age</b><div class="entry">'+safe(injury.age)+' ปี</div></div></div>');
  html.push('<div class="subcell"><b>8.4 ตำแหน่ง</b><small>Position</small><div class="entry">'+safe(injury.position)+'</div></div>');
  html.push('<div class="pair"><div class="subcell"><b>8.5 อายุงาน</b><small>Period of Work</small><div class="entry">'+safe(injury.workYears)+' ปี / '+safe(injury.workMonths)+' เดือน</div></div><div class="subcell"><b>8.6 จำนวนวันที่หยุดงาน</b><small>Loss Day Time</small><div class="entry">'+safe(injury.lossDays)+' วัน</div></div></div>');
  html.push('<div class="subcell"><b>8.7 ส่วนของร่างกายที่ได้รับบาดเจ็บ</b><small>Body part injured</small><div class="entry">'+safe(injury.bodyPart)+'</div></div>');
  html.push('<div class="subcell"><b>8.8 ลักษณะของการบาดเจ็บ</b><small>Injured type</small><div class="injury-types">'+[{v:'Slip/Fall',l:'ลื่น / หกล้ม · Slip/Fall'},{v:'Bump/Hit',l:'กระแทก / ชน · Bump/Hit'},{v:'High level falling',l:'ตกจากที่สูง · High level falling'},{v:'Cut/Tear',l:'ตัด / ฉีก · Cut/Tear'},{v:'Object into eyes',l:'วัตถุเข้าตา · Object into eyes'},{v:'Struck by falling object',l:'วัตถุตก / หล่น · Struck by falling object'},{v:'Caught between',l:'หนีบ · Caught between'},{v:'Others',l:'อื่น ๆ · Others'}].map(o=>'<div>'+tick(o.l,(injury.injuryTypes||[]).includes(o.v)||injury.otherType===o.v)+'</div>').join('')+'</div><div class="entry">'+safe(injury.otherType)+'</div></div></div>');
  html.push('<div class="form-col"><div class="subcell"><b>9.1 ประเภททรัพย์สินที่เสียหาย</b><small>Type of Property Damage</small><div class="entry">'+safe(property.type)+'</div></div>');
  html.push('<div class="subcell"><b>9.2 ลักษณะความเสียหาย</b><small>Description of property damage</small><div class="entry tall">'+safe(property.description)+'</div></div>');
  html.push('<div class="subcell"><b>9.3 ค่าความเสียหาย - บาท (โดยประมาณ)</b><small>Estimate cost of property damage - Baht</small><div class="entry">'+safe(property.estimatedCost)+'</div></div>');
  html.push('<div class="pair"><div class="subcell"><b>8.9 แหล่ง หรือสิ่งที่ทำให้เกิดการบาดเจ็บ</b><small>Source of injury</small><div class="entry">'+safe(injury.source)+'</div></div><div class="subcell"><b>8.10 การปฐมพยาบาลเบื้องต้น</b><small>First Aid</small><div class="entry">'+safe(injury.firstAid)+'</div></div></div></div>');
  html.push('<div class="form-col"><div class="subcell"><b>10.1 รายละเอียดของเหตุการณ์</b><small>Nearmiss Description</small><div class="entry tall">'+safe(near.description)+'</div><div class="entry tall"></div></div><div class="subcell"><b>10.2 ค่าความเสียหายหากเกิดอุบัติเหตุ (โดยประมาณ)</b><small>Estimate cost if incident occurred</small><div class="entry tall">'+safe(near.estimatedCost)+'</div></div></div>');
  html.push('</div></div>');
  html.push('<div class="desc-area"><div class="vertical">รายละเอียด / Description</div><div class="desc-columns"><div class="desc-box"><b>10. รายละเอียดของการเกิดอุบัติเหตุ</b><small>Description how the incident occurred</small><div class="desc-lines"><i>'+safe(p.description)+'</i><i></i><i></i></div></div><div class="desc-box"><b>11. ภาพ/วิดีโอประกอบ</b><small>Photographs / Video Evidence</small><div class="placeholder">'+(attachments.length?attachments.length+' ภาพ / Photos - ดูหน้า 2':'ไม่มีภาพประกอบ')+'</div></div></div></div>');
  html.push('<div class="page-no">Page 1 of report　·　'+safe(r.reportNo)+'</div></section>');
  html.push('<section class="sheet"><header class="head"><div class="logo"><img class="brand-logo" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAPoAAABBBAMAAAAKz6S4AAAAMFBMVEWYnZ3e4eBma24EYCZ5kYZSkWwpeEqox7W6zMN6fYE5gli9vsD+/v4BYihbYWZXXWLbl8E+AAAJ7UlEQVR42sWZf4wU5R3GP+/s0sOb3btZBE3Kyf0AjYLCnmz8AQeM9LhiCzrQFrX24JREE9MYmsgfoomk2qSptj2gSVtC9QTRinhMQYzx0N2qNAau3UWqJk2UOzklAjJzuzMrx+7d2z9m526P21PvEmD+2TfvvO/7vD+e5/t9nx3RySV8lKGiu/MSorub37t06O62kxMuHfqBrrbcJUN3E23QcbHRg0XlZ7k1MY4hlnzbtJdYYqoJQKMtDo+GXp41Rh3BfSIBUGXCgpye0GFZwy36W4fhpq7l7975NCzITUyAszFR9dXXm+bjPPV+Amcjz9BYHQn3Giaw9AP9k9rdcEsegvkqcwi97VtWaEkA91qTa1IA1DZM66iDxhtC8fzb4QR9/bVA0Er/7ydd181n5Vc3gBK/Grc6DuJGwDlldVrHNs9nwB/LP/cAQPk3sF5almVZuQmAZVmWZaUI26dwq+MiolmTAesdA/LJMjLW+xC2DoJhdbIiKSK3yU8MWGyJiGbdZxRGyE3wWef+EQD1m1Yfi8U0mQRJLBaLxaLepJL0iqCWtIGwDdBHuw7YSAjR615lC3GU3gm4eepFUOu3AScWi8gjRgF970mArO2f8q2/GQEujlmWxoDhlSyrF4DVttPQGY+yDpCfFympFQXuQ5dSVHUeqpVJAjj5zvgKOQVYZFlPav22h377Q20ASoHyzunZX45cu9rRsVdzbK/U0eHxvJcKE7VHOwggPNaKVN5w/0jeoFXMUhKBBOwD7rArTNQkScKoHR2LonKKh34GgOwvZ3vdt7Tu2lZy80U0PKKqAWifGQXoL+xdVKwDhA0k0AaAAS1thBGAM7iYbhJKEeHL6760AdzfjSaAkbzQ6QJCO14BkB96rWrZKIEaqtEM/zSxiQImkAFAo0wBcLd67ze0QaMJLbCmtPQFJfD9x6HSKyRoVVJI101kCJ3XfEADfwP7lGGvytdvePc1AP6+pBS4EweQk2OxWMyf3lB4XIj0pqLJVsOOkZR6hVkyuAsASWUBPVt4U/e1r/mPSqGv9H6SUsq0d0jHgKWxWGw98M/75BQAMuwPi2kapAZ7Rov3ICO9rfJinXrFpsvWATBvHs83vdAG9I0IN5NjymkyGiCtYWdwRkItYUiSTAHs1RSbBGnjjCh5ZuHhOe7h5qFX/ewrTbmk7IcKExCRSCQwPBCmyMB2bcAAyANEoqG0HfVbpOToGbZs27qiuq7RIo7EqQLEykmTJk3TANRfocOSqC9IYXvrTFdnVEGNUIsoOZTWPM6HfPTHuoYgAh5Rdu6e/flw7Hlbo1QkAA53dHQc8JqZQPy3ti9h+ZntnXLiSvMoIQbHHdyEAQYIC2+OvZ7izg0JPHvO+524btdLw1Qnjs/tQTl/O4xCFPDi7n4tVBA8X3NVkRyK+GcDhWMoGzGcsmz0PNOu9+vnVa2THxZRyg92+0AlAxmNFwabaqQK0/Wn0TcC/Zlr3e+Phi6KY4v/HAJs8WM/ygHwe7iGdg3NZEBLG6BQYWaQxXynFV0BKIsODfZB32afgSNEp3bLncP2HCopM3CO0eUNG9AAeBKPbwNANGzjLrdhr5Y2cDXqvf6Na8SpIOBu2ziEsIsWv7imRKAKeMqHy64EYLtmB1/7Q5f0UHkdn4tdFPgv5BcVSr63oa2f0Hs1Sr73FODElK9sNAVY0jUMwGfgqqoR2Pu0c0Yh1mU9Hol6kk/YKIWJBiODwRz1NnpBPa71p/N2wEYNUlmXtwMJMiRlvxRpU4FdN5dOaVc/NuzMM8BAVNgI75YVBWpQj2vSsiNVvogrNYCJ0YwGR4UO7KmvzNvOHBPeFrLTjlQW7mkicD1Bcs0PlgR/78DZx4tjsw4IZ+4UjsYKVUfnSngz2I+sSwCxt4HtMzhn0ucsNEGbewpQu6NHuDEPhGqrU7L2MOgxYKD7MAr9D41y049/UUw4y0qA+pyVI+7dKvPErRxwKCIufwWIWw1AyLJMUJ/LA3usBMCBLZFJu02AA59FLt8NPGFZlpU/DKLz7KOlNz5b3pe9iA76vKfcsykXGD0/+suX64wL7ePEqPvbv3r1yxd67eryB0bb+/LyC+9hlz35Hdq5i/BdJI4eSgCODqBGTBydKhNHJ5QYO+s2fJeGlpRSpoMAa+RkAOZIKeWJCcAcCaycM1sbO+dz3zDhITEusizLyr+jA8ctL8omLcuy8p/qkDwOLIi/Y44d/QDQ0lry7d1mUXZ1YroW6gH+RtrwjeVtmjWlcHXaI6rGofdUG9lZNaXizaqia7AU1dZxjbSBe2fBreJY1ul6kt4d7U67XBsH6yDb/OcXS4Dfv/De4S4SRxM2Uhs0Rx3QhGK8ALjV4lpzHGu3ub/7mRQwlNkBWv594t6RLhJQbN+wYUC7lgccVqTIjUPv6Ks6G062AS1Tbyra9cnXj1yKKoBm5vuGbfAJYdvCHA/64or1dhvA1EeG+pf957GS/58AtvhYOz89OE5e/GJcWabsv2+1QZbmRxhE79t7uGTMSYBbTcTOG+elqQE7kxoXujNtF2SVV+HsIb96tV6y9QpNamVk1H94dzZM3OV20IRQDZjjibTull3A2qbbdw+m23sWlGo6OcZsWzGdVNr8geEpNIaStwc8Hx2emRjH2g+eBO5pMpAE2wCy93xU6r4hk1ImRD0rbaiU+wFCUuZtUV/w7FPGsfO5u9pglWqAJNcCZNc2JdaN0jpSn+NV6nlRqxw0JJlcwagsd3QqQZ2qV" alt="REIGNWOOD PARK"></div><div class="heading">Accident/Incident or Nearmiss Report<small>รายงานการเกิดอุบัติเหตุ/อุบัติการณ์ หรือเหตุการณ์เกือบเกิดอุบัติเหตุ</small></div><div class="code">FM-SHE-FO-13</div></header>');
  html.push('<div class="section"><div class="vertical">ภาพ/วิดีโอประกอบ / Photographs &amp; Video Evidence</div><div class="section-content"><div class="section-title">11. ภาพ/วิดีโอประกอบ / Photographs &amp; Video Evidence ('+attachments.length+' ไฟล์)</div><div class="photo-note">ไฟล์หลักฐานทั้งหมดที่แนบมากับรายงานนี้ / All evidence files attached to this report</div>'+photoGallery+'</div></div>');
  html.push('<div class="section"><div class="vertical">รายละเอียด / Description</div><div class="section-content"><div class="section-title">12. การดำเนินการแก้ไขเบื้องต้น / Immediately Corrective Action</div><div class="desc-lines"><i>'+safe(p.immediateCorrectiveAction)+'</i><i></i><i></i></div></div></div>');
  html.push('<div class="signatures"><div class="signature"><b>13. ผู้รายงาน / Reported by</b><div class="entry">'+safe(p.reportedBy)+'</div>วันที่ / Date: '+safe(p.reportedDate)+'</div><div class="signature"><b>14. หัวหน้างาน / Supervisor</b><div class="entry">'+safe(p.supervisor)+'</div>วันที่ / Date: '+safe(p.supervisorDate)+'</div></div>');
  html.push('<div class="investigation-line">14. ความจําเป็นในการสอบสวน / Investigation requirement　　'+tick('จําเป็น / Necessary',p.investigationRequired==='necessary')+'　　'+tick('ไม่จําเป็น / No Necessary',p.investigationRequired==='not-necessary')+'</div>');
  html.push('<div class="section"><div class="vertical">สรุปสาเหตุการเกิดอุบัติเหตุ / Accident Causes</div><div class="section-content"><div class="section-title">15. สาเหตุเบื้องต้นของการเกิดอุบัติเหตุ / Basic causes of accident / incident</div><div class="causes">'+causeHtml+'</div><div>อื่น ๆ / Others: '+safe(p.otherCause)+'</div></div></div>');
  html.push('<div class="section"><div class="vertical">การป้องกันและแก้ไข / Corrective and Preventive</div><div class="section-content"><div class="section-title">16. การแก้ไข และป้องกัน / Corrective and Preventive Action</div><table class="action-table"><thead><tr><th style="width:7%">ลําดับที่<br>No.</th><th style="width:43%">การแก้ไข และป้องกัน<br>Corrective and Preventive</th><th style="width:20%">ผู้รับผิดชอบ<br>Response by</th><th style="width:15%">กําหนดเสร็จ<br>Target Date</th><th style="width:15%">วันที่เสร็จ<br>Completion Date</th></tr></thead><tbody>'+actionRows+'</tbody></table></div></div>');
  html.push('<div class="section"><div class="vertical">ทีมสอบสวน / Investigation</div><div class="section-content"><div class="section-title">17. ทีมสอบสวน / Investigation Team</div><div class="team">'+teamRows+'</div></div></div>');
  html.push('<div class="row two">'+cell(18,'วันที่สอบสวน','Investigation Date',s.investigationDate)+cell(19,'เวลา','Investigation Time',s.investigationTime)+'</div>');
  html.push('<div class="section"><div class="vertical">ข้อเสนอแนะ / Recommendation</div><div class="section-content"><div class="section-title">19. ความคิดเห็น หรือข้อเสนอแนะจากผู้จัดการโครงการ / Recommendation or Suggestion from Site Manager</div><div class="desc-lines recommend"><i>'+safe(s.managerRecommendation)+'</i><i></i></div></div></div>');
  html.push('<div class="page-no">Page 2 of report　·　'+safe(r.reportNo)+'</div></section></body></html>');
  let target=null,frame=null;
  try{target=window.open('','_blank');}catch(error){target=null;}
  if(!target){
    frame=document.createElement('iframe');
    frame.setAttribute('aria-hidden','true');
    frame.style.cssText='position:fixed;inset:0;width:100vw;height:100vh;border:0;z-index:2147483647;background:#fff';
    document.body.appendChild(frame);
    target=frame.contentWindow;
  }
  if(!target){
    if(frame)frame.remove();
    Swal.fire({icon:'error',title:'เปิดหน้าพิมพ์ไม่สำเร็จ',text:'เบราว์เซอร์ไม่อนุญาตหน้าต่างพิมพ์ กรุณาอนุญาต Pop-up แล้วลองอีกครั้ง'});
    return;
  }
  try{
    target.document.open();
    target.document.write(html.join(''));
    target.document.close();
  }catch(error){
    if(frame)frame.remove();
    Swal.fire({icon:'error',title:'สร้างเอกสาร PDF ไม่สำเร็จ',text:String(error&&error.message||error)});
    return;
  }
  let started=false;
  const doPrint=async()=>{
    if(started)return;
    started=true;
    try{
      const images=Array.from(target.document.images||[]);
      await Promise.race([
        Promise.all(images.map(img=>img.decode().catch(()=>{}))),
        new Promise(resolve=>setTimeout(resolve,6000))
      ]);
      if(target.document.fonts&&target.document.fonts.ready){
        await Promise.race([target.document.fonts.ready,new Promise(resolve=>setTimeout(resolve,2000))]);
      }
      target.focus();
      target.print();
      if(frame){
        const cleanup=()=>setTimeout(()=>frame&&frame.remove(),1000);
        target.addEventListener('afterprint',cleanup,{once:true});
        setTimeout(cleanup,120000);
      }
    }catch(error){
      if(frame)frame.remove();
      Swal.fire({icon:'error',title:'เปิดหน้าพิมพ์ไม่สำเร็จ',text:String(error&&error.message||error)});
    }
  };
  target.addEventListener('load',()=>doPrint(),{once:true});
  setTimeout(()=>doPrint(),1200);
}
$('logoutBtn').addEventListener('click',async()=>{const result=await Swal.fire({icon:'question',title:'ออกจากระบบ?',showCancelButton:true,confirmButtonText:'ออกจากระบบ',cancelButtonText:'ยกเลิก',confirmButtonColor:'#17634d'});if(!result.isConfirmed)return;try{await api('/api/logout',{method:'POST'});}catch{}location.href='/dashboard';});
$('closeDetail').addEventListener('click',()=>{$('detailBackdrop').classList.remove('open');document.body.style.overflow='';currentReport=null;});$('detailBackdrop').addEventListener('click',e=>{if(e.target===$('detailBackdrop'))$('closeDetail').click();});
$('deleteBtn').addEventListener('click',async()=>{
  if(!currentReport)return;
  const reportId=currentReport.id;
  const reportNo=currentReport.reportNo;
  const confirm=await Swal.fire({
    icon:'warning',
    title:'ยืนยันการลบรายงาน?',
    html:'รายงาน <b>'+esc(reportNo)+'</b> และรูปภาพแนบทั้งหมดจะถูกลบถาวร ไม่สามารถกู้คืนได้',
    showCancelButton:true,
    confirmButtonText:'ลบรายงานถาวร',
    cancelButtonText:'ยกเลิก',
    confirmButtonColor:'#b42318',
    focusCancel:true
  });
  if(!confirm.isConfirmed)return;
  const btn=$('deleteBtn');
  btn.disabled=true;
  try{
    const result=await api('/api/admin/reports/'+encodeURIComponent(reportId),{method:'DELETE'});
    $('detailBackdrop').classList.remove('open');
    document.body.style.overflow='';
    currentReport=null;
    await loadReports();
    await Swal.fire({
      icon:'success',
      title:'ลบรายงานเรียบร้อย',
      text:'ลบ '+reportNo+' แล้ว'+(result.cleanupPending?' (มีไฟล์ภาพบางรายการรอทำความสะอาด)':''),
      confirmButtonColor:'#17634d'
    });
  }catch(error){
    Swal.fire({icon:'error',title:'ลบรายงานไม่สำเร็จ',text:error.message,confirmButtonColor:'#17634d'});
  }finally{
    btn.disabled=false;
  }
});
$('saveBtn').addEventListener('click',async()=>{if(!currentReport)return;const btn=$('saveBtn');btn.disabled=true;try{await api('/api/admin/reports/'+encodeURIComponent(currentReport.id),{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({staff:collectStaff(),status:document.getElementById('statusSelect')?.value||currentReport.status})});await Swal.fire({icon:'success',title:'บันทึกข้อมูลเรียบร้อย',confirmButtonColor:'#17634d'});const d=await api('/api/admin/reports/'+encodeURIComponent(currentReport.id));currentReport=d.report;renderDetail();loadReports();}catch(e){Swal.fire({icon:'error',title:'บันทึกไม่สำเร็จ',text:e.message,confirmButtonColor:'#17634d'});}finally{btn.disabled=false;}});
$('printBtn').addEventListener('click',()=>{try{printDocument();}catch(error){Swal.fire({icon:'error',title:'เกิดข้อผิดพลาดขณะสร้าง PDF',text:String(error&&error.message||error)});}});document.querySelectorAll('.tab').forEach(tab=>tab.addEventListener('click',()=>{currentStatus=tab.dataset.status;currentPage=0;document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('active',t===tab));loadReports();}));$('search').addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(()=>{currentPage=0;loadReports();},280);});['filterFrom','filterTo','filterType'].forEach(id=>$(id).addEventListener('change',()=>{currentPage=0;loadReports();}));$('clearFilters').addEventListener('click',()=>{$('filterFrom').value='';$('filterTo').value='';$('filterType').value='';$('search').value='';currentStatus='all';currentPage=0;document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('active',t.dataset.status==='all'));loadReports();});$('prevPage').addEventListener('click',()=>{if(currentPage>0){currentPage--;loadReports();}});$('nextPage').addEventListener('click',()=>{currentPage++;loadReports();});
loadReports();
</script></body></html>`;
}

async function routeRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "GET" && path === "/") return responseHtml(publicPage());
  if (request.method === "GET" && path === "/guide") return responseHtml(guidePage());
  if (request.method === "GET" && path === "/track") return responseHtml(trackPage());
  if (request.method === "GET" && path === "/api/track") return handleTrackReport(request, env);
  if (request.method === "GET" && path === "/dashboard") {
    const session = await readSession(request, env);
    return responseHtml(session ? dashboardPage() : loginPage());
  }
  if (request.method === "GET" && path === "/api/health") {
    const result = await env.DB.prepare("SELECT 1 AS ok").first();
    return responseJson({ status: result?.ok === 1 ? "ok" : "degraded", service: APP_NAME, database: Boolean(result?.ok), uploads: Boolean(env.UPLOADS) });
  }
  if (request.method === "POST" && path === "/api/login") return handleLogin(request, env);
  if (request.method === "POST" && path === "/api/reports") return handleCreateReport(request, env);
  if (request.method === "POST" && path === "/api/logout") {
    if (!sameOrigin(request)) return responseJson({ error: "คำขอไม่ถูกต้อง" }, 403);
    return responseJson({ success: true }, 200, { "Set-Cookie": `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0` });
  }
  if (path.startsWith("/api/admin/")) {
    const session = await readSession(request, env);
    if (!session) return responseJson({ error: "กรุณาเข้าสู่ระบบเจ้าหน้าที่" }, 401);
    if (request.method === "GET" && path === "/api/admin/reports") return handleListReports(request, env);
    const photoMatch = path.match(/^\/api\/admin\/photos\/([0-9a-f-]{36})$/i);
    if (request.method === "GET" && photoMatch) return handlePhoto(photoMatch[1], env);
    const reportMatch = path.match(/^\/api\/admin\/reports\/([0-9a-f-]{36})$/i);
    if (reportMatch && request.method === "GET") return handleGetReport(reportMatch[1], env);
    if (reportMatch && request.method === "PATCH") return handleUpdateReport(request, reportMatch[1], env);
    if (reportMatch && request.method === "DELETE") return handleDeleteReport(request, reportMatch[1], env);
  }
  return responseJson({ error: "ไม่พบหน้าที่ต้องการ" }, 404);
}

export default {
  async fetch(request, env) {
    try {
      return await routeRequest(request, env);
    } catch (error) {
      console.error("RESRA request error:", errorMessage(error));
      const path = new URL(request.url).pathname;
      if (path.startsWith("/api/")) return responseJson({ error: "ระบบขัดข้องชั่วคราว กรุณาลองใหม่อีกครั้ง" }, 500);
      return new Response("Internal Server Error", { status: 500, headers: SECURITY_HEADERS });
    }
  }
};
