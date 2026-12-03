// HTTP 層（設計 第5章）: 入力検証と認証、エラーは {error:{code,requestId}}。
// 日時の外部表現は ISO 8601 UTC。keys はレスポンスに含めない。
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { randomUUID } from "node:crypto";
import type { AppService } from "../application/service.ts";
import { DomainError, UnavailableError } from "../application/ports.ts";
import type { VersionRow } from "../application/store.ts";

const parseIso = (v: unknown): number | null => {
  if (v === null || v === undefined) return null;
  if (typeof v === "number") return v;
  const t = Date.parse(String(v));
  if (Number.isNaN(t)) throw new DomainError(400, "invalid_datetime");
  return t;
};

const sanitizeVersion = (v: VersionRow) => {
  const { quarantineKey: _q, safeOriginalKey: _s, previewKey: _p, ...rest } = v;
  return rest;
};

const sanitizeFilename = (name: string) =>
  name.replace(/[^\w.\-]+/g, "_").slice(0, 80) || "file";

export function createApp(svc: AppService) {
  const server = createServer(async (req, res) => {
    const requestId = randomUUID();
    try {
      await handle(svc, req, res, requestId);
    } catch (e) {
      if (e instanceof DomainError) return err(res, e.status, e.code, requestId);
      if (e instanceof UnavailableError) return err(res, 503, "unavailable", requestId);
      return err(res, 500, "internal", requestId);
    }
  });
  return server;
}

function err(res: ServerResponse, status: number, code: string, requestId: string) {
  const body = JSON.stringify({ error: { code, requestId } });
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(body);
}
function json(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(value));
}
async function readBody(req: IncomingMessage): Promise<Uint8Array> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return new Uint8Array(Buffer.concat(chunks));
}
async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readBody(req);
  if (!raw.byteLength) return {};
  try {
    return JSON.parse(new TextDecoder().decode(raw)) as Record<string, unknown>;
  } catch {
    throw new DomainError(400, "invalid_json");
  }
}
function sessionToken(req: IncomingMessage): string | null {
  const cookie = req.headers.cookie ?? "";
  for (const part of cookie.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === "__Host-session") return rest.join("=");
  }
  return null;
}
function requireAuth(svc: AppService, req: IncomingMessage) {
  const token = sessionToken(req);
  const auth = svc.authenticate(token);
  if (!auth) throw new DomainError(401, "unauthenticated");
  return { token: token!, principal: auth.principal, session: auth.session };
}
function requireCsrf(req: IncomingMessage, csrfToken: string) {
  const sent = req.headers["x-csrf-token"];
  if (sent !== csrfToken) throw new DomainError(403, "csrf_failed");
  const origin = req.headers.origin;
  if (origin) {
    const host = req.headers.host;
    if (!host || new URL(origin).host !== host) throw new DomainError(403, "origin_mismatch");
  }
}

async function handle(svc: AppService, req: IncomingMessage, res: ServerResponse, requestId: string) {
  const url = new URL(req.url ?? "/", "http://localhost");
  const path = url.pathname;
  const method = req.method ?? "GET";
  const seg = path.split("/").filter(Boolean);

  // ---- 認証
  if (path === "/auth/start" && method === "GET") {
    return json(res, 200, { url: "/auth/callback" });
  }
  if (path === "/auth/callback" && method === "GET") {
    const code = url.searchParams.get("code");
    if (!code) throw new DomainError(400, "code_required");
    const login = svc.loginWithCode(code);
    res.writeHead(200, {
      "content-type": "application/json; charset=utf-8",
      "set-cookie": `__Host-session=${login.sessionToken}; Path=/; Secure; HttpOnly; SameSite=Lax`,
    });
    return res.end(JSON.stringify({
      principal: { id: login.principal.id, email: login.principal.emailNormalized },
      csrfToken: login.csrfToken,
    }));
  }
  if (path === "/auth/logout" && method === "POST") {
    const auth = requireAuth(svc, req);
    requireCsrf(req, auth.session.csrfToken);
    svc.logout(auth.token);
    res.writeHead(204);
    return res.end();
  }

  // ---- 配布（GET/HEAD は CSRF 対象外だが認可は同一判定）
  if (seg[0] === "v1" && seg[1] === "deliveries" && seg.length === 6 &&
      (method === "GET" || method === "HEAD")) {
    const grantId = seg[2];
    const versionId = seg[4];
    const kind = seg[5];
    if (kind !== "preview" && kind !== "download") throw new DomainError(404, "not_found");
    let range: { start: number; end: number } | undefined;
    const rangeHeader = req.headers.range;
    if (rangeHeader) {
      const m = /^bytes=(\d+)-(\d*)$/.exec(rangeHeader);
      if (!m) {
        res.writeHead(416, { "content-range": "bytes */*" });
        return res.end();
      }
      range = { start: Number(m[1]), end: m[2] === "" ? Number.MAX_SAFE_INTEGER : Number(m[2]) };
    }
    const token = sessionToken(req) ?? "";
    const result = svc.deliver(token, grantId, versionId,
      kind === "preview" ? "preview" : "download_original",
      url.searchParams.get("purpose") ?? undefined, range);
    if (!result.allow) {
      if (result.reason === "range_not_satisfiable") {
        res.writeHead(416, { "content-range": "bytes */*" });
        return res.end();
      }
      // 未許可・別受取人・別組織は同じ 404
      return err(res, 404, "not_found", requestId);
    }
    const headers: Record<string, string> = {
      "cache-control": "private, no-store",
      "x-content-type-options": "nosniff",
      "content-type": result.mediaType,
      "content-length": String(result.bytes.byteLength),
    };
    if (result.contentRange) headers["content-range"] = result.contentRange;
    if (kind === "download")
      headers["content-disposition"] = `attachment; filename="${sanitizeFilename(result.filename)}"`;
    res.writeHead(result.status, headers);
    if (method === "HEAD") return res.end();
    return res.end(Buffer.from(result.bytes));
  }
  if (path === "/v1/me/deliveries" && method === "GET") {
    const auth = requireAuth(svc, req);
    return json(res, 200, svc.listDeliveries(auth.principal.id));
  }

  // ---- ここからは認証 + CSRF 必須
  const isWrite = method !== "GET" && method !== "HEAD";
  const auth = requireAuth(svc, req);
  if (isWrite) requireCsrf(req, auth.session.csrfToken);
  const actor = auth.principal.id;

  if (path === "/v1/ips" && method === "POST") {
    const body = await readJson(req);
    const orgId = String(body.orgId ?? "");
    // org_admin のみ（素材閲覧権限は含めないが IP 作成は管理操作）
    const ips = svc.createIpAsAdmin(actor, orgId, String(body.name ?? ""));
    return json(res, 201, ips);
  }
  if (path === "/v1/ips" && method === "GET") {
    const orgId = url.searchParams.get("orgId") ?? "";
    return json(res, 200, svc.listIpsForActor(actor, orgId));
  }
  if (seg[0] === "v1" && seg[1] === "ips" && seg[3] === "assets" && method === "POST") {
    const body = await readJson(req);
    const asset = svc.createAsset(actor, String(body.orgId ?? ""), seg[2], String(body.title ?? ""));
    return json(res, 201, asset);
  }
  if (seg[0] === "v1" && seg[1] === "ips" && seg[3] === "assets" && method === "GET") {
    const orgId = url.searchParams.get("orgId") ?? "";
    svc.requireAnyIpRole(actor, orgId, seg[2]);
    return json(res, 200, svc.listAssets(orgId, seg[2]));
  }
  if (seg[0] === "v1" && seg[1] === "ips" && seg[3] === "grants" && method === "GET") {
    const orgId = url.searchParams.get("orgId") ?? "";
    svc.requireAnyIpRole(actor, orgId, seg[2]);
    return json(res, 200, svc.listGrants(orgId, seg[2]));
  }
  if (seg[0] === "v1" && seg[1] === "ips" && seg[3] === "audit" && method === "GET") {
    const orgId = url.searchParams.get("orgId") ?? "";
    svc.requireAnyIpRole(actor, orgId, seg[2]);
    return json(res, 200, svc.listAudit(orgId, seg[2]));
  }
  if (seg[0] === "v1" && seg[1] === "assets" && seg[3] === "versions" && method === "POST") {
    const asset = svc.findAssetOr404(seg[2]);
    const body = await readJson(req);
    const key = req.headers["idempotency-key"];
    if (!key || Array.isArray(key)) throw new DomainError(400, "idempotency_key_required");
    const v = svc.reserveVersion(actor, asset.orgId, asset.ipId, asset.id, {
      filename: String(body.filename ?? ""),
      size: Number(body.size ?? 0),
      mediaType: String(body.mediaType ?? ""),
    }, key);
    return json(res, 201, sanitizeVersion(v));
  }
  if (seg[0] === "v1" && seg[1] === "assets" && seg[3] === "versions" && method === "GET") {
    const asset = svc.findAssetOr404(seg[2]);
    svc.requireAnyIpRole(actor, asset.orgId, asset.ipId);
    return json(res, 200, svc.listVersions(asset.orgId, asset.ipId, asset.id).map(sanitizeVersion));
  }
  if (seg[0] === "v1" && seg[1] === "versions" && seg[3] === "source" && method === "PUT") {
    const data = await readBody(req);
    const r = svc.uploadSource(actor, seg[2], data);
    return json(res, 202, r);
  }
  if (seg[0] === "v1" && seg[1] === "versions" && seg[3] === "approvals" && method === "POST") {
    const body = await readJson(req);
    const ifMatch = req.headers["if-match"];
    const rev = Number(ifMatch ?? NaN);
    if (!Number.isFinite(rev)) throw new DomainError(400, "if_match_required");
    if (body.decision === "reject") {
      const v = svc.rejectVersion(actor, seg[2], rev);
      return json(res, 200, sanitizeVersion(v));
    }
    const v = svc.approveVersion(actor, seg[2], {
      purposes: (body.purposes as string[]) ?? [],
      allowOriginal: Boolean(body.allowOriginal),
      embargoAt: parseIso(body.embargoAt),
      latestEndAt: parseIso(body.latestEndAt),
    }, rev);
    return json(res, 200, sanitizeVersion(v));
  }
  if (seg[0] === "v1" && seg[1] === "versions" && seg[3] === "suspend" && method === "POST") {
    const v = svc.suspendVersion(actor, seg[2]);
    return json(res, 200, sanitizeVersion(v));
  }
  if (path === "/v1/invitations" && method === "POST") {
    const body = await readJson(req);
    const inv = svc.createInvitation(actor, String(body.orgId ?? ""), String(body.ipId ?? ""), String(body.email ?? ""));
    return json(res, 201, inv);
  }
  if (path === "/v1/invitations/claim" && method === "POST") {
    const body = await readJson(req);
    const inv = svc.claimInvitation(actor, String(body.token ?? ""));
    return json(res, 200, { id: inv.id, boundPrincipalId: inv.boundPrincipalId });
  }
  if (path === "/v1/grants" && method === "POST") {
    const body = await readJson(req);
    const g = svc.createGrant(actor, String(body.orgId ?? ""), String(body.ipId ?? ""), {
      recipientId: (body.recipientId as string) ?? null,
      invitationId: (body.invitationId as string) ?? null,
      purpose: String(body.purpose ?? ""),
      startAt: parseIso(body.startAt) ?? 0,
      endAt: parseIso(body.endAt) ?? 0,
      items: (body.items as Array<{ versionId: string; allowPreview: boolean; allowOriginal: boolean }>) ?? [],
    });
    return json(res, 201, g);
  }
  if (seg[0] === "v1" && seg[1] === "grants" && seg[3] === "revoke" && method === "POST") {
    svc.revokeGrant(actor, seg[2]);
    res.writeHead(204);
    return res.end();
  }

  throw new DomainError(404, "not_found");
}
