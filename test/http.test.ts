// P0-3: Fake IdP→招待→一覧→プレビュー→原本→取消を合成A/BでHTTP統合（設計 第7章 P0 第3項）
// GET/HEAD/Range の認可同一、ログにトークン/URLなし、取消後再リクエスト拒否、
// 閲覧限定に原本0バイト、招待の失敗系（別発行元・期限切れ・再利用）。
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { makeService } from "./service.test.ts";
import { createApp } from "../src/http/app.ts";

const env = makeService();
const server = createApp(env.svc);
let base = "";
const logs = env.logs;

before(async () => {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address() as { port: number };
  base = `http://127.0.0.1:${addr.port}`;
});
after(() => server.close());

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 1, 2, 3]);

interface Client { cookie: string; csrf: string; id: string }
const CODE_MAP: Record<string, [string, string]> = {
  "code-editor": ["sub-editor", "editor@example.com"],
  "code-approver": ["sub-approver", "approver@example.com"],
  "code-dist": ["sub-dist", "dist@example.com"],
  "code-a": ["sub-a", "a@example.com"],
  "code-b": ["sub-b", "b@example.com"],
};
let loginSeq = 0;
async function login(baseCode: string): Promise<Client> {
  // 認可コードは一回だけ消費されるので、ログインのたびに新しいコードを登録する
  const [sub, email] = CODE_MAP[baseCode];
  const code = `${baseCode}-${++loginSeq}`;
  env.idp.registerCode(code, sub, email);
  const res = await fetch(`${base}/auth/callback?code=${code}`);
  assert.equal(res.status, 200);
  const body = (await res.json()) as { principal: { id: string }; csrfToken: string };
  const setCookie = res.headers.get("set-cookie") ?? "";
  const cookie = setCookie.split(";")[0];
  assert.ok(cookie.startsWith("__Host-session="));
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Lax/);
  assert.match(setCookie, /Path=\//);
  return { cookie, csrf: body.csrfToken, id: body.principal.id };
}
async function call(client: Client | null, method: string, path: string, opts: {
  body?: unknown; raw?: Uint8Array; headers?: Record<string, string>; csrf?: boolean;
} = {}) {
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (client) headers.cookie = client.cookie;
  if (client && method !== "GET" && method !== "HEAD" && opts.csrf !== false)
    headers["x-csrf-token"] = client.csrf;
  let body: BodyInit | undefined;
  if (opts.raw) body = opts.raw as BodyInit;
  else if (opts.body !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  return fetch(`${base}${path}`, { method, headers, body });
}

test("http統合: 招待→claim→一覧→プレビュー→原本→取消（合成A/B）", async () => {
  const editor = await login("code-editor");
  const approver = await login("code-approver");
  const dist = await login("code-dist");
  const guestA = await login("code-a");
  const guestB = await login("code-b");

  // 資産と v1, v2 を作り、両方承認する
  const assetRes = await call(editor, "POST", "/v1/ips/ip-1/assets", { body: { orgId: "org-1", title: "キービジュアル" } });
  assert.equal(assetRes.status, 201);
  const asset = (await assetRes.json()) as { id: string };

  async function makeApprovedVersion(key: string) {
    const vRes = await call(editor, "POST", `/v1/assets/${asset.id}/versions`, {
      body: { filename: "kv.jpg", size: JPEG.byteLength, mediaType: "image/jpeg" },
      headers: { "idempotency-key": key },
    });
    assert.equal(vRes.status, 201);
    const v = (await vRes.json()) as { id: string; rev: number };
    const up = await call(editor, "PUT", `/v1/versions/${v.id}/source`, { raw: JPEG });
    assert.equal(up.status, 202);
    env.svc.processDueJobs();
    const cur = env.store.findVersion(v.id)!;
    const ap = await call(approver, "POST", `/v1/versions/${v.id}/approvals`, {
      body: { decision: "approve", purposes: ["production", "press"], allowOriginal: true, embargoAt: null, latestEndAt: null },
      headers: { "if-match": String(cur.rev) },
    });
    assert.equal(ap.status, 200);
    return v.id;
  }
  const v1 = await makeApprovedVersion("http-v1");
  const v2 = await makeApprovedVersion("http-v2");

  // A: v2 の原本+プレビュー（v1 は含めない）
  const grantARes = await call(dist, "POST", "/v1/grants", {
    body: {
      orgId: "org-1", ipId: "ip-1", recipientId: guestA.id, purpose: "production",
      startAt: "2023-11-14T22:00:00.000Z", endAt: "2023-11-15T00:00:00.000Z",
      items: [{ versionId: v2, allowPreview: true, allowOriginal: true }],
    },
  });
  assert.equal(grantARes.status, 201);
  const grantA = (await grantARes.json()) as { id: string };

  // B: 招待→claim→プレビューのみの grant
  const invRes = await call(dist, "POST", "/v1/invitations", {
    body: { orgId: "org-1", ipId: "ip-1", email: "b@example.com" },
  });
  assert.equal(invRes.status, 201);
  const inv = (await invRes.json()) as { id: string; token: string };
  const claimRes = await call(guestB, "POST", "/v1/invitations/claim", { body: { token: inv.token } });
  assert.equal(claimRes.status, 200);
  const grantBRes = await call(dist, "POST", "/v1/grants", {
    body: {
      orgId: "org-1", ipId: "ip-1", invitationId: inv.id, purpose: "press",
      startAt: "2023-11-14T22:00:00.000Z", endAt: "2023-11-15T00:00:00.000Z",
      items: [{ versionId: v2, allowPreview: true, allowOriginal: false }],
    },
  });
  assert.equal(grantBRes.status, 201);
  const grantB = (await grantBRes.json()) as { id: string };

  // 一覧は自分の配布だけ
  const listA = (await (await call(guestA, "GET", "/v1/me/deliveries")).json()) as Array<{ grantId: string }>;
  assert.deepEqual(listA.map((d) => d.grantId), [grantA.id]);
  const listB = (await (await call(guestB, "GET", "/v1/me/deliveries")).json()) as Array<{ grantId: string }>;
  assert.deepEqual(listB.map((d) => d.grantId), [grantB.id]);

  const dl = (c: Client, g: string, v: string, kind: string, method = "GET", headers?: Record<string, string>) =>
    call(c, method, `/v1/deliveries/${g}/items/${v}/${kind}`, { headers });

  // A: v2 原本 200（バイト一致）、キャッシュ禁止ヘッダ
  const aDown = await dl(guestA, grantA.id, v2, "download");
  assert.equal(aDown.status, 200);
  assert.equal(aDown.headers.get("cache-control"), "private, no-store");
  assert.equal(aDown.headers.get("x-content-type-options"), "nosniff");
  assert.match(aDown.headers.get("content-disposition") ?? "", /attachment/);
  assert.deepEqual(new Uint8Array(await aDown.arrayBuffer()), JPEG);
  // A: v1 は grant に無いので 404
  assert.equal((await dl(guestA, grantA.id, v1, "download")).status, 404);
  // A: HEAD も同じ認可で 200・本文なし
  const aHead = await dl(guestA, grantA.id, v2, "download", "HEAD");
  assert.equal(aHead.status, 200);
  assert.equal((await aHead.arrayBuffer()).byteLength, 0);
  // A: Range 単一区間 206
  const aRange = await dl(guestA, grantA.id, v2, "download", "GET", { range: "bytes=0-2" });
  assert.equal(aRange.status, 206);
  assert.equal(aRange.headers.get("content-range"), `bytes 0-2/${JPEG.byteLength}`);
  assert.deepEqual(new Uint8Array(await aRange.arrayBuffer()), JPEG.slice(0, 3));
  // A: 範囲外は 416
  assert.equal((await dl(guestA, grantA.id, v2, "download", "GET", { range: "bytes=99-100" })).status, 416);

  // B: プレビュー 200（派生バイトで原本と異なる）、原本は 404 で原本バイト 0
  const bPrev = await dl(guestB, grantB.id, v2, "preview");
  assert.equal(bPrev.status, 200);
  const bPrevBytes = new Uint8Array(await bPrev.arrayBuffer());
  assert.notDeepEqual(bPrevBytes, JPEG);
  const bDown = await dl(guestB, grantB.id, v2, "download");
  assert.equal(bDown.status, 404);
  const bDownBody = new Uint8Array(await bDown.arrayBuffer());
  assert.ok(!Buffer.from(bDownBody).equals(Buffer.from(JPEG)), "原本バイトが漏れていないこと");
  // B が A の grant を使うと 404（別受取人は同じ404）
  assert.equal((await dl(guestB, grantA.id, v2, "download")).status, 404);
  // 未ログインは 404
  assert.equal((await dl(null as unknown as Client, grantA.id, v2, "download")).status, 404);

  // 取消後は GET/HEAD/Range すべて拒否
  const revoke = await call(dist, "POST", `/v1/grants/${grantA.id}/revoke`);
  assert.equal(revoke.status, 204);
  assert.equal((await dl(guestA, grantA.id, v2, "download")).status, 404);
  assert.equal((await dl(guestA, grantA.id, v2, "download", "HEAD")).status, 404);
  assert.equal((await dl(guestA, grantA.id, v2, "download", "GET", { range: "bytes=0-2" })).status, 404);
  // 取消は冪等
  assert.equal((await call(dist, "POST", `/v1/grants/${grantA.id}/revoke`)).status, 204);

  // ログにトークンやセッションが残っていない
  for (const line of logs) {
    assert.ok(!line.includes(inv.token), "招待トークンがログにある");
    assert.ok(!line.includes(guestA.cookie), "セッションがログにある");
  }
});

test("http: CSRFトークンなしの更新操作は403", async () => {
  const editor = await login("code-editor");
  const res = await call(editor, "POST", "/v1/ips/ip-1/assets", {
    body: { orgId: "org-1", title: "x" }, csrf: false,
  });
  assert.equal(res.status, 403);
});

test("http: 招待の失敗系（再利用・期限切れ・別発行元）", async () => {
  const dist = await login("code-dist");
  const guestB = await login("code-b");
  // 再利用: 1回 claim した招待をもう一度
  const invRes = await call(dist, "POST", "/v1/invitations", {
    body: { orgId: "org-1", ipId: "ip-1", email: "b@example.com" },
  });
  const inv = (await invRes.json()) as { id: string; token: string };
  assert.equal((await call(guestB, "POST", "/v1/invitations/claim", { body: { token: inv.token } })).status, 200);
  assert.equal((await call(guestB, "POST", "/v1/invitations/claim", { body: { token: inv.token } })).status, 409);

  // 期限切れ: store に過去期限の招待を直接作る
  env.store.insertInvitation({
    id: "inv-expired", tokenHash: sha("expired-token"), emailNormalized: "b@example.com",
    boundPrincipalId: null, expiresAt: 1000, claimedAt: null, revokedAt: null,
  });
  assert.equal((await call(guestB, "POST", "/v1/invitations/claim", { body: { token: "expired-token" } })).status, 410);

  // 別発行元: 同じメールでも issuer が違う principal は claim できない
  env.store.insertPrincipal({
    id: "p-other-issuer", issuer: "https://other-idp.example", subject: "sub-b",
    emailNormalized: "b@example.com", status: "active",
  });
  env.store.insertSession({
    tokenHash: sha("other-session"), principalId: "p-other-issuer", csrfToken: "csrf-other",
    expiresAt: Date.now() + 10_000_000_000, revokedAt: null, authTime: 0,
  });
  const inv2Res = await call(dist, "POST", "/v1/invitations", {
    body: { orgId: "org-1", ipId: "ip-1", email: "b@example.com" },
  });
  const inv2 = (await inv2Res.json()) as { token: string };
  const res = await fetch(`${base}/v1/invitations/claim`, {
    method: "POST",
    headers: {
      cookie: "__Host-session=other-session", "x-csrf-token": "csrf-other",
      "content-type": "application/json",
    },
    body: JSON.stringify({ token: inv2.token }),
  });
  assert.equal(res.status, 403);
});

test("http: 管理側GETは担当IP内だけ（ips/assets/versions/grants/audit）", async () => {
  const editor = await login("code-editor");
  const ips = (await (await call(editor, "GET", "/v1/ips?orgId=org-1")).json()) as Array<{ id: string }>;
  assert.ok(ips.some((i) => i.id === "ip-1"));
  const assets = (await (await call(editor, "GET", "/v1/ips/ip-1/assets?orgId=org-1")).json()) as Array<{ id: string }>;
  assert.ok(assets.length >= 1);
  const versions = (await (await call(editor, "GET", `/v1/assets/${assets[0].id}/versions?orgId=org-1`)).json()) as Array<{ versionNo: number }>;
  assert.ok(versions.length >= 1);
  // 応答に blob キーや元のURLが含まれない
  const raw = JSON.stringify(versions);
  assert.ok(!raw.includes("quarantine/") && !raw.includes("safe/"));
  const audit = (await (await call(editor, "GET", "/v1/ips/ip-1/audit?orgId=org-1")).json()) as Array<{ action: string }>;
  assert.ok(audit.some((a) => a.action === "version.approve"));
  // ロールなしのゲストは管理GET不可
  const guestA = await login("code-a");
  assert.equal((await call(guestA, "GET", "/v1/ips/ip-1/assets?orgId=org-1")).status, 403);
});
