// P0-4 + サービス受入: 隔離・Queue・Blob の契約と、版ライフサイクル（設計 第6章・第7章）
import { test } from "node:test";
import assert from "node:assert/strict";
import { AppService } from "../src/application/service.ts";
import { MemoryMetadataStore } from "../src/adapters/memory-store.ts";
import { SqliteMetadataStore } from "../src/adapters/sqlite-store.ts";
import {
  FakeIdP, FakeIds, FakeInspector, FakePreviewRenderer,
  FixedClock, MemoryBlobStore, MemoryJobQueue,
} from "../src/adapters/fakes.ts";
import { DomainError } from "../src/application/ports.ts";

const NOW = 1_700_000_000_000;
const JPEG = new Uint8Array([0xff, 0xd8, 0xff, 1, 2, 3]);

export function makeService(storeKind: "memory" | "sqlite" = "memory") {
  const store = storeKind === "memory" ? new MemoryMetadataStore() : new SqliteMetadataStore();
  const clock = new FixedClock(NOW);
  const ids = new FakeIds();
  const idp = new FakeIdP();
  const inspector = new FakeInspector("clean");
  const blobs = new MemoryBlobStore();
  const queue = new MemoryJobQueue();
  const logs: string[] = [];
  const svc = new AppService({
    store, blobs, clock, ids, idp, inspector,
    renderer: new FakePreviewRenderer(), queue,
    config: {
      maxUploadBytes: 1024, // 合成テストは小さい上限で再現（設計 第1章）
      allowedMediaTypes: ["image/jpeg", "image/png"],
      sessionTtlMs: 3_600_000,
      invitationTtlMs: 86_400_000,
      leaseMs: 10_000,
      maxJobAttempts: 5,
    },
    log: (line) => logs.push(line),
  });
  // 組織とロール
  store.insertOrg("org-1", "Org");
  svc.seedIp("org-1", "ip-1", "IP1");
  svc.seedIp("org-1", "ip-2", "IP2");
  idp.registerCode("code-editor", "sub-editor", "editor@example.com");
  idp.registerCode("code-approver", "sub-approver", "approver@example.com");
  idp.registerCode("code-dist", "sub-dist", "dist@example.com");
  idp.registerCode("code-a", "sub-a", "a@example.com");
  idp.registerCode("code-b", "sub-b", "b@example.com");
  const editor = svc.loginWithCode("code-editor");
  const approver = svc.loginWithCode("code-approver");
  const dist = svc.loginWithCode("code-dist");
  const guestA = svc.loginWithCode("code-a");
  const guestB = svc.loginWithCode("code-b");
  store.addIpRole("org-1", "ip-1", editor.principal.id, "ip_editor");
  store.addIpRole("org-1", "ip-1", approver.principal.id, "ip_approver");
  store.addIpRole("org-1", "ip-1", dist.principal.id, "ip_distributor");
  return { svc, store, clock, ids, idp, inspector, blobs, queue, logs, editor, approver, dist, guestA, guestB };
}

function uploadAndProcess(env: ReturnType<typeof makeService>, title = "素材") {
  const asset = env.svc.createAsset(env.editor.principal.id, "org-1", "ip-1", title);
  const v = env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id,
    { filename: "a.jpg", size: JPEG.byteLength, mediaType: "image/jpeg" }, `key-${title}-${Math.random()}`);
  env.svc.uploadSource(env.editor.principal.id, v.id, JPEG);
  env.svc.processDueJobs();
  return env.store.findVersion(v.id)!;
}

test("service: アップロード→検査Clean→承認→配布まで通る（縦断の土台）", () => {
  const env = makeService();
  const v = uploadAndProcess(env);
  assert.equal(v.status, "review_ready");
  assert.equal(v.inspection, "clean");
  assert.ok(v.safeOriginalKey && v.previewKey && v.quarantineKey);
  assert.notEqual(v.safeOriginalKey, v.quarantineKey);
  const approved = env.svc.approveVersion(env.approver.principal.id, v.id,
    { purposes: ["production"], allowOriginal: true, embargoAt: null, latestEndAt: null }, v.rev);
  assert.equal(approved.status, "approved");
});

test("service: 自己承認は拒否される", () => {
  const env = makeService();
  const asset = env.svc.createAsset(env.editor.principal.id, "org-1", "ip-1", "素材");
  const v = env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id,
    { filename: "a.jpg", size: JPEG.byteLength, mediaType: "image/jpeg" }, "k-self");
  env.svc.uploadSource(env.editor.principal.id, v.id, JPEG);
  env.svc.processDueJobs();
  const cur = env.store.findVersion(v.id)!;
  // editor に approver ロールを足しても、作成者本人は承認できない
  env.store.addIpRole("org-1", "ip-1", env.editor.principal.id, "ip_approver");
  assert.throws(
    () => env.svc.approveVersion(env.editor.principal.id, v.id,
      { purposes: ["production"], allowOriginal: true, embargoAt: null, latestEndAt: null }, cur.rev),
    (e: unknown) => e instanceof DomainError && e.code === "self_approval",
  );
});

test("service: 未検査の版は承認できない", () => {
  const env = makeService();
  const asset = env.svc.createAsset(env.editor.principal.id, "org-1", "ip-1", "素材");
  const v = env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id,
    { filename: "a.jpg", size: JPEG.byteLength, mediaType: "image/jpeg" }, "k-uninsp");
  assert.throws(
    () => env.svc.approveVersion(env.approver.principal.id, v.id,
      { purposes: ["production"], allowOriginal: true, embargoAt: null, latestEndAt: null }, v.rev),
    (e: unknown) => e instanceof DomainError,
  );
});

test("service: サイズ上限超過は413、非対応形式は415", () => {
  const env = makeService();
  const asset = env.svc.createAsset(env.editor.principal.id, "org-1", "ip-1", "素材");
  const v1 = env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id,
    { filename: "big.jpg", size: 2048, mediaType: "image/jpeg" }, "k-big");
  assert.throws(
    () => env.svc.uploadSource(env.editor.principal.id, v1.id, new Uint8Array(2048)),
    (e: unknown) => e instanceof DomainError && e.status === 413,
  );
  const v2 = env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id,
    { filename: "a.psd", size: 10, mediaType: "image/vnd.adobe.photoshop" }, "k-psd");
  assert.throws(
    () => env.svc.uploadSource(env.editor.principal.id, v2.id, new Uint8Array(10)),
    (e: unknown) => e instanceof DomainError && e.status === 415,
  );
});

test("service: 検査 Unknown の版は提供不可のまま残る", () => {
  const env = makeService();
  env.inspector.set("unknown");
  const v = uploadAndProcess(env);
  assert.equal(v.inspection, "unknown");
  assert.notEqual(v.status, "approved");
  assert.equal(v.safeOriginalKey, null); // 安全な原本として公開されていない
});

test("service: 検査 Blocked の版は blocked になる", () => {
  const env = makeService();
  env.inspector.set("blocked");
  const v = uploadAndProcess(env);
  assert.equal(v.status, "blocked");
  assert.equal(v.inspection, "blocked");
});

test("service: 同一 import の job を二重に処理しても版は1つ、完了後の再実行は変化0", () => {
  const env = makeService();
  const v = uploadAndProcess(env);
  const before = env.store.findVersion(v.id)!;
  env.svc.processDueJobs();
  env.svc.processDueJobs();
  const after = env.store.findVersion(v.id)!;
  assert.deepEqual(after, before);
  assert.equal(env.store.listVersions("org-1", "ip-1", before.assetId).length, 1);
});

test("service: 冪等キー同一・本文違いは409、同一本文は元の結果を返す", () => {
  const env = makeService();
  const asset = env.svc.createAsset(env.editor.principal.id, "org-1", "ip-1", "素材");
  const payload = { filename: "a.jpg", size: 6, mediaType: "image/jpeg" };
  const v1 = env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id, payload, "dup-key");
  const v2 = env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id, payload, "dup-key");
  assert.equal(v1.id, v2.id);
  assert.throws(
    () => env.svc.reserveVersion(env.editor.principal.id, "org-1", "ip-1", asset.id,
      { ...payload, filename: "b.jpg" }, "dup-key"),
    (e: unknown) => e instanceof DomainError && e.status === 409,
  );
});

test("service: If-Match rev 不一致の承認は409", () => {
  const env = makeService();
  const v = uploadAndProcess(env);
  assert.throws(
    () => env.svc.approveVersion(env.approver.principal.id, v.id,
      { purposes: ["production"], allowOriginal: true, embargoAt: null, latestEndAt: null }, v.rev + 99),
    (e: unknown) => e instanceof DomainError && e.status === 409,
  );
});

test("service: DB停止時は原本が配信されない（sqlite）", () => {
  const env = makeService("sqlite");
  const v = uploadAndProcess(env);
  const approved = env.svc.approveVersion(env.approver.principal.id, v.id,
    { purposes: ["production"], allowOriginal: true, embargoAt: null, latestEndAt: null }, v.rev);
  const grant = env.svc.createGrant(env.dist.principal.id, "org-1", "ip-1", {
    recipientId: env.guestA.principal.id, purpose: "production",
    startAt: NOW - 1000, endAt: NOW + 100_000,
    items: [{ versionId: approved.id, allowPreview: true, allowOriginal: true }],
  });
  (env.store as SqliteMetadataStore).setAvailable(false);
  assert.throws(() =>
    env.svc.deliver(env.guestA.sessionToken, grant.id, approved.id, "download_original"));
  (env.store as SqliteMetadataStore).setAvailable(true);
  const ok = env.svc.deliver(env.guestA.sessionToken, grant.id, approved.id, "download_original");
  assert.equal(ok.allow, true);
});

test("service: バックアップ復元で取消と停止が巻き戻らない", () => {
  const env = makeService();
  const v = uploadAndProcess(env);
  const approved = env.svc.approveVersion(env.approver.principal.id, v.id,
    { purposes: ["production"], allowOriginal: true, embargoAt: null, latestEndAt: null }, v.rev);
  const grant = env.svc.createGrant(env.dist.principal.id, "org-1", "ip-1", {
    recipientId: env.guestA.principal.id, purpose: "production",
    startAt: NOW - 1000, endAt: NOW + 100_000,
    items: [{ versionId: approved.id, allowPreview: true, allowOriginal: true }],
  });
  const backup = env.svc.backup();
  env.svc.revokeGrant(env.dist.principal.id, grant.id);
  env.svc.suspendVersion(env.approver.principal.id, approved.id);
  env.svc.restoreBackup(backup);
  const g = env.store.getGrant(grant.id)!;
  assert.equal(g.state, "revoked");
  assert.equal(env.store.findVersion(approved.id)!.status, "suspended");
  const d = env.svc.deliver(env.guestA.sessionToken, grant.id, approved.id, "download_original");
  assert.equal(d.allow, false);
});
