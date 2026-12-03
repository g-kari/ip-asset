// P0-2: D1相当と fake で同じリポジトリ契約テスト（設計 第7章 P0 第2項）
// - 組織・IPの誤紐付け拒否（複合キーの整合性）
// - 更新競合で監査/outboxの片側成功なし（原子性・ロールバック）
// - 同一冪等キーの並行受付が1件、異なる本文は呼び出し側で409にできる材料
// - lease 切れで旧ワーカーは確定不可（P0-4 と共有する契約）
import { test } from "node:test";
import assert from "node:assert/strict";
import type { MetadataStore, VersionRow } from "../src/application/store.ts";
import { MemoryMetadataStore } from "../src/adapters/memory-store.ts";
import { SqliteMetadataStore } from "../src/adapters/sqlite-store.ts";

const factories: Array<[string, () => MetadataStore]> = [
  ["memory", () => new MemoryMetadataStore()],
  ["sqlite", () => new SqliteMetadataStore()],
];

function seedVersion(store: MetadataStore): VersionRow {
  store.insertOrg("org-1", "Org");
  store.insertIp("org-1", "ip-1", "IP1", "active");
  store.insertIp("org-1", "ip-2", "IP2", "active");
  store.insertAsset("org-1", "ip-1", "asset-1", "Asset");
  const v: VersionRow = {
    id: "ver-1",
    orgId: "org-1",
    ipId: "ip-1",
    assetId: "asset-1",
    versionNo: 1,
    status: "reserved",
    inspection: "pending",
    approvalId: null,
    creator: "editor-1",
    rev: 1,
    quarantineKey: null,
    safeOriginalKey: null,
    previewKey: null,
    sha256: null,
    size: null,
    mediaType: null,
    sourceKind: "upload",
    filename: null,
  };
  store.insertVersion(v);
  return v;
}

for (const [label, make] of factories) {
  test(`store(${label}): 別IPに紐付けた版は取得できない（誤紐付け拒否）`, () => {
    const s = make();
    seedVersion(s);
    assert.equal(s.getVersion("org-1", "ip-2", "ver-1"), null);
    assert.equal(s.getVersion("org-2", "ip-1", "ver-1"), null);
    assert.ok(s.getVersion("org-1", "ip-1", "ver-1"));
    // 別 org/ip の asset としても見えない
    assert.equal(s.getAsset("org-1", "ip-2", "asset-1"), null);
  });

  test(`store(${label}): rev競合では後勝ち更新ができない`, () => {
    const s = make();
    seedVersion(s);
    assert.equal(s.updateVersionIfRev("ver-1", 1, { status: "quarantine", rev: 2 }), true);
    // 古い rev での更新は競合として失敗
    assert.equal(s.updateVersionIfRev("ver-1", 1, { status: "approved", rev: 2 }), false);
    assert.equal(s.getVersion("org-1", "ip-1", "ver-1")!.status, "quarantine");
  });

  test(`store(${label}): tx 内で例外が起きると監査/outbox/状態変更が全部ロールバック`, () => {
    const s = make();
    seedVersion(s);
    assert.throws(() =>
      s.tx(() => {
        s.updateVersionIfRev("ver-1", 1, { status: "approved", rev: 2 });
        s.insertAudit({
          eventId: "evt-1", orgId: "org-1", actorId: "a", action: "approve",
          targetType: "version", targetId: "ver-1", outcome: "ok",
          reasonCode: null, requestId: "req-1", eventAt: 1000,
        });
        s.insertOutbox({
          id: "ob-1", action: "notify", aggregateId: "ver-1", stage: "approved",
          readyAt: 1000, sentAt: null,
        });
        throw new Error("boom");
      }),
    );
    assert.equal(s.getVersion("org-1", "ip-1", "ver-1")!.status, "reserved");
    assert.equal(s.listAudit("org-1").length, 0);
    assert.equal(s.listOutbox().length, 0);
  });

  test(`store(${label}): outbox の UNIQUE(action, aggregate, stage) が重複を Conflict にする`, () => {
    const s = make();
    const row = {
      id: "ob-1", action: "notify", aggregateId: "ver-1", stage: "approved",
      readyAt: 1000, sentAt: null,
    };
    s.insertOutbox(row);
    assert.throws(() => s.insertOutbox({ ...row, id: "ob-2" }));
  });

  test(`store(${label}): 冪等キーは同一キーで1件、本文ハッシュを保持する`, () => {
    const s = make();
    s.putIdempotency("org-1", "actor-1", "POST /v1/assets/x/versions", "key-1", "sha-a", "ver-1", 9999);
    const got = s.getIdempotency("org-1", "actor-1", "POST /v1/assets/x/versions", "key-1");
    assert.equal(got?.bodySha256, "sha-a");
    assert.equal(got?.resultRef, "ver-1");
    // 別 actor / 別 route では見えない
    assert.equal(s.getIdempotency("org-1", "actor-2", "POST /v1/assets/x/versions", "key-1"), null);
  });

  test(`store(${label}): job の lease は1ワーカーだけ、lease切れ後は旧ワーカーが確定できない`, () => {
    const s = make();
    seedVersion(s);
    s.insertImport({ id: "imp-1", orgId: "org-1", ipId: "ip-1", versionId: "ver-1", state: "queued", errorCode: null });
    s.insertJob({
      id: "job-1", importId: "imp-1", stage: "scan", state: "queued",
      attempts: 0, leaseToken: null, leaseUntil: null, nextAt: 0,
    });
    assert.equal(s.leaseJobIfFree("job-1", "tok-old", 1000, 0), true);
    assert.equal(s.leaseJobIfFree("job-1", "tok-new", 2000, 500), false); // lease 有効中
    assert.equal(s.leaseJobIfFree("job-1", "tok-new", 3000, 1500), true); // lease 切れ後
    // 旧ワーカーは確定できない
    assert.equal(s.finishJobIfLease("job-1", "tok-old", "done"), false);
    assert.equal(s.finishJobIfLease("job-1", "tok-new", "done"), true);
    // 同一 import/stage の job は重複登録できない
    assert.throws(() =>
      s.insertJob({
        id: "job-2", importId: "imp-1", stage: "scan", state: "queued",
        attempts: 0, leaseToken: null, leaseUntil: null, nextAt: 0,
      }),
    );
  });

  test(`store(${label}): 招待 claim は単回だけ成功する`, () => {
    const s = make();
    s.insertInvitation({
      id: "inv-1", tokenHash: "hash-1", emailNormalized: "a@example.com",
      boundPrincipalId: null, expiresAt: 5000, claimedAt: null, revokedAt: null,
    });
    assert.equal(s.claimInvitationIfUnclaimed("inv-1", "p-1", 1000), true);
    assert.equal(s.claimInvitationIfUnclaimed("inv-1", "p-2", 1001), false);
    assert.equal(s.getInvitation("inv-1")!.boundPrincipalId, "p-1");
  });

  test(`store(${label}): grant 取消は active のときだけ効き、snapshot に反映される`, () => {
    const s = make();
    seedVersion(s);
    s.insertApproval({
      id: "appr-1", orgId: "org-1", ipId: "ip-1", versionId: "ver-1",
      approver: "appr-user", allowOriginal: true, purposeCodes: ["production"],
      embargoAt: null, latestEndAt: null, createdAt: 100,
    });
    s.updateVersionIfRev("ver-1", 1, { status: "approved", inspection: "clean", approvalId: "appr-1", rev: 2 });
    s.insertGrant({
      id: "grant-1", orgId: "org-1", ipId: "ip-1", recipientId: "p-1",
      invitationId: null, effectiveRecipientId: "p-1", purpose: "production",
      startAt: 0, endAt: 9999, state: "active", revokedAt: null, rev: 1, createdBy: "dist-1",
      items: [{ versionId: "ver-1", allowPreview: true, allowOriginal: true }],
    });
    const snap = s.deliverySnapshot("grant-1", "ver-1");
    assert.equal(snap.grant?.effectiveRecipientId, "p-1");
    assert.equal(snap.version?.status, "approved");
    assert.equal(snap.approval?.allowOriginal, true);
    assert.equal(s.revokeGrantIfActive("grant-1", 2000), true);
    assert.equal(s.revokeGrantIfActive("grant-1", 2001), false);
    assert.equal(s.deliverySnapshot("grant-1", "ver-1").grant?.state, "revoked");
  });
}
