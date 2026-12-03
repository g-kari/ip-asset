// P0-1: delivery-policy のテーブル駆動テスト（設計 第7章 P0 第1項）
// 受入の核: A=承認済み v2 の原本のみ / B=許可された派生のみ / 別IP・別主体拒否 /
// 境界時刻ちょうどで拒否 / 未検査・停止は拒否 / 用途違いは拒否 / v3 追加で v2 不変。
import { test } from "node:test";
import assert from "node:assert/strict";
import { decideDelivery } from "../src/domain/delivery-policy.ts";
import type { DeliveryContext } from "../src/domain/types.ts";

const NOW = 1_700_000_000_000;
const START = NOW - 60_000;
const END = NOW + 60_000;

function baseCtx(over: Partial<DeliveryContext> = {}): DeliveryContext {
  return {
    now: NOW,
    principal: { id: "principal-a", status: "active" },
    session: { expiresAt: NOW + 3_600_000, revokedAt: null },
    version: {
      id: "ver-v2",
      orgId: "org-1",
      ipId: "ip-1",
      assetId: "asset-1",
      versionNo: 2,
      status: "approved",
      inspection: "clean",
      approvalId: "appr-1",
    },
    approval: {
      id: "appr-1",
      allowOriginal: true,
      purposeCodes: ["press", "production"],
      embargoAt: null,
      latestEndAt: null,
    },
    grant: {
      id: "grant-a",
      orgId: "org-1",
      ipId: "ip-1",
      effectiveRecipientId: "principal-a",
      purpose: "production",
      startAt: START,
      endAt: END,
      state: "active",
      items: [{ versionId: "ver-v2", allowPreview: true, allowOriginal: true }],
    },
    purpose: "production",
    operation: "download_original",
    ...over,
  };
}

const cases: Array<{
  name: string;
  ctx: DeliveryContext;
  expect: "allow" | string;
}> = [
  { name: "A: 承認済みv2の原本を期間内に取得可", ctx: baseCtx(), expect: "allow" },
  {
    name: "A: プレビューも可",
    ctx: baseCtx({ operation: "preview" }),
    expect: "allow",
  },
  {
    name: "B: 派生(preview)のみ許可された宛先はプレビュー可",
    ctx: baseCtx({
      principal: { id: "principal-b", status: "active" },
      purpose: "press",
      operation: "preview",
      grant: {
        ...baseCtx().grant!,
        id: "grant-b",
        effectiveRecipientId: "principal-b",
        purpose: "press",
        items: [{ versionId: "ver-v2", allowPreview: true, allowOriginal: false }],
      },
    }),
    expect: "allow",
  },
  {
    name: "B: 派生のみの宛先が原本を要求すると拒否",
    ctx: baseCtx({
      principal: { id: "principal-b", status: "active" },
      purpose: "press",
      operation: "download_original",
      grant: {
        ...baseCtx().grant!,
        id: "grant-b",
        effectiveRecipientId: "principal-b",
        purpose: "press",
        items: [{ versionId: "ver-v2", allowPreview: true, allowOriginal: false }],
      },
    }),
    expect: "operation_not_allowed",
  },
  {
    name: "別主体（grantの宛先でない）は拒否",
    ctx: baseCtx({ principal: { id: "principal-x", status: "active" } }),
    expect: "not_recipient",
  },
  {
    name: "別IPの素材は grant があっても拒否（itemに無い版）",
    ctx: baseCtx({
      version: {
        ...baseCtx().version!,
        id: "ver-other-ip",
        ipId: "ip-2",
      },
    }),
    expect: "item_not_in_grant",
  },
  {
    name: "開始ちょうど (now == start) は許可（start <= now）",
    ctx: baseCtx({ now: START }),
    expect: "allow",
  },
  {
    name: "終了ちょうど (now == end) は拒否（now < end が条件）",
    ctx: baseCtx({ now: END }),
    expect: "grant_expired",
  },
  {
    name: "開始前は拒否",
    ctx: baseCtx({ now: START - 1 }),
    expect: "grant_not_started",
  },
  {
    name: "取消済み grant は拒否",
    ctx: baseCtx({
      grant: { ...baseCtx().grant!, state: "revoked" },
    }),
    expect: "grant_revoked",
  },
  {
    name: "未検査 (pending) の版は拒否",
    ctx: baseCtx({
      version: { ...baseCtx().version!, inspection: "pending", status: "review_ready" },
    }),
    expect: "version_not_approved",
  },
  {
    name: "検査不明 (unknown) の版は拒否",
    ctx: baseCtx({
      version: { ...baseCtx().version!, inspection: "unknown" },
    }),
    expect: "inspection_not_clean",
  },
  {
    name: "検査 blocked の版は拒否",
    ctx: baseCtx({
      version: { ...baseCtx().version!, inspection: "blocked", status: "blocked" },
    }),
    expect: "version_not_approved",
  },
  {
    name: "停止 (suspended) の版は拒否",
    ctx: baseCtx({
      version: { ...baseCtx().version!, status: "suspended" },
    }),
    expect: "version_suspended",
  },
  {
    name: "用途が違うと拒否（grantの用途不一致）",
    ctx: baseCtx({ purpose: "merch" }),
    expect: "purpose_mismatch",
  },
  {
    name: "用途が承認範囲外だと拒否",
    ctx: baseCtx({
      purpose: "press",
      grant: { ...baseCtx().grant!, purpose: "press" },
      approval: { ...baseCtx().approval!, purposeCodes: ["production"] },
    }),
    expect: "purpose_mismatch",
  },
  {
    name: "embargo 前は拒否",
    ctx: baseCtx({
      approval: { ...baseCtx().approval!, embargoAt: NOW + 1000 },
    }),
    expect: "embargoed",
  },
  {
    name: "embargo ちょうど (now == embargoAt) は許可",
    ctx: baseCtx({
      approval: { ...baseCtx().approval!, embargoAt: NOW },
    }),
    expect: "allow",
  },
  {
    name: "承認の最終期限ちょうど (now == latestEndAt) は拒否",
    ctx: baseCtx({
      approval: { ...baseCtx().approval!, latestEndAt: NOW },
    }),
    expect: "approval_expired",
  },
  {
    name: "セッションなしは拒否",
    ctx: baseCtx({ session: null }),
    expect: "no_session",
  },
  {
    name: "セッション期限切れは拒否",
    ctx: baseCtx({ session: { expiresAt: NOW, revokedAt: null } }),
    expect: "session_expired",
  },
  {
    name: "セッション取消は拒否",
    ctx: baseCtx({ session: { expiresAt: NOW + 1000, revokedAt: NOW - 1 } }),
    expect: "session_revoked",
  },
  {
    name: "停止された principal は拒否",
    ctx: baseCtx({ principal: { id: "principal-a", status: "suspended" } }),
    expect: "principal_inactive",
  },
  {
    name: "版が存在しない場合は not_found",
    ctx: baseCtx({ version: null }),
    expect: "not_found",
  },
  {
    name: "承認が原本を許可していない場合は原本拒否",
    ctx: baseCtx({
      approval: { ...baseCtx().approval!, allowOriginal: false },
    }),
    expect: "operation_not_allowed",
  },
  {
    name: "未claim招待（実効宛先なし）の grant は拒否",
    ctx: baseCtx({
      grant: { ...baseCtx().grant!, effectiveRecipientId: null },
    }),
    expect: "not_recipient",
  },
];

for (const c of cases) {
  test(`policy: ${c.name}`, () => {
    const d = decideDelivery(c.ctx);
    if (c.expect === "allow") {
      assert.equal(d.allow, true, JSON.stringify(d));
    } else {
      assert.equal(d.allow, false, `expected deny ${c.expect}`);
      if (!d.allow) assert.equal(d.reason, c.expect);
    }
  });
}

test("policy: v3 を追加しても v2 の配布判定は不変", () => {
  const before = decideDelivery(baseCtx());
  // v3 は別 version として存在するが、v2 向け grant/item は v2 のまま
  const v3Ctx = baseCtx({
    version: { ...baseCtx().version!, id: "ver-v3", versionNo: 3 },
  });
  const v3Decision = decideDelivery(v3Ctx);
  assert.equal(before.allow, true);
  // v3 は grant の item に無いので拒否され、v2 の判定には影響しない
  assert.equal(v3Decision.allow, false);
  if (!v3Decision.allow) assert.equal(v3Decision.reason, "item_not_in_grant");
  assert.deepEqual(decideDelivery(baseCtx()), before);
});
