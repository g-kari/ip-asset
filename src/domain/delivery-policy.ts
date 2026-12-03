// 配布可否の純関数（設計 第4章「権限判定の順序」）。
// 有効セッション → active principal → 宛先一致 → 有効な grant/item →
// start <= now < end・取消なし → 検査・承認済みかつ停止なし →
// 用途・embargo・承認期限 → preview/download の操作許可。
import type { Decision, DeliveryContext } from "./types.ts";

export function decideDelivery(ctx: DeliveryContext): Decision {
  const deny = (reason: Decision extends { reason: infer R } ? R : never) =>
    ({ allow: false, reason }) as Decision;

  // セッション
  if (!ctx.session) return deny("no_session");
  if (ctx.session.revokedAt !== null) return deny("session_revoked");
  if (ctx.now >= ctx.session.expiresAt) return deny("session_expired");

  // principal
  if (!ctx.principal || ctx.principal.status !== "active")
    return deny("principal_inactive");

  // 対象の存在（別組織・別宛先も同じ 404 相当にするため not_found を返す経路）
  if (!ctx.version || !ctx.grant) return deny("not_found");

  // 宛先一致（実効宛先: recipient_id または claim 済み招待の bound_principal_id）
  if (ctx.grant.effectiveRecipientId !== ctx.principal.id)
    return deny("not_recipient");

  // grant の状態と期間（start <= now < end）
  if (ctx.grant.state === "revoked") return deny("grant_revoked");
  if (ctx.grant.state !== "active") return deny("grant_inactive");
  if (ctx.now < ctx.grant.startAt) return deny("grant_not_started");
  if (ctx.now >= ctx.grant.endAt) return deny("grant_expired");

  // 版が grant の item に含まれ、org/ip の紐付けが一致すること
  const item = ctx.grant.items.find((i) => i.versionId === ctx.version!.id);
  if (
    !item ||
    ctx.version.orgId !== ctx.grant.orgId ||
    ctx.version.ipId !== ctx.grant.ipId
  )
    return deny("item_not_in_grant");

  // 版の状態: 停止 → 承認状態 → 検査
  if (ctx.version.status === "suspended") return deny("version_suspended");
  if (ctx.version.status !== "approved") return deny("version_not_approved");
  if (ctx.version.inspection !== "clean") return deny("inspection_not_clean");
  if (!ctx.approval || ctx.version.approvalId !== ctx.approval.id)
    return deny("version_not_approved");

  // 用途・embargo・承認期限
  if (ctx.grant.purpose !== ctx.purpose) return deny("purpose_mismatch");
  if (!ctx.approval.purposeCodes.includes(ctx.purpose))
    return deny("purpose_mismatch");
  if (ctx.approval.embargoAt !== null && ctx.now < ctx.approval.embargoAt)
    return deny("embargoed");
  if (ctx.approval.latestEndAt !== null && ctx.now >= ctx.approval.latestEndAt)
    return deny("approval_expired");

  // 操作許可（preview だけなら原本は読めない）
  if (ctx.operation === "preview") {
    if (!item.allowPreview) return deny("operation_not_allowed");
  } else {
    if (!item.allowOriginal || !ctx.approval.allowOriginal)
      return deny("operation_not_allowed");
  }
  return { allow: true };
}
