// MetadataStore 契約（設計 第2章・第3章）。
// 認可は単一の fresh snapshot から判定し、状態変更と監査・outbox は
// ユースケース単位で原子的に書く。Conflict と Unavailable を区別する。
import type {
  ApprovalSnapshot,
  GrantSnapshot,
  VersionSnapshot,
} from "../domain/types.ts";

export interface PrincipalRow {
  id: string;
  issuer: string;
  subject: string;
  emailNormalized: string;
  status: "active" | "suspended";
}
export interface SessionRow {
  tokenHash: string;
  principalId: string;
  csrfToken: string;
  expiresAt: number;
  revokedAt: number | null;
  authTime: number;
}
export interface VersionRow extends VersionSnapshot {
  creator: string;
  rev: number;
  quarantineKey: string | null;
  safeOriginalKey: string | null;
  previewKey: string | null;
  sha256: string | null;
  size: number | null;
  mediaType: string | null;
  sourceKind: string;
  filename: string | null;
}
export interface ApprovalRow extends ApprovalSnapshot {
  orgId: string;
  ipId: string;
  versionId: string;
  approver: string;
  createdAt: number;
}
export interface InvitationRow {
  id: string;
  tokenHash: string;
  emailNormalized: string;
  boundPrincipalId: string | null;
  expiresAt: number;
  claimedAt: number | null;
  revokedAt: number | null;
}
export interface GrantRow extends GrantSnapshot {
  recipientId: string | null;
  invitationId: string | null;
  revokedAt: number | null;
  rev: number;
  createdBy: string;
}
export interface JobRow {
  id: string;
  importId: string;
  stage: string;
  state: "queued" | "leased" | "done" | "failed";
  attempts: number;
  leaseToken: string | null;
  leaseUntil: number | null;
  nextAt: number;
}
export interface ImportRow {
  id: string;
  orgId: string;
  ipId: string;
  versionId: string;
  state: string;
  errorCode: string | null;
}
export interface AuditRow {
  eventId: string;
  orgId: string;
  actorId: string;
  action: string;
  targetType: string;
  targetId: string;
  outcome: string;
  reasonCode: string | null;
  requestId: string;
  eventAt: number;
}
export interface OutboxRow {
  id: string;
  action: string;
  aggregateId: string;
  stage: string;
  readyAt: number;
  sentAt: number | null;
}

export interface DeliverySnapshot {
  version: VersionSnapshot | null;
  approval: ApprovalSnapshot | null;
  grant: GrantSnapshot | null;
}

export interface MetadataStore {
  /** 原子的書き込み。例外でロールバックする */
  tx<T>(fn: () => T): T;

  insertOrg(id: string, name: string): void;
  insertIp(orgId: string, id: string, name: string, state: string): void;
  getIp(orgId: string, id: string): { name: string; state: string } | null;
  listIps(orgId: string): Array<{ id: string; name: string; state: string }>;

  insertPrincipal(row: PrincipalRow): void;
  getPrincipalByIssuerSub(issuer: string, subject: string): PrincipalRow | null;
  getPrincipal(id: string): PrincipalRow | null;

  insertSession(row: SessionRow): void;
  getSession(tokenHash: string): SessionRow | null;
  revokeSession(tokenHash: string, at: number): void;

  addOrgRole(orgId: string, principalId: string, role: string): void;
  addIpRole(orgId: string, ipId: string, principalId: string, role: string): void;
  hasOrgRole(orgId: string, principalId: string, role: string): boolean;
  hasIpRole(orgId: string, ipId: string, principalId: string, role: string): boolean;

  insertAsset(orgId: string, ipId: string, id: string, title: string): void;
  getAsset(orgId: string, ipId: string, id: string): { title: string } | null;
  listAssets(orgId: string, ipId: string): Array<{ id: string; title: string }>;
  findAsset(id: string): { orgId: string; ipId: string; id: string; title: string } | null;

  insertVersion(row: VersionRow): void;
  getVersion(orgId: string, ipId: string, id: string): VersionRow | null;
  findVersion(id: string): VersionRow | null;
  listVersions(orgId: string, ipId: string, assetId: string): VersionRow[];
  /** rev 一致時のみ更新。変更できたら true、競合なら false */
  updateVersionIfRev(id: string, expectedRev: number, patch: Partial<VersionRow>): boolean;

  insertApproval(row: ApprovalRow): void;
  getApproval(id: string): ApprovalRow | null;

  insertInvitation(row: InvitationRow): void;
  getInvitationByTokenHash(tokenHash: string): InvitationRow | null;
  getInvitation(id: string): InvitationRow | null;
  /** 未claim・未失効・期限内のときだけ単回 claim。成功で true */
  claimInvitationIfUnclaimed(id: string, principalId: string, now: number): boolean;
  revokeInvitation(id: string, at: number): void;

  insertGrant(row: GrantRow): void;
  getGrant(id: string): GrantRow | null;
  listAllGrants(): GrantRow[];
  listAllVersions(): VersionRow[];
  /** 招待 claim 後に grant の実効宛先を確定させる */
  setGrantEffectiveRecipient(id: string, principalId: string): void;
  listGrantsByIp(orgId: string, ipId: string): GrantRow[];
  listGrantsForRecipient(principalId: string): GrantRow[];
  /** active のときだけ取消。変更できたら true */
  revokeGrantIfActive(id: string, at: number): boolean;

  insertImport(row: ImportRow): void;
  getImport(id: string): ImportRow | null;
  setImportState(id: string, state: string, errorCode: string | null): void;

  insertJob(row: JobRow): void;
  getJob(id: string): JobRow | null;
  findJobByImportStage(importId: string, stage: string): JobRow | null;
  listDueJobs(now: number): JobRow[];
  /** lease が空き（未lease/期限切れ）のときだけ取得。成功で true */
  leaseJobIfFree(id: string, token: string, until: number, now: number): boolean;
  finishJobIfLease(id: string, token: string, state: "done" | "failed"): boolean;

  /** UNIQUE(action, aggregate_id, stage)。重複は Conflict */
  insertOutbox(row: OutboxRow): void;
  listOutbox(): OutboxRow[];

  insertAudit(row: AuditRow): void;
  listAudit(orgId: string): AuditRow[];

  getIdempotency(orgId: string, actorId: string, route: string, key: string):
    | { bodySha256: string; resultRef: string }
    | null;
  putIdempotency(orgId: string, actorId: string, route: string, key: string, bodySha256: string, resultRef: string, expiresAt: number): void;

  /** 認可判定用の単一スナップショット取得 */
  deliverySnapshot(grantId: string, versionId: string): DeliverySnapshot;

  /** バックアップ/復元（合成環境用）。復元時に取消・停止を巻き戻さないための材料 */
  dumpAll(): unknown;
  loadAll(dump: unknown): void;
  listRevocations(): Array<{ grantId: string; at: number }>;
  listSuspensions(): Array<{ versionId: string }>;
}
