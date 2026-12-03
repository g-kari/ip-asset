// 詳細設計 v0.2 第3章・第4章の語彙。IDはUUID TEXT、日時はINTEGER UTC ms。

export type Role =
  | "org_admin"
  | "ip_editor"
  | "ip_approver"
  | "ip_distributor"
  | "ip_auditor"
  | "guest";

export type VersionStatus =
  | "reserved"
  | "quarantine"
  | "scanning"
  | "review_ready"
  | "approved"
  | "blocked"
  | "failed"
  | "suspended";

export type Inspection = "clean" | "blocked" | "unknown" | "pending";

export type Operation = "preview" | "download_original";

export interface VersionSnapshot {
  id: string;
  orgId: string;
  ipId: string;
  assetId: string;
  versionNo: number;
  status: VersionStatus;
  inspection: Inspection;
  approvalId: string | null;
}

export interface ApprovalSnapshot {
  id: string;
  allowOriginal: boolean;
  purposeCodes: string[];
  embargoAt: number | null; // この時刻より前は提供不可
  latestEndAt: number | null; // この時刻以降は提供不可
}

export interface GrantItemSnapshot {
  versionId: string;
  allowPreview: boolean;
  allowOriginal: boolean;
}

export interface GrantSnapshot {
  id: string;
  orgId: string;
  ipId: string;
  /** 実効宛先（recipient_id または claim 済み invitation の bound_principal_id） */
  effectiveRecipientId: string | null;
  purpose: string;
  startAt: number;
  endAt: number;
  state: "active" | "revoked";
  items: GrantItemSnapshot[];
}

/** 認可判定に必要な条件を一つの正本スナップショットに集めたもの（第3章・第4章） */
export interface DeliveryContext {
  now: number;
  principal: { id: string; status: "active" | "suspended" } | null;
  session: { expiresAt: number; revokedAt: number | null } | null;
  version: VersionSnapshot | null;
  approval: ApprovalSnapshot | null;
  grant: GrantSnapshot | null;
  purpose: string;
  operation: Operation;
}

export type DenyReason =
  | "no_session"
  | "session_expired"
  | "session_revoked"
  | "principal_inactive"
  | "not_found"
  | "not_recipient"
  | "grant_inactive"
  | "grant_not_started"
  | "grant_expired"
  | "grant_revoked"
  | "item_not_in_grant"
  | "version_not_approved"
  | "version_suspended"
  | "inspection_not_clean"
  | "purpose_mismatch"
  | "embargoed"
  | "approval_expired"
  | "operation_not_allowed";

export type Decision = { allow: true } | { allow: false; reason: DenyReason };
