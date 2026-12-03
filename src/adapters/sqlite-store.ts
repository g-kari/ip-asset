// D1 相当の MetadataStore（合成環境では node:sqlite、スキーマは設計 第3章）。
// 本番では D1 の原子的 batch に置き換える前提で、契約は memory 実装と同一。
import { DatabaseSync } from "node:sqlite";
import { ConflictError, UnavailableError } from "../application/ports.ts";
import type {
  ApprovalRow,
  AuditRow,
  DeliverySnapshot,
  GrantRow,
  ImportRow,
  InvitationRow,
  JobRow,
  MetadataStore,
  OutboxRow,
  PrincipalRow,
  SessionRow,
  VersionRow,
} from "../application/store.ts";

const SCHEMA = `
CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE ips (org_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY (org_id, id));
CREATE TABLE principals (id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL, email_normalized TEXT NOT NULL, status TEXT NOT NULL, UNIQUE (issuer, subject));
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, principal_id TEXT NOT NULL, csrf_token TEXT NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, auth_time INTEGER NOT NULL);
CREATE TABLE org_roles (org_id TEXT NOT NULL, principal_id TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY (org_id, principal_id, role));
CREATE TABLE ip_roles (org_id TEXT NOT NULL, ip_id TEXT NOT NULL, principal_id TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY (org_id, ip_id, principal_id, role));
CREATE TABLE assets (org_id TEXT NOT NULL, ip_id TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL, PRIMARY KEY (org_id, ip_id, id));
CREATE TABLE versions (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, ip_id TEXT NOT NULL, asset_id TEXT NOT NULL, version_no INTEGER NOT NULL, creator TEXT NOT NULL, status TEXT NOT NULL, rev INTEGER NOT NULL, quarantine_key TEXT, safe_original_key TEXT, preview_key TEXT, sha256 TEXT, size INTEGER, media_type TEXT, source_kind TEXT NOT NULL, filename TEXT, inspection TEXT NOT NULL, approval_id TEXT, UNIQUE (org_id, ip_id, asset_id, version_no));
CREATE TABLE approvals (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, ip_id TEXT NOT NULL, version_id TEXT NOT NULL, approver TEXT NOT NULL, allow_original INTEGER NOT NULL, embargo_at INTEGER, latest_end_at INTEGER, created_at INTEGER NOT NULL);
CREATE TABLE approval_purposes (approval_id TEXT NOT NULL, code TEXT NOT NULL, PRIMARY KEY (approval_id, code));
CREATE TABLE invitations (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, email_normalized TEXT NOT NULL, bound_principal_id TEXT, expires_at INTEGER NOT NULL, claimed_at INTEGER, revoked_at INTEGER);
CREATE TABLE grants (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, ip_id TEXT NOT NULL, recipient_id TEXT, invitation_id TEXT, effective_recipient_id TEXT, purpose TEXT NOT NULL, start_at INTEGER NOT NULL, end_at INTEGER NOT NULL, state TEXT NOT NULL, revoked_at INTEGER, rev INTEGER NOT NULL, created_by TEXT NOT NULL);
CREATE TABLE grant_items (grant_id TEXT NOT NULL, version_id TEXT NOT NULL, allow_preview INTEGER NOT NULL, allow_original INTEGER NOT NULL, PRIMARY KEY (grant_id, version_id));
CREATE TABLE imports (id TEXT PRIMARY KEY, org_id TEXT NOT NULL, ip_id TEXT NOT NULL, version_id TEXT NOT NULL, state TEXT NOT NULL, error_code TEXT);
CREATE TABLE jobs (id TEXT PRIMARY KEY, import_id TEXT NOT NULL, stage TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL, lease_token TEXT, lease_until INTEGER, next_at INTEGER NOT NULL, UNIQUE (import_id, stage));
CREATE TABLE outbox (id TEXT PRIMARY KEY, action TEXT NOT NULL, aggregate_id TEXT NOT NULL, stage TEXT NOT NULL, ready_at INTEGER NOT NULL, sent_at INTEGER, UNIQUE (action, aggregate_id, stage));
CREATE TABLE idempotency (org_id TEXT NOT NULL, actor_id TEXT NOT NULL, route TEXT NOT NULL, "key" TEXT NOT NULL, body_sha256 TEXT NOT NULL, result_ref TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (org_id, actor_id, route, "key"));
CREATE TABLE audit_events (event_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, outcome TEXT NOT NULL, reason_code TEXT, request_id TEXT NOT NULL, event_at INTEGER NOT NULL);
CREATE INDEX idx_version_asset ON versions (org_id, ip_id, asset_id, version_no);
CREATE INDEX idx_grant_recipient ON grants (org_id, effective_recipient_id, state, end_at);
CREATE INDEX idx_item_version ON grant_items (version_id);
CREATE INDEX idx_job_due ON jobs (state, next_at);
CREATE INDEX idx_audit_org ON audit_events (org_id, event_at, event_id);
`;

type Row = Record<string, unknown>;
const b = (v: boolean) => (v ? 1 : 0);
const nb = (v: unknown) => v === 1 || v === "1";

export class SqliteMetadataStore implements MetadataStore {
  private db: DatabaseSync;
  private txDepth = 0;
  private available = true;

  constructor() {
    this.db = new DatabaseSync(":memory:");
    this.db.exec(SCHEMA);
  }

  /** テスト用: DB 停止の再現 */
  setAvailable(v: boolean) { this.available = v; }
  private guard() { if (!this.available) throw new UnavailableError("metadata store unavailable"); }

  tx<T>(fn: () => T): T {
    this.guard();
    if (this.txDepth > 0) return fn();
    this.db.exec("BEGIN IMMEDIATE");
    this.txDepth++;
    try {
      const r = fn();
      this.db.exec("COMMIT");
      return r;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    } finally {
      this.txDepth--;
    }
  }

  private run(sql: string, ...params: unknown[]) {
    this.guard();
    try {
      return this.db.prepare(sql).run(...(params as never[]));
    } catch (e) {
      if (String((e as Error).message).includes("UNIQUE") || String((e as Error).message).includes("constraint"))
        throw new ConflictError((e as Error).message);
      throw e;
    }
  }
  private get(sql: string, ...params: unknown[]): Row | null {
    this.guard();
    return (this.db.prepare(sql).get(...(params as never[])) as Row) ?? null;
  }
  private all(sql: string, ...params: unknown[]): Row[] {
    this.guard();
    return this.db.prepare(sql).all(...(params as never[])) as Row[];
  }

  insertOrg(id: string, name: string) { this.run("INSERT INTO orgs VALUES (?,?)", id, name); }
  insertIp(orgId: string, id: string, name: string, state: string) {
    this.run("INSERT INTO ips VALUES (?,?,?,?)", orgId, id, name, state);
  }
  getIp(orgId: string, id: string) {
    const r = this.get("SELECT name, state FROM ips WHERE org_id=? AND id=?", orgId, id);
    return r ? { name: String(r.name), state: String(r.state) } : null;
  }
  listIps(orgId: string) {
    return this.all("SELECT id, name, state FROM ips WHERE org_id=?", orgId)
      .map((r) => ({ id: String(r.id), name: String(r.name), state: String(r.state) }));
  }

  insertPrincipal(row: PrincipalRow) {
    this.run("INSERT INTO principals VALUES (?,?,?,?,?)", row.id, row.issuer, row.subject, row.emailNormalized, row.status);
  }
  private principal(r: Row): PrincipalRow {
    return { id: String(r.id), issuer: String(r.issuer), subject: String(r.subject), emailNormalized: String(r.email_normalized), status: String(r.status) as PrincipalRow["status"] };
  }
  getPrincipalByIssuerSub(issuer: string, subject: string) {
    const r = this.get("SELECT * FROM principals WHERE issuer=? AND subject=?", issuer, subject);
    return r ? this.principal(r) : null;
  }
  getPrincipal(id: string) {
    const r = this.get("SELECT * FROM principals WHERE id=?", id);
    return r ? this.principal(r) : null;
  }

  insertSession(row: SessionRow) {
    this.run("INSERT INTO sessions VALUES (?,?,?,?,?,?)", row.tokenHash, row.principalId, row.csrfToken, row.expiresAt, row.revokedAt, row.authTime);
  }
  getSession(tokenHash: string) {
    const r = this.get("SELECT * FROM sessions WHERE token_hash=?", tokenHash);
    if (!r) return null;
    return { tokenHash, principalId: String(r.principal_id), csrfToken: String(r.csrf_token), expiresAt: Number(r.expires_at), revokedAt: r.revoked_at === null ? null : Number(r.revoked_at), authTime: Number(r.auth_time) };
  }
  revokeSession(tokenHash: string, at: number) {
    this.run("UPDATE sessions SET revoked_at=? WHERE token_hash=?", at, tokenHash);
  }

  addOrgRole(orgId: string, principalId: string, role: string) {
    this.run("INSERT OR IGNORE INTO org_roles VALUES (?,?,?)", orgId, principalId, role);
  }
  addIpRole(orgId: string, ipId: string, principalId: string, role: string) {
    this.run("INSERT OR IGNORE INTO ip_roles VALUES (?,?,?,?)", orgId, ipId, principalId, role);
  }
  hasOrgRole(orgId: string, principalId: string, role: string) {
    return !!this.get("SELECT 1 AS x FROM org_roles WHERE org_id=? AND principal_id=? AND role=?", orgId, principalId, role);
  }
  hasIpRole(orgId: string, ipId: string, principalId: string, role: string) {
    return !!this.get("SELECT 1 AS x FROM ip_roles WHERE org_id=? AND ip_id=? AND principal_id=? AND role=?", orgId, ipId, principalId, role);
  }

  insertAsset(orgId: string, ipId: string, id: string, title: string) {
    this.run("INSERT INTO assets VALUES (?,?,?,?)", orgId, ipId, id, title);
  }
  getAsset(orgId: string, ipId: string, id: string) {
    const r = this.get("SELECT title FROM assets WHERE org_id=? AND ip_id=? AND id=?", orgId, ipId, id);
    return r ? { title: String(r.title) } : null;
  }
  listAssets(orgId: string, ipId: string) {
    return this.all("SELECT id, title FROM assets WHERE org_id=? AND ip_id=?", orgId, ipId)
      .map((r) => ({ id: String(r.id), title: String(r.title) }));
  }
  findAsset(id: string) {
    const r = this.get("SELECT * FROM assets WHERE id=?", id);
    return r ? { orgId: String(r.org_id), ipId: String(r.ip_id), id, title: String(r.title) } : null;
  }

  private version(r: Row): VersionRow {
    return {
      id: String(r.id), orgId: String(r.org_id), ipId: String(r.ip_id), assetId: String(r.asset_id),
      versionNo: Number(r.version_no), creator: String(r.creator), status: String(r.status) as VersionRow["status"],
      rev: Number(r.rev), quarantineKey: (r.quarantine_key as string) ?? null, safeOriginalKey: (r.safe_original_key as string) ?? null,
      previewKey: (r.preview_key as string) ?? null, sha256: (r.sha256 as string) ?? null,
      size: r.size === null ? null : Number(r.size), mediaType: (r.media_type as string) ?? null,
      sourceKind: String(r.source_kind), filename: (r.filename as string) ?? null,
      inspection: String(r.inspection) as VersionRow["inspection"], approvalId: (r.approval_id as string) ?? null,
    };
  }
  insertVersion(row: VersionRow) {
    if (!this.getAsset(row.orgId, row.ipId, row.assetId)) throw new ConflictError("version asset binding mismatch");
    this.run(
      "INSERT INTO versions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      row.id, row.orgId, row.ipId, row.assetId, row.versionNo, row.creator, row.status, row.rev,
      row.quarantineKey, row.safeOriginalKey, row.previewKey, row.sha256, row.size, row.mediaType,
      row.sourceKind, row.filename, row.inspection, row.approvalId,
    );
  }
  getVersion(orgId: string, ipId: string, id: string) {
    const r = this.get("SELECT * FROM versions WHERE org_id=? AND ip_id=? AND id=?", orgId, ipId, id);
    return r ? this.version(r) : null;
  }
  findVersion(id: string) {
    const r = this.get("SELECT * FROM versions WHERE id=?", id);
    return r ? this.version(r) : null;
  }
  listVersions(orgId: string, ipId: string, assetId: string) {
    return this.all("SELECT * FROM versions WHERE org_id=? AND ip_id=? AND asset_id=? ORDER BY version_no", orgId, ipId, assetId).map((r) => this.version(r));
  }
  updateVersionIfRev(id: string, expectedRev: number, patch: Partial<VersionRow>) {
    const colMap: Record<string, string> = {
      status: "status", rev: "rev", quarantineKey: "quarantine_key", safeOriginalKey: "safe_original_key",
      previewKey: "preview_key", sha256: "sha256", size: "size", mediaType: "media_type",
      inspection: "inspection", approvalId: "approval_id", filename: "filename",
    };
    const sets: string[] = [];
    const params: unknown[] = [];
    for (const [k, v] of Object.entries(patch)) {
      const col = colMap[k];
      if (!col) continue;
      sets.push(`${col}=?`);
      params.push(v as never);
    }
    if (!sets.length) return false;
    const res = this.run(`UPDATE versions SET ${sets.join(",")} WHERE id=? AND rev=?`, ...params, id, expectedRev);
    return Number(res.changes) === 1;
  }

  insertApproval(row: ApprovalRow) {
    this.run("INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?)", row.id, row.orgId, row.ipId, row.versionId, row.approver, b(row.allowOriginal), row.embargoAt, row.latestEndAt, row.createdAt);
    for (const code of row.purposeCodes) this.run("INSERT INTO approval_purposes VALUES (?,?)", row.id, code);
  }
  getApproval(id: string) {
    const r = this.get("SELECT * FROM approvals WHERE id=?", id);
    if (!r) return null;
    const purposes = this.all("SELECT code FROM approval_purposes WHERE approval_id=?", id).map((x) => String(x.code));
    return {
      id, orgId: String(r.org_id), ipId: String(r.ip_id), versionId: String(r.version_id),
      approver: String(r.approver), allowOriginal: nb(r.allow_original), purposeCodes: purposes,
      embargoAt: r.embargo_at === null ? null : Number(r.embargo_at),
      latestEndAt: r.latest_end_at === null ? null : Number(r.latest_end_at),
      createdAt: Number(r.created_at),
    };
  }

  insertInvitation(row: InvitationRow) {
    this.run("INSERT INTO invitations VALUES (?,?,?,?,?,?,?)", row.id, row.tokenHash, row.emailNormalized, row.boundPrincipalId, row.expiresAt, row.claimedAt, row.revokedAt);
  }
  private invitation(r: Row): InvitationRow {
    return {
      id: String(r.id), tokenHash: String(r.token_hash), emailNormalized: String(r.email_normalized),
      boundPrincipalId: (r.bound_principal_id as string) ?? null, expiresAt: Number(r.expires_at),
      claimedAt: r.claimed_at === null ? null : Number(r.claimed_at),
      revokedAt: r.revoked_at === null ? null : Number(r.revoked_at),
    };
  }
  getInvitationByTokenHash(tokenHash: string) {
    const r = this.get("SELECT * FROM invitations WHERE token_hash=?", tokenHash);
    return r ? this.invitation(r) : null;
  }
  getInvitation(id: string) {
    const r = this.get("SELECT * FROM invitations WHERE id=?", id);
    return r ? this.invitation(r) : null;
  }
  claimInvitationIfUnclaimed(id: string, principalId: string, now: number) {
    const res = this.run(
      "UPDATE invitations SET claimed_at=?, bound_principal_id=? WHERE id=? AND claimed_at IS NULL AND revoked_at IS NULL AND expires_at > ?",
      now, principalId, id, now,
    );
    return Number(res.changes) === 1;
  }
  revokeInvitation(id: string, at: number) {
    this.run("UPDATE invitations SET revoked_at=? WHERE id=?", at, id);
  }

  private grant(r: Row): GrantRow {
    const items = this.all("SELECT * FROM grant_items WHERE grant_id=?", String(r.id)).map((i) => ({
      versionId: String(i.version_id), allowPreview: nb(i.allow_preview), allowOriginal: nb(i.allow_original),
    }));
    return {
      id: String(r.id), orgId: String(r.org_id), ipId: String(r.ip_id),
      recipientId: (r.recipient_id as string) ?? null, invitationId: (r.invitation_id as string) ?? null,
      effectiveRecipientId: (r.effective_recipient_id as string) ?? null,
      purpose: String(r.purpose), startAt: Number(r.start_at), endAt: Number(r.end_at),
      state: String(r.state) as GrantRow["state"],
      revokedAt: r.revoked_at === null ? null : Number(r.revoked_at),
      rev: Number(r.rev), createdBy: String(r.created_by), items,
    };
  }
  insertGrant(row: GrantRow) {
    this.run("INSERT INTO grants VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
      row.id, row.orgId, row.ipId, row.recipientId, row.invitationId, row.effectiveRecipientId,
      row.purpose, row.startAt, row.endAt, row.state, row.revokedAt, row.rev, row.createdBy);
    for (const i of row.items)
      this.run("INSERT INTO grant_items VALUES (?,?,?,?)", row.id, i.versionId, b(i.allowPreview), b(i.allowOriginal));
  }
  getGrant(id: string) {
    const r = this.get("SELECT * FROM grants WHERE id=?", id);
    return r ? this.grant(r) : null;
  }
  listAllGrants() {
    return this.all("SELECT * FROM grants").map((r) => this.grant(r));
  }
  listAllVersions() {
    return this.all("SELECT * FROM versions").map((r) => this.version(r));
  }
  setGrantEffectiveRecipient(id: string, principalId: string) {
    this.run("UPDATE grants SET effective_recipient_id=? WHERE id=?", principalId, id);
  }
  listGrantsByIp(orgId: string, ipId: string) {
    return this.all("SELECT * FROM grants WHERE org_id=? AND ip_id=?", orgId, ipId).map((r) => this.grant(r));
  }
  listGrantsForRecipient(principalId: string) {
    return this.all("SELECT * FROM grants WHERE effective_recipient_id=?", principalId).map((r) => this.grant(r));
  }
  revokeGrantIfActive(id: string, at: number) {
    const res = this.run("UPDATE grants SET state='revoked', revoked_at=?, rev=rev+1 WHERE id=? AND state='active'", at, id);
    return Number(res.changes) === 1;
  }

  insertImport(row: ImportRow) {
    this.run("INSERT INTO imports VALUES (?,?,?,?,?,?)", row.id, row.orgId, row.ipId, row.versionId, row.state, row.errorCode);
  }
  getImport(id: string) {
    const r = this.get("SELECT * FROM imports WHERE id=?", id);
    return r ? { id, orgId: String(r.org_id), ipId: String(r.ip_id), versionId: String(r.version_id), state: String(r.state), errorCode: (r.error_code as string) ?? null } : null;
  }
  setImportState(id: string, state: string, errorCode: string | null) {
    this.run("UPDATE imports SET state=?, error_code=? WHERE id=?", state, errorCode, id);
  }

  private job(r: Row): JobRow {
    return {
      id: String(r.id), importId: String(r.import_id), stage: String(r.stage), state: String(r.state) as JobRow["state"],
      attempts: Number(r.attempts), leaseToken: (r.lease_token as string) ?? null,
      leaseUntil: r.lease_until === null ? null : Number(r.lease_until), nextAt: Number(r.next_at),
    };
  }
  insertJob(row: JobRow) {
    this.run("INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?)", row.id, row.importId, row.stage, row.state, row.attempts, row.leaseToken, row.leaseUntil, row.nextAt);
  }
  getJob(id: string) {
    const r = this.get("SELECT * FROM jobs WHERE id=?", id);
    return r ? this.job(r) : null;
  }
  findJobByImportStage(importId: string, stage: string) {
    const r = this.get("SELECT * FROM jobs WHERE import_id=? AND stage=?", importId, stage);
    return r ? this.job(r) : null;
  }
  listDueJobs(now: number) {
    return this.all("SELECT * FROM jobs WHERE state IN ('queued','leased') AND next_at <= ?", now).map((r) => this.job(r));
  }
  leaseJobIfFree(id: string, token: string, until: number, now: number) {
    const res = this.run(
      "UPDATE jobs SET lease_token=?, lease_until=?, state='leased', attempts=attempts+1 WHERE id=? AND state IN ('queued','leased') AND (lease_token IS NULL OR lease_until <= ?)",
      token, until, id, now,
    );
    return Number(res.changes) === 1;
  }
  finishJobIfLease(id: string, token: string, state: "done" | "failed") {
    const res = this.run("UPDATE jobs SET state=?, lease_token=NULL, lease_until=NULL WHERE id=? AND lease_token=?", state, id, token);
    return Number(res.changes) === 1;
  }

  insertOutbox(row: OutboxRow) {
    this.run("INSERT INTO outbox VALUES (?,?,?,?,?,?)", row.id, row.action, row.aggregateId, row.stage, row.readyAt, row.sentAt);
  }
  listOutbox() {
    return this.all("SELECT * FROM outbox").map((r) => ({
      id: String(r.id), action: String(r.action), aggregateId: String(r.aggregate_id), stage: String(r.stage),
      readyAt: Number(r.ready_at), sentAt: r.sent_at === null ? null : Number(r.sent_at),
    }));
  }

  insertAudit(row: AuditRow) {
    this.run("INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?,?,?)",
      row.eventId, row.orgId, row.actorId, row.action, row.targetType, row.targetId, row.outcome, row.reasonCode, row.requestId, row.eventAt);
  }
  listAudit(orgId: string) {
    return this.all("SELECT * FROM audit_events WHERE org_id=? ORDER BY event_at, event_id", orgId).map((r) => ({
      eventId: String(r.event_id), orgId, actorId: String(r.actor_id), action: String(r.action),
      targetType: String(r.target_type), targetId: String(r.target_id), outcome: String(r.outcome),
      reasonCode: (r.reason_code as string) ?? null, requestId: String(r.request_id), eventAt: Number(r.event_at),
    }));
  }

  getIdempotency(orgId: string, actorId: string, route: string, k: string) {
    const r = this.get('SELECT body_sha256, result_ref FROM idempotency WHERE org_id=? AND actor_id=? AND route=? AND "key"=?', orgId, actorId, route, k);
    return r ? { bodySha256: String(r.body_sha256), resultRef: String(r.result_ref) } : null;
  }
  putIdempotency(orgId: string, actorId: string, route: string, k: string, bodySha256: string, resultRef: string, expiresAt: number) {
    this.run('INSERT INTO idempotency VALUES (?,?,?,?,?,?,?)', orgId, actorId, route, k, bodySha256, resultRef, expiresAt);
  }

  deliverySnapshot(grantId: string, versionId: string): DeliverySnapshot {
    const grant = this.getGrant(grantId);
    const version = this.findVersion(versionId);
    const approval = version?.approvalId ? this.getApproval(version.approvalId) : null;
    return { grant, version, approval };
  }

  dumpAll(): unknown {
    const tables = ["orgs","ips","principals","sessions","org_roles","ip_roles","assets","versions","approvals","approval_purposes","invitations","grants","grant_items","imports","jobs","outbox","idempotency","audit_events"];
    const out: Record<string, Row[]> = {};
    for (const t of tables) out[t] = this.all(`SELECT * FROM ${t}`);
    return out;
  }
  loadAll(dump: unknown) {
    const data = dump as Record<string, Row[]>;
    const tables = Object.keys(data).reverse();
    this.tx(() => {
      for (const t of tables) this.db.exec(`DELETE FROM ${t}`);
      for (const t of Object.keys(data)) {
        for (const row of data[t]) {
          const cols = Object.keys(row);
          const sql = `INSERT INTO ${t} (${cols.map((c) => `"${c}"`).join(",")}) VALUES (${cols.map(() => "?").join(",")})`;
          this.db.prepare(sql).run(...(cols.map((c) => row[c]) as never[]));
        }
      }
    });
  }
  listRevocations() {
    return this.all("SELECT id, revoked_at FROM grants WHERE state='revoked'")
      .map((r) => ({ grantId: String(r.id), at: Number(r.revoked_at ?? 0) }));
  }
  listSuspensions() {
    return this.all("SELECT id FROM versions WHERE status='suspended'").map((r) => ({ versionId: String(r.id) }));
  }
}
