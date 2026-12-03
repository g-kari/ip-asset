// Fake MetadataStore（合成環境用）。tx はスナップショット方式で原子性を再現する。
import { ConflictError } from "../application/ports.ts";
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

interface State {
  orgs: Map<string, { name: string }>;
  ips: Map<string, { orgId: string; id: string; name: string; state: string }>;
  principals: Map<string, PrincipalRow>;
  sessions: Map<string, SessionRow>;
  orgRoles: Set<string>;
  ipRoles: Set<string>;
  assets: Map<string, { orgId: string; ipId: string; id: string; title: string }>;
  versions: Map<string, VersionRow>;
  approvals: Map<string, ApprovalRow>;
  invitations: Map<string, InvitationRow>;
  grants: Map<string, GrantRow>;
  imports: Map<string, ImportRow>;
  jobs: Map<string, JobRow>;
  outbox: Map<string, OutboxRow>;
  audit: AuditRow[];
  idem: Map<string, { bodySha256: string; resultRef: string; expiresAt: number }>;
}

const key = (...parts: string[]) => parts.join("\u0000");
const clone = <T>(v: T): T => structuredClone(v);

function emptyState(): State {
  return {
    orgs: new Map(), ips: new Map(), principals: new Map(), sessions: new Map(),
    orgRoles: new Set(), ipRoles: new Set(), assets: new Map(), versions: new Map(),
    approvals: new Map(), invitations: new Map(), grants: new Map(), imports: new Map(),
    jobs: new Map(), outbox: new Map(), audit: [], idem: new Map(),
  };
}

export class MemoryMetadataStore implements MetadataStore {
  private s: State = emptyState();

  tx<T>(fn: () => T): T {
    const backup = clone(this.s);
    try {
      return fn();
    } catch (e) {
      this.s = backup;
      throw e;
    }
  }

  insertOrg(id: string, name: string) { this.s.orgs.set(id, { name }); }
  insertIp(orgId: string, id: string, name: string, state: string) {
    this.s.ips.set(key(orgId, id), { orgId, id, name, state });
  }
  getIp(orgId: string, id: string) {
    const r = this.s.ips.get(key(orgId, id));
    return r ? { name: r.name, state: r.state } : null;
  }
  listIps(orgId: string) {
    return [...this.s.ips.values()].filter((i) => i.orgId === orgId)
      .map((i) => ({ id: i.id, name: i.name, state: i.state }));
  }

  insertPrincipal(row: PrincipalRow) {
    for (const p of this.s.principals.values())
      if (p.issuer === row.issuer && p.subject === row.subject)
        throw new ConflictError("principal already exists for issuer+subject");
    this.s.principals.set(row.id, clone(row));
  }
  getPrincipalByIssuerSub(issuer: string, subject: string) {
    for (const p of this.s.principals.values())
      if (p.issuer === issuer && p.subject === subject) return clone(p);
    return null;
  }
  getPrincipal(id: string) {
    const p = this.s.principals.get(id);
    return p ? clone(p) : null;
  }

  insertSession(row: SessionRow) { this.s.sessions.set(row.tokenHash, clone(row)); }
  getSession(tokenHash: string) {
    const r = this.s.sessions.get(tokenHash);
    return r ? clone(r) : null;
  }
  revokeSession(tokenHash: string, at: number) {
    const r = this.s.sessions.get(tokenHash);
    if (r) r.revokedAt = at;
  }

  addOrgRole(orgId: string, principalId: string, role: string) {
    this.s.orgRoles.add(key(orgId, principalId, role));
  }
  addIpRole(orgId: string, ipId: string, principalId: string, role: string) {
    this.s.ipRoles.add(key(orgId, ipId, principalId, role));
  }
  hasOrgRole(orgId: string, principalId: string, role: string) {
    return this.s.orgRoles.has(key(orgId, principalId, role));
  }
  hasIpRole(orgId: string, ipId: string, principalId: string, role: string) {
    return this.s.ipRoles.has(key(orgId, ipId, principalId, role));
  }

  insertAsset(orgId: string, ipId: string, id: string, title: string) {
    this.s.assets.set(key(orgId, ipId, id), { orgId, ipId, id, title });
  }
  getAsset(orgId: string, ipId: string, id: string) {
    const a = this.s.assets.get(key(orgId, ipId, id));
    return a ? { title: a.title } : null;
  }
  listAssets(orgId: string, ipId: string) {
    return [...this.s.assets.values()]
      .filter((a) => a.orgId === orgId && a.ipId === ipId)
      .map((a) => ({ id: a.id, title: a.title }));
  }
  findAsset(id: string) {
    for (const a of this.s.assets.values()) if (a.id === id) return clone(a);
    return null;
  }

  insertVersion(row: VersionRow) {
    if (!this.s.assets.has(key(row.orgId, row.ipId, row.assetId)))
      throw new ConflictError("version asset binding mismatch");
    for (const v of this.s.versions.values())
      if (v.orgId === row.orgId && v.ipId === row.ipId && v.assetId === row.assetId && v.versionNo === row.versionNo)
        throw new ConflictError("duplicate version_no");
    this.s.versions.set(row.id, clone(row));
  }
  getVersion(orgId: string, ipId: string, id: string) {
    const v = this.s.versions.get(id);
    if (!v || v.orgId !== orgId || v.ipId !== ipId) return null;
    return clone(v);
  }
  findVersion(id: string) {
    const v = this.s.versions.get(id);
    return v ? clone(v) : null;
  }
  listVersions(orgId: string, ipId: string, assetId: string) {
    return [...this.s.versions.values()]
      .filter((v) => v.orgId === orgId && v.ipId === ipId && v.assetId === assetId)
      .map(clone);
  }
  updateVersionIfRev(id: string, expectedRev: number, patch: Partial<VersionRow>) {
    const v = this.s.versions.get(id);
    if (!v || v.rev !== expectedRev) return false;
    Object.assign(v, clone(patch));
    return true;
  }

  insertApproval(row: ApprovalRow) { this.s.approvals.set(row.id, clone(row)); }
  getApproval(id: string) {
    const a = this.s.approvals.get(id);
    return a ? clone(a) : null;
  }

  insertInvitation(row: InvitationRow) {
    for (const i of this.s.invitations.values())
      if (i.tokenHash === row.tokenHash) throw new ConflictError("invitation token_hash duplicate");
    this.s.invitations.set(row.id, clone(row));
  }
  getInvitationByTokenHash(tokenHash: string) {
    for (const i of this.s.invitations.values())
      if (i.tokenHash === tokenHash) return clone(i);
    return null;
  }
  getInvitation(id: string) {
    const i = this.s.invitations.get(id);
    return i ? clone(i) : null;
  }
  claimInvitationIfUnclaimed(id: string, principalId: string, now: number) {
    const i = this.s.invitations.get(id);
    if (!i || i.claimedAt !== null || i.revokedAt !== null || now >= i.expiresAt) return false;
    i.claimedAt = now;
    i.boundPrincipalId = principalId;
    return true;
  }
  revokeInvitation(id: string, at: number) {
    const i = this.s.invitations.get(id);
    if (i) i.revokedAt = at;
  }

  insertGrant(row: GrantRow) { this.s.grants.set(row.id, clone(row)); }
  listAllGrants() { return [...this.s.grants.values()].map(clone); }
  listAllVersions() { return [...this.s.versions.values()].map(clone); }
  setGrantEffectiveRecipient(id: string, principalId: string) {
    const g = this.s.grants.get(id);
    if (g) g.effectiveRecipientId = principalId;
  }
  getGrant(id: string) {
    const g = this.s.grants.get(id);
    return g ? clone(g) : null;
  }
  listGrantsByIp(orgId: string, ipId: string) {
    return [...this.s.grants.values()].filter((g) => g.orgId === orgId && g.ipId === ipId).map(clone);
  }
  listGrantsForRecipient(principalId: string) {
    return [...this.s.grants.values()].filter((g) => g.effectiveRecipientId === principalId).map(clone);
  }
  revokeGrantIfActive(id: string, at: number) {
    const g = this.s.grants.get(id);
    if (!g || g.state !== "active") return false;
    g.state = "revoked";
    g.revokedAt = at;
    g.rev += 1;
    return true;
  }

  insertImport(row: ImportRow) { this.s.imports.set(row.id, clone(row)); }
  getImport(id: string) {
    const r = this.s.imports.get(id);
    return r ? clone(r) : null;
  }
  setImportState(id: string, state: string, errorCode: string | null) {
    const r = this.s.imports.get(id);
    if (r) { r.state = state; r.errorCode = errorCode; }
  }

  insertJob(row: JobRow) {
    for (const j of this.s.jobs.values())
      if (j.importId === row.importId && j.stage === row.stage)
        throw new ConflictError("duplicate job for import+stage");
    this.s.jobs.set(row.id, clone(row));
  }
  getJob(id: string) {
    const j = this.s.jobs.get(id);
    return j ? clone(j) : null;
  }
  findJobByImportStage(importId: string, stage: string) {
    for (const j of this.s.jobs.values())
      if (j.importId === importId && j.stage === stage) return clone(j);
    return null;
  }
  listDueJobs(now: number) {
    return [...this.s.jobs.values()]
      .filter((j) => (j.state === "queued" || j.state === "leased") && j.nextAt <= now)
      .map(clone);
  }
  leaseJobIfFree(id: string, token: string, until: number, now: number) {
    const j = this.s.jobs.get(id);
    if (!j || j.state === "done" || j.state === "failed") return false;
    if (j.leaseToken !== null && j.leaseUntil !== null && j.leaseUntil > now) return false;
    j.leaseToken = token;
    j.leaseUntil = until;
    j.state = "leased";
    j.attempts += 1;
    return true;
  }
  finishJobIfLease(id: string, token: string, state: "done" | "failed") {
    const j = this.s.jobs.get(id);
    if (!j || j.leaseToken !== token) return false;
    j.state = state;
    j.leaseToken = null;
    j.leaseUntil = null;
    return true;
  }

  insertOutbox(row: OutboxRow) {
    for (const o of this.s.outbox.values())
      if (o.action === row.action && o.aggregateId === row.aggregateId && o.stage === row.stage)
        throw new ConflictError("outbox duplicate");
    this.s.outbox.set(row.id, clone(row));
  }
  listOutbox() { return [...this.s.outbox.values()].map(clone); }

  insertAudit(row: AuditRow) { this.s.audit.push(clone(row)); }
  listAudit(orgId: string) { return this.s.audit.filter((a) => a.orgId === orgId).map(clone); }

  getIdempotency(orgId: string, actorId: string, route: string, k: string) {
    const r = this.s.idem.get(key(orgId, actorId, route, k));
    return r ? { bodySha256: r.bodySha256, resultRef: r.resultRef } : null;
  }
  putIdempotency(orgId: string, actorId: string, route: string, k: string, bodySha256: string, resultRef: string, expiresAt: number) {
    this.s.idem.set(key(orgId, actorId, route, k), { bodySha256, resultRef, expiresAt });
  }

  deliverySnapshot(grantId: string, versionId: string): DeliverySnapshot {
    const grant = this.getGrant(grantId);
    const version = this.findVersion(versionId);
    const approval = version?.approvalId ? this.getApproval(version.approvalId) : null;
    return { grant, version, approval };
  }

  dumpAll(): unknown { return clone(this.s); }
  loadAll(dump: unknown) { this.s = clone(dump) as State; }
  listRevocations() {
    return [...this.s.grants.values()]
      .filter((g) => g.state === "revoked")
      .map((g) => ({ grantId: g.id, at: g.revokedAt ?? 0 }));
  }
  listSuspensions() {
    return [...this.s.versions.values()]
      .filter((v) => v.status === "suspended")
      .map((v) => ({ versionId: v.id }));
  }
}
