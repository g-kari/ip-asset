// アプリケーション層（設計 第2章）: ユースケースとポート。
// 状態変更と監査・outbox はユースケース単位で原子的に書く（第3章）。
import { createHash } from "node:crypto";
import type {
  BlobStore, Clock, IdentityProvider, Ids, Inspector, JobQueue, PreviewRenderer,
} from "./ports.ts";
import { DomainError, UnavailableError } from "./ports.ts";
import type { MetadataStore, VersionRow } from "./store.ts";
import { decideDelivery } from "../domain/delivery-policy.ts";
import type { Operation } from "../domain/types.ts";
import { sha256hex } from "../adapters/fakes.ts";

export interface AppConfig {
  maxUploadBytes: number;
  allowedMediaTypes: string[];
  sessionTtlMs: number;
  invitationTtlMs: number;
  leaseMs: number;
  maxJobAttempts: number;
}

export interface Deps {
  store: MetadataStore;
  blobs: BlobStore;
  clock: Clock;
  ids: Ids;
  idp: IdentityProvider;
  inspector: Inspector;
  renderer: PreviewRenderer;
  queue: JobQueue;
  config: AppConfig;
  log?: (line: string) => void;
}

export interface LoginResult {
  sessionToken: string;
  csrfToken: string;
  principal: { id: string; emailNormalized: string; issuer: string };
}

const normalizeEmail = (e: string) => e.trim().toLowerCase();
const tokenHash = (t: string) => createHash("sha256").update(t).digest("hex");
const canonicalJson = (v: unknown): string => {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(",")}}`;
};

export class AppService {
  private store: MetadataStore;
  private blobs: BlobStore;
  private clock: Clock;
  private ids: Ids;
  private idp: IdentityProvider;
  private inspector: Inspector;
  private renderer: PreviewRenderer;
  private queue: JobQueue;
  private config: AppConfig;
  private log: (line: string) => void;

  constructor(deps: Deps) {
    this.store = deps.store;
    this.blobs = deps.blobs;
    this.clock = deps.clock;
    this.ids = deps.ids;
    this.idp = deps.idp;
    this.inspector = deps.inspector;
    this.renderer = deps.renderer;
    this.queue = deps.queue;
    this.config = deps.config;
    this.log = deps.log ?? (() => {});
  }

  private audit(orgId: string, actorId: string, action: string, targetType: string, targetId: string, outcome: string, reasonCode: string | null = null) {
    this.store.insertAudit({
      eventId: this.ids.uuid(), orgId, actorId, action, targetType, targetId,
      outcome, reasonCode, requestId: this.ids.uuid(), eventAt: this.clock.now(),
    });
  }

  seedIp(orgId: string, ipId: string, name: string) {
    if (!this.store.getIp(orgId, ipId)) this.store.insertIp(orgId, ipId, name, "active");
  }

  // ---- 管理側 GET / IP 作成（第4章: 初回UIに必要な管理側GETは限定列挙）
  createIpAsAdmin(actorId: string, orgId: string, name: string) {
    if (!this.store.hasOrgRole(orgId, actorId, "org_admin"))
      throw new DomainError(403, "forbidden");
    const id = this.ids.uuid();
    this.store.tx(() => {
      this.store.insertIp(orgId, id, name, "active");
      this.audit(orgId, actorId, "ip.create", "ip", id, "ok");
    });
    return { id, name, state: "active" };
  }
  listIpsForActor(actorId: string, orgId: string) {
    const ips = this.store.listIps(orgId);
    return ips.filter((ip) =>
      this.store.hasOrgRole(orgId, actorId, "org_admin") ||
      ["ip_editor", "ip_approver", "ip_distributor", "ip_auditor"].some((r) =>
        this.store.hasIpRole(orgId, ip.id, actorId, r)));
  }
  requireAnyIpRole(actorId: string, orgId: string, ipId: string) {
    const ok = ["ip_editor", "ip_approver", "ip_distributor", "ip_auditor"].some((r) =>
      this.store.hasIpRole(orgId, ipId, actorId, r));
    if (!ok) throw new DomainError(403, "forbidden");
  }
  listAssets(orgId: string, ipId: string) { return this.store.listAssets(orgId, ipId); }
  listVersions(orgId: string, ipId: string, assetId: string) {
    return this.store.listVersions(orgId, ipId, assetId);
  }
  listGrants(orgId: string, ipId: string) { return this.store.listGrantsByIp(orgId, ipId); }
  listAudit(orgId: string, ipId: string) {
    return this.store.listAudit(orgId).filter((a) => {
      void ipId;
      return true;
    });
  }
  findAssetOr404(assetId: string) {
    const a = this.store.findAsset(assetId);
    if (!a) throw new DomainError(404, "not_found");
    return a;
  }

  // ---- 認証（第4章: OIDC Code + PKCE、ID は issuer+sub、メールで合流させない）
  loginWithCode(code: string): LoginResult {
    const claims = this.idp.exchange(code);
    if (claims.issuer !== this.idp.issuer) throw new DomainError(401, "issuer_mismatch");
    if (!claims.emailVerified) throw new DomainError(401, "email_not_verified");
    let principal = this.store.getPrincipalByIssuerSub(claims.issuer, claims.sub);
    if (!principal) {
      principal = {
        id: this.ids.uuid(), issuer: claims.issuer, subject: claims.sub,
        emailNormalized: normalizeEmail(claims.email), status: "active",
      };
      this.store.insertPrincipal(principal);
    }
    const sessionToken = this.ids.randomToken(32);
    const csrfToken = this.ids.randomToken(16);
    this.store.insertSession({
      tokenHash: tokenHash(sessionToken), principalId: principal.id, csrfToken,
      expiresAt: this.clock.now() + this.config.sessionTtlMs, revokedAt: null,
      authTime: claims.authTime || this.clock.now(),
    });
    this.log(`login principal=${principal.id}`);
    return {
      sessionToken, csrfToken,
      principal: { id: principal.id, emailNormalized: principal.emailNormalized, issuer: principal.issuer },
    };
  }

  authenticate(sessionToken: string | null) {
    if (!sessionToken) return null;
    const session = this.store.getSession(tokenHash(sessionToken));
    if (!session || session.revokedAt !== null || this.clock.now() >= session.expiresAt) return null;
    const principal = this.store.getPrincipal(session.principalId);
    if (!principal || principal.status !== "active") return null;
    return { session, principal };
  }

  logout(sessionToken: string) {
    this.store.revokeSession(tokenHash(sessionToken), this.clock.now());
  }

  // ---- 素材と版
  createAsset(actorId: string, orgId: string, ipId: string, title: string) {
    if (!this.store.hasIpRole(orgId, ipId, actorId, "ip_editor"))
      throw new DomainError(403, "forbidden");
    const id = this.ids.uuid();
    this.store.tx(() => {
      this.store.insertAsset(orgId, ipId, id, title);
      this.audit(orgId, actorId, "asset.create", "asset", id, "ok");
    });
    return { id, title };
  }

  reserveVersion(actorId: string, orgId: string, ipId: string, assetId: string,
    payload: { filename: string; size: number; mediaType: string }, idempotencyKey: string) {
    if (!idempotencyKey) throw new DomainError(400, "idempotency_key_required");
    if (!this.store.hasIpRole(orgId, ipId, actorId, "ip_editor"))
      throw new DomainError(403, "forbidden");
    const asset = this.store.getAsset(orgId, ipId, assetId);
    if (!asset) throw new DomainError(404, "not_found");
    const route = `POST /v1/assets/${assetId}/versions`;
    const bodyHash = sha256hex(canonicalJson({ orgId, ipId, assetId, ...payload }));
    const existing = this.store.getIdempotency(orgId, actorId, route, idempotencyKey);
    if (existing) {
      if (existing.bodySha256 !== bodyHash) throw new DomainError(409, "idempotency_conflict");
      const v = this.store.findVersion(existing.resultRef);
      if (v) return v;
    }
    const versions = this.store.listVersions(orgId, ipId, assetId);
    const versionNo = versions.reduce((m, v) => Math.max(m, v.versionNo), 0) + 1;
    const row: VersionRow = {
      id: this.ids.uuid(), orgId, ipId, assetId, versionNo,
      status: "reserved", inspection: "pending", approvalId: null,
      creator: actorId, rev: 1, quarantineKey: null, safeOriginalKey: null,
      previewKey: null, sha256: null, size: payload.size, mediaType: payload.mediaType,
      sourceKind: "upload", filename: payload.filename,
    };
    this.store.tx(() => {
      this.store.insertVersion(row);
      this.store.putIdempotency(orgId, actorId, route, idempotencyKey, bodyHash, row.id,
        this.clock.now() + 86_400_000);
      this.audit(orgId, actorId, "version.reserve", "version", row.id, "ok");
    });
    return row;
  }

  uploadSource(actorId: string, versionId: string, data: Uint8Array) {
    const v = this.store.findVersion(versionId);
    if (!v) throw new DomainError(404, "not_found");
    if (!this.store.hasIpRole(v.orgId, v.ipId, actorId, "ip_editor"))
      throw new DomainError(403, "forbidden");
    if (v.status !== "reserved") throw new DomainError(409, "version_not_reserved");
    if (!v.mediaType || !this.config.allowedMediaTypes.includes(v.mediaType))
      throw new DomainError(415, "unsupported_media_type");
    if (data.byteLength > this.config.maxUploadBytes)
      throw new DomainError(413, "too_large");
    if (v.size !== null && data.byteLength !== v.size)
      throw new DomainError(400, "size_mismatch");
    // 書込試行ごとに新規キー。勝った実行のキーだけ DB に記録する
    const quarantineKey = `quarantine/${this.ids.uuid()}`;
    this.blobs.put(quarantineKey, data);
    const importId = this.ids.uuid();
    const jobId = this.ids.uuid();
    const ok = this.store.tx(() => {
      const changed = this.store.updateVersionIfRev(versionId, v.rev, {
        status: "quarantine", quarantineKey, sha256: sha256hex(data),
        size: data.byteLength, rev: v.rev + 1,
      });
      if (!changed) return false;
      this.store.insertImport({ id: importId, orgId: v.orgId, ipId: v.ipId, versionId, state: "queued", errorCode: null });
      this.store.insertJob({
        id: jobId, importId, stage: "scan", state: "queued", attempts: 0,
        leaseToken: null, leaseUntil: null, nextAt: this.clock.now(),
      });
      this.audit(v.orgId, actorId, "version.upload", "version", versionId, "ok");
      return true;
    });
    if (!ok) throw new DomainError(409, "version_conflict");
    this.queue.enqueue(jobId);
    return { importId, jobId };
  }

  /** Queue ワーカー: lease を取り、検査して review_ready / blocked / unknown を確定する */
  processDueJobs() {
    const now = this.clock.now();
    for (const job of this.store.listDueJobs(now)) {
      const token = this.ids.randomToken(8);
      if (!this.store.leaseJobIfFree(job.id, token, now + this.config.leaseMs, now)) continue;
      const imp = this.store.getImport(job.importId);
      if (!imp) { this.store.finishJobIfLease(job.id, token, "failed"); continue; }
      const v = this.store.findVersion(imp.versionId);
      if (!v || !v.quarantineKey) { this.store.finishJobIfLease(job.id, token, "failed"); continue; }
      if (job.attempts >= this.config.maxJobAttempts) {
        this.store.finishJobIfLease(job.id, token, "failed");
        this.store.setImportState(imp.id, "failed", "attempts_exceeded");
        continue;
      }
      const data = this.blobs.open(v.quarantineKey);
      const result = this.inspector.inspect(data, v.mediaType ?? "");
      if (result === "unknown") {
        // 検査不明を版に記録する（未検査と区別し、提供不可のまま）。
        // lease を保持したまま離脱（ワーカー停止相当）。lease 切れ後に再試行され、
        // 確定（review_ready 化）はしない。
        if (v.inspection !== "unknown") {
          this.store.updateVersionIfRev(v.id, v.rev, {
            inspection: "unknown", rev: v.rev + 1,
          });
        }
        this.store.setImportState(imp.id, "scanning", "inspection_unknown");
        continue;
      }
      if (result === "blocked") {
        const done = this.store.tx(() => {
          if (!this.store.finishJobIfLease(job.id, token, "done")) return false;
          const changed = this.store.updateVersionIfRev(v.id, v.rev, {
            status: "blocked", inspection: "blocked", rev: v.rev + 1,
          });
          if (!changed) throw new DomainError(409, "version_conflict");
          this.store.setImportState(imp.id, "blocked", "inspector_blocked");
          this.audit(v.orgId, "system", "version.blocked", "version", v.id, "ok");
          return true;
        });
        void done;
        continue;
      }
      // clean: 派生と安全な原本キーを新規発行し、勝った実行のキーだけ記録する
      const safeKey = `safe/${this.ids.uuid()}`;
      const previewKey = `preview/${this.ids.uuid()}`;
      this.blobs.put(safeKey, data);
      this.blobs.put(previewKey, this.renderer.render(data, v.mediaType ?? ""));
      this.store.tx(() => {
        if (!this.store.finishJobIfLease(job.id, token, "done"))
          throw new DomainError(409, "lease_lost"); // 旧ワーカーは確定できない
        const changed = this.store.updateVersionIfRev(v.id, v.rev, {
          status: "review_ready", inspection: "clean",
          safeOriginalKey: safeKey, previewKey, rev: v.rev + 1,
        });
        if (!changed) throw new DomainError(409, "version_conflict");
        this.store.setImportState(imp.id, "review_ready", null);
        this.audit(v.orgId, "system", "version.review_ready", "version", v.id, "ok");
      });
    }
  }

  // ---- 承認（第4章: 申請者は同じ版を自分で承認できない。承認内容は不変）
  approveVersion(actorId: string, versionId: string,
    input: { purposes: string[]; allowOriginal: boolean; embargoAt: number | null; latestEndAt: number | null },
    ifMatchRev: number) {
    const v = this.store.findVersion(versionId);
    if (!v) throw new DomainError(404, "not_found");
    if (!this.store.hasIpRole(v.orgId, v.ipId, actorId, "ip_approver"))
      throw new DomainError(403, "forbidden");
    if (v.creator === actorId) throw new DomainError(403, "self_approval");
    if (v.rev !== ifMatchRev) throw new DomainError(409, "rev_mismatch");
    if (v.status !== "review_ready" || v.inspection !== "clean")
      throw new DomainError(409, "not_review_ready");
    const approvalId = this.ids.uuid();
    this.store.tx(() => {
      this.store.insertApproval({
        id: approvalId, orgId: v.orgId, ipId: v.ipId, versionId,
        approver: actorId, allowOriginal: input.allowOriginal,
        purposeCodes: [...input.purposes], embargoAt: input.embargoAt,
        latestEndAt: input.latestEndAt, createdAt: this.clock.now(),
      });
      const changed = this.store.updateVersionIfRev(versionId, ifMatchRev, {
        status: "approved", approvalId, rev: ifMatchRev + 1,
      });
      if (!changed) throw new DomainError(409, "rev_mismatch");
      this.audit(v.orgId, actorId, "version.approve", "version", versionId, "ok");
      this.store.insertOutbox({
        id: this.ids.uuid(), action: "notify", aggregateId: versionId,
        stage: "approved", readyAt: this.clock.now(), sentAt: null,
      });
    });
    return this.store.findVersion(versionId)!;
  }

  /** 承認拒否: 版を blocked にする（第6章の状態遷移） */
  rejectVersion(actorId: string, versionId: string, ifMatchRev: number) {
    const v = this.store.findVersion(versionId);
    if (!v) throw new DomainError(404, "not_found");
    if (!this.store.hasIpRole(v.orgId, v.ipId, actorId, "ip_approver"))
      throw new DomainError(403, "forbidden");
    if (v.creator === actorId) throw new DomainError(403, "self_approval");
    if (v.rev !== ifMatchRev) throw new DomainError(409, "rev_mismatch");
    if (v.status !== "review_ready") throw new DomainError(409, "not_review_ready");
    this.store.tx(() => {
      const changed = this.store.updateVersionIfRev(versionId, ifMatchRev, {
        status: "blocked", rev: ifMatchRev + 1,
      });
      if (!changed) throw new DomainError(409, "rev_mismatch");
      this.audit(v.orgId, actorId, "version.reject", "version", versionId, "ok");
    });
    return this.store.findVersion(versionId)!;
  }

  suspendVersion(actorId: string, versionId: string) {
    const v = this.store.findVersion(versionId);
    if (!v) throw new DomainError(404, "not_found");
    if (!this.store.hasIpRole(v.orgId, v.ipId, actorId, "ip_approver") &&
        !this.store.hasIpRole(v.orgId, v.ipId, actorId, "ip_distributor"))
      throw new DomainError(403, "forbidden");
    this.store.tx(() => {
      const changed = this.store.updateVersionIfRev(versionId, v.rev, {
        status: "suspended", rev: v.rev + 1,
      });
      if (!changed) throw new DomainError(409, "rev_mismatch");
      this.audit(v.orgId, actorId, "version.suspend", "version", versionId, "ok");
    });
    return this.store.findVersion(versionId)!;
  }

  // ---- 招待（第4章: 128bit以上のランダム値をハッシュ保存・単回・期限付き）
  createInvitation(actorId: string, orgId: string, ipId: string, email: string) {
    if (!this.store.hasIpRole(orgId, ipId, actorId, "ip_distributor"))
      throw new DomainError(403, "forbidden");
    const token = this.ids.randomToken(16); // 128 bit
    const id = this.ids.uuid();
    this.store.tx(() => {
      this.store.insertInvitation({
        id, tokenHash: tokenHash(token), emailNormalized: normalizeEmail(email),
        boundPrincipalId: null, expiresAt: this.clock.now() + this.config.invitationTtlMs,
        claimedAt: null, revokedAt: null,
      });
      this.audit(orgId, actorId, "invitation.create", "invitation", id, "ok");
    });
    this.log(`invitation created id=${id}`);
    return { id, token };
  }

  claimInvitation(principalId: string, rawToken: string) {
    const principal = this.store.getPrincipal(principalId);
    if (!principal) throw new DomainError(401, "unauthenticated");
    const inv = this.store.getInvitationByTokenHash(tokenHash(rawToken));
    if (!inv) throw new DomainError(404, "not_found");
    if (principal.issuer !== this.idp.issuer) throw new DomainError(403, "issuer_mismatch");
    if (principal.emailNormalized !== inv.emailNormalized)
      throw new DomainError(403, "email_mismatch");
    if (inv.revokedAt !== null) throw new DomainError(410, "invitation_revoked");
    if (this.clock.now() >= inv.expiresAt) throw new DomainError(410, "invitation_expired");
    if (inv.claimedAt !== null) throw new DomainError(409, "invitation_reused");
    const ok = this.store.claimInvitationIfUnclaimed(inv.id, principalId, this.clock.now());
    if (!ok) throw new DomainError(409, "invitation_reused");
    // claim 済み招待に紐づく grant の実効宛先を確定させる
    for (const g of this.store.listAllGrants()) {
      if (g.invitationId === inv.id && g.effectiveRecipientId === null)
        this.store.setGrantEffectiveRecipient(g.id, principalId);
    }
    return this.store.getInvitation(inv.id)!;
  }

  // ---- 付与（第4章: 付与後の権限拡張は新規付与。期限短縮/取消は状態変更で記録）
  createGrant(actorId: string, orgId: string, ipId: string, input: {
    recipientId?: string | null;
    invitationId?: string | null;
    purpose: string;
    startAt: number;
    endAt: number;
    items: Array<{ versionId: string; allowPreview: boolean; allowOriginal: boolean }>;
  }) {
    if (!this.store.hasIpRole(orgId, ipId, actorId, "ip_distributor"))
      throw new DomainError(403, "forbidden");
    if ((input.recipientId ? 1 : 0) + (input.invitationId ? 1 : 0) !== 1)
      throw new DomainError(400, "recipient_xor_invitation");
    if (!(input.startAt < input.endAt)) throw new DomainError(400, "invalid_window");
    if (!input.items.length) throw new DomainError(400, "items_required");
    for (const item of input.items) {
      const v = this.store.getVersion(orgId, ipId, item.versionId);
      if (!v) throw new DomainError(404, "version_not_found");
      if (!item.allowPreview && !item.allowOriginal)
        throw new DomainError(400, "operation_required");
    }
    let effectiveRecipientId: string | null = input.recipientId ?? null;
    if (input.invitationId) {
      const inv = this.store.getInvitation(input.invitationId);
      if (!inv) throw new DomainError(404, "invitation_not_found");
      effectiveRecipientId = inv.boundPrincipalId;
    }
    const id = this.ids.uuid();
    this.store.tx(() => {
      this.store.insertGrant({
        id, orgId, ipId, recipientId: input.recipientId ?? null,
        invitationId: input.invitationId ?? null,
        effectiveRecipientId, purpose: input.purpose,
        startAt: input.startAt, endAt: input.endAt, state: "active",
        revokedAt: null, rev: 1, createdBy: actorId, items: input.items,
      });
      this.audit(orgId, actorId, "grant.create", "grant", id, "ok");
      this.store.insertOutbox({
        id: this.ids.uuid(), action: "notify", aggregateId: id,
        stage: "granted", readyAt: this.clock.now(), sentAt: null,
      });
    });
    return this.store.getGrant(id)!;
  }

  revokeGrant(actorId: string, grantId: string) {
    const g = this.store.getGrant(grantId);
    if (!g) throw new DomainError(404, "not_found");
    if (!this.store.hasIpRole(g.orgId, g.ipId, actorId, "ip_distributor"))
      throw new DomainError(403, "forbidden");
    let already = false;
    this.store.tx(() => {
      const changed = this.store.revokeGrantIfActive(grantId, this.clock.now());
      if (!changed) { already = true; return; }
      this.audit(g.orgId, actorId, "grant.revoke", "grant", grantId, "ok");
      this.store.insertOutbox({
        id: this.ids.uuid(), action: "notify", aggregateId: grantId,
        stage: "revoked", readyAt: this.clock.now(), sentAt: null,
      });
    });
    return { id: grantId, alreadyRevoked: already };
  }

  // ---- 配布（第4章・第5章: どの経路にも同一判定。監査は配信開始前に永続化）
  listDeliveries(principalId: string) {
    return this.store.listGrantsForRecipient(principalId).map((g) => ({
      grantId: g.id, orgId: g.orgId, ipId: g.ipId, purpose: g.purpose,
      startAt: g.startAt, endAt: g.endAt, state: g.state,
      items: g.items.map((i) => {
        const v = this.store.findVersion(i.versionId);
        return {
          versionId: i.versionId, allowPreview: i.allowPreview, allowOriginal: i.allowOriginal,
          title: v ? (this.store.findAsset(v.assetId)?.title ?? null) : null,
          versionNo: v?.versionNo ?? null,
        };
      }),
    }));
  }

  deliver(sessionToken: string, grantId: string, versionId: string,
    operation: Operation, purpose?: string, range?: { start: number; end: number }) {
    const auth = this.authenticate(sessionToken);
    const sessionRow = sessionToken ? this.store.getSession(tokenHash(sessionToken)) : null;
    const snap = this.store.deliverySnapshot(grantId, versionId);
    const decision = decideDelivery({
      now: this.clock.now(),
      principal: auth ? { id: auth.principal.id, status: auth.principal.status } : null,
      session: sessionRow
        ? { expiresAt: sessionRow.expiresAt, revokedAt: sessionRow.revokedAt }
        : null,
      version: snap.version, approval: snap.approval, grant: snap.grant,
      purpose: purpose ?? snap.grant?.purpose ?? "",
      operation,
    });
    const orgId = snap.grant?.orgId ?? snap.version?.orgId ?? "unknown";
    if (!decision.allow) {
      this.store.tx(() => {
        this.audit(orgId, auth?.principal.id ?? "anonymous", "delivery.deny",
          "version", versionId, "denied", decision.reason);
      });
      return { allow: false as const, reason: decision.reason };
    }
    const v = this.store.findVersion(versionId)!;
    const key = operation === "preview" ? v.previewKey : v.safeOriginalKey;
    if (!key) return { allow: false as const, reason: "not_found" as const };
    // 原本・派生とも、配信開始前に監査を永続化する。失敗すれば提供しない。
    this.store.tx(() => {
      this.audit(v.orgId, auth!.principal.id, "delivery.start", "version", versionId, "ok");
    });
    const head = this.blobs.head(key);
    if (!head) throw new UnavailableError("blob missing for approved version");
    let bytes: Uint8Array;
    let status = 200;
    let contentRange: string | null = null;
    if (range) {
      if (range.start < 0 || range.start >= head.size || range.end < range.start)
        return { allow: false as const, reason: "range_not_satisfiable" as const };
      const end = Math.min(range.end, head.size - 1);
      bytes = this.blobs.open(key, { start: range.start, end });
      status = 206;
      contentRange = `bytes ${range.start}-${end}/${head.size}`;
    } else {
      bytes = this.blobs.open(key);
    }
    return {
      allow: true as const, bytes, status, contentRange,
      size: head.size, mediaType: v.mediaType ?? "application/octet-stream",
      filename: v.filename ?? "file",
    };
  }

  // ---- バックアップ/復元（第6章: 復元直後は取消・停止を巻き戻さない）
  backup(): unknown {
    return this.store.dumpAll();
  }
  restoreBackup(dump: unknown) {
    const revoked = this.store.listRevocations();
    const suspended = this.store.listSuspensions();
    this.store.loadAll(dump);
    for (const r of revoked) this.store.revokeGrantIfActive(r.grantId, r.at);
    for (const s of suspended) {
      const v = this.store.findVersion(s.versionId);
      if (v && v.status !== "suspended")
        this.store.updateVersionIfRev(v.id, v.rev, { status: "suspended", rev: v.rev + 1 });
    }
  }

  /** 照合用: DB から参照されていない blob キー（孤児。第6章の照合タスクの材料） */
  listOrphanBlobs(): string[] {
    const referenced = new Set<string>();
    for (const v of this.store.listAllVersions()) {
      if (v.quarantineKey) referenced.add(v.quarantineKey);
      if (v.safeOriginalKey) referenced.add(v.safeOriginalKey);
      if (v.previewKey) referenced.add(v.previewKey);
    }
    return this.blobs.keys().filter((k) => !referenced.has(k));
  }
}
