// Fake アダプタ群（合成環境専用、設計 第2章・第4章・第6章）
import { createHash, randomBytes } from "node:crypto";
import type {
  BlobStore,
  Clock,
  IdentityProvider,
  Ids,
  Inspector,
  JobQueue,
  PreviewRenderer,
} from "../application/ports.ts";
import { ConflictError } from "../application/ports.ts";

export class FixedClock implements Clock {
  private t: number;
  constructor(t: number) { this.t = t; }
  now() { return this.t; }
  set(t: number) { this.t = t; }
  advance(ms: number) { this.t += ms; }
}

export class FakeIds implements Ids {
  private n = 0;
  uuid() {
    this.n += 1;
    return `00000000-0000-4000-8000-${String(this.n).padStart(12, "0")}`;
  }
  randomToken(bytes: number) { return randomBytes(bytes).toString("hex"); }
}

export const sha256hex = (data: Uint8Array | string) =>
  createHash("sha256").update(data).digest("hex");

export class MemoryBlobStore implements BlobStore {
  readonly supportsRange = true;
  private blobs = new Map<string, Uint8Array>();
  put(key: string, data: Uint8Array) {
    if (this.blobs.has(key)) throw new ConflictError(`blob key already exists: ${key}`);
    this.blobs.set(key, new Uint8Array(data));
  }
  head(key: string) {
    const b = this.blobs.get(key);
    return b ? { size: b.byteLength } : null;
  }
  open(key: string, range?: { start: number; end: number }) {
    const b = this.blobs.get(key);
    if (!b) throw new Error(`blob not found: ${key}`);
    if (!range) return new Uint8Array(b);
    return b.slice(range.start, range.end + 1);
  }
  delete(key: string) { this.blobs.delete(key); }
  keys() { return [...this.blobs.keys()]; }
}

/** 固定 issuer の Fake IdP。コードは事前に登録したものだけ交換できる */
export class FakeIdP implements IdentityProvider {
  readonly issuer: string;
  private codes = new Map<string, { sub: string; email: string; nonce: string }>();
  constructor(issuer = "https://idp.fake") { this.issuer = issuer; }
  registerCode(code: string, sub: string, email: string, nonce = "") {
    this.codes.set(code, { sub, email, nonce });
  }
  begin(state: string, nonce: string) {
    return `${this.issuer}/authorize?state=${encodeURIComponent(state)}&nonce=${encodeURIComponent(nonce)}`;
  }
  exchange(code: string) {
    const rec = this.codes.get(code);
    if (!rec) throw new Error("invalid authorization code");
    this.codes.delete(code); // 一回だけ消費
    return {
      issuer: this.issuer, sub: rec.sub, email: rec.email,
      emailVerified: true, authTime: 0, assurance: "mfa",
    };
  }
}

export class FakeInspector implements Inspector {
  private result: "clean" | "blocked" | "unknown";
  constructor(result: "clean" | "blocked" | "unknown" = "clean") { this.result = result; }
  set(result: "clean" | "blocked" | "unknown") { this.result = result; }
  inspect() { return this.result; }
}

export class FakePreviewRenderer implements PreviewRenderer {
  render(data: Uint8Array) {
    // 再エンコード済み派生の模擬: 原本とは異なるバイト列にする
    const header = new TextEncoder().encode("DERIVED:");
    const out = new Uint8Array(header.byteLength + data.byteLength);
    out.set(header, 0);
    out.set(data, header.byteLength);
    return out;
  }
}

export class MemoryJobQueue implements JobQueue {
  private q: string[] = [];
  enqueue(jobId: string) { this.q.push(jobId); }
  drain() { const r = this.q; this.q = []; return r; }
  get size() { return this.q.length; }
}
