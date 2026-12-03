// ポート契約（設計 第2章）。domain は副作用なし、application はポート越しにだけ外界へ触れる。
export interface Clock {
  now(): number; // UTC epoch ms
}
export interface Ids {
  uuid(): string;
  randomToken(bytes: number): string; // hex
}
export interface BlobStore {
  readonly supportsRange: boolean;
  /** 新規キーへの put。既存キーがあれば Conflict（キー再利用で上書きしない） */
  put(key: string, data: Uint8Array): void;
  head(key: string): { size: number } | null;
  open(key: string, range?: { start: number; end: number }): Uint8Array; // end は inclusive
  delete(key: string): void;
  keys(): string[];
}
export interface IdentityProvider {
  readonly issuer: string;
  begin(state: string, nonce: string, codeChallenge: string): string;
  exchange(code: string): {
    issuer: string;
    sub: string;
    email: string;
    emailVerified: boolean;
    authTime: number;
    assurance: string;
  };
}
export type InspectionResult = "clean" | "blocked" | "unknown";
export interface Inspector {
  inspect(data: Uint8Array, mediaType: string): InspectionResult;
}
export interface PreviewRenderer {
  /** 再エンコードした派生画像だけを返す（原本バイトは返さない） */
  render(data: Uint8Array, mediaType: string): Uint8Array;
}
export interface JobQueue {
  enqueue(jobId: string): void;
  drain(): string[];
}

export class ConflictError extends Error {
  code = "conflict";
}
export class UnavailableError extends Error {
  code = "unavailable";
}
export class DomainError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message?: string) {
    super(message ?? code);
    this.status = status;
    this.code = code;
  }
}
