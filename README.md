# ip-asset — IPアセット管理・提供システム P0（合成環境）

KAZAMI-358 詳細設計 v0.2（`~/workspace/ip-asset/DESIGN-v0.2.md`）に基づく P0 の TDD 実装。
実データ・実アカウント・本番配備は含まない。ローカルの模擬バインディングで完結する。

## 実行

```sh
npm test   # node --test test/*.test.ts（依存パッケージなし、Node 24 の型ストリップで実行）
```

## 構成（設計 第2章）

- `src/domain/` — 副作用なし。`delivery-policy.ts` が配布可否の純関数（第4章の判定順序）
- `src/application/` — ユースケースとポート。`service.ts`（版ライフサイクル、承認、招待、付与、配布、復元）、`store.ts`（MetadataStore 契約）、`ports.ts`
- `src/adapters/` — `memory-store.ts` / `sqlite-store.ts`（D1 相当、node:sqlite）、`fakes.ts`（Fake IdP / Inspector / Blob / Queue / Clock）
- `src/http/` — `app.ts`（第5章の API、エラー形式 `{error:{code,requestId}}`、keys は応答に含めない）

## P0 の範囲（設計 第7章）

1. delivery-policy のテーブル駆動テスト（A=承認済み v2 原本のみ、B=派生のみ、別IP/別主体拒否、境界時刻、未検査・停止、用途違い、v3 追加で v2 不変）
2. リポジトリ契約テスト（memory / sqlite 同一契約）: 誤紐付け拒否、原子性とロールバック、冪等キー、lease 競合
3. HTTP 統合: Fake IdP → 招待 → 一覧 → プレビュー → 原本 → 取消。GET/HEAD/Range の同一認可、取消後の拒否、招待の失敗系
4. 隔離・Queue・Blob 契約: サイズ/形式、検査 Unknown で提供不可、完了後の再実行は変化 0、復元で取消・停止が巻き戻らない

P1（Drive / Dropbox 連携）と実環境は別段階。
