# DP20 信頼・権限・資源境界

AICompilerの製品制御は同一Java 17 JARのPolicy、Budget、ExecutionGuard、worker、supervisorで構成する。対象の環境に入る作用は実行前の認可、資源予約、隔離と停止能力の確認を条件とする。

```mermaid
flowchart TB
    owner[許可主体の承認] --> policy[Policy / Permission]
    raw[原文・添付・外部入力] --> intake[有界入力・要求確認]
    intake --> policy
    policy --> budget[Budget / Deadline / ExecutionGuard]
    secrets[保護された資格情報参照] --> adapter[実AI adapter]
    budget --> supervisor[信頼 Java17 supervisor]
    supervisor -->|arm / start / stop / observation| os[OS guard / root / network isolation]
    supervisor -->|guarded domain| worker[同一JAR worker]
    worker --> adapter
    adapter -->|許可済み個別送信| model[外部AI]
    model -->|未信頼応答| worker
    worker --> ir[記号 / IR / 機械語・成果物生成]
    ir --> runtime[許可済native・FFI・child]
    os --> runtime
    runtime -->|値・作用・実測| supervisor
    worker -->|private staging・実証拠| supervisor
    supervisor --> gate[DP19 ResourcePublicationGate]
    gate -->|許可・期限・全必要証拠成立| publish[信頼 no-replace publisher]
    gate -->|拒否・超過・UNKNOWN| evidence[別失敗証拠領域]
    publish --> immutable[不変manifestと実成果物]
```

- 原文、指示書内の処理対象データ、モデル応答、生成記号、ツール出力、native値、外部ライブラリ及びホスト自己申告は権限を発行できない。認可は対象・主体・操作・期間・作用・上限を固定して検証する。
- worker内のmanaged heap/stack/step/thread及び論理資源は消費前に制限する。supervisorはOSの実強制制御、累積CPU、定義済みRSS観測、全子孫停止確認及び作用証拠を担当する。型、意味、所有権、ABI、外部作用の境界は後続設計からこの契約へ接続する。
- 資格情報は認可済adapterの取得口に限定する。モデル、生成artifact、guard command line、診断ログや未許可の外部プロセスへ渡さない。
- 通常成果物の公開は全必要資源証拠と実行事実が確定し、完全なprivate stagingが成立した後に許可する。結果が不明なら別証拠のみ保存し、旧確定物を変更しない。

詳細な通信・全14段の呼出し・ホスト別構築条件・証拠契約は `DP20_RevisedProviderContract.jsonl`、`DP20_RevisedProviderCallGraph.jsonl`、`DP20_RevisedProviderJavaConstruction.jsonl`、`DP20_RevisedGuardProtocol.schema.json`、`DP19_RevisedResourcePublication.jsonl` に固定する。
