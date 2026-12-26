# R8 設計作業

AICompilerを自然言語の要求から汎用ネイティブソフトウェアを構築・編集・検証できる製品へ拡張します。[R8八文書](../r8/)と[採用記録](../r8/ADOPTION.jsonl)を現行開発の基準としています。R7の限定製品と品質証拠は互換・来歴として保持しています。

## 工程の成立状態

- DP00（着手・採用境界と実物基準固定）成立。[基準・資産棚卸し](DP00.jsonl)
- DP01（全体境界・対象profile決定）作業中。[製品入口・部品接続](DP01_ProductBoundary.jsonl)、[7ターゲットの原典調査・profile案](DP01_ProfileResearch.jsonl)、[共通原典の整理](DP01_SourceResolution.jsonl)、[対象行列](DP01_TargetMatrix.jsonl)
- DP20・DP19等の独立設計準備は候補資材として作成中。依存設計の未凍結により正式設計引渡しは未成立。
- DI00〜DI24の製品施工は未着手。DP24の全設計引渡し後に開始する。
- R8品質工程は未実施。DI24の全実装引渡し後に開始する。

[設計工程台帳](DesignLedger.jsonl)には各DP/DIの依存と状態を、[要求追跡台帳](RequirementTrace.jsonl)には113の必須条項と57の成立断言を記録しています。候補資材の存在によって設計凍結・実装・品質合格を宣言しません。

## 対象の固定と設計判断案

| Target | 対象 | 最低環境の設計案 |
|---|---|---|
| T-LX | Linux x86-64 | Ubuntu 24.04 LTS、Linux 6.8、glibc 2.39 |
| T-LA | Linux AArch64 | Ubuntu 24.04 LTS、Linux 6.8、glibc 2.39 |
| T-LR | Linux RV64GC | Debian 13、Linux 6.12、glibc 2.41、LP64D |
| T-WX | Windows x86-64 | Windows 11 25H2、SDK 10.0.26100.0 |
| T-WA | Windows AArch64 | Windows 11 25H2、SDK 10.0.26100.0 |
| T-MX | macOS x86-64 | macOS 15.5、Xcode 16.4 SDK 15.5 |
| T-MA | macOS AArch64 | macOS 15.5、Xcode 16.4 SDK 15.5 |

3ホスト×7ターゲットの直接object生成行21件と、7ターゲット×4成果物のnative観測行28件を別の母集団として保持しています。WSL2・Windows x64の環境は読み取り確認済みです。他の実機および必要なSDK・実行権限の所在は未確認で、取得できない観測はBLOCKEDとして扱います。

[設計判断案](DecisionProposals.jsonl)に、最低OS/SDKの候補、初期reference資源・性能比較・実AI評価の具体数値候補を示しました。R8のR01.1、R21、Q00.4、P05に従い、Owner採否と必要な根拠によって固定するまで未確定とします。

## 設計準備の境界

独立して準備できる契約・スキーマについては、[設計工程台帳](DesignLedger.jsonl)の `設計準備` で参照しています。原典参照は版・取得時点・SHA-256・適用条項・未取得理由を示し、原典本文の転載や実機動作の先取りは行いません。下位契約の凍結、ISAの個別form/ABI/relocation/format writer、全能力のOpcodeSchema、実行環境の強制保証、Ownerの資源・性能値の確定がDesignHandoffまでの作業です。
