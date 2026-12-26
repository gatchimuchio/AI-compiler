# R8 設計作業

AICompilerを自然言語の要求から汎用ネイティブソフトウェアを構築・編集・検証できる製品へ拡張します。[R8八文書](../r8/)と[採用記録](../r8/ADOPTION.jsonl)を現行開発の基準としています。R7の限定製品と品質証拠は互換・来歴として保持しています。

## 工程の成立状態

- DP00（着手・採用境界と実物基準固定）成立。[基準・資産棚卸し](DP00.jsonl)
- DP01（全体境界・対象profile決定）成立。[7対象・3ホストのprofile境界契約](DP01_ProfileRegistry.json)、[製品入口・部品接続](DP01_ProductBoundary.jsonl)、[7ターゲットの原典調査](DP01_ProfileResearch.jsonl)、[共通原典の整理](DP01_SourceResolution.jsonl)、[対象行列](DP01_TargetMatrix.jsonl)。具体ABI/ISA/format/runtime/guard表は担当する下位DPで確定する。
- DP20（信頼・許可・資源境界）作業中。52の資源項目と14段の制限を[reference profile](DP20_ReferenceResourceProfile.json)に具体化し、[許可・資源契約](DP20_ReferenceResourceContract.jsonl)を作成。各OSの資源強制保証には未確定条件がある。[24制御機構](DP20_HostGuardControlMatrix.prep.jsonl)
- DP19、DP02、DP03の共通記録・要求・モデル接続を候補schemaに具体化。後続依存の正式設計引渡しは未成立。
- DI00〜DI24の製品施工は未着手。DP24の全設計引渡し後に開始する。
- R8品質工程は未実施。DI24の全実装引渡し後に開始する。

[設計工程台帳](DesignLedger.jsonl)には各DP/DIの依存と状態を、[要求追跡台帳](RequirementTrace.jsonl)には113の必須条項と57の成立断言を記録しています。候補資材の存在によって設計凍結・実装・品質合格を宣言しません。

## 採用した対象と設計条件

| Target | 対象 | 採用した最低環境 |
|---|---|---|
| T-LX | Linux x86-64 | Ubuntu 24.04 LTS、Linux 6.8、glibc 2.39 |
| T-LA | Linux AArch64 | Ubuntu 24.04 LTS、Linux 6.8、glibc 2.39 |
| T-LR | Linux RV64GC | Debian 13、Linux 6.12、glibc 2.41、LP64D |
| T-WX | Windows x86-64 | Windows 11 25H2、SDK 10.0.26100.0 |
| T-WA | Windows AArch64 | Windows 11 25H2、SDK 10.0.26100.0 |
| T-MX | macOS x86-64 | macOS 15.5、Xcode 16.4 SDK 15.5 |
| T-MA | macOS AArch64 | macOS 15.5、Xcode 16.4 SDK 15.5 |

3ホスト×7ターゲットの直接object生成行21件と、7ターゲット×4成果物のnative観測行28件を別の母集団として保持しています。WSL2・Windows x64の環境は読み取り確認済みです。他の実機および必要なSDK・実行権限の所在は未確認で、取得できない観測はBLOCKEDとして扱います。

直前の最低OS/SDK・資源・性能数値案に対するOwnerの「続行」を、提示済み条件で作業を継続する指示と解釈し、[採用適用記録](DecisionRecords.jsonl)に原文・対象版・適用範囲を固定しました。[原提案](DecisionProposals.jsonl)の数値を保持し、[reference性能比較条件](DP21_ReferencePerformanceProfile.json)へ接続しています。実API送信、実費、SDK・外部実機の個別条件は実時認可に結び付けます。

## 設計準備の境界

独立して準備できる契約・スキーマについては、[設計工程台帳](DesignLedger.jsonl)に参照を記録しています。原典参照は版・取得時点・SHA-256・適用条項・未取得理由を示しています。

| 設計領域 | 今回の具体化 | 残件 |
|---|---|---|
| DP19 | [保存・因果・確定・cache契約](DP19_Preparation.jsonl)と[共通schema](DP19_Evidence.draft.schema.json) | DP20強制設計と下位payload接続 |
| DP02/03 | [Request/2・RawContext・IntentPlan・OracleSet](DP02_RequestEnvelope.draft.schema.json)、[ModelRequest/ModelResponse/Generation等](DP03_ModelContracts.candidate.schema.json) | DP04/17のpayload grammar、実adapter能力、許可と予算との最終結合 |
| DP05〜11 | [353命令候補の照合](DP05_DP11_CoreAuditSummary.json)、[設計欠陥17件](DP05_DP11_OpcodeClosureGaps.jsonl)、[20修正案](DP05_DP11_OpcodeRowCorrections.prep.jsonl) | [11未決事項](DP05_DP11_OpcodeUnresolvedGaps.jsonl)・全型/命令表と一意な意味遷移の確定 |
| DP06 | [IEEE 754-2019正規本文の入手調査](DP06_FloatingStandardAcquisition.json) | 公式規格本文未取得。FPの全規範意味を固定できない |
| DP09 | [7 ABIの引数・戻り値・stack・variadic等](DP09_CallABIContractCandidate.jsonl) | 再帰aggregate/vector/FFI型/va_arg/stack guard/TLS/unwind詳細 |
| DP20 | [52項目の制御機構対応](DP20_52FieldCoverage.prep.jsonl) | 3 hostのprocess tree合計CPU/RSSの厳密上限、native heap/stack/step課金と外部呼出し迂回遮断の合成保証 |
| DP21 | [採用性能・品質費用条件](DP21_ReferencePerformanceProfile.json) | 比較対象、同一条件、価格snapshot等の下位設計確定 |

規格本文・host強制能力・完全なopcode/ABI/ISA/reloc/format/OSサービス表の不足はDP24までに解消する必要があります。R8適合製品の実装着手条件は未成立です。
