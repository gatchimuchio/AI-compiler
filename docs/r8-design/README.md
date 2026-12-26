# R8 設計作業

AICompilerを自然言語の要求から汎用ネイティブソフトウェアを構築・編集・検証できる製品へ拡張する。現行正本は[R8八文書](../r8/)、[Owner採用記録](../r8/ADOPTION.jsonl)、[追加設計正本24件](../r8/R8_Design_Addendum_20261226.jsonl)、及び現在の[設計台帳](DesignLedger.jsonl)に示す。追加採用は以前のR8本文を改変せず、指定したC01～17・3技術課題・全設計・品質条件を具体化する。

## 工程と設計判断

- DP00・DP01成立済み。7target、3host JDK17、4成果物の範囲は[profile registry](DP01_ProfileRegistry.json)に固定。
- DP20作業中。52資源項目、14段上限、3層guardとnative step/heap/stack/thread/FFI事前課金規則を具体化。厳密CPU/RSS強制proofは未成立。
- DP02～DP19、DP21～DP24は依存関係に沿い独立した設計資材の具体化を実施。元R8の正式設計入口・引渡し条件を満たしていない工程は台帳上未完。
- DI00～DI24はNOT_STARTED、QP/QIはNOT_RUN。正式DP24 DesignHandoff後に実装、DI24 ImplementationHandoff後に独立品質工程。

採用済みの最低OS/SDK・資源上限・比較条件を再承認待ちとしない。[DecisionProposals](DecisionProposals.jsonl)など原提案・元調査/準備記録は判断時点の履歴。現行状態は追加正本、台帳、設計課題対応表及び各領域の具体化資材を参照する。

## 対象環境

| Target | 対象 | 最低環境 |
|---|---|---|
| T-LX | Linux x86-64 | Ubuntu 24.04 LTS、Linux 6.8、glibc 2.39 |
| T-LA | Linux AArch64 | Ubuntu 24.04 LTS、Linux 6.8、glibc 2.39 |
| T-LR | Linux RV64GC | Debian 13、Linux 6.12、glibc 2.41、LP64D |
| T-WX | Windows x86-64 | Windows 11 25H2、SDK 10.0.26100.0 |
| T-WA | Windows AArch64 | Windows 11 25H2、SDK 10.0.26100.0 |
| T-MX | macOS x86-64 | macOS 15.5、Xcode 16.4 SDK 15.5 |
| T-MA | macOS AArch64 | macOS 15.5、Xcode 16.4 SDK 15.5 |

21 cross object、28 native witnessを別母集団に固定。[補足原典](DP01_SourceSupplement.jsonl)はDebian GCC packaging RV64GC/LP64DのSHA照合とAMD APM指定版未取得状態を記録。Intel/AMD個別実機証拠も保持条件に入れる。

## 具体化済み設計資材

| 領域 | 主な現行設計資材 |
|---|---|
| 要求・モデル・証拠 | [Request/2](DP02_RequestEnvelope.draft.schema.json)、[モデル](DP03_ModelContracts.candidate.schema.json)、[14段のproducer/consumer](DP19_StageProducerConsumer.jsonl)、[保存状態](DP19_EvidencePublicationAndRevalidation.jsonl) |
| 記号・型・意味 | [349正規行](OpcodeSchema.normalized.jsonl)、[353元行対応](OpcodeSourceMapping.jsonl)、[20型](TypeSchema.concrete.jsonl)、[468共通定義](DP04_CodecDefinitionTable.jsonl)、[canonical](AIC_1_0.strict.candidate.schema.json)、[compact](AIC_K_1_0_candidate_1.strict.candidate.schema.json)、[両形式生成規則](DP04_GenerationContract.jsonl) |
| メモリとABI | [37 memory transition](DP08_MemoryTransitionTable.jsonl)、[memory state](DP08_MemorySemantics.jsonl)、[7 ABI](DP09_C11_C13_AbiAlgorithm.jsonl)、[cleanup](DP09_CleanupEntryContract.jsonl) |
| 外部作用・並行処理 | [ServiceTable](DP10_ServiceTableRows.jsonl)、[同期とmemory model](DP11_MemoryModelContract.jsonl)、[atomic](DP11_AtomicRows.jsonl)、[target service bindings](DP10_DP11_ServiceBackendBindings.jsonl) |
| Lowering/MIR/ISA | [9 pass](DP12_LoweringPassContract.jsonl)、[整数recipe](DP12_IntegerLoweringRecipes.jsonl)、[typed MIR](DP12_MirContract.candidate.schema.json)、[300 encoding form](DP13_EncodingRows.candidate.jsonl)、[2443 route候補](C16_OpcodeTargetRoutes.summary.json) |
| Writer/link/runtime | [relocation](DP13_DP14_RelocationMap.candidate.jsonl)、[format/link](DP14_DP15_FormatAndLinkContracts.candidate.jsonl)、[native観測](DP15_NativeContracts.candidate.schema.json)、[runtime ABI](DP15_RuntimeInterface.jsonl) |
| 判定/編集 | [Verdict型](DP16_VerdictContract.candidate.schema.json)、[判定規則](DP16_VerdictSemantics.jsonl)、[Patch/1](DP17_EditContract.candidate.schema.json)、[編集規則](DP17_EditSemantics.jsonl) |
| 公開入口/互換/利用 | [Public DTO](DP18_PublicContracts.candidate.schema.json)、[Java17配布](DP18_BuildPackagingContract.jsonl)、[R7互換](DP22_CompatibilityContract.jsonl)、[17通常route](DP23_NormalRouteMap.jsonl)、[scope適用条件](DP23_ScopeAxes.json) |
| 許可・資源・比較 | [ResourceProfile](DP20_ReferenceResourceProfile.json)、[native課金](DP20_NativeAccountingContract.jsonl)、[guard](DP20_StrictGuardProof.jsonl)、[性能比較](DP21_ComparisonProtocol.jsonl) |

[課題C01～C17対応台帳](DesignGapResolution.jsonl)、[170条項/断言 trace](RequirementTrace.jsonl)、[全体設計整合監査](DP24_DesignConsistencyAudit.jsonl)を保持する。両schema構造定義の直接falseは0、349行×7対象のroute候補も全セル付与済みであるが、必須全意味域での実現確定セル数は0。形式構造の検査を意味・実装・品質合格へ拡張しない。

## 正式設計引渡し前の残件

- [IEEE 754-2019・ISO/IEC 60559:2020取得](DP06_NormativeAccessRequest.jsonl)。C07/DP06の全規範意味とFP helper/target条件が未確定。別予算又は正規本文提供待ち。
- AMD 40332 Rev4.09正式原本未取得。最新版別版を置換採用せず、同一Intel/AMDベースラインform確認と独立証人を維持。
- Windows/Linux/macOSの厳密なtree累積CPU・同時RSSとguard合成保証が未成立。保証不能時は対象作用開始前BLOCKED。
- 全349行の型/属性/target全意味域、helper実体設計、ABI/ISA/reloc/loader/TLS/unwind/metadata、全producer→consumerの正式な一貫性・意味対応が未凍結。全113条項57断言の確定条件とDP24 handoffが必要。
- gpt-6-lunaは採用第一候補、実価格・資格・実行環境/SDK・独立試験母集団は品質入口で固定。実外部作用・費用・公開未実行。

[設計資産manifest](DesignAssetManifest.jsonl)は上記候補と歴史準備資産のbytes同一性を保持する。
