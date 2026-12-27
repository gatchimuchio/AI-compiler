# R8 設計作業

AICompilerを自然言語の要求から汎用ネイティブソフトウェアを構築・編集・検証できる製品へ拡張する。現行正本は[R8八文書](../r8/)、[Owner採用記録](../r8/ADOPTION.jsonl)、[追加設計正本24件](../r8/R8_Design_Addendum_20261226.jsonl)、[正式改訂正本12件](../r8/R8_Design_Amendment_20261227.jsonl)及び現在の[設計台帳](DesignLedger.jsonl)に示す。元8文書の原本と採用履歴は保存し、改訂正本の明示置換範囲を8文書の該当IDへ適用する。

## 工程と設計判断

- DP00・DP01成立済み。7target、3host JDK17、4成果物の範囲は[profile registry](DP01_ProfileRegistry.json)に固定。
- [DP20共通資源制御](DP20_LocalDesignClosure.json)と[DP19証拠・確定契約](DP19_LocalDesignClosure.json)の局所設計を閉鎖。52資源項目・14段の数値を維持し、managed消費前厳密制限、3 OSの制御・実測・停止、Java17同一JARの[supervisor構築経路](DP20_RevisedProviderJavaConstruction.jsonl)を定義。実環境のguard可用性は開始前条件として未確認。
- [DP02要求受付・独立期待値契約](DP02_FinalDesignClosure.json)の局所設計も閉鎖。[DP04共通codec](DP04_FinalDesignClosure.json)、[DP03モデル契約](DP03_FinalDesignClosure.json)、[DP05共通型・SSA・CFG](DP05_FinalDesignClosure.json)も局所設計閉鎖。
- [DP06数値170命令](DP06_FinalDesignClosure.json)、[DP07論理配置・aggregate](DP07_FinalDesignClosure.json)、[DP08メモリ・所有権](DP08_FinalDesignClosure.json)の局所設計を閉鎖。[DP09全7 ABI](DP09_FinalDesignClosure.json)の局所設計も閉鎖。[DP10サービス](DP10_FinalDesignClosure.json)、[DP11並行処理](DP11_FinalDesignClosure.json)の局所設計も閉鎖。[DP17](DP17_FinalDesignClosure.json) / 15/25工程成立。残10工程と全体DesignHandoffは継続。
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

21 cross object、28 native witnessを別母集団に固定。[補足原典](DP01_SourceSupplement.jsonl)はDebian GCC packaging RV64GC/LP64DのSHA照合と旧AMD 4.09原本取得失敗の履歴を記録。[AMD 4.11原典証拠](DP13_AMD411_SourceEvidence.json)では原PDF 4355頁、27,645,192 bytes、採用SHA-256との一致を確認。Intel/AMD個別実機証拠も保持条件に入れる。

## 具体化済み設計資材

| 領域 | 主な現行設計資材 |
|---|---|
| 要求・モデル・証拠 | [Request/2現行schema](DP02_FinalRequestEnvelope.schema.json)、[要求受付契約](DP02_FinalSemanticContract.jsonl)、[モデル現行schema](DP03_FinalModelContracts.schema.json)、[OpenAI wire設計](DP03_FinalOpenAiContract.jsonl)、[14段のproducer/consumer](DP19_StageProducerConsumer.jsonl)、[保存状態](DP19_EvidencePublicationAndRevalidation.jsonl) |
| 記号・型・意味 | [349正規行](OpcodeSchema.normalized.jsonl)、[353元行対応](OpcodeSourceMapping.jsonl)、[20型](TypeSchema.concrete.jsonl)、[469共通定義](DP04_CodecDefinitionTable.jsonl)、[canonical](AIC_1_0.strict.candidate.schema.json)、[compact](AIC_K_1_0_candidate_1.strict.candidate.schema.json)、[両形式生成規則](DP04_GenerationContract.jsonl) |
| メモリとABI | [41 memory transition](DP08_MemoryTransitionTable.jsonl)、[memory state](DP08_MemorySemantics.jsonl)、[7 ABI×20型](DP09_FinalABITypeMatrix.jsonl)、[cleanup](DP09_CleanupEntryContract.jsonl) |
| 外部作用・並行処理 | [59登録サービス](DP10_FinalServiceRegistry.jsonl)、[入力型binding](DP10_ServiceInputDesignSummary.json)、[ServiceTable](DP10_ServiceTableRows.jsonl)、[同期とmemory model](DP11_FinalConcurrencyContract.jsonl)、[atomic](DP11_AtomicRows.jsonl)、[target service bindings](DP10_DP11_ServiceBackendBindings.jsonl) |
| Lowering/MIR/ISA | [9 pass](DP12_LoweringPassContract.jsonl)、[整数recipe](DP12_IntegerLoweringRecipes.jsonl)、[typed MIR](DP12_MirContract.candidate.schema.json)、[lowering詳細](DP12_PreparationDesignSummary.json)、[残件2443セル](DP12_FinalRouteMissingSummary.json)、[300基底＋4特殊form](DP13_EncodingRows.candidate.jsonl)、[2443 route候補](C16_OpcodeTargetRoutes.summary.json) |
| Writer/link/runtime | [100 relocation](DP13_DP14_RelocationMap.candidate.jsonl)、[writer詳細設計](DP14_ObjectWriterIntegration.json)、[format/link](DP14_DP15_FormatAndLinkContracts.candidate.jsonl)、[native観測](DP15_NativeContracts.candidate.schema.json)、[runtime ABI](DP15_RuntimeInterface.jsonl) |
| 判定/編集 | [Verdict型](DP16_VerdictContract.candidate.schema.json)、[判定規則](DP16_VerdictSemantics.jsonl)、[Patch/1](DP17_EditContract.candidate.schema.json)、[編集規則](DP17_EditSemantics.jsonl)、[全差分と安定ID](DP17_StableIdentityDiffDesign.jsonl)、[比較詳細](DP16_ComparisonPolicyDesign.jsonl)、[DP17編集拘束準備](DP17_FinalDesignClosure.json) |
| 公開入口/互換/利用 | [Public DTO](DP18_PublicContracts.candidate.schema.json)、[Java17配布](DP18_BuildPackagingContract.jsonl)、[R7互換](DP22_CompatibilityContract.jsonl)、[48/29/81/8全数照合](DP22_FinalSourceEvidence.json)、[17通常route](DP23_NormalRouteMap.jsonl)、[scope適用条件](DP23_ScopeAxes.json) |
| 許可・資源・比較 | [ResourceProfile](DP20_ReferenceResourceProfile.json)、[native課金](DP20_NativeAccountingContract.jsonl)、[改訂制御契約](DP20_RevisedResourceContract.jsonl)、[guard schema](DP20_RevisedGuardProtocol.schema.json)、[失敗証拠・確定gate](DP19_RevisedResourcePublication.jsonl)、[性能比較](DP21_ComparisonProtocol.jsonl)、[18 metricの設計](DP21_FinalMetricContract.jsonl) |
| 浮動小数点 | [R8数学意味](DP06_R8FloatingSemantics.jsonl)、[有限整数演算](DP06_R8FloatingAlgorithms.jsonl)、[68命令対応](DP06_R8FloatingOpcodeBindings.jsonl)、[中央表結合](DP06_R8FloatingIntegration.jsonl)、[独立品質設計](DP06_R8FloatingVerificationDesign.jsonl) |
| 型・所有権・外部作用 | [59結果型registry行](DP07_ResultTypeRegistry.jsonl)、[349結果型対応](DP07_ResultBindingIntegration.jsonl)、[46サービス結果](DP07_ResultServiceRegistry.jsonl)、[線形aggregate明示移動](DP05_AggregateOwnershipProjection.jsonl)、[外部メモリeffect token](DP08_EffectTokenIntegration.jsonl) |
| x86共通命令 | [AMD現行88形式/258パターン照合](DP13_AMD411_FormAudit.jsonl)、[Intel/AMD共通325型付き形式](DP13_X86CommonForms.jsonl)、[packing](DP13_X86CommonPackingContract.jsonl)、[中央形式表統合](DP13_X86CommonIntegration.jsonl) |
| OS process情報 | [閉じたselector契約](DP10_ProcessInfoContract.jsonl)、[19型定義](DP10_ProcessInfoConcreteTypeDecls.jsonl)、[全7対象の観測経路](DP10_ProcessInfoTargetBindings.jsonl) |

[課題C01～C17対応台帳](DesignGapResolution.jsonl)、[170条項/断言の原文とtrace](RequirementTrace.jsonl)、[89条項/断言の局所設計証拠・81未閉鎖](DP24_LocalClauseEvidenceIndex.jsonl)、[全体設計整合監査](DP24_DesignConsistencyAudit.jsonl)を保持する。両schema構造定義の直接falseは0、349行×7対象のroute候補も全セル付与済みであるが、必須全意味域での実現確定セル数は0。形式構造の検査を意味・実装・品質合格へ拡張しない。

## 正式設計引渡し前の残件

- R8固有のFP意味68行を中央表に結合。全対象helperの実体化・ABI/配置/guardの下位設計を結合する。IEEE 754-2019正式本文購入と条項別適合証明はOwner承認によりR8必須完成条件から分離した。[旧取得依頼](DP06_NormativeAccessRequest.jsonl)は履歴。
- AMD 4.11およびIntel SDM093公式原本の実SHAが一致し、88形式/258数値パターンを照合。共通325型付き形式とpackingを定義。全ISAの必須命令へのABI/relocの最終結合、Intel/AMD独立実CPU証拠が残る。旧4.09との新版比較はNOT_RUN。
- OS物理CPU/RSSの全瞬間超過ゼロ保証はOwner改訂により制御・測定契約へ変更。現行規則をguard/registry/DP19へ接続済み。監視・隔離・停止能力不足は作用前BLOCKED、実行後証拠欠損UNKNOWNで通常成果物確定を拒否。下流の全命令、サービス、FFI、actor、ABIへ契約を束縛していく。
- 全349行の型/属性/target全意味域、helper実体設計、ABI/ISA/reloc/loader/TLS/unwind/metadata、全producer→consumerの正式な一貫性・意味対応が未凍結。全113条項57断言の確定条件とDP24 handoffが必要。
- gpt-6-lunaは採用第一候補、実価格・資格・実行環境/SDK・独立試験母集団は品質入口で固定。実外部作用・費用・公開未実行。

[設計資産manifest](DesignAssetManifest.jsonl)は上記候補と歴史準備資産のbytes同一性を保持する。
