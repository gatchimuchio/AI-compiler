# R8 設計作業

AICompilerを自然言語の要求から汎用ネイティブソフトウェアを構築・編集・検証できる製品へ拡張する。現行正本は[R8八文書](../r8/)、[Owner採用記録](../r8/ADOPTION.jsonl)、[追加設計正本24件](../r8/R8_Design_Addendum_20261226.jsonl)、[正式改訂正本12件](../r8/R8_Design_Amendment_20261227.jsonl)及び現在の[設計台帳](DesignLedger.jsonl)に示す。元8文書の原本と採用履歴は保存し、改訂正本の明示置換範囲を8文書の該当IDへ適用する。

## 工程と設計判断

- DP00・DP01成立済み。7target、3host JDK17、4成果物の範囲は[profile registry](DP01_ProfileRegistry.json)に固定。
- [DP20共通資源制御](DP20_LocalDesignClosure.json)と[DP19証拠・確定契約](DP19_LocalDesignClosure.json)の局所設計を閉鎖。52資源項目・14段の数値を維持し、managed消費前厳密制限、3 OSの制御・実測・停止、Java17同一JARの[supervisor構築経路](DP20_RevisedProviderJavaConstruction.jsonl)を定義。実環境のguard可用性は開始前条件として未確認。
- [DP02要求受付・独立期待値契約](DP02_FinalDesignClosure.json)の局所設計も閉鎖。[DP04共通codec](DP04_FinalDesignClosure.json)、[DP03モデル契約](DP03_FinalDesignClosure.json)、[DP05共通型・SSA・CFG](DP05_FinalDesignClosure.json)も局所設計閉鎖。
- DP00～DP23の局所設計資材を作成。正式な各工程の現在状態は[DesignLedger](DesignLedger.jsonl)を参照。全体監査で発見したDP03入力予算適合、DP08/DP12物理runtime契約、DP15標準service plan等の残件は[現行設計gate監査](DP24_CurrentDesignGateAudit.json)で管理。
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
| Lowering/MIR/ISA | [9 pass](DP12_FinalPassCompletionBindings.jsonl)、[全2443変換経路](DP12_FinalRouteMissingLedger.jsonl)、[typed MIR](DP12_MirContract.candidate.schema.json)、[314機械語形式](DP13_FinalFormRegistry.jsonl)、[100再配置](DP13_FinalRelocationRegistry.jsonl) |
| Writer/link/runtime | [100 relocation](DP13_DP14_RelocationMap.candidate.jsonl)、[writer詳細設計](DP14_ObjectWriterIntegration.json)、[format/link](DP14_DP15_FormatAndLinkContracts.candidate.jsonl)、[native観測](DP15_NativeContracts.candidate.schema.json)、[runtime ABI](DP15_RuntimeInterface.jsonl) |
| 判定/編集 | [Verdict型](DP16_VerdictContract.candidate.schema.json)、[判定規則](DP16_VerdictSemantics.jsonl)、[Patch/1](DP17_EditContract.candidate.schema.json)、[編集規則](DP17_EditSemantics.jsonl)、[全差分と安定ID](DP17_StableIdentityDiffDesign.jsonl)、[比較詳細](DP16_ComparisonPolicyDesign.jsonl)、[DP17編集拘束準備](DP17_FinalDesignClosure.json) |
| 公開入口/互換/利用 | [Public DTO](DP18_PublicContracts.candidate.schema.json)、[Java17配布](DP18_BuildPackagingContract.jsonl)、[R7互換](DP22_CompatibilityContract.jsonl)、[48/29/81/8全数照合](DP22_FinalSourceEvidence.json)、[17通常route](DP23_NormalRouteMap.jsonl)、[scope適用条件](DP23_ScopeAxes.json) |
| 許可・資源・比較 | [ResourceProfile](DP20_ReferenceResourceProfile.json)、[native課金](DP20_NativeAccountingContract.jsonl)、[改訂制御契約](DP20_RevisedResourceContract.jsonl)、[guard schema](DP20_RevisedGuardProtocol.schema.json)、[失敗証拠・確定gate](DP19_RevisedResourcePublication.jsonl)、[性能比較](DP21_ComparisonProtocol.jsonl)、[18 metricの設計](DP21_FinalMetricContract.jsonl) |
| 浮動小数点 | [R8数学意味](DP06_R8FloatingSemantics.jsonl)、[有限整数演算](DP06_R8FloatingAlgorithms.jsonl)、[68命令対応](DP06_R8FloatingOpcodeBindings.jsonl)、[中央表結合](DP06_R8FloatingIntegration.jsonl)、[独立品質設計](DP06_R8FloatingVerificationDesign.jsonl) |
| 型・所有権・外部作用 | [59結果型registry行](DP07_ResultTypeRegistry.jsonl)、[349結果型対応](DP07_ResultBindingIntegration.jsonl)、[46サービス結果](DP07_ResultServiceRegistry.jsonl)、[線形aggregate明示移動](DP05_AggregateOwnershipProjection.jsonl)、[外部メモリeffect token](DP08_EffectTokenIntegration.jsonl) |
| x86共通命令 | [Intel/AMD共通90形式（327型付きvariant）](DP13_X86CommonForms.jsonl)、[128bit ABI転送2形式](DP13_FinalSSE2Move128Addendum.jsonl)、[packing](DP13_X86CommonPackingContract.jsonl) |
| OS process情報 | [閉じたselector契約](DP10_ProcessInfoContract.jsonl)、[19型定義](DP10_ProcessInfoConcreteTypeDecls.jsonl)、[全7対象の観測経路](DP10_ProcessInfoTargetBindings.jsonl) |

[課題C01～C17対応台帳](DesignGapResolution.jsonl)、[113条項・57断言の原文とtrace](RequirementTrace.jsonl)、[217設計規定の対応候補](DP24_FinalDesignRuleCoverage.jsonl)、[170要求・断言の対応候補](DP24_FinalRequirementDesignTrace.jsonl)を保持する。349行×7対象の選定変換経路2,443件を追跡し、製品実装、品質検査、実機適合を別判定とする。

## 正式設計引渡し前の残件

- R8固有のFP意味68行を中央表および数値helper設計へ結合。IEEE 754-2019正式本文購入と条項別適合証明はOwner承認によりR8必須完成条件から分離した。[旧取得依頼](DP06_NormativeAccessRequest.jsonl)は履歴。
- AMD 4.11、Intel SDM093、Arm公式XML、RV64 ISAの選定314形式、100再配置を結合。実CPU/OS/SDKでの実機証拠は品質工程で取得する。旧AMD 4.09との版比較はNOT_RUN。
- OS物理CPU/RSSを改訂された実行制御・測定・停止・証拠契約へ結合。52資源数値と14段を維持。作用前の監視・隔離・停止不能はBLOCKED、実行後必須証拠欠損はUNKNOWNとし通常成果確定を禁止する。
- 7全対象の変換、ABI、writer、archives、実画像loader/runtimeを具体化し、独立監査で観測した標準サービス・atomic・検査scopeの設計合同を是正。23工程の局所設計が成立し、DP03は入力予算判断待ち、DP24正式凍結は未開始。217設計規定・113必須条項・57成立断言の参照候補を用意した。
- GPT-6 Lunaを実AI第一候補として保持。現行完全意味カードは、最短の可逆検討部分集合でも公開cl100k計数40,505 token/回（raw intake＋generate最低2回で81,010）。採用16,384 token/run上限との適合は未立証。実provider計数は未実施。Owner判断は[入力予算設計監査](DP03_FinalCompleteMeaningRenderDesignAudit.json)および[未採用の要求別意味閉包案](DP03_ScopedMeaningCardProposal.jsonl)に基づく。正式な[全体設計gate](DP24_CurrentDesignGateAudit.json)の解除前にDIおよび品質検査を開始しない。

[設計資産manifest](DesignAssetManifest.jsonl)は上記候補と歴史準備資産のbytes同一性を保持する。
