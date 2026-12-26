# AI-compiler

**AICompiler：既存言語・compilerの機械語変換基準と現実の実績を照合し、AIが自然言語から既存機械語へ最も効率よくアクセス・操作・変換するための操作記号フォーマットと変換基盤を設計・実証するプロジェクト。**

> **現行開発基準 R8**。[8文書と採用記録](docs/r8/)を正本として設計工程を開始しました。現行の製品実物はR7のJava 17／AIC/0.2／Linux x86-64 baseline・System V ABI・ELF64 ET_RELです。R8は7 target・3 host・4成果物を対象とする拡張設計で、全設計確定、施工引渡し、品質、Owner完成認定を別状態とします。

[English](README.en.md) · [R8正本](docs/r8/) · [R8設計工程記録](docs/r8-design/DesignLedger.jsonl) · [R7旧正本](docs/r7/) · [R7品質引渡し記録](docs/evidence/R7_Quality_Handoff.md) · [R6履歴](docs/r6/) · [R4仕様書](docs/01_統合仕様書.md) · [R4工程表](docs/02_工程表.md) · [R4施工指示](docs/03_Codex施工指示書.md) · [参照と継承](docs/REFERENCES.md) · [開発規則](AGENTS.md)

## 主語と目的

本プロジェクトの主語は**AICompiler**です。目的は、現在の機械語・ISA・ABI・OS・object形式と知見を前提として、**既存機械語への最適なアクセス・アプローチ基盤**を確立することです。先に、既存言語・compilerの画一化された機械語変換の規則・基準を、実際の生成物・実行成果・制約・反例と照合します。そのうえで、AIが自然言語の目的・条件・制約を記号化し、生成・編集・検証して既存機械語へ変換できる、効率的な操作記号フォーマットを比較・設計・実証します。機械語自体の最適化・再設計は対象外です。

AIC/0.2は現行の互換変換基盤です。R8では[要求仕様](docs/r8/01_AICompiler_R8_要求仕様.jsonl)と[設計仕様](docs/r8/02_AICompiler_R8_設計仕様.jsonl)に沿って汎用の機械語変換基盤を設計します。AIC/1.0はR8の作業名称であり、全能力同等候補の採否は未確定です。[R7要求仕様](docs/r7/01_AICompiler_R7_Requirements.jsonl)と[R7設計仕様](docs/r7/02_AICompiler_R7_Design.jsonl)は現行実物の契約履歴です。

- **入力：** AIの生成・変更・検証に適した専用の文字列表現。人間の可読性は必須要件ではありません。
- **変換：** 操作の意味を保持し、規格・制約を処理する新規コンパイラ。
- **出力：** 対象CPU・OS・ABIなどの明示した条件に適合する機械命令および必要な実行形式。
- **品質：** 対応を宣言した範囲での意味保存、規格適合性、決定性、証拠と責任境界を成立条件にします。

従来の高級プログラミング言語を、**コンパイル対象の必須の中間表現にはしません**。第1世代のコンパイラ本体はJava 17で実装しています。ネイティブ観測にはC++20 consumerとABI probeを使います。

## 構成原則

`自然言語の要求・目的・制約 → AIによる操作記号生成・編集 → 意味定義・検査 → AICompiler → 対象規格に適合する既存機械語・実行形式 → consumerによる実物観測・比較`

1. 既存の言語・compiler・IR・DSL・データ/仕様形式と、その変換規則・実生成物・運用実績まで広く照合し、参照枝を保ったまま調査深度を資源に合わせて決めます。深掘り保留には理由と再開条件を記録し、未調査・保留を不採用と混同しません。
2. ISA、ABI、OSインターフェース、実行形式の公式仕様と照合し、規格上の要求と既存実装上の都合を混同しません。
3. 既存compiler implementationも参照しますが、LLVM/GCC/CompCertは広い参照母集団の一部です。例示した枝の全言語・全版を調査済みとはしません。
4. 入力形式は既存言語・既存IRの模倣を前提とせず、AIの操作効率と意味の一意性から設計します。
5. 対応環境・命令・操作の範囲は明示し、非対応対象を黙って成功扱いしません。
6. コンパイラが保証する事項と、CPU・OS等の外部実行環境が保証する事項を区別します。

## 採用済みの初期実装範囲

- 入力はAIC/0.2の単一関数`aic_main(u64) -> u64`。`u64` wrap add/sub、equality、CFG branch、Phi、returnを扱います。
- targetはLinux x86-64 / AMD64 psABI 1.0 `baseline` / System V AMD64 ABI / ELF64 ET_RELのみ。gABI共通object参照版はELF Object File Format 4.2です。`compile` はGNU asに `--64 -march=generic64` を渡してobjectを生成します。ネイティブ観測時は、`run` では新たに生成したobjectを、`verify` では保存済みobjectを、それぞれC++20 consumerとABI probeにリンクして実行します。
- memory、pointer、I/O、syscall、global、複数function、call、exception、atomic/thread、float/vector、nondeterminismは未対応です。
- 初期backendはstack-slot方式で、性能最適化を目的にしません。非対応target・operationは拒否します。

この採用は初期実装を進める範囲を定めたもので、規格適合完了やβ公開の承認ではありません。現行命令formsとgABI共通条項の限定照合は行いましたが、契約条件の確定や全条項の適合確認は残っています。テスト結果を全CPU・全環境へ一般化しません。

## 対象外

- CPUのISA、機械語、メモリ構造・運用原理そのものの再設計
- 既存の`coding-operation-ir-compiler`、`machine-realization-core`、MINIDORA、BLUE-TANUKI、D4Pocketの開発内容の自動移植
- すべてのCPU・OS・命令・プログラムに対する初期版からの無限定な保証
- 未実装の機能、実機性能、商用品質の成立を先取りした公開主張

## 開発・検証と責任境界

技術的な成立判定は、**対象・条件を明示した範囲**について行います。コンパイラ側は入力意味の定義、変換の正当性、出力の規格適合性を担い、外部環境側は自らの仕様に従った実行を担います。テストや解析は適合性の証拠であり、局所的な結果を全環境へ一般化しません。

初期範囲と未決定項目は[R7要求仕様](docs/r7/01_AICompiler_R7_Requirements.jsonl)と[R7設計仕様](docs/r7/02_AICompiler_R7_Design.jsonl)で管理します。品質判定は実装引渡し後に行います。[R7品質工程](docs/r7/04_AICompiler_R7_Quality_Plan.jsonl) · [R7品質指示](docs/r7/06_AICompiler_R7_Quality_Instructions.jsonl)

現行のJava製品版は、採用AIC/0.2のR7宣言範囲で技術品質引渡しに到達しました。現行版の実モデル生成・編集（H1）、固定母集団の形式比較（H2）、48要求の限定品質（H3）、第三者取得・再現と引渡し（H4）を[品質引渡し記録](docs/evidence/R7_Quality_Handoff.md)に記録しています。正式受入・リリースはOwnerの判断事項です。

## 2026-11-13時点のRust版実装と検査記録（履歴）

当時のRust版はAIC/0.2のparse、型/CFG/SSA/Phi検査、参照interpreter、x86-64 assembly生成からGNU as objectまでを接続していました。実行時に`as --version`のGNU assembler識別名を確認し、C++20 harnessから生成objectをlink・実行します。branch fixtureの全u16入力とu64境界値、loop/Phi-cycle fixtureの0..255、3つのloop-header Phiと2つのbackedgeを持ち一方でswapするloop、24段・各3 predecessorのPhi合流を持つ生成CFG、長いstack frameの結果を、参照interpreterと独立した期待値計算の両方に照合します。ELF header/symbol/relocation/disassembly、ABIのRSP/RBP/callee-saved GPR・DF・x87 CW・MXCSR control状態、同一環境でのbyte determinismも確認します。ABI probeは非default丸めモードで実行し、RBP・DF・x87 CW・MXCSR controlの破壊を拒否し、許容されるMXCSR status変更を受理します。probe自身のcaller状態復元もC++側で照合します。parserのfixture変異・切り詰め耐性も検査しています。objectはprivate一時directory内で生成し、header・section範囲と`sh_addr`/`sh_addralign`整列、文字列表・symbolと`aic_main`定義を限定検査してから出力先へinstallします。不整列section addressはELF 4.2違反として拒否します。SHT_GROUP sectionとSHF_GROUP member flagは、COMDAT等のlinker selectionでentry codeが除去され得る未対応shapeとして拒否します。SHT_PREINIT_ARRAY、SHT_INIT_ARRAY、SHT_FINI_ARRAYも、初期化・終了関数pointer arrayを追加し得る未対応shapeとして拒否します。extended numberingや解釈対象のcompressed tableには未対応でした。当時のbackendが生成しなかったREL/RELA、dynamic表、非null未定義symbol、COMMONもinstall前に拒否します。process entry addressやprogram headerのoffset/countが非zeroの出力も、当時のproducerの期待範囲外として拒否します。一般ELFの不正判定や、機械語のpure性・すべての再配置不在を証明する検査ではありません。これらはhost上の局所QCで、ISA/gABIの完全照合や形式的意味保存証明ではありません。

当時のRust版の容量はsource 1 MiB、256 block、16,384命令、Phi incoming総数65,536、公開IR識別子各63 byte、assembler objectの観測量8 MiBです。GNU asのversion queryとassembly invocationはstdout/stderrをそれぞれ最大64 KiB captureし、direct childが実行を続けた場合はspawn後30秒で終了を要求します。超過は`E_LIMIT`、期限超過は`E_TOOL`で拒否します。parameterとterminatorは命令数へ含めません。CLIは上限＋1 byteまで読み、EOFを待たずに超過を拒否できます。これらは新たな実装制限で、AIC意味上の不正・総メモリやcompiler全体の時間保証・β資源契約とは区別します。assemblerのprocess descendantsはkill/waitせず、直接child終了後の追加出力も追跡しません。ELF検査では末尾NULの保証と必須名の固定長比較で、長い文字列の反復走査も除去しました。詳しくは[初期変換契約§2.5](docs/proposals/01_初期変換契約案.md)を参照してください。

2026-11-13のdebug/release suiteは各70 Rust unit tests、5 CLI tests、10 E2E testsがPASSです。実GNU asのCOMDAT `aic_main` group objectは修正前に受理され、修正後はSHT_GROUP/SHF_GROUPをunsupportedとして拒否し、既存出力保持・staging cleanupを確認しました。実GNU asの三種類のinit/fini array sectionも未対応shapeとして拒否し、出力保持・staging cleanupを確認しました。SHF_TLS flagを持つ.tdata/.tbss sectionも拒否し、出力保持・staging cleanupを確認しました。B43では非空の割当SHF_ALLOC sectionを非書込の実行codeに限定し、GNU asの.data/.rodata/.bssはinstall前に拒否、出力保持・staging cleanupを確認しました。当時のproducerの空.data/.bss sectionは維持します。B44ではGNU Binutils 2.44のSHF_EXCLUDE flagでaic_main sectionがlink時に除外され得ることを実GNU as/readelf/ldで確認し、unsupportedとしてinstall前に拒否、destination保持・staging cleanupを検査しました。gABI不正や全linker保証とは区別します。B45ではELF 4.2のSHF_MERGE flagを持つ実行sectionをas/readelfで確認し、GNU ld 2.44が重複byteを統合してaic_mainの命令列を変え、linked fixtureがSIGSEGVする反例を観測しました。当時のproducerの未対応shapeとしてinstall前に拒否し、既存出力保持・staging cleanupを確認しています。ELF一般不正や全linker保証ではありません。assemblerのstdout/stderr capture上限ちょうど/+1、両stream同時出力、runtime期限超過、version queryとassembly両phaseのcompile経路でのtimeout時に既存出力保持・staging cleanupを確認します。production期限は30秒のまま、timeout testだけ50msを指定します。公開Rust emitterは現在のIRを再検証してmetadataの一致を確認します。空entry Phiと不一致metadataの拒否、self-edgeの3-cycle／自己保持／fanoutについて48変種×263入力を独立期待値へ照合しました。さらに4-block CFGの支配判定43,248件を別方式の経路探索へ照合し、二入口循環・交互latchのPhiを実objectで検査しました。いずれも有限な対象のQCです。B46ではSHF_LINK_ORDER付き実GNU as sectionがGNU ld 2.44の`--gc-sections`で破棄され、aic_main参照が失敗する反例を確認しました。通常linkは期待値42となる限定観測も記録し、SHF_LINK_ORDERを現producer未対応shapeとしてinstall前に拒否します。B47（実行環境時計 2026-11-12 UTC）では、SHF_EXECINSTR付き`.note.GNU-stack`を現producer未対応shapeとしてinstall前に拒否します。GNU as/readelf/ld 2.44の観測ではこのnoteが`GNU_STACK RWE`を要求し、flagなしnoteは`RW`でした。focused 2 testsとdebug/release各72 Rust unit、5 CLI、10 E2EがPASSし、既存出力保持・staging cleanupと通常noteの受理を確認しました。GNU固有のproducer制限であり、ELF一般不正や最終executableのstack permission保証ではありません。詳細は[規格調査§3.27](docs/research/01_既存技術・規格調査.md)。

B48（実行環境時計 2026-11-12 UTC）では、GNU `NT_GNU_PROPERTY_TYPE_0`の`GNU_PROPERTY_X86_ISA_1_NEEDED`を検査し、AMD64 psABI baselineを超えるISA要求を持つobjectをinstall前に拒否します。GNU Binutils 2.44でv4 noteがlink後の`PT_GNU_PROPERTY`へ伝わることを観測しました。baseline note、ISA-used note、別property、noteなしは許容し、ISA noteは必須にしません。focused 3 testsとdebug/release各75 Rust unit、5 CLI、10 E2E、format/check/ClippyがPASSし、既存出力保持・staging cleanupを確認しています。これはAIC compiler objectの局所profile境界で、全link inputや最終image・実CPUの保証ではありません。詳細は[規格調査§3.28](docs/research/01_既存技術・規格調査.md)。

## Java版のビルド

Linux x86-64（WindowsではWSL2）で、JDK 17とGNU asを使います。ネイティブ実行の `run` と `verify` はC++20対応のg++も使います。

~~~sh
bash build.sh
./aic compile --target x86_64-linux-gnu examples/branch_phi.aic -o branch_phi.o
~~~

自然言語から始める場合は、利用者の原文と独立期待値から要求bundleを用意し、`run`、`inspect`、`verify` を使います。[利用手順とbundle作成例](docs/r6-runner.md)

作業成果：[既存技術・規格調査](docs/research/01_既存技術・規格調査.md) · [既存言語・表現参照地図](docs/research/02_既存言語・表現参照地図.md) · [入力表現・構文・検証境界の初回比較](docs/research/03_入力表現・構文・検証境界比較.md) · [構造化編集・版進化の限定比較](docs/research/04_構造化編集・版進化比較.md) · [制御フロー・効果・状態モデルの限定比較](docs/research/05_制御フロー・効果・状態モデル比較.md) · [整数型・数値境界の限定比較](docs/research/06_整数型・数値境界意味比較.md) · [メモリ参照・寿命・アクセス境界の限定比較](docs/research/07_メモリ参照・寿命・アクセス境界比較.md) · [診断義務・位置情報・エラー回復の限定比較](docs/research/08_診断・位置情報・エラー回復比較.md) · [採用済み初期変換契約と未決事項](docs/proposals/01_初期変換契約案.md)

## リポジトリの正本

現行開発正本R8は、採用した8文書を[SHA-256一覧](docs/r8/SHA256SUMS)と[採用記録](docs/r8/ADOPTION.jsonl)で固定しています。[設計工程台帳](docs/r8-design/DesignLedger.jsonl)に成立状態を記録します。R7旧正本の7文書も[SHA-256一覧](docs/r7/SHA256SUMS)で保持し、現行実物と互換資材の基準として参照します。

[R6設計の実bytes](docs/r6/02_AICompiler_R6_Design.jsonl)は、AIC/0.2の実行時互換資材としてJARに同梱されます。

- [要求仕様](docs/r7/01_AICompiler_R7_Requirements.jsonl) と [設計仕様](docs/r7/02_AICompiler_R7_Design.jsonl)
- [設計工程](docs/r7/03_AICompiler_R7_Design_Plan.jsonl) と [実装指示・実装手順](docs/r7/05_AICompiler_R7_Implementation_Instructions.jsonl)
- [品質工程](docs/r7/04_AICompiler_R7_Quality_Plan.jsonl)、[品質指示](docs/r7/06_AICompiler_R7_Quality_Instructions.jsonl)、[作業要領](docs/r7/07_AICompiler_R7_Procedure.jsonl)
- [R4仕様書](docs/01_統合仕様書.md)、[R4工程表](docs/02_工程表.md)、[R4施工指示書](docs/03_Codex施工指示書.md) は履歴資料
- [`AGENTS.md`](AGENTS.md) は全作業の共通要領
- [`docs/REFERENCES.md`](docs/REFERENCES.md) は参照リポジトリと継承・非継承の境界

## ライセンス

成果物の種類ごとに適用範囲を分けます。ソースコード・実装資産は **Apache-2.0**、README・仕様・設計・技術文書等は **CC BY 4.0** です。任意選択型のデュアルライセンスではありません。詳細は[LICENSE](LICENSE)と[NOTICE](NOTICE)を参照してください。

## Author

**がっちむち♂ / gatchimuchio** — Concept originator / project owner

GitHub: [gatchimuchio](https://github.com/gatchimuchio)
