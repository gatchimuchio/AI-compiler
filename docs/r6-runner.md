# R6 runnerの構築と使用条件

対象はLinux x86-64上のJava 17版AICompiler。Windows開発ではWSL2のUbuntuをhostとして使う。
このページはR7の基準となったJava版の利用案内です。現行の製品契約は[R7設計仕様](r7/02_AICompiler_R7_Design.jsonl)にあります。
ビルドは[R6設計JSONLの実bytes](r6/02_AICompiler_R6_Design.jsonl)をAIC/0.2の互換資材として同梱します。

## 構築と入口

~~~sh
bash build.sh
./aic run --request REQUEST_JSON --result-dir NEW_DIRECTORY
./aic inspect --result NEW_DIRECTORY/result.json
./aic verify --result NEW_DIRECTORY/result.json --execution-profile PROFILE_JSON
~~~

`build.sh` は `build/aic.jar` を作る。起動には `java -jar build/aic.jar` も使える。
JavaのAPIからは `aic.AICompiler` の同名メソッドを呼ぶ。

- `compile` は既存のAIC/0.2からELF64 ET_RELを作る入口。使用するGNU asの引数は従来どおり。
- `run` は宣言された要求、profile、予算でモデルとローカルツールを呼ぶ。実行入力を宣言する場合は、生成した同じobjectをC++20 consumerとABI probeへリンクして使う。
- `inspect` は確定したmanifestを読み、保存時の結果と現在の成果物の所在・ハッシュを返す。
- `verify` は信頼済みの別runに保存した記号とobjectを読み、新しい実行条件で再評価する。入力にできるのは、この実装で構築・確定したrunの成果。manifestのハッシュは成果物の内容を照合するもので、作成者の認証には使えない。
- 3コマンドは標準出力に `AIC.CommandResponse/1` を1件返す。結果として参照できるのはmanifest確定後の `result.json`。

## 要求bundle

`AIC.Request/1` のprofileと原文は、要求JSONと同じbundleに相対パスで配置する。
`PRESENT` の参照には `artifact_id`、`media_type`、`size_bytes`、`sha256`、`location` が必要。
サイズと回数などの整数は先行ゼロのない十進文字列、SHA-256は小文字64桁。
原文はUTF-8の実bytesを保持し、明示された主語・目的・節のspanはその原文を指す。
型とフィールドの対応は[Wire.java](../src/main/java/aic/Wire.java)にある。

<table>
<thead><tr><th>profile</th><th>この実装で使用する値</th></tr></thead>
<tbody>
<tr><td>ExecutionProfile</td><td>version <code>1</code>、trust_scope <code>TRUSTED_LOCAL_TOOLS</code>、consumer_mode <code>NATIVE</code>、durability <code>PROCESS_ATOMIC</code>。allowed_modelはModelProfileのprofile_id、allowed_toolsは解決後の実行ファイル絶対パス。追加の資源強制が必須ならBLOCKED。</td></tr>
<tr><td>ModelProfile</td><td>version <code>1</code>、adapter_id <code>openai-responses</code>、mode <code>REAL_REMOTE</code>、REMOTE connectionのprovider_id <code>openai</code>とendpoint <code>https://api.openai.com/v1</code>。対象モデルのID・context上限・許可する操作を明示。templateは選んだ形式のcard、template_parametersは空object、credential_refはKNOWNの<code>OPENAI_API_KEY</code>。</td></tr>
<tr><td>TargetProfile</td><td>id <code>x86_64-linux-gnu</code>、version <code>1</code>、isa <code>x86-64</code>、floor <code>baseline</code>、endianness <code>little</code>、word_width <code>64</code>、abi <code>System V AMD64 LP64</code>、os_interface <code>Linux userspace</code>、object_format <code>ELF64 ET_REL</code>、symbol_contract <code>aic_main(u64)-&gt;u64</code>、status <code>BASELINE</code>、required_featuresは空配列。</td></tr>
<tr><td>FormatProfile</td><td>AIC/0.2はformat_id <code>AIC</code>、version <code>0.2</code>、status <code>BASELINE</code>、extraction_rule <code>WHOLE_CONTENT</code>。schema_refはR6設計仕様JSONL、parser_refとcanonicalizer_refは<code>src/main/java/aic/CoreParse.java</code>、prompt_card_refは<code>src/main/resources/aic/aic-0.2-card.txt</code>の実bytes。TargetProfileと同じSemanticProfileを参照する。</td></tr>
</tbody>
</table>

SemanticProfileの識別値は `schema=AIC.SemanticProfile/1`、`id=AIC`、`version=0.2`。
AssemblerProfileとLinkerProfileには `schema=AIC.AssemblerProfile/1` または
`schema=AIC.LinkerProfile/1`、`id`、`version`、`executable_path`（絶対パス）を置く。
ConsumerProfileの識別値は `schema=AIC.ConsumerProfile/1`、`id=AIC_CPP20_ABI_PROBE`、`version=1`。

節の対応付けが必要な要求では、FormatProfileの `extraction_rule=SOURCE_AND_RELATIONS` と
ModelProfileの `STRUCTURED_RESPONSE` 能力を指定する。モデルの対応表は主張として記録され、
IDの実在、独立に用意した期待値と実行結果、編集保持条件を別々に確認する。

隔離された候補は `format_id=AIC-J`、`version=0.2-candidate.1`、`status=CANDIDATE` を明示して選ぶ。
schemaとcardは[候補資材](../src/main/resources/aic/)の同じ版を使う。parser_refとcanonicalizer_refには [CoreCandidate.java](../src/main/java/aic/CoreCandidate.java) の実bytesを指定する。
Rust版の実装ファイルを参照している要求bundleをJava版で使うときは、該当する参照のパス・サイズ・SHA-256を更新する。
候補も既存の意味validatorとネイティブ経路を使い、`compile` が受け付ける形式はAIC/0.2のまま。

モデルは、カレントディレクトリの `.env.local` またはプロセス環境からcredentialを取得する。
秘密値は要求やprofileに書かない。出力ルートはWSLのLinuxファイルシステム上の既存ディレクトリとし、
新しい結果ディレクトリを配下に指定する。ファイルシステムがディレクトリのprivate権限を強制できなければ実行できない。
MODELの予算には、生成1回につき入力トークン計数と生成の2リクエストを含める。

consumerに渡すinput_bankには正規u64十進文字列のJSON配列を使う。
期待値を照合する場合は、同じinput_bankの参照と同じ件数のexpected_refを持つ未実行の
OracleReportを指定する。記号の照合に使う参照interpreterはparser、IR、validatorを共有する。
要求の独立期待値が無い、または必須節の記号上の対応・保持を証明できない場合は未確認を返す。

## 工程上の状態

編集で命令を追加する場合は `field=insert` として新規IDを指定し、`insertion` で挿入先ブロックと
`BEFORE_INSTRUCTION`（直前の基準命令IDを指定）または `BEFORE_TERMINATOR` を宣言する。
自動修復には、元のModelProfile、許可した失敗種別、必須節のID、残り予算を
`repair_policy` で指定する。生成で修復する場合、`base_symbol_ref` は
`NOT_CREATED` とし、`allowed_edit_scope` に変更してよい記号IDとfieldを列挙する。
最初の失敗候補に照らして差分を検査できる場合に限り、修復後の候補を通常経路へ戻す。
構文が壊れて比較の基準を作れない場合や、送信後の結果が不明な場合は追加送信しない。
編集からの修復では、元の編集baseと直前候補の両方を保持し、元の編集baseに対して差分を検査する。
R7の品質工程では、引渡し対象版を固定して品質結果を記録します。[R7品質工程](r7/04_AICompiler_R7_Quality_Plan.jsonl)
