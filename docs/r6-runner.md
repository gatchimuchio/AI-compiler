# Java版AICompilerの構築と使用条件

対象はLinux x86-64上のJava 17版AICompiler。Windows開発ではWSL2のUbuntuをhostとして使う。
製品契約は[R7設計仕様](r7/02_AICompiler_R7_Design.jsonl)にあります。
ビルドは[R6設計JSONLの実bytes](r6/02_AICompiler_R6_Design.jsonl)をAIC/0.2の互換資材として同梱します。

## 構築と入口

~~~sh
bash build.sh
./aic compile --target x86_64-linux-gnu examples/branch_phi.aic -o branch_phi.o
./aic run --request REQUEST_JSON --result-dir NEW_DIRECTORY
./aic inspect --result NEW_DIRECTORY/result.json
./aic verify --result NEW_DIRECTORY/result.json --execution-profile PROFILE_JSON
~~~

`build.sh` はJDK 17のjavacとjarを使って `build/aic.jar` を作る。起動には `java -jar build/aic.jar` も使える。
Javaの公開APIは `aic.AICompiler` の `compile`、`run`、`inspect`、`verify`。構築時のソースとツールの情報はJARへ記録し、実行時にJARのSHA-256と合わせてBuildRecordへ結ぶ。

- `compile` は既存のAIC/0.2からELF64 ET_RELを作る入口。使用するGNU asの引数は従来どおり。
- `run` は宣言された要求、profile、予算でモデルとローカルツールを呼ぶ。実行入力を宣言する場合は、生成した同じobjectをC++20 consumerとABI probeへリンクして使う。
- `inspect` は確定したmanifestを読み、保存時の結果と現在の成果物の所在・ハッシュを返す。
- `verify` は、通常runが元の許可root内の保存位置で直接確定した、現実行者と同じ所有者が管理する記号とobjectを再評価する。モデル送信回数は0。移設済み結果は `inspect` で参照とハッシュを照合できる。manifestのハッシュは内容の照合に使い、実行許可は保存位置・所有者・元runを別に確認する。
- 3コマンドは標準出力に `AIC.CommandResponse/1` を1件返す。結果として参照できるのはmanifest確定後の `result.json`。

通常runの `BuildRecord.validated_profile_refs.reference_snapshots_ref` は、採用済みのAMD64 psABI 1.0とELF Object File Format 4.2の参照資料を固定する。資料のURL・版・取得日時・SHA-256を保存し、GNU asとリンカーの実測情報もそれぞれの変換記録に残す。bundle作成時はJARの参照資料をtarget profileに写す。古いbundleも利用でき、`verify` は元の変換が保存した参照を使う。

## 要求bundle

[prepare_request.py](../examples/prepare_request.py) は、利用者自身が用意した原文と意味条件から、現行JARの資材を参照する新規GENERATE bundleを作る。Python 3の標準ライブラリを使用し、モデル名や予算は利用者が指定する。

`request.txt` に自身の要求をUTF-8で置く。`spec.json` の `span` は原文のUTF-8バイト範囲 `[start,end]`（終端を含まない）か、原文全体を指す `"whole"` を指定する。次の記入例の原文は「入力 x をそのまま返す。」。

~~~json
{
  "task_id": "my-identity-request",
  "request_revision": "1",
  "subject": {"meaning": "入力 x", "span": "whole"},
  "goal": {"meaning": "入力 x をそのまま返す", "span": "whole"},
  "clauses": [],
  "verification": {
    "input_domain": "指定の3つの入力値",
    "input_bank": ["0", "1", "18446744073709551615"],
    "symbol_expected": ["0", "1", "18446744073709551615"],
    "request_expected": ["0", "1", "18446744073709551615"],
    "symbol_method": "入力と出力の恒等関係を記号とは別に計算",
    "request_method": "要求原文に従い各入力値をそのまま期待値にする",
    "goal_evidence": "要求で指定された返却値はそれぞれの入力 x"
  }
}
~~~

実際に利用できるモデル名を `MODEL`、その文脈上限を正規十進文字列で `MODEL_CONTEXT_LIMIT` に設定する。GNU asとC++20対応g++は、利用を許可した実ファイルへのパスを指定する。

~~~sh
mkdir -p -m 0700 "$HOME/aic-runs"
python3 examples/prepare_request.py \
  --jar build/aic.jar --request-text request.txt --spec spec.json \
  --bundle-dir request-bundle --output-root "$HOME/aic-runs" \
  --model "$MODEL" --context-limit "$MODEL_CONTEXT_LIMIT" \
  --max-input-tokens 4096 --max-output-tokens 1024 \
  --wall-ms 120000 --artifact-bytes 67108864 --native --max-steps 1000000 \
  --assembler "$(command -v as)" --linker "$(command -v g++)"
./aic run --request request-bundle/request.json --result-dir "$HOME/aic-runs/my-run"
./aic inspect --result "$HOME/aic-runs/my-run/result.json"
./aic verify --result "$HOME/aic-runs/my-run/result.json" \
  --execution-profile request-bundle/verify-execution-profile.json
~~~

bundle生成はローカルのファイル作成。`aic run` は宣言した実モデルへ要求を送信する。この例の上限は論理1試行とHTTP送信2件で、修復は0回。実行先と送信したい原文を確認して使う。
`--compile-only` に切り替える場合は `--native`、`--max-steps`、`--linker` を省き、`verification` を省略できる。生成とBUILDまで進み、成功時は `COMPILED_UNVERIFIED`。モデルからの生成も不要で既存記号を変換する場合は `aic compile` を使う。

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
`MODEL.max_attempts` は論理試行上限、`total_model_calls` は実HTTP送信開始数の上限。OpenAI経路は論理1回の開始前に2枠を確保し、開始した送信だけを消費し、未送信を確認した枠を戻す。

consumerに渡すinput_bankには正規u64十進文字列のJSON配列を使う。
期待値を照合する場合は、同じinput_bankの参照と同じ件数のexpected_refを持つ未実行の
OracleReportを指定する。記号の照合に使う参照interpreterはparser、IR、validatorを共有する。
独立期待値を使う場合は、その算出方法と独立性の根拠を利用者が宣言する。`MODEL_ASSERTION` や製品内の参照interpreterだけを根拠とする宣言では、独立性の条件が成立しない。
要求側Oracleの `source_ref` を元の要求原文に結び付け、`domain`、期待値、独立な根拠、必須の `goal` assertionを指定する。独立期待値との一致は、その入力集合での観測を表す。必須節の対応や編集の構造保持は別途評価し、反例があれば `FAIL`、必要な根拠を確認できなければ `INCONCLUSIVE` を返す。

構造を求める生成では、原文の該当箇所に結び付く必須節を `clauses` に追加し、`--native` 用の `verification.structure_checks` に条件を書く。次の例は、引数が17のとき7を返し、それ以外では引数に1を加えて折り返す処理を、分岐先それぞれから直接返すよう求める。原文の構造条件に `branch-shape` を割り当て、数値の期待ベクトルも用意する。

```json
{
  "structure_checks": [
    {
      "clause_id": "branch-shape",
      "kind": "DIRECT_CONDITIONAL_RETURN",
      "argument_equals": "17",
      "equal_result": "7",
      "other_addend": "1"
    }
  ]
}
```

ループ条件 `COUNTER_ACCUMULATOR_LOOP` では、開始回数 `initial_count` と加算量 `increment` を正規10進のu64文字列で指定する。引数を起点に加算する累積値と、1ずつ減算してゼロで抜けるカウンターのPhi辺を照合する。分岐・ループの値や非entryブロックは役割で特定する。

手動で作るbundleでは、要求側の未実行oracle planに `structure` オブジェクトを追加する。フィールドは `schema: "AIC.StructureExpectation/1"`、元要求と同じ `task_id` と `request_revision`、条件を並べた `checks`。各条件に必須節の `clause_id` と同じ `meaning` を含め、同じIDを必須の `NOT_RUN` assertionに登録する。編集・修復では `EDIT_RESULT` 一件に `changes` をまとめる。各変更の必須フィールドはR7設計の「設計/3.7.1」を参照。

`verify` は保存した同じ条件を再評価する。編集と修復の比較元は初回の編集対象。数値が一致していても、指定された構造に反すれば要求側は `FAIL` となる。許可外の編集差分は引き続き `BUILD` の前に拒否する。

## 編集・修復と保存

編集で命令を追加する場合は `field=insert` として新規IDを指定し、`insertion` で挿入先ブロックと
`BEFORE_INSTRUCTION`（直前の基準命令IDを指定）または `BEFORE_TERMINATOR` を宣言する。
自動修復には、元のModelProfile、許可した失敗種別、必須節のID、残り予算を
`repair_policy` で指定する。生成で修復する場合、`base_symbol_ref` は
`NOT_CREATED` とし、`allowed_edit_scope` に変更してよい記号IDとfieldを列挙する。
最初の失敗候補に照らして差分を検査できる場合に限り、修復後の候補を通常経路へ戻す。
構文が壊れて比較の基準を作れない場合や、送信後の結果が不明な場合は追加送信しない。
編集からの修復では、元の編集baseと直前候補の両方を保持し、元の編集baseに対して差分を検査する。
許可外の差分は `PARSE_VALIDATE` で `E_PRESERVATION_MISMATCH` を返し、その試行のBUILDは未実施になる。別の修復試行は、原因が確定し、明示許可と予算がある場合に限る。
結果の確定はmanifestの公開で成立する。公開操作の開始期限に達していれば未確定、期限内に開始して成功を期限後に観測した場合は確定済みとし、成功観測時刻を別記録に残す。
`inspect` の `extensions.aic.commit_observation` は、run IDとmanifestのSHA-256が一致した別記録の時刻と期限超過の有無を返す。別記録がなければ観測は `UNKNOWN`。
R7の品質工程では、引渡し対象版を固定して品質結果を記録します。[R7品質工程](r7/04_AICompiler_R7_Quality_Plan.jsonl)
