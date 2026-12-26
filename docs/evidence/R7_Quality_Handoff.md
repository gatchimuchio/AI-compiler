# AICompiler R7 技術品質引渡し記録

対象は、Java 17で実装したAIC/0.2変換基盤（Linux x86-64 baseline、System V ABI、ELF64 ET_REL）です。R7の[品質工程](../r7/04_AICompiler_R7_Quality_Plan.jsonl)と[品質指示](../r7/06_AICompiler_R7_Quality_Instructions.jsonl)に従い、有限母集団と対象環境ごとに品質を判定しました。

- 検証対象製品コミット [`7eb33eb6e507f9d77e609a28b74116a86d4bb2c8`](https://github.com/gatchimuchio/AI-compiler/commit/7eb33eb6e507f9d77e609a28b74116a86d4bb2c8)
- JDK 17.0.21.1、GNU as 2.42、g++ 13.3.0、WSL2 Linux x86-64
- 検証JAR SHA-256 `788aaa8503d65c7d1eed746e9ab1a3ae2eea0e29d7a209c34eaab33962b43097`
- R7正本7文書の[SHA-256一覧](../r7/SHA256SUMS)も全件一致

## 工程別判定

| 工程 | 成立した証拠と判定 |
| --- | --- |
| Q00 / H0 | 固定版、正本、環境、有限母集団、独立期待値を確認。PASS |
| Q10 | Java局所検査、移行境界、診断、容量・不正入力の拒否を検証。現行JARのJDK 17・21回帰試験は各19/19 PASS |
| Q20 / H1 | 現行製品コミットでOpenAI `gpt-6-luna` に実接続。A02-k1生成とA03編集を各初回で成功。HTTP 4/4が200、UNKNOWN 0。ネイティブ実行26/26、両oracle、ABI、編集保持、保存・再検証PASS |
| Q30 / V01・V02 | 14意味variant×3 compilerの42行、546/546出力とABI 42/42を照合。規格・既存事例3件の有限調査を完了 |
| Q40 / H2 | 22共通case×2形式の実モデル比較を完了。AIC/0.2を維持する有限選定結論 `BASELINE_RETAINED` |
| Q50 / H3 | R7 48要求の版別証拠と現行影響再検証を照合し、宣言範囲 `QA_SCOPED`。48 PASS、FAIL/INCONCLUSIVE 0。K11で公開mainからの独立取得・再構築を確認 |
| Q60 / H4 | 上記の適用範囲、要求対応、取得再現、残件を固定した技術品質引渡し成立 |

Q40の実測は `3bdaecd` で44初回・54論理試行・108 HTTP（UNKNOWN 0）。AIC/0.2は初回22/22、最終22/22、AIC-J/0.2-candidate.1は初回8/22、最終11/22でした。比較は固定bank・model・profile内での結論です。後続の修正版では固定source、保存済み応答による44行・54試行の再実行、該当差分の影響検査を行いました。現行版での44初回全数の新規実モデル比較はNOT_RUNです。

## 標準入力の容量超過に関する是正

旧版 `7f44fe5` のJDK 21環境で、`/dev/stdin` に1,048,577 byteを与えてEOFを送信しない条件を再現すると、`E_INPUT: Illegal seek` が発生しました。JDK 21の `ChannelInputStream.readNBytes(int)` はseek可能なchannelの位置を参照するため、パイプで失敗し得ます。

[`Main.java`](../../src/main/java/aic/Main.java) の入力読取を上限＋1 byteまでの逐次読取に修正しました。R7設計/4.5の1,048,576 byte上限を保持し、超過した時点でEOFを待たずに `E_LIMIT` で拒否します。

| 入力条件 | JDK 17 | JDK 21 |
| --- | --- | --- |
| 59 byte、EOFあり | ELF生成 PASS | ELF生成 PASS |
| 1,048,576 byte、EOFあり | ELF生成 PASS | ELF生成 PASS |
| 1,048,577 byte、EOF未送信 | E_LIMIT・旧出力保持 PASS | E_LIMIT・旧出力保持 PASS |
| 変更していない `Regression.java` | 19/19 PASS | 19/19 PASS |

公開GitHub mainから取得した独立JARでも、JDK 21の超過パイプを正しく拒否しました。独立JARと検証JARの137項目の内部payloadが一致しました。ZIPの時刻情報によるコンテナ全体のバイト同一性は保証対象外です。

## 証拠と要求追跡

- [R7 Quality Observations](R7_Quality_Observations.json) — 版別の観測結果、修正前後の検査、実モデル同一traceの識別子・結果・hash、独立取得再現、K/V系証拠の識別hash、現行版の48要求への影響判定。
- [V04 要求別追跡表](R7_V04.jsonl) — `7f44fe5` までに形成した48行の要求→設計・施工ID→実体→適用case・証拠→有限範囲の判定。現在の製品版への影響判定は上記Observationsの`Q50.current_impact_projection`を参照してください。

`7f44fe5` から `7eb33eb` への変更はCLIの入力読取に限ります。両JARの137項目中135項目は内容が一致し、差分は`aic/Main.class`とビルド来歴`aic/java-build.json`です。要求追跡では、旧版の実観測を版ごとに保持し、現行版では影響範囲の境界検査、全体回帰、実モデル両課題、取得再現を新たに観測しています。

公開記録には観測結果、対象版、証拠のSHA-256を収録しています。元の生証拠は別途保管し、資格情報やモデルの生応答は公開対象外としています。hashによって元証拠の識別と照合ができますが、元証拠の公開取得可否とは区別します。

## 取得と再現

対象製品コミットを取得し、Linux x86-64でJDK 17、GNU as、C++20対応g++を使用します。例えば、リポジトリrootで次を実行するとJARと既存の19グループの回帰試験を再現できます。

```sh
bash build.sh
mkdir -p build/regression-classes
javac --release 17 -encoding UTF-8 -cp build/aic.jar \
  -d build/regression-classes src/test/java/aic/Regression.java
java -cp build/aic.jar:build/regression-classes aic.Regression
```

`run`、`inspect`、`verify` の通常経路は[利用手順](../r6-runner.md)に従います。実モデル試験には利用可能なAPI資格情報と固定の要求bundle、独立oracleが必要です。Java 21は上記の補助検査範囲のみを観測しました。別物理ホスト・別OSでの再現はNOT_RUNで、未知の全入力への保証、候補の正式採用、製品リリース・公開の判断はOwnerの所管です。
