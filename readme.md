# check-pom.ps1

pom.xml に書かれた依存ライブラリ(jar)を洗い出し、既知の脆弱性(CVE)とCVSSスコアを一覧(CSV)にする PowerShell スクリプトです。
Windows 標準の PowerShell 5.1 以上だけで動作し、追加ソフトのインストールは不要です。

## 機能概要

1. 指定した `pom.xml`(またはフォルダ配下の全 `pom.xml`)から依存関係を抽出する
2. バージョンを解決する
   - `${...}` プロパティの展開(自pom → 親pom の順)
   - `dependencyManagement` によるバージョン管理の解決
   - 親pom・BOM(`import` スコープ)を Maven Central から取得して展開
3. 解決した「groupId:artifactId:version」を OSV(Open Source Vulnerabilities)に一括照会する
4. ヒットした脆弱性の詳細を取得し、CVE ID・CVSS・修正バージョンなどを CSV に出力する

### 対象範囲と制限

| 項目 | 対応 |
|---|---|
| 直接依存(`<dependencies>`、`<profiles>` 内を含む) | 対応 |
| `${...}` プロパティ | 対応 |
| 親pom・BOM によるバージョン管理 | 対応(Maven Central にあるもの) |
| **推移的依存** | **非対応**(直接依存のみ) |
| 社内リポジトリにしかない親pom・BOM | 非対応(`unresolved.csv` に出力) |
| 子pomでの親pom側プロパティの上書き(`<log4j2.version>` など) | 管理バージョンには反映されない(親の値で判定するため、誤検知になることがある) |
| バージョン範囲(`[1.0,2.0)` など) | 非対応(`unresolved.csv` に出力) |
| CVSS v3.x | スコアを計算して出力 |
| CVSS v4.0 | ベクタ文字列のみ出力(スコアは計算しない) |

推移的依存まで正確に調べたい場合は、mvn が使える環境で `mvn dependency:list` を実行し、その結果を使う方法が最も正確です。

## アクセスするURL

スクリプトが通信する先は次の3種類だけです。

| 用途 | メソッド | URL |
|---|---|---|
| 親pom・BOM の取得 | GET | `https://repo1.maven.org/maven2/{groupId をスラッシュ区切り}/{artifactId}/{version}/{artifactId}-{version}.pom` |
| 脆弱性の一括照会 | POST | `https://api.osv.dev/v1/querybatch` |
| 脆弱性の詳細取得 | GET | `https://api.osv.dev/v1/vulns/{脆弱性ID}` |

- ファイアウォールやプロキシで許可が必要なホストは `repo1.maven.org` と `api.osv.dev`(いずれも HTTPS/443)です。
- 通信には Windows 標準の `curl.exe` を使います。PowerShell の `Invoke-WebRequest` / `Invoke-RestMethod` は使用しません。
- 証明書は Windows の証明書ストアで検証されます(curl.exe は schannel を使用)。
- 一時的な失敗(HTTP 5xx など)は、自動的に最大3回リトライします。

### 外部に送信される情報

- OSV へ送るのは、Maven 座標を purl 形式にした文字列だけです。
  例: `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`
- Maven Central へは、親pom・BOM の座標に対応するURLを取得しにいくだけです。
- pom.xml の内容そのもの、ソースコード、ファイルパスは送信されません。
- 社内ルールで「利用ライブラリ名の外部送信」が制限されている場合は、事前に確認してください。

## 使い方

### 前提

- Windows 10(1803 以降)/ 11 標準の PowerShell 5.1 以上と `curl.exe`(`C:\Windows\System32\curl.exe`)
- インターネットに接続でき、上記2ホストへアクセスできる環境
- API キーやアカウントは不要

### 手順

1. `check-pom.ps1` と `pom.xml` を同じフォルダに置く(スクリプトは ASCII のみなので、保存時の文字コードは問わない)
2. コマンドプロンプトまたは PowerShell で、そのフォルダに移動する
3. 次のコマンドを実行する

```bat
powershell -ExecutionPolicy Bypass -File .\check-pom.ps1 -PomPath .\pom.xml
```

### パラメータ

| 名前 | 既定値 | 説明 |
|---|---|---|
| `-PomPath` | `.\pom.xml` | pom.xml のパス。フォルダを指定すると、配下を再帰的に探索してすべての `pom.xml` を処理する |
| `-Proxy` | (なし) | プロキシのURL。例: `http://proxy.example.local:8080` |
| `-ProxyAuth` | オフ | プロキシ認証を、ログイン中の Windows アカウントで行う(Negotiate 認証) |
| `-SslNoRevoke` | オフ | 証明書失効確認を省略する。失効確認サーバーに届かない環境でエラーになる場合に使う |

マルチモジュールの場合は、全モジュールの pom.xml を置いたフォルダを `-PomPath` に指定してください。

### プロキシ環境

`curl.exe` は Windows のシステムプロキシ設定(IEの設定)を自動では使いません。プロキシ経由で接続する場合は、次のいずれかで指定してください。

```bat
:: 方法1: パラメータで指定
powershell -ExecutionPolicy Bypass -File .\check-pom.ps1 -Proxy http://proxy.example.local:8080

:: 方法2: プロキシ認証(Windows ログオンのアカウント)が必要な場合
powershell -ExecutionPolicy Bypass -File .\check-pom.ps1 -Proxy http://proxy.example.local:8080 -ProxyAuth

:: 方法3: 環境変数で指定(curl.exe が自動的に読み取る)
set HTTPS_PROXY=http://proxy.example.local:8080
powershell -ExecutionPolicy Bypass -File .\check-pom.ps1
```

プロキシのアドレスは、ブラウザのプロキシ設定(`設定 > ネットワークとインターネット > プロキシ`)で確認できます。社内の証明書検査(TLSインスペクション)でエラーになる場合は、`-SslNoRevoke` も試してください。

### 実行中の表示

```
Resolved: 7  Unresolved: 1      ← 解決できた依存数 / できなかった依存数
Vulnerability hits: 25          ← 脆弱性の該当件数(依存 × 脆弱性)
Wrote vulns.csv
```

## 出力内容

実行したフォルダに、次のCSVが出力されます。

### vulns.csv(脆弱性一覧)

CVSSスコアの高い順に並びます。スコアが無いものは末尾です。

| 列名 | 内容 |
|---|---|
| groupId | 依存の groupId |
| artifactId | 依存の artifactId |
| version | 解決後のバージョン |
| scope | Maven のスコープ(compile / test など。未指定は空) |
| ID | OSV 上の脆弱性ID(GHSA-xxxx や CVE-xxxx) |
| CVE | 対応する CVE ID(複数ある場合はカンマ区切り) |
| CVSS_ver | `3.x` / `4.0` / 空(情報なし) |
| CVSS_score | CVSS v3 のベーススコア(v4 のみの場合は空) |
| CVSS_vector | CVSS のベクタ文字列 |
| GHSA_severity | GitHub Advisory の重大度(LOW / MODERATE / HIGH / CRITICAL) |
| fixed_in | 修正済みバージョン(複数ある場合はカンマ区切り) |
| summary | 脆弱性の概要(英語) |

- 同じ脆弱性が複数の依存にヒットした場合は、依存ごとに1行ずつ出力されます。
- `CVSS_score` が空の行は、`GHSA_severity` で重大度を判断してください。

### unresolved.csv(バージョン未解決の依存)

未解決の依存がある場合のみ出力されます。

| 列名 | 内容 |
|---|---|
| G | groupId |
| A | artifactId |
| V | 解決できなかったバージョン表記(空、`${...}` の残り、範囲指定など) |
| Scope | スコープ |
| Pom | 記載されていた pom.xml のパス |

主な原因は次のとおりです。これらは手作業でバージョンを補って確認してください。

- 社内リポジトリにしかない親pom・BOM でバージョンが管理されている
- バージョン範囲で指定されている
- プロパティの定義が見つからない

### 文字コード

`Export-Csv -Encoding UTF8` で出力しています。Windows PowerShell 5.1 では BOM 付き UTF-8 になり、Excel でそのまま開けます。PowerShell 7 では BOM なしになるため、Excel で文字化けする場合は BOM 付きで保存し直してください。

## 結果の見方

- **CVSS は情報源によって値が異なる**ことがあります。このスクリプトは OSV が返す値から計算しています。NVD の値と一致しない場合があります。
- **優先度は CVSS だけで決めない**ほうが安全です。実際に悪用されているか(CISA KEV)や悪用される確率(EPSS)も併せて確認してください。
- 該当バージョンに脆弱性が存在しても、そのコードパスを実際に使っているとは限りません。`fixed_in` を参考に、アップグレード可否を判断してください。
- 脆弱性データは日々更新されるため、結果は実行時点のものです。定期的に再実行してください。

## トラブルシューティング

| 症状 | 原因と対処 |
|---|---|
| 実行ポリシーのエラーで止まる | `-ExecutionPolicy Bypass` を付けて実行する |
| `POM fetch failed (HTTP ...)` の警告 | Maven Central に届いていない、またはその座標が Central に存在しない。プロキシ設定とURLの許可を確認する |
| `Resolved: 0` になる | pom.xml のパスが違う、またはバージョンがすべて未解決。`unresolved.csv` を確認する |
| `curl.exe was not found` で止まる | Windows 10 1803 より古い環境。Windows 10 1803 以降 / 11 で実行する |
| `curl.exe failed (exit code 5 / 7)` | プロキシに接続できない(5: プロキシ名解決失敗、7: 接続失敗)。`-Proxy` を指定する |
| `curl.exe failed (exit code 35 / 60)` | TLS/証明書のエラー。社内のTLSインスペクションが原因の場合は、社内ルート証明書が Windows に登録されているか確認する |
| `curl.exe failed (exit code 35)` で失効確認のメッセージ | `-SslNoRevoke` を付けて実行する |
| `curl.exe failed (exit code 28)` | タイムアウト。回線やプロキシを確認し、再実行する |
| `OSV API error (HTTP ...)` | OSV 側のエラー。時間をおいて再実行する |
| 実行に時間がかかる | 初回は親pom・BOM の取得に数十秒かかることがある |

## 同梱ファイル

| ファイル | 説明 |
|---|---|
| `check-pom.ps1` | 本体のスクリプト |
| `pom.xml` | 動作確認用のサンプル(Spring Boot 親pom、プロパティ、未解決依存を含む) |
| `readme.md` | このファイル |
