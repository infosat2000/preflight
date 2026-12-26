# 変更の記録

形式は [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/) に、版の付け方は [セマンティック バージョニング](https://semver.org/lang/ja/) に従います。
1.0.0 を一般公開の版とし、それまでは 0.x で進めます。

## [Unreleased]

## [1.5.0] - 2026-12-26

2026 年 9 月から 12 月に報告された事件をもとに、AI のスキル・Python のパッケージ・AI の許可ルールの点検を足した版。点検は21項目のまま、読み取り専用で、結果は Mac から出さない。

### 追加
- 偽の AI スキル（LeaderboardCoup、[Snyk 2026-12-22](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/)）の目印があれば赤。ホームと走査範囲の `.claude`・`.agents`・`.cursor`・`.opencode` の `skills` を読む。スキルは動かさない。
- 乗っ取られた Python パッケージ agent-framework 1.26.1・1.26.2（[Elastic 2026-11-18](https://www.elastic.co/security-labs/threat-command/we-caught-the-agent-framework-pypi-compromise-six-minutes-after-it-published)）が置く `.pth` があれば赤。走査範囲の仮想環境と、Homebrew・pyenv・pipx・uv などの決まった場所を、ファイル名だけで照らす。Python は起動しない。
- Claude Code の許可ルールに残った認証情報を知らせる。「今後確認しない」を選ぶと、コマンドに書いたトークンが設定ファイルに残ることがあるため。場所と種類だけを記録し、値は記録しない。
- 「次の一歩」に、Claude Code のサンドボックスの案内を追加。`.env` などの読み取りを禁止していて、サンドボックスを使っていないときだけ出す。赤・黄の数と総合判定には入れない。

### 変更
- Claude Code の設定は、走査範囲より上のフォルダ（ホームの手前まで）の `.claude` も読む。親フォルダで Claude Code を開いていると、その許可ルールが見落とされていたため。
- 既知の痕跡（`ioc.json`）と、AI ツールの修正版の番号を 2026-12-26 時点に更新。Mac を狙う LawfulRAT（[Jamf 2026-12-07](https://www.jamf.com/blog/lawfulrat-macos-rat/)）の目印と、Claude Code・Cursor の新しい修正版を含む。

### 修正
- Apple の Python が `~/Library/Caches/com.apple.python` に作るキャッシュのフォルダ（`Xcode.app` という名前になる）を、偽のアプリとして赤にしていた誤検知。決まった場所にあり、中身が `.pyc` だけのときに限って外す。

## [1.4.1] - 2026-11-17

### 変更
- 台帳で `exposureCheck: true` を付けたサイトがあるとき、レポートに「この確認は自分で管理しているサーバーだけに付ける項目です。借りているサービスの共通ドメインや他人のサイトには付けないでください」という1行を出す。確認したサイト名を並べる。赤・黄の数と総合判定には入れない。

## [1.4.0] - 2026-11-17

公開サイトの確認と、AI エージェント設定の点検を深めた版。どれも読み取り専用で、sudo は使わず、点検の結果は Mac から出さない（外への通信は、台帳に書いた自分の公開 URL への確認だけ）。

### 追加
- Claude Code などのAIエージェント向けスキル `skills/bb-preflight/SKILL.md`。「この Mac を点検して」で点検を回し、結果を説明し、1件ずつ OK をもらって直す。`npx skills add infosat2000/preflight` で入る。
- 受け口の申し込みの流れを週ごとに数える `signup/funnel.sh`（読むだけ。件数だけを出す）。
- git で追跡されている `.env` や鍵のファイルを知らせる（`gitTracked`）。中身の値は記録しない。
- AI の記憶・指示ファイル（Claude のメモリ、`CLAUDE.local.md`、`~/.codex/AGENTS.md`、`~/.gemini/GEMINI.md`）の見えない文字の点検。タグ文字は赤、向きを変える文字とゼロ幅文字（3個以上）は黄。
- Codex のサンドボックス設定の点検。`sandbox_mode = "danger-full-access"` は黄、`approval_policy = "never"` と同じファイルにあれば赤。`writable_roots` がホーム全体・`/`・`/Users` なら黄。プロファイルのファイルも読む。Claude の `bypassPermissions` の直し方に、サンドボックスを有効にする一文を足した。
- 認証用のヘッダーがない遠隔 MCP を「次の一歩」に名前だけ並べる（`authHeader`。値は読まない）。OAuth の場合は設定ファイルに残らないため、赤・黄には数えない。localhost は除く。
- 「次の一歩」に、自分のアプリのコードを AI に点検してもらう依頼文を追加。他人のデータが見える書き方、入力欄や URL からの攻撃、AI の出力の扱いの3つの型。台帳に公開サイトがあるときだけ出す。測った結果ではなく見直しの依頼で、赤・黄の数と総合判定には入れない。
- 公開URLの追加確認。応答ヘッダー（HSTS・X-Content-Type-Options・フレーム埋め込みの防止）の有無は「次の一歩」に並べ、赤・黄には数えない。https のURLが http で転送されずに応答したら黄（管理画面なら赤）。台帳で `exposureCheck: true` を付けたURLだけ、`/.env` と `/.git/config` が読めたら赤。読んだ中身・ヘッダーの値は記録しない。

## [1.3.0] - 2026-11-06

AI のペンテスト道具 Strix を使う人が増えたので、その結果と、入れたことで増える危なさを読む。Strix 自体は動かさない（読み取り専用・外部への通信なしの約束はそのまま）。

### 追加
- AI のペンテスト（Strix）の点検。走査範囲と ~/strix_runs にある `strix_runs/` ごとに最新の回を読み、重大・高の指摘は赤、中は黄。途中で止まった回（`run.json` の status が completed でない・`coverage.json` の completeness が false・予算の上限で停止）は、指摘が0件でも黄で「最後まで調べた結果ではない」と知らせる。最後まで終わって0件なら緑で、0件は「調べた範囲では」の意味だと添える。対象の URL・再現の手順は記録しない。指摘の題名は重いものから3件まで。
- Strix のスキル（9種）が ~/.claude/skills・~/.agents/skills にあると黄。Claude Code がどのフォルダからでも本物の攻撃を始められるため。確認なしで実行するモード（bypassPermissions）と重なると赤。プロジェクトの .claude/skills だけなら緑の欄に数を出す。
- 鍵のファイルに ~/.strix/cli-config.json（平文の LLM_API_KEY）と ~/.strix/platform-auth.json を加える。
- 平文の鍵の検出に OpenAI（sk-proj- など・旧形式）と OpenRouter（sk-or-v1-）を加える。
- レポートに「次の一歩（やるかどうかは自由）」の欄を加える。台帳に公開サイトがあり、Strix の結果がまだないときだけ、自分のアプリの穴を Strix で探す案内（守る3つのこと・始め方・Claude Code に貼る依頼文・説明へのリンク）を出す。総合判定と赤・黄の数には入れない。
- Strix を安全に始める説明 `docs/strix-guide.md`（許可・複製・quick と上限、版を固定した入れ方、鍵はキーチェーン、スキルは複製の中だけ、0件の読み方）。

## [1.2.0] - 2026-10-21

1.1.0 は出さずに、検出の候補をまとめて入れた版。点検は 14 項目から 20 項目になる。どれも読み取り専用で、sudo は使わない。照らし合わせる既知の痕跡の一覧は `ioc.json`（2026-10-21 時点、出典つき）に分けた。

### 追加
- 自動で起動するものの点検。~/Library/LaunchAgents・/Library/LaunchAgents・/Library/LaunchDaemons の plist を全部読み、動かす実行ファイル（インタープリタに渡すスクリプトも）の場所と署名を確かめる。Apple や Google を名乗るのに本物の署名がないもの、一時置き場やキャッシュから動くもの、ネットから取ってきてその場で実行するものは赤、作り手の分からないものは黄。本物の Apple・Google の署名（Google は開発者 ID EQHXZ8M8AV）は許す。Homebrew などパッケージ管理の置き場と、claude を呼ぶジョブ（「AI の自動実行」で扱う）は黄にしない。ログイン項目の一覧そのものは sudo なしでは読めないので、アプリの中にある自動起動の部品を名前と署名で確かめる。
- 名前を偽ったアプリの点検。~/Library/Caches・~/Library/Application Support・~/.cache・~/.config・見慣れない隠しフォルダ・/private/tmp・/Users/Shared にある .app と Mach-O のうち、Apple や Google を名乗るものの署名を確かめる。既知の痕跡（CrashStealer・PamStealer・MacSync・Mini Shai-Hulud など）、ホーム直下の隠しファイルの実行ファイル、一時置き場から動いている署名のないプログラム、署名が壊れた暗号資産ウォレットのアプリも知らせる。
- シェルと git への居座りの点検。~/.zshrc など 7 つの起動ファイルの、ネットから取ってきて実行する行・隠した文字列を戻して実行する行・一時置き場や見慣れない隠しファイルを動かす行（行番号と種類だけを記録し、中身は記録しない）。git の全体設定の core.hooksPath と init.templateDir のフック（git コマンドは呼ばず、設定ファイルを読む）。
- 開くだけで動く仕掛けの点検。走査範囲のプロジェクトにある .claude/settings.json のフック、.vscode/tasks.json の folderOpen、ワームが置くファイル名（.claude/setup.mjs など）、CLAUDE.md・AGENTS.md・.cursorrules・SKILL.md などに埋め込まれた見えない文字（タグ文字・向きを変える文字・ゼロ幅の文字）。
- AI ツールの鍵と版の点検。~/.git-credentials・~/.npmrc・GitHub CLI・Docker・Codex・Gemini CLI・Copilot などの鍵のファイルが本人以外に読めないか、平文の鍵がないか。Claude Code・Claude Desktop・Cursor・Gemini CLI・Windsurf・VS Code・Codex の MCP 設定に鍵が直接書かれていないか、http でつないでいないか、版を固定していないか。Claude Code（2.1.84 未満・CVE-2026-40068）、Cursor（2.5 未満・CVE-2026-26268）、Gemini CLI（0.39.1 未満・CVE-2026-12537）の版。鍵の値は記録しない。
- ブラウザの拡張機能の点検。Chrome 系ブラウザの拡張機能を、AI の会話を盗むと報告された ID と照らし、公式ストアの外から入ったものを知らせる。
- npm の版を読み、12 以上なら install スクリプトが標準で止まるので、感染対策ありとみなす。
- 前回との差分に、自動で起動するものと怪しいファイルの増減を出す（前回も 1.2.0 以降で測っていたときだけ）。
- レポートの「この点検で分からないこと」に、ウイルス対策ソフトの代わりではないこと、ログイン項目の一覧は読めないことを書く。
- macOS の更新の知らせ。OCLP 以外の Mac では、届いたまま入っていない Apple の更新があるとき、自動の確認がオフのとき、最後の確認から 30 日を超えたときに黄で知らせる（バックアップを取ってから入れる手順つき）。読むのは /Library/Preferences/com.apple.SoftwareUpdate.plist だけで、Apple には問い合わせない。
- OCLP の Mac では更新を勧めず、「macOS を新しい版にすると、再起動できなくなることがある。OCLP の対応を確かめ、バックアップを取ってから」と警告する。macOS 本体の自動インストールがオンのときだけ、それをオフにする手順を黄で出す。
- `~/.bb-preflight/known.txt`。自分で作った自動起動・AI の自動実行・外から届くアプリの名前を1行ずつ書くと、次から黄にせず「確認済み」として緑の欄に名前を出す。偽の Apple 名や一時置き場など、赤の印は書いても外れない。

### 変更
- 同じ広い許可が複数の設定ファイルにあるとき、AI の許可のカードには1回だけ出す。

### 変わらないこと
- OCLP の Mac に、macOS の更新を勧めることはない（テストで確かめている）。AI ツールの版の知らせは、その道具だけの更新で、macOS の版は変わらない。

## [1.0.1] - 2026-10-18

### 変更
- 7日後の案内（点検サービスのご案内）をやめる。登録で送るのは、確認・ダウンロード・3日後の結果の読み方だけ。同意文も「使い方のご案内と、更新や注意が必要なセキュリティ情報のお知らせ」に変える。
- 呼び名を「BB Preflight」にそろえる。レポートの見出しと末尾、起動時の表示、README・NOTICE から「Blackbox Blast Edition」を外す。作り手と著作権は FOREST LIFE* のまま。ファイル名・フォルダ名・環境変数は変えない。

## [1.0.0] - 2026-10-15

一般公開の版。製品名は BB Preflight（FOREST LIFE*）。

### 追加
- メール登録の仕組み（signup/）。FOREST LIFE* の Cloudflare に置く Worker と D1 で、紹介ページの申し込みを受け、Resend で確認メール・ダウンロードの案内・3日後と7日後の案内を送る。SEND_MODE を live にするまでは送らない。手順は signup/README.md。
- 配る zip は、メールを確認した人だけに専用のリンク（7日間・5回まで）で渡す。zip は R2 の非公開の置き場に置き、signup/upload-zip.sh で作って置く。

### 変更
- 製品名を「Preflight（FOREST LIFE*）」とし、Blackbox Blast で紹介する版として「Blackbox Blast Edition」と添える。著作権の表示（NOTICE・LICENSE・レポートの末尾）は FOREST LIFE* にそろえる。
- 起動ボタンの名前を「BB Preflight.app」「BB Preflight Diagram.app」に変える（BB は Blackbox Blast Edition の印）。setup.sh を実行すると、前の名前（Blackbox Blast Preflight*.app、Preflight*.app）のうち、この setup.sh が作ったものは片付ける。データの置き場所（~/.bb-preflight）と環境変数（BB_PREFLIGHT_*）は変えない。
- 起動ボタンのバンドルIDを dev.forestlife.preflight（.diagram）に変える。前の名前・前のバンドルIDの起動ボタンは、リポジトリのフォルダを移したあとでも setup.sh が片付ける（この setup.sh が作ったものだけ）。
- リポジトリの置き場所を infosat2000/preflight に移した。

## [0.9.0] - 2026-10-13

最初の版（非公開）。一般公開（1.0.0）の直前の版として 0.9.0 とする。

### 追加
- このMacの実測（ファイアウォール、待ち受け、LAN 側の遠隔操作の入口、公開URL、平文の鍵、AI の自動実行）。
- 実測から構成図を作り、CyberRiskScape v0.6.0 の脅威ルールと IPA 注意喚起 17 項目で評価する。
- ふつうの言葉で読める日英の HTML レポート（NO-GO / CAUTION / CLEAR、ライト・ダーク切り替え）。
- 直し方の手順、目安の時間、元に戻す方法、AI に頼むための依頼文。
- 前回の点検との差分（前回の日付つき）。リスク受容などの判断は次回に引き継ぐ。
- ダブルクリックで動く Preflight.command と、アイコン付きの「Blackbox Blast Preflight.app」。管理者のユーザーなら /Applications に、そうでなければ ~/Applications に置き、初めて置いたときは Finder でその場所を開く。
- 専門家向けの詳しい情報（report.md / report.en.md）。
- レポートの中に構成図を描く（つないでくる人 → 入口 → その先。ほかの人が届く道は色を変える）。評価エンジンがなくても見られる。英語表示では、台帳に英語名（labelEn / portNamesEn）がない名前だけ日本語のまま出し、図の説明でそのことを案内する。名前の分からないシステムの待ち受けも英語で出す。
- 専門家向けの `Diagram.command` と、その起動ボタン「Blackbox Blast Preflight Diagram.app」（評価エンジンを入れたときだけ置く）: 開くと、最新の構成図を読み込んだ評価エンジンのブラウザ版を、このMacの中だけで開く。
- 入口の地図（レーダーと3つの場所の一覧）。レーダーは「止める」ボタンで止められ、次に開いたときも覚えている（動きを減らす設定の Mac では最初から止まっている）。
- npm の感染対策の点検（ignore-scripts の設定と supply-chain-guard の結果を読む）。npm の公開用トークンも鍵として探す。
- 点検項目の追加: AI に与えた権限、Mac の守り（SIP・Gatekeeper・自動ログイン）、ディスクの暗号化（FileVault）、SSH 鍵のパスフレーズ、遠隔操作アプリ、バックアップ（Time Machine）、更新の設定（ウイルス対策のデータを自動で受け取るか。macOS 本体のアップデートは勧めない）。OCLP の Mac は判断を合わせる。

- 点検中に「3/14 …を調べています」と進み具合を出す。鍵の検索は 8 階層までにし、キャッシュ類を飛ばす。
- 見つかった鍵のファイルは `~/…` の形で記録する（「AI に頼む」の依頼文にユーザー名が入らない）。
- 評価エンジンなしでも動くようにした。点検とレポートは macOS に入っている python3 だけで出る。IPA 17 項目の判定と脅威の一覧が要るときは `./setup.sh --with-engine`。

### セキュリティ
- `Diagram.command` の手元のサーバーは、Host が `127.0.0.1` / `localhost` でない要求を断る（DNS リバインディング対策）。構成図は、起動ごとに作る合言葉つきの URL からしか読めない。
- 平文の鍵の検索で、このツール自身のフォルダと点検結果の置き場所（~/.bb-preflight）を見ない。秘密鍵は、見出しの行の後に鍵の本文が続くときだけ数える（ツールを ~/Claude などの検索範囲に置くと、自分のコードとテストを秘密鍵と誤検知して NO-GO になっていた）。
- setup.sh は評価エンジンの部品を `npm ci --ignore-scripts` で入れる（install スクリプトを動かさない）。
