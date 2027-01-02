# Git hooks（pre-commit・pre-push）

commit と push の前に、Rust の簡単な検査を手元で流します。時間内に終わらない検査は打ち切るので、
**最後の関門は CI です**。hook が通っても CI が通るとは限りません。

| hook | 検査 | 上限 |
|---|---|---|
| pre-commit | staged の `.rs` の整形（rustfmt） | 10 秒 |
| pre-push | `cargo fmt --check`、crate ごとの `cargo clippy -D warnings`、OpenAPI の読み取り試験 | 180 秒 |

## 必要なもの

- Linux、bash 5 以上、git、coreutils（`timeout`）、grep、xargs
- rustup と、`rust-toolchain.toml` の版の toolchain（rustfmt と clippy を含む）。
  `PATH` の `rustup` が使えないとき（例: mise の shim に版の設定がない）は、
  `${CARGO_HOME:-$HOME/.cargo}/bin/rustup` を使います。

devShell は Rust を入れません。固定の版が使えない、または実際に動く版が一致しないときは、
理由を表示して検査を飛ばします。

## 導入

`nix develop`（direnv を含む）に入ると、`shellHook` が `.githooks/install.sh` を呼び、
`git config --local core.hooksPath .githooks` を設定します。次の場合は何も変えません。

- current directory の repo の `flake.nix` と `.githooks/` が、入った devShell の flake と一致しない
- 既定のブランチ（`origin/HEAD` の先、なければ `origin/main`）に `.githooks` がまだない
- `core.hooksPath` がすでに設定されている（値と設定場所を表示します）
- 共有の `.git/hooks` に `.sample` 以外の実行可能なファイルがある（一覧を表示します）
- `GITHOOKS_AUTO_INSTALL=0`

設定は全 worktree に効きます。`.githooks` のない branch の worktree では何も動きません。

`shellHook` が `install.sh` を実行するのは、current directory の repo の `flake.nix` と `.githooks/` が、
入った devShell の flake のものと同じ内容の場合だけです。ほかの repo の中から
`nix develop /path/to/Emumet` を実行しても、その repo のスクリプトは実行せず、設定も変えません。
`.githooks/` に未追跡のファイルがある checkout や、direnv が古い devShell を再利用している場合も
一致せず、何も表示せずに見送ります。

手で入れるには `bash .githooks/install.sh` を実行します。

### ほかの hook との共存

`core.hooksPath` を設定すると、`.git/hooks` の hook は動かなくなります。両方を使うには、
`core.hooksPath` を設定せずに、`.git/hooks` の自分の hook から `.githooks/pre-commit`・
`.githooks/pre-push` を呼んでください（pre-push は標準入力と引数をそのまま渡します）。

### 外し方

```shell
git config --local --unset core.hooksPath
```

devShell に入るたびに入れ直されないように、`GITHOOKS_AUTO_INSTALL=0` も設定してください。

## 飛ばし方

| 指定 | 効果 |
|---|---|
| `git commit --no-verify` / `git push --no-verify` | hook を起動しない（何も表示しない） |
| `GITHOOKS_SKIP=all` | hook を起動して、飛ばしたことを表示する |
| `GITHOOKS_SKIP=rustfmt` | pre-commit を飛ばす |
| `GITHOOKS_SKIP=fmt,clippy,openapi` | pre-push の step を個別に飛ばす（コンマ区切り） |

## 動作

### pre-commit

staged の `.rs` を 1 本ずつ固定版の rustfmt（edition 2021）に通し、結果が staged の内容と
一致するかを比べます。作業ツリーの unstaged の内容は見ません。整形していないファイルと
構文の誤りがあれば一覧を表示して commit を止めます。`cargo fmt` で直して `git add` し直します。

どの `mod` からも参照されないファイルは `cargo fmt` の対象外ですが、hook は staged なら
検査します。2027-01 時点では `application/src/service/profile_identity_tests.rs` が該当し、
このファイルを触る commit は、整形するまで止まります（`GITHOOKS_SKIP=rustfmt` で飛ばせます）。

### pre-push

次の場合は理由を表示して飛ばします。

- `GITHOOKS_SKIP=all`、削除だけの push
- push する commit のどれかが `HEAD` と違う（annotated tag の push を含む）
- 作業ツリーに未コミットの変更か未追跡のファイルがある（ignored を除く）。
  未追跡のファイルが常にある checkout では毎回飛びます。clean な worktree から push するか、
  `.git/info/exclude` を使ってください。
- push の範囲（remote の commit、手元になければ既定ブランチとの merge-base から `HEAD`）に
  `*.rs`・`Cargo.toml`・`Cargo.lock`・`rust-toolchain.toml`・`openapi.json`・`migrations/**` の
  変更がない

step は次の順で、失敗したらそこで止めます。

1. `cargo fmt --all -- --check`
2. `cargo clippy --locked -p <crate> --all-targets -- -D warnings`（kernel・application・driver・server）
3. `cargo test --locked -p server --bin server openapi::tests::openapi_spec_matches_committed_file -- --exact`

DB・E2E・ネットワークの要る試験、Python の試験は流しません。

step の子には `RUSTC_WRAPPER=`（空）を指定し、**sccache を使いません**。sccache を使うと、
hook の cargo が起動した server が常駐し、打ち切りの掃除で KILL されて、同じ server につないだ
別の build が壊れえます。既存の server の下の rustc は打ち切った後も残ります。代わりに hook の
build は sccache の cache を使えません。利用者の cargo の設定と server は変えません。

### devShell の外から push するとき

IDE や agent の shell など、openssl の pkg-config がない環境では、clippy と openapi が build の
失敗（`openssl-sys`）で `fail` になります。devShell の中から push するか、
`GITHOOKS_SKIP=clippy,openapi` で飛ばしてください。

### 打ち切り

hook の全体を 1 つの期限（10 秒・180 秒）に収めます。期限の少し前に検査へ `TERM`、次に `KILL` を
送り、別の session に逃げた子孫も止めてから、理由を表示して exit 0 で終わります
（commit・push は続きます）。子孫を探すために、hook は `/proc/[0-9]*/environ` から自分の目印
（`GITHOOKS_RUN=<実行の ID>`）を持つプロセスを探します。使うのは一致したファイル名だけで、
環境変数の値は出力も保存もしません。`/proc` のない OS では、プロセスグループだけを止めます。

| | TERM | KILL |
|---|---|---|
| pre-commit（10 秒） | 8.5 秒 | 9.0 秒 |
| pre-push（180 秒） | 170 秒 | 175 秒 |

OS が止まる状態（D 状態、fork できないなど）での終了は保証しません。実行の記録は残しません。

新しい worktree の最初の push は、固定版の build が空なので打ち切りになりやすいです。先に温めるには、
devShell の中で同じコマンドを流します。

```shell
B=$(dirname "$(rustup which --toolchain 1.97.0 cargo)")
for crate in kernel application driver server; do
  PATH="$B:$PATH" RUSTC_WRAPPER= "$B/cargo" clippy --locked -p "$crate" --all-targets -- -D warnings
done
```

### exit と表示

| 結果 | exit | 表示の例 |
|---|---|---|
| 全 step が成功 | 0 | `githooks pre-push: ok 13.1s [1.97.0] (fmt 1.3 / clippy 6.9 / openapi 4.6)` |
| 飛ばした | 0 | `githooks pre-push: skip（理由）` |
| 検査の失敗 | 1 | `fail（step）`、出力の末尾 4 KiB、飛ばし方 |
| 打ち切り | 0 | `上限 180s で打ち切り。push は続けます（CI が判定）` |
| hook の内部の誤り | 0 | `hook の内部の誤り（exit N）。CI が判定します` |
| 中断（Ctrl-C など） | 130 | `中断しました` |

表示には時間の制限があり、出力先が詰まっていると表示を諦めます（検査と exit は続けます）。

### 変えないもの

hook は作業中の変更・index・refs・stash・`Cargo.lock`・`openapi.json` を書き換えず、ファイルを
作りません。書くのは cargo の通常の成果物と cache だけです。なお `git commit` 自体は hook の前に
index を refresh して書くため、拒否された commit でも `.git/index` のバイト列は変わりえます
（中身は同じです）。

## 構成と、ほかの repo への移し方

| ファイル | 役割 | repo に依るか |
|---|---|---|
| `.githooks/pre-commit`・`pre-push` | 入口と上限 | 依らない |
| `.githooks/lib/supervise.sh` | 期限の監督と後始末 | 依らない |
| `.githooks/lib/body.sh` | 飛ばす条件・範囲・step の実行と表示 | 依らない |
| `.githooks/install.sh` | 導入 | 依らない |
| `.githooks/config.sh` | 検査する対象・固定版の照合・step | **依る** |
| `flake.nix` の `shellHook` | checkout の照合と `install.sh` の呼び出し | **依る** |

移すときは `config.sh` と `shellHook` だけを替えます。`config.sh` が決めるもの:

- 変数: `CFG_FORMAT_NAME`、`CFG_NO_STAGED_REASON`、`CFG_FIX_HINT`、`CFG_NO_INPUT_REASON`、
  `CFG_PRE_PUSH_STEPS`、`CFG_STEP_ENV`、`CFG_STEP_PATH_APPEND`
- 関数: `cfg_staged_match <path>`、`cfg_push_input <path>`、`cfg_format <path>`（標準入力を整形して
  標準出力へ）、`cfg_prepare <hook>`（`tool_path`・`tool_label` を入れる。使えなければ `skip_reason` を
  入れて失敗）、`cfg_step_<name>`（`run` でコマンドを実行する）

例えば PureScript の frontends では、pre-commit を purs-tidy の標準入力の出力と比べる形にします。

```bash
CFG_FORMAT_NAME=purs-tidy
cfg_staged_match() { [[ $1 == *.purs ]]; }
cfg_format() { isolated purs-tidy format; }
CFG_PRE_PUSH_STEPS=(build)
cfg_step_build() { run spago build; }
```

## 測定（2027-01、24 core の開発機、固定版 1.97.0）

時間は `GIT_TRACE2_EVENT` の hook の経過時間です。他の build と重なり、load は 8〜40 でした。
状態は S-warm（build 済み）、S-new（新しい clone）、S-cold（新しい clone と空の `CARGO_HOME`）、
変更量は P1・P2・P3（staged の `.rs` が 1・30・672 本）、Q0（文書だけ）、Q1（server）、
Q2（kernel）、Q3（4 crate）です。

| 状態 | P1・P2 | P3 | Q0 | Q1〜Q3 |
|---|---|---|---|---|
| S-warm（各 3 回） | ok、最大 0.5 秒 | ok、最大 3.4 秒 | skip | ok、最大 52 秒 |
| S-new・S-cold | ok、最大 0.3 秒 | ok、最大 3.8 秒 | skip | 打ち切り、最大 170.1 秒 |

表と次の段落は、実装した hook の測定です。S-warm の Q1〜Q3 の 52 秒は
`CARGO_BUILD_JOBS=4`・`RUST_TEST_THREADS=4` を指定した値で、指定しない既定の並列では最大 40 秒でした。
それ以外の値は、どちらも指定していません（既定の並列）。

ほかに、`cargo clippy` を裏で動かしたままの push は lock を待って ok（93 秒）、OpenAPI の不一致は
fail（22 秒、出力 4.4 KB）でした。打ち切りの後に残るプロセスはありませんでした。

時刻の根拠（実装前の試作の測定。`CARGO_BUILD_JOBS`・`RUST_TEST_THREADS` は指定せず、既定の並列）:
S-warm の最大は TERM の時刻の 8 割（pre-commit 6.8 秒、pre-push 136 秒）
以下、TERM から本体が終わるまでは最大 7 ms（KILL の猶予はその 2 倍以上）、監督の後始末は最大 220 ms
（上限 0.5 秒）でした。

実際の時間はマシンと負荷で変わります。上限の中に収まらない検査は打ち切られます。
