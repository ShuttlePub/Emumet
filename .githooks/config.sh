# shellcheck shell=bash
# 変数は lib/body.sh と共有するため、片方のファイルだけでは使い方が追えない。
# shellcheck disable=SC2034,SC2154
# Emumet 固有の設定。ほかの repo に移すときは、このファイルと shellHook だけを替える。
# lib/body.sh が読み込む。isolated・run・output・tool_path・tool_label・skip_reason はそちらと共有する。

CFG_FORMAT_NAME=rustfmt
CFG_NO_STAGED_REASON="staged の .rs がありません"
CFG_FIX_HINT="cargo fmt で直して、git add し直してください"
CFG_NO_INPUT_REASON="Rust の変更なし"
CFG_PRE_PUSH_STEPS=(fmt clippy openapi)
# step の子に足す環境。sccache を使うと、cargo が起動した server が常駐して打ち切りの掃除で
# KILL され（同じ server につないだ別の build が壊れる）、既存の server の下の rustc は打ち切り後も
# 残る。空の RUSTC_WRAPPER で使わない（利用者の cargo 設定と server には触れない）。
CFG_STEP_ENV=(RUSTC_WRAPPER=)
# step の子の PATH の末尾に足す。cargo は $CARGO_HOME/bin が PATH にないと、そこのサブコマンドを
# 固定版より先に使う。
CFG_STEP_PATH_APPEND=${CARGO_HOME:-${HOME:-}/.cargo}/bin
# CI（lint-and-test.yml）の check・check-driver と同じ一覧。
CFG_LINT_CRATES=(kernel application driver server)

cfg_staged_match() { [[ $1 == *.rs ]]; }

cfg_push_input() {
  case $1 in
    *.rs | Cargo.toml | */Cargo.toml | Cargo.lock | rust-toolchain.toml | openapi.json | migrations/*) ;;
    *) return 1 ;;
  esac
}

# 標準入力の中身を整形して標準出力へ。
cfg_format() { isolated rustfmt --edition 2021 --emit stdout; }

cfg_step_fmt() { run cargo fmt --all -- --check; }

cfg_step_clippy() {
  local crate
  for crate in "${CFG_LINT_CRATES[@]}"; do
    run cargo clippy --locked -p "$crate" --all-targets -- -D warnings || return 1
  done
}

cfg_step_openapi() {
  run cargo test --locked -p server --bin server \
    openapi::tests::openapi_spec_matches_committed_file -- --exact || return 1
  [[ $output == *" 1 passed"* ]]
}

mismatch() {
  skip_reason="固定の toolchain $channel と一致しません: $1"
  return 1
}

# rust-toolchain.toml の版を探し、実際に動くものを照合する。合わなければ skip_reason を入れて失敗。
cfg_prepare() {
  local hook=$1 channel='' line tool rustup found='' name minor version
  if [[ -n ${RUSTC+x}${RUSTFMT+x} ]]; then
    skip_reason="RUSTC か RUSTFMT が設定されています"
    return 1
  fi
  while IFS= read -r line; do
    [[ $line =~ ^channel[[:space:]]*=[[:space:]]*\"([^\"]+)\" ]] && channel=${BASH_REMATCH[1]}
  done <rust-toolchain.toml
  if [[ -z $channel ]]; then
    skip_reason="rust-toolchain.toml の channel を読めません"
    return 1
  fi

  tool=rustfmt
  [[ $hook == pre-push ]] && tool=cargo
  # PATH の rustup が使えないときだけ $CARGO_HOME/bin の rustup を試す。
  for rustup in rustup "${CARGO_HOME:-${HOME:-}/.cargo}/bin/rustup"; do
    found=$(RUSTUP_AUTO_INSTALL=0 isolated "$rustup" which --toolchain "$channel" "$tool" </dev/null) &&
      [[ -x $found ]] && break
    found=
  done
  if [[ -z $found ]]; then
    skip_reason="固定の toolchain $channel が使えません（rustup で見つかりません）"
    return 1
  fi
  tool_path=${found%/*}
  tool_label=$channel

  local tools=(rustfmt)
  [[ $hook == pre-push ]] && tools+=(cargo cargo-clippy cargo-fmt clippy-driver)
  for name in "${tools[@]}"; do
    found=$(PATH="$tool_path:$PATH" && command -v "$name") || found=
    [[ $found == "$tool_path/$name" ]] || mismatch "$name" || return 1
  done
  version=$(isolated rustc -V </dev/null)
  [[ $version == "rustc $channel "* ]] || mismatch "rustc -V: $version" || return 1
  if [[ $hook == pre-push ]]; then
    version=$(isolated cargo --version </dev/null)
    [[ $version == "cargo $channel "* ]] || mismatch "cargo --version: $version" || return 1
    minor=${channel#*.}
    minor=${minor%%.*}
    version=$(isolated cargo clippy -V </dev/null)
    [[ $version == "clippy 0.1.$minor "* ]] || mismatch "cargo clippy -V: $version" || return 1
    version=$(isolated cargo fmt --version </dev/null)
    [[ -n $version && $version == "$(isolated rustfmt --version </dev/null)" ]] ||
      mismatch "cargo fmt --version: $version" || return 1
  fi
}
