# shellcheck shell=bash
# 本体の枠組み（repo に依らない）。監督（supervise.sh）が worktree の root で起動する。
# exit: 0 = 成功・飛ばした、1 = 検査の失敗（確定したもの）、2 = 内部の誤り。
# 引数: <hook> <t0(us)> <TERM の時刻(us)> / --check-one <oid> <path>（pre-commit の 1 ファイル）
# config.sh と共有する変数、そちらや trap から呼ぶ関数は、このファイルだけでは追えない。
# shellcheck disable=SC2034,SC2154,SC2329
set -uo pipefail
export GIT_OPTIONAL_LOCKS=0
lib=${BASH_SOURCE[0]%/*}

# step の子は hook が受け取った Git の環境を引き継がず、固定版の道具を先に使う。
isolated() {
  local name unset=()
  for name in $GITHOOKS_LOCAL_VARS; do unset+=(-u "$name"); done
  env "${unset[@]}" "${CFG_STEP_ENV[@]}" \
    PATH="${tool_path:+$tool_path:}$PATH${CFG_STEP_PATH_APPEND:+:$CFG_STEP_PATH_APPEND}" "$@" 3>&-
}

# shellcheck source-path=SCRIPTDIR source=../config.sh
. "$lib/../config.sh" || exit 2

if [[ ${1:-} == --check-one ]]; then
  tool_path=$GITHOOKS_TOOL_PATH
  formatted=$(git cat-file blob "$2" | { cfg_format "$3" || echo format-failed; } |
    git hash-object --stdin) || exit 1
  [[ $formatted == "$2" ]] || printf '%s\0' "$3"
  exit 0
fi

hook=$1
t0=$2
term_at=$3
action=${hook#pre-}
tool_path=
muted=0
done_=0
trap '((done_)) || exit 2' EXIT

finish() {
  done_=1
  exit "$1"
}

now() { now=${EPOCHREALTIME//[!0-9]/}; }
tenths() { printf -v "$1" '%d.%d' $(($2 / 1000000)) $((($2 / 100000) % 10)); }

# 表示は時間制限つき。一度でも詰まれば以後は表示しない（検査と exit は続ける）。
say() {
  local left d
  ((muted)) && return 0
  now
  left=$((term_at - now))
  ((left > 200000)) && left=200000
  ((left >= 50000)) || return 0
  printf -v d '0.%06d' "$left"
  timeout -s KILL "$d" printf '%s\n' "$1" >&3 || muted=1
}

skip() {
  say "githooks $hook: skip（$1）"
  finish 0
}

internal() { finish 2; }

skips() { [[ ,${GITHOOKS_SKIP:-}, == *,"$1",* ]]; }

skip_hint() {
  printf '飛ばす: GITHOOKS_SKIP=%s git %s（全部: GITHOOKS_SKIP=all か --no-verify）' "$1" "$action"
}

ok() {
  local elapsed version=$1 detail=$2
  now
  tenths elapsed $((now - t0))
  say "githooks $hook: ok ${elapsed}s [$version] ($detail)"
  finish 0
}

# step のコマンド。出力は最後の 4 KiB だけを output に残す。
run() { output=$(isolated "$@" </dev/null 2>&1 | tail -c 4096 3>&-); }

default_branch_ref() {
  git symbolic-ref -q refs/remotes/origin/HEAD || echo refs/remotes/origin/main
}

prepare() {
  skip_reason=
  cfg_prepare "$hook" || skip "$skip_reason"
}

pre_commit() {
  local raw pairs=() bad=() i=0 meta status path mode oid shown file_list=
  skips all && skip GITHOOKS_SKIP
  skips "$CFG_FORMAT_NAME" && skip GITHOOKS_SKIP
  mapfile -d '' -t raw < <(git diff --cached --raw --no-abbrev -z --diff-filter=ACMR)
  wait "$!" || internal
  while ((i < ${#raw[@]})); do
    # :<旧 mode> <新 mode> <旧 oid> <新 oid> <status>。ここ文字列は版によって一時ファイルを作るため使わない。
    meta=${raw[i++]}
    status=${meta##* }
    [[ $status == [RC]* ]] && ((i++))
    path=${raw[i++]}
    mode=${meta#* }
    mode=${mode%% *}
    oid=${meta% *}
    oid=${oid##* }
    [[ $mode == 100??? ]] && cfg_staged_match "$path" && pairs+=("$oid" "$path")
  done
  ((${#pairs[@]})) || skip "$CFG_NO_STAGED_REASON"
  prepare
  say "githooks $hook: $CFG_FORMAT_NAME …"
  export GITHOOKS_TOOL_PATH=$tool_path
  mapfile -d '' -t bad < <(
    printf '%s\0' "${pairs[@]}" | xargs -0 -n 2 -P 4 bash "$lib/body.sh" --check-one
  )
  wait "$!" || internal
  if ((${#bad[@]})); then
    for shown in "${bad[@]:0:20}"; do file_list+="  $shown"$'\n'; done
    ((${#bad[@]} > 20)) && file_list+="  （ほか $((${#bad[@]} - 20)) 件）"$'\n'
    say "githooks $hook: fail（$CFG_FORMAT_NAME）: 未整形か構文の誤り ${#bad[@]} 件
$file_list$CFG_FIX_HINT
$(skip_hint "$CFG_FORMAT_NAME")"
    finish 1
  fi
  ok "$tool_label" "$CFG_FORMAT_NAME $((${#pairs[@]} / 2)) files"
}

# push する内容と作業ツリーが一致し、対象の入力が変わるときだけ検査する。
pre_push() {
  local refs lref lsha rsha head worktree default base changed path step started
  local pushed=() all_steps=0 relevant=0 times=
  mapfile -t refs
  skips all && skip GITHOOKS_SKIP
  head=$(git rev-parse --verify HEAD) || internal
  for ref in "${refs[@]}"; do
    # <local ref> <local sha> <remote ref> <remote sha>
    rsha=${ref##* }
    lsha=${ref% * *}
    lref=${lsha% *}
    lsha=${lsha##* }
    [[ $lsha != *[!0]* ]] && continue
    [[ $lsha == "$head" ]] || skip "push する内容が HEAD と違います: $lref"
    pushed+=("$rsha")
  done
  ((${#pushed[@]})) || skip "push する更新がありません（削除だけなど）"
  worktree=$(git status --porcelain=v1 -z --untracked-files=normal | tr '\0' '\n') || internal
  [[ -z $worktree ]] || skip "作業ツリーに未コミットの変更か未追跡のファイルがあります"

  default=$(default_branch_ref)
  for rsha in "${pushed[@]}"; do
    if [[ $rsha == *[!0]* ]] && git cat-file -e "$rsha^{commit}"; then
      base=$rsha
    else
      base=$(git merge-base HEAD "$default") || { all_steps=1 && continue; }
    fi
    mapfile -d '' -t changed < <(git diff --name-only --no-renames -z "$base" HEAD)
    wait "$!" || all_steps=1
    for path in "${changed[@]}"; do
      cfg_push_input "$path" && relevant=1 && break
    done
  done
  ((all_steps || relevant)) || skip "$CFG_NO_INPUT_REASON"

  prepare
  for step in "${CFG_PRE_PUSH_STEPS[@]}"; do
    if skips "$step"; then
      times+="${times:+ / }$step skip"
      continue
    fi
    say "githooks $hook: $step …"
    now
    started=$now
    output=
    if ! "cfg_step_$step"; then
      # 失敗はここで確定する。以後の step は流さない。
      say "githooks $hook: fail（$step）
$output
$(skip_hint "$step")"
      finish 1
    fi
    now
    local spent
    tenths spent $((now - started))
    times+="${times:+ / }$step $spent"
  done
  [[ $times == *[0-9]* ]] || skip GITHOOKS_SKIP
  ok "$tool_label" "$times"
}

GITHOOKS_LOCAL_VARS=$(git rev-parse --local-env-vars) || internal
GITHOOKS_LOCAL_VARS=${GITHOOKS_LOCAL_VARS//$'\n'/ }
export GITHOOKS_LOCAL_VARS
case $hook in
  pre-commit) pre_commit ;;
  pre-push) pre_push ;;
  *) internal ;;
esac
# どの経路も finish で終わる。そうでなければ内部の誤り。
# shellcheck disable=SC2317
internal
