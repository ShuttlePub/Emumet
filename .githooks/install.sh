#!/usr/bin/env bash
# devShell に入ったときに hook を入れる（repo に依らない）。常に exit 0。
# 既定のブランチに .githooks がないうちと、ほかの hook・設定があるときは何も変えない。

note() { printf 'githooks: %s\n' "$1" >&2; }

main() {
  local top default origin hooks hook found=
  [[ ${GITHOOKS_AUTO_INSTALL:-} == 0 ]] && return
  top=$(git rev-parse --show-toplevel 2>/dev/null) || return
  [[ -f $top/.githooks/pre-commit ]] || return
  default=$(git -C "$top" symbolic-ref -q refs/remotes/origin/HEAD) || default=refs/remotes/origin/main
  if ! git -C "$top" cat-file -e "$default:.githooks/install.sh" 2>/dev/null; then
    note "未マージ（${default#refs/remotes/} に .githooks がありません）のため、hook を入れません"
    return
  fi
  if origin=$(git -C "$top" config --show-scope --show-origin --get core.hooksPath); then
    [[ $(git -C "$top" config --get core.hooksPath) == .githooks ]] && return
    note "core.hooksPath が設定済みのため変えません: $origin
  この repo の hook を使うには: git config --local core.hooksPath .githooks（今の hook は動かなくなります）"
    return
  fi
  hooks=$(git -C "$top" rev-parse --path-format=absolute --git-common-dir)/hooks || return
  for hook in "$hooks"/*; do
    [[ -f $hook && -x $hook && $hook != *.sample ]] && found+=$'\n'"  $hook"
  done
  if [[ $found ]]; then
    note "既存の hook があるため、hook を入れません:$found
  入れるには、上の hook を移してから devShell に入り直してください
  （git config --local core.hooksPath .githooks を自分で設定すると、上の hook は動かなくなります）"
    return
  fi
  if git -C "$top" config --local core.hooksPath .githooks 2>/dev/null; then
    note "hook を入れました（全 worktree 共通。.githooks のない branch では何も動きません）
  外すには: git config --local --unset core.hooksPath（次に devShell に入っても入れないなら GITHOOKS_AUTO_INSTALL=0）"
  else
    note "core.hooksPath を書けないため、hook を入れていません（$top の Git の設定）"
  fi
}

main
exit 0
