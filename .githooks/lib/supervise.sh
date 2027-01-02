# shellcheck shell=bash
# 監督: hook の全体を 1 つの絶対期限に収める。repo に依らない。ファイルは作らない。
# 引数: <hook> <t0(us)> <上限 ms> <TERM を期限の何 ms 前> <KILL を何 ms 前> <余り ms>
# 標準エラーは切り離し、元の出力先（FD 3）には時間制限つきの外部 printf だけが書く。
exec 3>&2 2>/dev/null

hook=$1
t0=$2
deadline=$((t0 + $3 * 1000))
term_at=$((deadline - $4 * 1000))
kill_at=$((deadline - $5 * 1000))
last_at=$((deadline - $6 * 1000))
limit=$(($3 / 1000))
(($3 % 1000)) && limit+=.$((($3 % 1000) / 100))
dir=${BASH_SOURCE[0]%/*}
action=${hook#pre-}
pid=
# 秒の表記（seconds が入れる）。
d='' duration='' grace=''
printf -v run_id '%04x%04x%04x%04x' "$RANDOM" "$RANDOM" "$RANDOM" "$RANDOM"

now() { now=${EPOCHREALTIME//[!0-9]/}; }
seconds() { printf -v "$1" '%d.%06d' $(($2 / 1000000)) $(($2 % 1000000)); }

# 時刻 $1 までの残り（余りを超えない）を d に入れる。0.05 秒未満なら失敗（0 は渡さない）。
budget() {
  local end=$1 left
  now
  ((end > last_at)) && end=$last_at
  left=$((end - now))
  ((left >= 50000)) || return 1
  seconds d "$left"
}

note() {
  now
  budget $((now + 200000)) || return 0
  timeout -s KILL "$d" printf '%s\n' "githooks $hook: $1" >&3
}

# 本体のプロセスグループを止め、別のセッションに逃げた子孫を目印で探して止める。
cleanup() {
  local environ end
  [[ $pid ]] && kill -KILL -- "-$pid"
  now
  end=$((now + 300000))
  budget "$end" || return 0
  for environ in $(timeout -s KILL "$d" grep -lzx "GITHOOKS_RUN=$run_id" /proc/[0-9]*/environ); do
    environ=${environ#/proc/}
    kill -KILL "${environ%/environ}"
  done
}

cut_off() { note "上限 ${limit}s で打ち切り。${action} は続けます（CI が判定）"; }

trap 'cleanup; note "中断しました"; exit 130' INT TERM HUP

now
if ((term_at - now < 200000)); then
  cleanup
  cut_off
  exit 0
fi
seconds duration $((term_at - now))
seconds grace $((kill_at - term_at))
exec 4<&0
GITHOOKS_RUN=$run_id timeout -s TERM -k "$grace" "$duration" \
  bash "$dir/body.sh" "$hook" "$t0" "$term_at" <&4 4<&- &
pid=$!
wait "$pid"
status=$?
cleanup
case $status in
  0) exit 0 ;;
  1) exit 1 ;;
  124 | 137) cut_off ;;
  *) note "hook の内部の誤り（exit $status）。CI が判定します" ;;
esac
exit 0
