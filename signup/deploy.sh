#!/bin/sh
# 受け口（Worker）を入れ直す。npx wrangler deploy は直接使わず、必ずこれを使う。
# 使い方（signup/ で）:
#   ./deploy.sh check     本番の値で組み立てて確かめるだけ（入れ直さない）
#   ./deploy.sh live      本番として入れ直し、動いている値を読み返して確かめる（メールを送る）
#   ./deploy.sh dry-run   試し運転に戻す（申し込みは受けるが、メールは1通も送らない）
# お知らせを送る版（NEWS）は wrangler.toml に書いた値を使う。
# wrangler.toml の [build] がこのファイルを guard で呼び、直接の npx wrangler deploy を止める。
set -eu

# 本番だけの値。変えるときはここだけを直す
live_source=https://github.com/infosat2000/preflight
live_origins=https://blackboxblast.com

usage() { sed -n '3,6p' "$0" | sed 's/^# //' >&2; exit 2; }
fail() { echo "止めました: $*" >&2; exit 1; }

[ $# -eq 1 ] || usage
mode="$1"

if [ "$mode" = guard ]; then
  # wrangler dev と wrangler types は本番に触れないので通す。それ以外は deploy.sh からだけ通す
  case "${WRANGLER_COMMAND:-}" in dev|types) exit 0 ;; esac
  case "${PREFLIGHT_DEPLOY:-}" in live|dry-run) exit 0 ;; esac
  fail "wrangler を直接使うと試し運転に戻り、メールが止まります。signup/ で ./deploy.sh live（本番）か ./deploy.sh dry-run（試し運転）を使ってください"
fi

cd "$(dirname "$0")"
toml() { sed -n "s/^$1 *= *\"\([^\"]*\)\".*/\1/p" wrangler.toml; }

case "$mode" in
  check|live)
    [ -z "$(toml TEST_ADDRESS)" ] || fail "wrangler.toml の TEST_ADDRESS が空ではありません。本番の前に空に戻してください"
    news="$(toml NEWS)"
    if [ -n "$news" ]; then
      node --input-type=module -e 'const { NEWS } = await import(process.cwd() + "/src/emails.js"); process.exit(Object.hasOwn(NEWS, process.argv[1]) ? 0 : 1)' "$news" \
        || fail "NEWS の版 ${news} の文面が src/emails.js にありません"
    fi
    node --test test/worker.test.mjs >/dev/null || fail "受け口のテストが通りません。node --test test/worker.test.mjs で確かめてください"
    export PREFLIGHT_DEPLOY=live
    set -- "SEND_MODE:live" "SOURCE_URL:$live_source" "ALLOWED_ORIGINS:$live_origins" "NEWS:$news" "TEST_ADDRESS:"
    echo "本番の値: SEND_MODE=live / NEWS=${news:-（なし）}" ;;
  dry-run)
    export PREFLIGHT_DEPLOY=dry-run
    set -- "SEND_MODE:dry-run"
    echo "試し運転に戻します。メールは1通も送られなくなります" ;;
  *) usage ;;
esac

# "名前:値" の並びを、wrangler の --var と、読み返しで比べる値の両方に使う
expected="$(printf '%s\n' "$@")"
n=$#
while [ "$n" -gt 0 ]; do set -- "$@" --var "$1"; shift; n=$((n - 1)); done

if [ "$mode" = check ]; then
  npx wrangler deploy --dry-run "$@"
  echo "確かめただけで、入れ直していません。本番にするときは ./deploy.sh live"
  exit 0
fi
npx wrangler deploy "$@"

# 動いている版の値を読み返す。反映が遅れることがあるので、違っていたら少し待って見直す
verify() {
  id="$(npx wrangler deployments status --json | node -e '
    const v = JSON.parse(require("fs").readFileSync(0, "utf8")).versions;
    if (v.length !== 1 || v[0].percentage !== 100) process.exit(1);
    console.log(v[0].version_id)')" || return 1
  npx wrangler versions view "$id" --json | EXPECTED="$expected" node -e '
    const { bindings } = JSON.parse(require("fs").readFileSync(0, "utf8")).resources;
    const now = Object.fromEntries(bindings.filter((b) => b.type === "plain_text").map((b) => [b.name, b.text]));
    const bad = process.env.EXPECTED.split("\n").filter((line) => {
      const i = line.indexOf(":");
      return (now[line.slice(0, i)] ?? "") !== line.slice(i + 1);
    });
    for (const line of bad) console.error("違う値: " + line.split(":")[0]);
    process.exit(bad.length ? 1 : 0)'
}
for wait in 2 5 0; do
  if verify; then echo "確かめました: ${mode} で動いています（版 ${id}）"; exit 0; fi
  sleep "${DEPLOY_WAIT:-$wait}"
done
echo "入れ直しましたが、動いている値を確かめられませんでした。npx wrangler deployments status で見てください" >&2
exit 1
