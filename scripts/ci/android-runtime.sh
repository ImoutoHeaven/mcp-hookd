#!/usr/bin/env bash
set -euo pipefail

suites=$1
remote=$(adb shell -T 'test "$(id -u)" = 2000 && umask 077 && mktemp -d /data/local/tmp/hookd-ci.XXXXXXXX')
[[ $remote =~ ^/data/local/tmp/hookd-ci\.[[:alnum:]]{8}$ ]]
trap 'adb shell -T "rm -rf -- $remote" >/dev/null 2>&1 || true' EXIT
for suite in unit-tests cli-tests acceptance-tests; do
  adb push "$suites/$suite" "$remote/$suite"
done

adb shell -T sh -s -- "$remote" <<'ANDROID'
set -eu
uid=$(id -u)
sdk=$(getprop ro.build.version.sdk)
arch=$(uname -m)
printf 'Android SDK %s, %s, UID %s\n' "$sdk" "$arch" "$uid"
test "$uid" = 2000
test "$sdk" = 35
test "$arch" = x86_64

export TMPDIR="$1"
umask 077
chmod 700 "$TMPDIR" "$TMPDIR/unit-tests" "$TMPDIR/cli-tests" "$TMPDIR/acceptance-tests"

run_suite() {
  status=0
  printf 'Running %s\n' "$1"
  output=$("$@" --test-threads=2) || status=$?
  printf '%s\n' "$output"
  test "$status" = 0
  printf '%s\n' "$output" | grep -Eq 'test result: ok\. [1-9][0-9]* passed; 0 failed;'
}

# The emulator shell cannot create hard links or assign a file to another UID.
run_suite "$TMPDIR/unit-tests" \
  --skip store::tests::rejects_multiple_hard_links \
  --skip store::tests::save_rejects_a_target_owned_by_another_uid
run_suite "$TMPDIR/cli-tests"
run_suite "$TMPDIR/acceptance-tests"
ANDROID
