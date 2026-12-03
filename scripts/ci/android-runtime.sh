#!/usr/bin/env bash
set -euo pipefail

binary=$1
remote=$(adb shell -T 'test "$(id -u)" = 2000 && umask 077 && mktemp -d /data/local/tmp/hookd-ci.XXXXXXXX')
[[ $remote =~ ^/data/local/tmp/hookd-ci\.[[:alnum:]]{8}$ ]]
trap 'adb shell -T "rm -rf -- $remote" >/dev/null 2>&1 || true' EXIT
adb push "$binary" "$remote/state-tests"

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
chmod 700 "$TMPDIR" "$TMPDIR/state-tests"
status=0
output=$("$TMPDIR/state-tests" --exact \
  outbound::tests::android_ca_loader_enforces_authoritative_env_overrides_and_fallback_order \
  store::tests::roundtrip_and_deny_unknown_fields \
  store::tests::cleans_stale_temp_files_and_enforces_unix_permissions \
  store::tests::open_rejects_shared_state_parent_before_cleanup) || status=$?
printf '%s\n' "$output"
test "$status" = 0
printf '%s\n' "$output" | grep -q 'test result: ok\. 4 passed; 0 failed; 0 ignored;'
ANDROID
