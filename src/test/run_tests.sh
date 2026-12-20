#!/bin/sh
# Run the self checking tests.
# Usage: run_tests.sh [bin dir] [log directory]
#   bin dir    directory with test_storage, test_msg, test_net and test_unit, as built by
#              host-build.sh (default: <repo>/build/host-tests).  A path to
#              test_storage is accepted as well.
#   DAWN_TESTS selects groups, default "storage msg net unit uci"
# Logs go to the log directory, a new temporary directory by default.
# A sanitizer report counts as a failure.
DIR=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-$DIR/../../build/host-tests}
[ -f "$BIN" ] && BIN=$(dirname "$BIN")
LOGDIR=${2:-$(mktemp -d "${TMPDIR:-/tmp}/dawn-tests.XXXXXX")}
TEST_GROUPS=${DAWN_TESTS:-storage msg net unit uci}
fail=0

export ASAN_OPTIONS=${ASAN_OPTIONS:-halt_on_error=1:detect_leaks=0}
export UBSAN_OPTIONS=${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}
export TSAN_OPTIONS=${TSAN_OPTIONS:-halt_on_error=1}

mkdir -p "$LOGDIR" || exit 1
rm -f "$LOGDIR/.failed"

# report <name> <status from the manifest> <log> <exit status>
report() {
	name=$1 status=$2 log=$3 rc=$4
	if grep -qE "ERROR: AddressSanitizer|runtime error:|WARNING: ThreadSanitizer" "$log"; then
		rc=1
	fi

	case "$status" in
	pass)
		if [ "$rc" -eq 0 ]; then
			echo "PASS  $name"
		else
			echo "FAIL  $name, see $log"
			grep -E "FAIL|SUMMARY|runtime error" "$log" | head -5
			fail=1
		fi
		;;
	xfail:*)
		if [ "$rc" -eq 0 ]; then
			echo "XPASS $name (${status#xfail:} looks fixed: mark it pass)"
			fail=1
		else
			echo "XFAIL $name (${status#xfail:})"
		fi
		;;
	*)
		echo "BAD STATUS '$status' for $name"
		fail=1
		;;
	esac
}

for group in $TEST_GROUPS; do
	case "$group" in
	storage)
		for s in ieee80211_freq kick_absolute_rssi kick_request_limit client_list holddown probe_refresh; do
			log="$LOGDIR/$s.log"
			"$BIN/test_storage" -q --script "$DIR/$s.script" > "$log" 2>&1
			rc=$?
			grep -q "FAIL" "$log" && rc=1
			report "$s" pass "$log" $rc
		done
		;;
	msg)
		grep -v '^#' "$DIR/messages/expect" | while read -r status vector expectations; do
			[ -n "$vector" ] || continue
			log="$LOGDIR/msg-$vector.log"
			# shellcheck disable=SC2086
			timeout 60 "$BIN/test_msg" "$DIR/messages/$vector.json" $expectations > "$log" 2>&1
			report "$vector" "$status" "$log" $?
			[ $fail -eq 0 ] || echo fail > "$LOGDIR/.failed"
		done
		;;
	net)
		grep -v '^#' "$DIR/net_tests" | while read -r status scenario args; do
			[ -n "$scenario" ] || continue
			name="$scenario${args:+ $args}"
			log="$LOGDIR/net-$scenario-$(echo "$args" | tr ' ' '_').log"
			# shellcheck disable=SC2086
			timeout 60 "$BIN/test_net" "$scenario" $args > "$log" 2>&1
			report "$name" "$status" "$log" $?
			[ $fail -eq 0 ] || echo fail > "$LOGDIR/.failed"
		done
		;;
	unit)
		grep -v '^#' "$DIR/unit_tests" | while read -r status test; do
			[ -n "$test" ] || continue
			log="$LOGDIR/unit-$test.log"
			timeout 120 "$BIN/test_unit" "$test" > "$log" 2>&1
			report "$test" "$status" "$log" $?
			[ $fail -eq 0 ] || echo fail > "$LOGDIR/.failed"
		done
		;;
	uci)
		grep -v '^#' "$DIR/uci_tests" | while read -r status test; do
			[ -n "$test" ] || continue
			log="$LOGDIR/uci-$test.log"
			timeout 60 "$BIN/test_uci" "$test" "$BIN/dawn_host" > "$log" 2>&1
			report "$test" "$status" "$log" $?
			[ $fail -eq 0 ] || echo fail > "$LOGDIR/.failed"
		done
		;;
	*)
		echo "unknown test group '$group'"
		fail=1
		;;
	esac
done

# The loops above run in subshells, which cannot set fail directly
[ -f "$LOGDIR/.failed" ] && fail=1

echo "Logs in $LOGDIR"
exit $fail
