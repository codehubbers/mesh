#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Reproduce every result in model/README.md.
#
#   model/check.sh            run everything, write traces to model/traces/
#   QUINT="npx @informalsystems/quint@0.35.0" model/check.sh
#
# Every guarded run must report "ok"; every weakened run and every spec-level
# finding run must report a violation of the named property. The script exits
# non-zero if any outcome differs from the expected one.
#
# Author: d3vn0mi
set -u
cd "$(dirname "$0")"
QUINT=${QUINT:-"npx @informalsystems/quint@0.35.0"}
SAMPLES=${SAMPLES:-20000}
STEPS=${STEPS:-40}
SEED=${SEED:-1}
BACKEND=${BACKEND:-rust}
mkdir -p traces
fail=0

# expect <ok|violation> <file> <main> <trace-name|-> <invariant...>
expect() {
  local want=$1 file=$2 main=$3 trace=$4; shift 4
  local itf=()
  [ "$trace" != "-" ] && itf=(--out-itf "traces/$trace.itf.json")
  # A violation is searched by iterative deepening on --max-steps, so the
  # saved counterexample is short (not guaranteed minimal: random search).
  local depths="$STEPS"
  [ "$want" = violation ] && depths="4 6 8 10 12 15 20 25 30 $STEPS"
  local out got=other d used=-
  for d in $depths; do
    out=$($QUINT run --main="$main" --invariants "$@" \
            --max-samples="$SAMPLES" --max-steps="$d" --seed="$SEED" \
            --backend="$BACKEND" --verbosity=1 "${itf[@]}" "$file" 2>&1)
    got=other
    grep -q 'No violation found' <<<"$out" && got=ok
    grep -q '\[violation\]' <<<"$out" && got=violation
    used=$d
    [ "$got" = violation ] && break
  done
  local which
  which=$(grep -o '❌ [A-Za-z]*' <<<"$out" | tr '\n' ' ')
  if [ "$got" = "$want" ]; then
    printf 'PASS  %-28s %-30s %-9s steps<=%-3s %s\n' "$main" "$*" "$got" "$used" "$which"
  else
    printf 'FAIL  %-28s %-34s want=%s got=%s %s\n' "$main" "$*" "$want" "$got" "$which"
    fail=1
  fi
}

E=epoch.qnt
ONLY=${ONLY:-all}
# want <family>: run a section when ONLY is "all" or names that family
want() { [ "$ONLY" = all ] || [ "$ONLY" = "$1" ]; }
EPOCH_INV=(invCapPlusOne invAuthOnlyMutation invNoReplay invGraceCap
           invTimerDrift invNextKeyFresh invPrevScoped invAcceptOnlyAuth)

if want epoch; then
echo "== epoch.qnt: guarded (spec as written)"
expect ok        $E epoch_guarded        -  "${EPOCH_INV[@]}"
echo "== epoch.qnt: weakened variants (one guard removed each)"
expect violation $E epoch_w_noCap            epoch_w_noCap            invCapPlusOne
expect violation $E epoch_w_mutateBeforeAuth epoch_w_mutateBeforeAuth invAuthOnlyMutation
expect violation $E epoch_w_noOldWindow      epoch_w_noOldWindow      invNoReplay
expect violation $E epoch_w_oldWindowFrozen  epoch_w_oldWindowFrozen  invNoReplay
expect violation $E epoch_w_graceReset       epoch_w_graceReset       invGraceCap
expect violation $E epoch_w_noHold           epoch_w_noHold           invTimerDrift
expect violation $E epoch_w_keepNextOnCommit epoch_w_keepNextOnCommit invNextKeyFresh
expect violation $E epoch_w_keepNextOnRehs   epoch_w_keepNextOnRehs   invNextKeyFresh
expect violation $E epoch_w_keepPrevOnRehs   epoch_w_keepPrevOnRehs   invPrevScoped
echo "== epoch.qnt: spec-level properties on the guarded model (findings)"
expect violation $E epoch_guarded finding_epoch_strand_random     propNoStrand
expect violation $E epoch_guarded finding_epoch_ratelimit_random  propNoGenuineRateLimitDrop
expect violation $E epoch_guarded finding_epoch_prevevict_random  propNoEarlyPrevEviction
echo "== epoch.qnt: proposed fix (echo hold)"
expect ok        $E epoch_fix_echo       -  propNoStrand "${EPOCH_INV[@]}"
expect violation $E epoch_fix_echo       finding_fix_echo_stall  propNoDeadStall
expect ok        $E epoch_guarded        -  propNoDeadStall
echo "== epoch.qnt: ADR 0005 (acknowledged advance, re-handshake at an unacknowledged epoch end)"
ADR5=(propNoStrand propOneAhead propNoDeadStall)
expect ok        $E epoch_fix_adr5             -  "${ADR5[@]}" propNoGenuineRateLimitDrop "${EPOCH_INV[@]}"
expect violation $E epoch_adr5_w_noRehs        epoch_adr5_w_noRehs        propNoDeadStall
expect violation $E epoch_adr5_w_ackNotCleared epoch_adr5_w_ackNotCleared propNoStrand
expect violation $E epoch_adr5_w_ackAnyEpoch   epoch_adr5_w_ackAnyEpoch   propNoStrand
expect violation $E epoch_adr5_w_ackAnySession epoch_adr5_w_ackAnySession propOneAhead
expect violation $E epoch_adr5_w_hsAcksEpoch0  epoch_adr5_w_hsAcksEpoch0  propOneAhead
expect ok        $E epoch_adr5_w_hsAcksEpoch0  -  propNoStrand propNoDeadStall
expect ok        $E epoch_adr5_ws_lateAckCancels -  "${ADR5[@]}" "${EPOCH_INV[@]}"
expect ok        $E epoch_adr5_ws_sealThenCheck  -  "${ADR5[@]}" "${EPOCH_INV[@]}"
fi

if [ -f cookie.qnt ] && want cookie; then
  C=cookie.qnt
  COOKIE_INV=(invNoAllocBeforeCookie invBudget invReassemblyBounded
              invConcurrentBounded invLifetime invVerifiedOnlyByReachability)
  echo "== cookie.qnt: guarded, both readings of issue #28"
  expect ok        $C cookie_strict -  "${COOKIE_INV[@]}" invStrictOneCookie invNoHsBeforeCookie
  expect ok        $C cookie_loose  -  "${COOKIE_INV[@]}"
  echo "== cookie.qnt: weakened variants"
  expect violation $C cookie_w_allocBeforeCookie  cookie_w_allocBeforeCookie  invNoAllocBeforeCookie
  expect violation $C cookie_w_retransUncounted   cookie_w_retransUncounted   invBudget
  expect violation $C cookie_w_ackUncounted       cookie_w_ackUncounted       invBudget
  expect violation $C cookie_w_cookieUncounted    cookie_w_cookieUncounted    invBudget
  expect violation $C cookie_w_hsUncounted        cookie_w_hsUncounted        invBudget
  expect violation $C cookie_w_cookieOnAnyCell     cookie_w_cookieOnAnyCell    invStrictOneCookie
  expect ok        $C cookie_w_cookieOnAnyCell     -                           invBudget
  expect ok        $C cookie_ws_retransUncounted  -                           invBudget
  expect ok        $C cookie_ws_ackUncounted      -                           invBudget
  expect ok        $C cookie_ws_cookieUncounted   -                           invBudget
  expect violation $C cookie_w_noDeclaredCheck    cookie_w_noDeclaredCheck    invReassemblyBounded
  expect violation $C cookie_w_noFragCap          cookie_w_noFragCap          invReassemblyBounded
  expect violation $C cookie_w_noConcurrentCap    cookie_w_noConcurrentCap    invConcurrentBounded
  expect violation $C cookie_w_noExpiry           cookie_w_noExpiry           invLifetime
  expect violation $C cookie_w_cookieUnbound      cookie_w_cookieUnbound      invVerifiedOnlyByReachability
  expect violation $C cookie_w_expiredCookieOk    cookie_w_expiredCookieOk    invVerifiedOnlyByReachability
  echo "== cookie.qnt: reading-dependent properties (findings)"
  expect violation $C cookie_loose  finding_cookie_loose_hsstate   invNoHsStateBeforeCookie
  expect violation $C cookie_loose  finding_cookie_loose_hsbefore  invNoHsBeforeCookie
  expect ok        $C cookie_strict -                              invNoHsStateBeforeCookie
  expect violation $C cookie_strict finding_cookie_unverified_state invNoPerSourceStateBeforeCookie
  expect violation $C cookie_strict_perSource finding_cookie_persource_stall propNoCookieStall
  expect ok        $C cookie_strict -                              propNoCookieStall
fi

if [ -f downgrade.qnt ] && want downgrade; then
  D=downgrade.qnt
  DG_INV=(propNoDowngrade invAgree invUnknownSilent)
  echo "== downgrade.qnt: guarded (spec as written; discussion #13 lists)"
  expect ok        $D downgrade_spec  -  "${DG_INV[@]}"
  expect ok        $D downgrade_lists -  "${DG_INV[@]}"
  echo "== downgrade.qnt: weakened variants"
  expect violation $D downgrade_w_unbound         downgrade_w_unbound         invAgree
  expect violation $D downgrade_w_fallback        downgrade_w_fallback        propNoDowngrade
  expect violation $D downgrade_w_actOnHint       downgrade_w_actOnHint       propNoDowngrade
  expect violation $D downgrade_w_unknownAnswered downgrade_w_unknownAnswered invUnknownSilent
  expect violation $D downgrade_w_listsUnchecked  downgrade_w_listsUnchecked  propNoDowngrade
  expect ok        $D downgrade_ws_listsActOnHint -                           "${DG_INV[@]}"
  echo "== downgrade.qnt: discussion #13 rule on wire versions 1 and 2 (finding)"
  expect violation $D downgrade_lists_v1 finding_downgrade_lists_v1 propNoDowngrade
  echo "== downgrade.qnt: proposed fix (min_version 2)"
  expect ok        $D downgrade_lists_v1_fix -  "${DG_INV[@]}"
fi

log=$(mktemp)
echo "== deterministic scenarios (quint test): vectors, witnesses, findings"
for spec in epoch_vectors.qnt:epoch_vectors epoch_vectors.qnt:epoch_fix_vectors \
            epoch_vectors.qnt:epoch_adr5_vectors epoch_vectors.qnt:epoch_adr5_w_vectors \
            cookie_vectors.qnt:cookie_vectors cookie_vectors.qnt:cookie_loose_vectors \
            cookie_vectors.qnt:cookie_persource_vectors; do
  f=${spec%%:*}; m=${spec##*:}
  [ -f "$f" ] || continue
  want "${f%%_*}" || continue

  if $QUINT test --main="$m" --backend="$BACKEND" \
       --out-itf 'traces/test_{test}.itf.json' "$f" >"$log" 2>&1; then
    echo "PASS  quint test $f --main=$m ($(grep -c '    ok ' "$log") tests)"
  else
    echo "FAIL  quint test $f --main=$m"; cat "$log"; fail=1
  fi
  rm -f "$log"
done

exit $fail
