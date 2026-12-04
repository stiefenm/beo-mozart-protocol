#!/usr/bin/env bash
# check-privacy.sh — privacy gate for published text
#
# A pattern-only gate: this script contains no real device identifier. Real
# values live in a private denylist file that is supplied at run time through
# the PRIVACY_DENYLIST_FILE environment variable (one fixed string per line,
# `#` comments allowed). Without that variable only the pattern rules run.
#
# Fails (exit 1) when a scanned file contains:
#   * a B&O JID `{model}.{item}.{serial}@products.bang-olufsen.com` whose item
#     number or serial is not one of the documented placeholders;
#   * a MAC or EUI-64 clock ID with the B&O OUI 00:09:A7 whose device-specific
#     octets are not a placeholder, or the IPv6 modified-EUI-64 text form of
#     such a MAC (`209:a7ff:feXX:YYZZ`) unless it is a placeholder;
#   * a 192.168.13.x lab address;
#   * a private project path (planning, tooling, vault or handoff paths);
#   * an AI vendor name or a Co-Authored-By trailer (any capitalisation);
#   * a home-directory path (`/home/<user>/`, `/Users/<user>/`);
#   * any string from the private denylist (when PRIVACY_DENYLIST_FILE is set).
#
# Warns (never fails) about internal planning tags such as decision, review and
# phase labels.
#
# Scope: every regular file under the root (default: the repository root),
# except build output, vendored code and private-only paths: .git, .planning,
# .claude, .gsd, obsidian, target, vendor, book/book, captures/raw and
# scripts/private. A top-level CLAUDE.md, *.min.js, *.pcap and binary files
# are skipped. Symlinks are not followed. A top-level .gitignore is exempt from
# the private-path rule (ignore rules name paths without citing content). The
# gate script's own path is exempt from the pattern rules (it contains its own
# patterns) but is still scanned against the denylist, so a real value that is
# re-added to this script is caught whenever the denylist is supplied.
#
# Placeholders that pass: JID item `0000001`; serials `12345678`, `87654321`,
# `00000001`, `00000002` (any serial for the synthetic model 9999); MAC octets
# `xx`; the anonymizer's capture placeholders `00:09:a7:00:00:NN` and
# `00:09:a7:ff:fe:00:00:NN` (NN two hex digits, either case, `:` or `-`) and the
# IPv6 interface-ID form `209:a7ff:fe00:N`. Captures are audited by
# `beo-pcap audit` in the test suite.
#
# Run from anywhere:
#   bash scripts/check-privacy.sh                   # scan the repository
#   bash scripts/check-privacy.sh --root DIR        # scan another tree
#   bash scripts/check-privacy.sh --self-test       # check the patterns
#
# Exit status: 0 clean, 1 findings, 2 self-test failure.

set -euo pipefail

SELF_REL="scripts/check-privacy.sh"

# `00-09-a7` and `00:09:a7` followed by three more octets (MAC) or `ff:fe`
# plus three octets (EUI-64). `xx` octets are not hex, so they never match.
MAC_RE='00[:-]09[:-][aA]7([:-]([0-9a-fA-F]{2})){3}|00[:-]09[:-][aA]7[:-][fF]{2}[:-][fF][eE]([:-]([0-9a-fA-F]{2})){3}'
# The anonymizer's capture placeholders: device octets 00:00:NN.
MAC_OK_RE='^00[:-]09[:-][aA]7[:-]00[:-]00[:-][0-9a-fA-F]{2}$|^00[:-]09[:-][aA]7[:-][fF]{2}[:-][fF][eE][:-]00[:-]00[:-][0-9a-fA-F]{2}$'
# IPv6 modified EUI-64 of a B&O MAC: 02:09:a7:ff:fe:XX:YY:ZZ -> 209:a7ff:feXX:YYZZ.
V6_RE='0?209:[aA]7[fF]{2}:[fF][eE][0-9a-fA-F]{2}:[0-9a-fA-F]{1,4}'
V6_OK_RE='^0?209:[aA]7[fF]{2}:[fF][eE]00:0{0,2}[0-9a-fA-F]{1,2}$'

# Any four-digit model . seven-digit item . eight-digit serial JID.
JID_RE='[0-9]{4}\.[0-9]{7}\.[0-9]{8}@products\.bang-olufsen\.com'
# Model 9999 is the synthetic bridge identity this project generates itself
# (the serial is a run-time timestamp), so any serial is fine there.
JID_OK_RE='^([0-9]{4}\.0000001\.(12345678|87654321|00000001|00000002)|9999\.0000001\.[0-9]{8})@'

LAN_RE='192\.168\.13\.[0-9]+'
INTERNAL_PATH_RE='\.planning/|\.claude/|CLAUDE\.md|\.gsd/|obsidian/|HANDOFF'
AI_RE='claude|anthropic|chatgpt|openai|co-authored-by'
HOME_RE='/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/'
TAG_RE='\bD-[0-9]{2}\b|\b(CR|WR)-[0-9]{2}\b|\bT-[0-9]{2}-[0-9]{2}\b|\bUAT [0-9]+|\bPhase [0-9]+|\bROADMAP\b'

# Each scan_* function reads text on stdin and prints offending matches, one
# per line. No output means clean.
scan_jids() {
    grep -oE "$JID_RE" | grep -vE "$JID_OK_RE" || true
}
scan_macs() {
    # Hex MAC / EUI-64 forms and the IPv6 modified-EUI-64 text form.
    local text
    text=$(cat)
    {
        printf '%s\n' "$text" | grep -oE "$MAC_RE" | grep -vE "$MAC_OK_RE" || true
        printf '%s\n' "$text" | grep -oE "$V6_RE" | grep -vE "$V6_OK_RE" || true
    }
}
scan_lan() {
    grep -oE "$LAN_RE" || true
}
scan_internal_paths() {
    grep -oE "$INTERNAL_PATH_RE" || true
}
scan_ai_trailers() {
    grep -oiE "$AI_RE" || true
}
scan_home_paths() {
    grep -oE "$HOME_RE" || true
}
scan_planning_tags() {
    grep -oE "$TAG_RE" || true
}
# Fixed strings from the private denylist, matched case-insensitively.
scan_denylist() {
    local list="${PRIVACY_DENYLIST_FILE:-}"
    if [ -z "$list" ] || [ ! -r "$list" ]; then
        cat > /dev/null
        return 0
    fi
    grep -oiF -f <(grep -vE '^[[:space:]]*(#|$)' "$list" || true) || true
}

status=0
report() { # report <kind> <file> <matches>
    echo "PRIVACY  $1 in $2:"
    printf '%s\n' "$3" | sed 's/^/           /'
    status=1
}
warn() { # warn <kind> <file> <matches>; never changes status
    echo "WARN     $1 in $2: $(printf '%s\n' "$3" | sort -u | paste -sd, -)"
}

# scan_tree <root>: scan every eligible file under <root>; returns the status.
scan_tree() {
    local root="$1" f rel out count=0
    status=0
    local files=()
    mapfile -d '' files < <(
        cd "$root" && find . \
            \( -name .git -o -name .planning -o -name .claude -o -name .gsd \
               -o -name obsidian -o -name target -o -name vendor \
               -o -path ./book/book -o -path ./captures/raw \
               -o -path ./scripts/private \) -prune \
            -o -type f -print0 | sort -z
    )
    for f in "${files[@]}"; do
        rel="${f#./}"
        case "$rel" in
            CLAUDE.md|*.min.js|*.pcap) continue ;;
        esac
        # Skip empty and binary files (grep -I treats binary as non-matching).
        LC_ALL=C grep -qI . "$root/$rel" 2>/dev/null || continue
        count=$((count + 1))
        out=$(scan_denylist < "$root/$rel")
        [ -n "$out" ] && report "denylisted value" "$rel" "$out"
        # The gate script contains its own patterns: pattern rules skip it.
        [ "$rel" = "$SELF_REL" ] && continue
        out=$(scan_jids < "$root/$rel")
        [ -n "$out" ] && report "non-placeholder JID" "$rel" "$out"
        out=$(scan_macs < "$root/$rel")
        [ -n "$out" ] && report "B&O MAC / clock ID" "$rel" "$out"
        out=$(scan_lan < "$root/$rel")
        [ -n "$out" ] && report "lab LAN address" "$rel" "$out"
        if [ "$rel" != ".gitignore" ]; then
            out=$(scan_internal_paths < "$root/$rel")
            [ -n "$out" ] && report "private project path" "$rel" "$out"
        fi
        out=$(scan_ai_trailers < "$root/$rel")
        [ -n "$out" ] && report "AI vendor name or trailer" "$rel" "$out"
        out=$(scan_home_paths < "$root/$rel")
        [ -n "$out" ] && report "home-directory path" "$rel" "$out"
        out=$(scan_planning_tags < "$root/$rel")
        [ -n "$out" ] && warn "internal planning tag" "$rel" "$out"
    done
    if [ "$status" -eq 0 ]; then
        echo "check-privacy: clean ($count files scanned)"
    fi
    return "$status"
}

self_test() {
    local fail=0 tmp rc out
    expect() { # expect <label> <want-count> <got-text>
        local got
        got=$(printf '%s' "$3" | grep -c . || true)
        if [ "$got" != "$2" ]; then
            echo "SELF-TEST FAIL: $1 (wanted $2 finding(s), got $got)"
            fail=1
        fi
    }
    expect_rc() { # expect_rc <label> <want> <got>
        if [ "$3" != "$2" ]; then
            echo "SELF-TEST FAIL: $1 (wanted exit $2, got $3)"
            fail=1
        fi
    }
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT

    # --- scan_jids
    expect "placeholder JID passes" 0 \
        "$(echo '6476.0000001.12345678@products.bang-olufsen.com' | scan_jids)"
    expect "second placeholder JID passes" 0 \
        "$(echo '2738.0000001.87654321@products.bang-olufsen.com' | scan_jids)"
    expect "synthetic bridge JID passes" 0 \
        "$(echo '9999.0000001.{timestamp}@products.bang-olufsen.com' | scan_jids)"
    expect "synthetic 9999 bridge JID with run-time serial passes" 0 \
        "$(echo '9999.0000001.82228918@products.bang-olufsen.com' | scan_jids)"
    expect "9999 with a non-placeholder item is caught" 1 \
        "$(echo '9999.1234567.82228918@products.bang-olufsen.com' | scan_jids)"
    expect "serial-bearing JID is caught" 1 \
        "$(echo '6476.1234567.12345679@products.bang-olufsen.com' | scan_jids)"
    expect "non-placeholder item number is caught" 1 \
        "$(echo '6476.1234567.12345678@products.bang-olufsen.com' | scan_jids)"

    # --- scan_macs (and the IPv6 interface-ID form)
    expect "placeholder MAC passes" 0 \
        "$(echo '00:09:A7:xx:xx:xx' | scan_macs)"
    expect "placeholder EUI-64 passes" 0 \
        "$(echo '00:09:a7:ff:fe:xx:xx:xx' | scan_macs)"
    expect "capture placeholder MAC passes" 0 \
        "$(echo '00:09:a7:00:00:01' | scan_macs)"
    expect "capture placeholder EUI-64 passes" 0 \
        "$(echo '00:09:a7:ff:fe:00:00:02' | scan_macs)"
    expect "upper-case dash capture placeholder passes" 0 \
        "$(echo '00-09-A7-FF-FE-00-00-0A' | scan_macs)"
    expect "B&O MAC is caught" 1 \
        "$(echo 'ua 00:09:A7:12:34:56' | scan_macs)"
    expect "lower-case B&O MAC is caught" 1 \
        "$(echo '00:09:a7:12:34:56' | scan_macs)"
    expect "dash-separated B&O MAC is caught" 1 \
        "$(echo '00-09-A7-12-34-56' | scan_macs)"
    expect "B&O EUI-64 is caught" 1 \
        "$(echo '00:09:a7:ff:fe:12:34:56' | scan_macs)"
    expect "non-B&O MAC is ignored" 0 \
        "$(echo '00:09:B0:12:34:56' | scan_macs)"
    expect "IPv6 modified EUI-64 is caught" 1 \
        "$(echo 'fe80::209:a7ff:fe12:3456' | scan_macs)"
    expect "upper-case IPv6 modified EUI-64 is caught" 1 \
        "$(echo 'FE80::209:A7FF:FE12:3456' | scan_macs)"
    expect "IPv6 placeholder interface ID passes" 0 \
        "$(echo 'fe80::209:a7ff:fe00:1' | scan_macs)"
    expect "IPv6 placeholder with two digits passes" 0 \
        "$(echo 'fe80::209:a7ff:fe00:2a' | scan_macs)"

    # --- remaining pattern rules
    expect "lab LAN address is caught" 1 \
        "$(echo 'host 192.168.13.7' | scan_lan)"
    expect "documentation LAN address passes" 0 \
        "$(echo 'host 192.168.1.10' | scan_lan)"
    expect "private planning path is caught" 1 \
        "$(echo 'see .planning/notes.md' | scan_internal_paths)"
    expect "ordinary path passes" 0 \
        "$(echo 'see docs/notes.md' | scan_internal_paths)"
    expect "AI vendor name is caught" 1 \
        "$(echo 'written by CLAUDE' | scan_ai_trailers)"
    expect "Co-Authored-By trailer is caught in any case" 1 \
        "$(echo 'co-authored-by: someone' | scan_ai_trailers)"
    expect "plain prose passes the AI rule" 0 \
        "$(echo 'a plain sentence' | scan_ai_trailers)"
    expect "home-directory path is caught" 1 \
        "$(echo 'cd /home/someone/work' | scan_home_paths)"
    expect "macOS home-directory path is caught" 1 \
        "$(echo 'cd /Users/someone/work' | scan_home_paths)"
    expect "relative path passes the home rule" 0 \
        "$(echo 'cd work/home' | scan_home_paths)"
    expect "planning tag is detected" 1 \
        "$(echo 'see D-11' | scan_planning_tags)"
    expect "plain text has no planning tag" 0 \
        "$(echo 'see the docs' | scan_planning_tags)"

    # --- denylist (synthetic token, never a real value)
    printf '# comment\n\nTESTDENY9f3c\n' > "$tmp/deny.txt"
    expect "denylisted token is caught (case-insensitive)" 1 \
        "$(echo 'x testdeny9F3C y' | PRIVACY_DENYLIST_FILE="$tmp/deny.txt" scan_denylist)"
    expect "denylist comment line is not a pattern" 0 \
        "$(echo 'a comment here' | PRIVACY_DENYLIST_FILE="$tmp/deny.txt" scan_denylist)"
    expect "denylist is inactive when no file is supplied" 0 \
        "$(echo 'TESTDENY9f3c' | env -u PRIVACY_DENYLIST_FILE bash -c "$(declare -f scan_denylist); scan_denylist")"

    # --- whole-tree behaviour
    run_tree() { # run_tree <dir> -> sets out and rc
        rc=0
        out=$(scan_tree "$1" 2>&1) || rc=$?
    }
    mkdir -p "$tmp/t1/.planning" "$tmp/t1/docs"
    printf 'ua 00:09:A7:12:34:56\n' > "$tmp/t1/.planning/x.md"
    printf 'Clock ID 00:09:a7:ff:fe:00:00:01\n' > "$tmp/t1/docs/a.md"
    run_tree "$tmp/t1"
    expect_rc "pruned .planning and capture placeholder are clean" 0 "$rc"
    printf 'ua 00:09:A7:12:34:56\n' > "$tmp/t1/docs/y.md"
    run_tree "$tmp/t1"
    expect_rc "real-shaped MAC in docs is reported" 1 "$rc"

    mkdir -p "$tmp/t2/docs"
    printf 'obsidian/\n' > "$tmp/t2/.gitignore"
    run_tree "$tmp/t2"
    expect_rc ".gitignore is exempt from the private-path rule" 0 "$rc"
    printf 'obsidian/\n' > "$tmp/t2/docs/z.md"
    run_tree "$tmp/t2"
    expect_rc "the same line in docs is reported" 1 "$rc"

    mkdir -p "$tmp/t3/scripts"
    printf 'TESTDENY9f3c\n' > "$tmp/t3/scripts/check-privacy.sh"
    rc=0
    out=$(PRIVACY_DENYLIST_FILE="$tmp/deny.txt" scan_tree "$tmp/t3" 2>&1) || rc=$?
    expect_rc "denylisted value in the gate script itself is reported" 1 "$rc"
    rc=0
    out=$(PRIVACY_DENYLIST_FILE="" scan_tree "$tmp/t3" 2>&1) || rc=$?
    expect_rc "gate script is exempt from the pattern rules" 0 "$rc"

    mkdir -p "$tmp/t4/docs"
    printf 'see D-11 and Phase 2\n' > "$tmp/t4/docs/w.md"
    run_tree "$tmp/t4"
    expect_rc "planning tags warn but do not fail" 0 "$rc"
    expect "planning tags produce a WARN line" 1 "$(printf '%s\n' "$out" | grep '^WARN' || true)"

    if [ "$fail" -ne 0 ]; then
        exit 2
    fi
    echo "check-privacy self-test: ok"
    exit 0
}

ROOT=""
MODE="scan"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --self-test) MODE="self-test"; shift ;;
        --root)
            [ "$#" -ge 2 ] || { echo "check-privacy: --root needs a directory" >&2; exit 2; }
            ROOT="$(cd "$2" && pwd)"; shift 2 ;;
        *) echo "check-privacy: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ "$MODE" = "self-test" ]; then
    self_test
fi

if [ -z "$ROOT" ]; then
    ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi

scan_tree "$ROOT"
