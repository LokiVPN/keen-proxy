#!/bin/sh
# Model owned chains and their entry jumps without running a packet firewall.
set -eu

state=/tmp/keenproxy-test-firewall
mkdir -p "$state"

absent() {
    echo 'iptables: Bad rule (does a matching rule exist in that chain?).' >&2
    exit 1
}

validate_chain() {
    case "$1" in
        *[!A-Z0-9_]*) exit 2 ;;
        KEENPROXY_?*) ;;
        *) exit 2 ;;
    esac
}

case "$#:$*" in
    '2:-w --noflush'|'3:-w --noflush --test')
        table=
        committed=
        chains=
        while IFS=' ' read -r operation arguments; do
            case "$operation" in
                '*filter'|'*nat'|'*mangle')
                    [ -z "$table" ] || exit 2
                    table=${operation#\*}
                    ;;
                :*)
                    [ -n "$table" ] || exit 2
                    chain=${operation#:}
                    validate_chain "$chain"
                    chains="$chains $table.$chain"
                    ;;
                -A)
                    [ -n "$table" ] || exit 2
                    chain=${arguments%% *}
                    validate_chain "$chain"
                    case " $chains " in
                        *" $table.$chain "*) ;;
                        *) [ -f "$state/chain.$table.$chain" ] || exit 2 ;;
                    esac
                    ;;
                COMMIT)
                    [ -n "$table" ] || exit 2
                    table=
                    committed=yes
                    ;;
                *) exit 2 ;;
            esac
        done
        [ -n "$committed" ] && [ -z "$table" ] || exit 2
        if [ "$#" = 2 ]; then
            for chain in $chains; do touch "$state/chain.$chain"; done
        fi
        exit 0
        ;;
esac

[ "$#" -ge 5 ] && [ "$1" = -w ] && [ "$2" = -t ] || exit 2
shift 2
table=$1
case "$table" in filter|nat|mangle) ;; *) exit 2 ;; esac

case "$2" in
    -I|-C|-D)
        action=$2
        from=$3
        case "$from" in INPUT|FORWARD|PREROUTING) ;; *) exit 2 ;; esac
        if [ "$action" = -I ]; then
            [ "$#" = 6 ] && [ "$4" = 1 ] || exit 2
            shift
        fi
        [ "$#" = 5 ] && [ "$4" = -j ] || exit 2
        target=$5
        validate_chain "$target"
        [ -f "$state/chain.$table.$target" ] || absent
        jump="$state/jump.$table.$from.$target"
        case "$action" in
            -I) printf '\n' >>"$jump" ;;
            -C) [ -s "$jump" ] || absent ;;
            -D)
                [ -s "$jump" ] || absent
                sed '1d' "$jump" >"$jump.next"
                mv "$jump.next" "$jump"
                ;;
        esac
        ;;
    -F|-X)
        [ "$#" = 3 ] || exit 2
        validate_chain "$3"
        chain="$state/chain.$table.$3"
        [ -f "$chain" ] || absent
        if [ "$2" = -X ]; then
            for jump in "$state/jump.$table."*".$3"; do
                if [ -s "$jump" ]; then
                    echo 'iptables: Chain is still referenced.' >&2
                    exit 1
                fi
            done
            rm "$chain"
        fi
        ;;
    *) exit 2 ;;
esac
