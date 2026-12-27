# shellcheck shell=bash
# Section 12 of ../requests_acceptance.sh, which sources it.
echo
echo "[12] waits for a file service (NFS, FUSE, virtiofs) are not disk waits"
# A directory on a file service: BLAME_FSVC_DIR, else this checkout if it is
# on one (a shared folder in a VM).
is_fsvc() { case "$(stat -f -c %t "$1" 2>/dev/null)" in 6969|65735546|ff534d42|fe534d42|1021997|c36400) return 0;; esac; return 1; }
FSVC_DIR="${BLAME_FSVC_DIR:-}"
[[ -z "$FSVC_DIR" ]] && is_fsvc "$SCN_DIR" && FSVC_DIR="$SCN_DIR"
# fs_case NAME DIR PATHS [CONNS THINK_US]: a server whose files are in DIR;
# the result lands in CHECK.
fs_case() {
    local name=$1 dir=$2 paths=$3 conns=${4:-4} think=${5:-2000}
    start_server tpc "$PORT" "$dir/f_$name.bin"
    curl -s -o /dev/null "http://127.0.0.1:$PORT/warm?io=4"
    start_agent "$WORK/f_$name.log" --pid "$SERVER_PID" || return 1
    load "$conns" "$DUR" "$think" "/n?size=200&cpu=300,$paths,/w?sleep=2000&size=200"
    stop_agent
    stop_servers
    [[ "$dir" != "$WORK" ]] && cp "$dir/f_$name.bin" "$WORK/f_$name.bin"
    check "$WORK/f_$name.bin" "$WORK/f_$name.log"
}
# fs_expect NAME KEY WHAT: the waits the server logged are reported as KEY
# (fsvc or io), and none as the other.
fs_expect() {
    local name=$1 key=$2 what=$3 n other wrong
    n=$(val "${key}_n"); other=$(val "${key}_other_us")
    if [[ $key == fsvc ]]; then wrong=$(val fsvc_disk_us); else wrong=$(val io_fsvc_us); fi
    ge "$(val "${key}_ok_pct")" "$ATTR_OK_PCT_MIN" && (( n > 100 )) \
        && ok "$name: $what per request matches the server's ($(val "${key}_ok_pct")% of $n, $(isnum "$(val "${key}_us")" && echo $(( $(val "${key}_us") / n )) || echo "?")us each)" \
        || bad "$name: $what: ok $(val "${key}_ok_pct")% of $n"
    (( other <= n * 100 && wrong <= n * 100 )) \
        && ok "$name: none of it left in other (${other}us) or taken for the wrong store (${wrong}us)" \
        || bad "$name: ${other}us left in other, ${wrong}us taken for the wrong store"
    (( $(val stall_extra_us) <= 1000 )) \
        && ok "$name: no store waits on the other requests ($(val stall_extra_us)us)" \
        || bad "$name: $(val stall_extra_us)us of store waits on requests that had none"
}
# fs_lock NAME: of the file-service wait, none was for a lock: every thread
# has a file of its own. fs_lock NAME shared: most of it was, the file's lock
# held by another thread writing or flushing it (seen: 96.9%; in a Go server
# 95-97%, against kernel stacks in a lock's slow path within 1.1%). That is
# FUSE's (virtiofs): it holds the file's i_rwsem while it flushes. NFS
# flushes without it, and an fsync waits for the writeback of every page of
# the file, the other threads' too (WSL2's 6.6 with NFS 4.2: 87 of 99
# kernel stacks of 32 such threads in folio_wait_writeback, none in a lock's
# slow path); its share of lock is shown, not checked.
fs_lock() {
    local name=$1 n lock total
    n=$(val fsvc_n); lock=$(val fsvc_lock_us); total=$(val fsvc_us)
    if [[ ${2:-} == shared && "$(stat -f -c %t "$FSVC_DIR")" != 65735546 ]]; then
        note "$name: lock ${lock}us of ${total}us: not FUSE, whose flush holds the file's lock; not checked"
    elif [[ ${2:-} == shared ]]; then
        (( n > 100 && lock * 100 >= total * 90 )) \
            && ok "$name: most of it was for the file's lock ($(( lock / 1000 ))ms of $(( total / 1000 ))ms)" \
            || bad "$name: lock ${lock}us of ${total}us"
    else
        (( lock <= n * 100 )) \
            && ok "$name: none of it taken for a lock (${lock}us)" \
            || bad "$name: ${lock}us taken for a lock, of ${total}us"
    fi
}
FS_CASES=("flush:/f?fsync=4&size=200" "dsync:/f?fsync=4&how=2&size=200" "read:/r?rd=256&size=200"
          "mmap:/m?mm=256&size=200" "direct:/d?io=256&size=200" "stat:/s?st=20&size=200")
if [[ -n "$FSVC_DIR" ]]; then
    FSVC_TMP="$(mktemp -d "$FSVC_DIR/.blame-fsvc.XXXXXX")"
    chmod 755 "$FSVC_TMP"
    note "file service: $FSVC_DIR ($(stat -f -c %T "$FSVC_DIR"))"
    for c in "${FS_CASES[@]}"; do
        fs_case "fsvc-${c%%:*}" "$FSVC_TMP" "${c#*:}" \
            && { fs_expect "fsvc-${c%%:*}" fsvc "file-service wait"; fs_lock "fsvc-${c%%:*}"; }
    done
    # Writes and flushes of one file by every thread: most of the wait is for
    # the file's lock, held by a thread that waits for the service, and is
    # shown as such.
    fs_case fsvc-shared "$FSVC_TMP" "/f?fsync=4&shared=1&size=200" 32 0 \
        && { fs_expect fsvc-shared fsvc "file-service wait, on a file all threads write"
             fs_lock fsvc-shared shared; }
    rm -rf "$FSVC_TMP"
else
    note "no directory on a file service (set BLAME_FSVC_DIR); file-service cases skipped"
fi
# The same reads and faults on a local disk stay disk waits.
for c in "read:/r?rd=256&size=200" "mmap:/m?mm=256&size=200"; do
    fs_case "local-${c%%:*}" "$WORK" "${c#*:}" && fs_expect "local-${c%%:*}" io "disk wait"
done
