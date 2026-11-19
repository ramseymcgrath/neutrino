#!/usr/bin/env bash
# Integration tests for the PS2 v2 client core (R18). Runs inside a
# golang container (see run-remote.sh): builds the Go v2 server and
# linkproxy from the udpfsd checkout, builds the C harness, then runs the
# five required tests on container-local loopback ports (no collision with
# the deployed servers on the host).
#   run.sh <udpfsd-src> [harness-binary-name]   (v2harness or v2harness-asan)
set -u
UDPFSD=${1:?udpfsd source dir}
HB=${2:-v2harness}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d /tmp/v2it.XXXXXX)
BIN=$WORK/bin
mkdir -p "$BIN" "$WORK/root"
(cd "$UDPFSD" && go build -tags nochd -o "$BIN/udpfsd" ./cmd/udpfsd && go build -o "$BIN/linkproxy" ./cmd/linkproxy) || exit 1
make -s -C "$HERE" BUILD="$WORK/h" >/dev/null || exit 1
H="$WORK/h/$HB"
ROOT=$WORK/root
SD=63976 SDATA=63977 PD=64976 PDATA=64977 CTL=64978
WAN="-delay 80ms -jitter 20ms -loss 0.01 -rate 20000000"
MIB=1048576
head -c $((32 * MIB)) /dev/urandom > "$ROOT/big.bin"
SRC_SHA=$(sha256sum "$ROOT/big.bin" | cut -d' ' -f1)
echo "source big.bin sha256 $SRC_SHA"

cat > "$WORK/server.sh" <<S
#!/usr/bin/env bash
# (re)start the server in the background, pid in $WORK/server.pid
if [ -f "$WORK/server.pid" ]; then kill \$(cat "$WORK/server.pid") 2>/dev/null; sleep 0.3; fi
[ "\${1:-}" = stop ] && exit 0
setsid "$BIN/udpfsd" -v2 -fsroot "$ROOT" -port $SD -bind 127.0.0.1:$SDATA -nstat-port 0 -verbose \${SERVER_ARGS:-} >>"$WORK/server.log" 2>&1 &
echo \$! > "$WORK/server.pid"
sleep 0.5
S
chmod +x "$WORK/server.sh"
start_proxy() { "$BIN/linkproxy" -listen-disc 127.0.0.1:$PD -listen-data 127.0.0.1:$PDATA \
  -server-disc 127.0.0.1:$SD -server-data 127.0.0.1:$SDATA -ctl 127.0.0.1:$CTL "$@" >>"$WORK/proxy.log" 2>&1 &
  PROXY=$!; sleep 0.3; }
stop_proxy() { kill $PROXY 2>/dev/null; wait $PROXY 2>/dev/null; }
proxy_stats() { exec 3<>/dev/udp/127.0.0.1/$CTL; printf stats >&3; timeout 1 head -c 400 <&3; echo; exec 3>&-; }

FAIL=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAIL=1; }
check_sha() { # name file
  local s; s=$(sha256sum "$2" | cut -d' ' -f1); echo "$1 sha256 $s"
  [ "$s" = "$SRC_SHA" ]
}
run() { echo "+ $*"; timeout 180 "$H" "$@"; }

"$WORK/server.sh"
(cd "$UDPFSD" && go build -o "$BIN/udpfs2-client" ./cmd/udpfs2-client) || exit 1

if [ "${ONLY:-}" != extra ]; then
if [ "${ONLY:-}" != new ]; then
echo "=== 1a. 32 MiB read, 64 KiB x depth 4, loopback"
if run --disc 127.0.0.1:$SD read big.bin "$WORK/out1a" && check_sha loopback "$WORK/out1a"; then pass 1a; else fail 1a; fi

echo "=== 1b. 32 MiB read, 64 KiB x depth 4, WAN proxy (80 ms +-20 ms, 1% loss, 20 Mbit/s)"
start_proxy $WAN
if run --disc 127.0.0.1:$PD read big.bin "$WORK/out1b" && check_sha wan "$WORK/out1b"; then pass 1b; else fail 1b; fi
proxy_stats; stop_proxy

echo "=== 2. write 256 KiB in 64 KiB WRITEs, reopen, read back (loopback, then WAN)"
if run --disc 127.0.0.1:$SD write w.bin; then pass 2-loopback; else fail 2-loopback; fi
start_proxy $WAN
if run --disc 127.0.0.1:$PD write w2.bin; then pass 2-wan; else fail 2-wan; fi
stop_proxy

echo "=== 3. stall resume: WAN proxy blackholed 5 s at 8 MiB"
start_proxy $WAN
OUT=$(run --disc 127.0.0.1:$PD --hook-at $((8 * MIB)) \
  --hook-cmd "bash -c 'printf \"blackhole 5000\" > /dev/udp/127.0.0.1/$CTL'" read big.bin "$WORK/out3"); RC=$?
echo "$OUT"
if [ $RC = 0 ] && check_sha stall "$WORK/out3" && echo "$OUT" | grep -q 'resumes=[1-9]' && \
   echo "$OUT" | grep -q 'sessions_lost=0'; then pass 3; else fail 3; fi
stop_proxy

echo "=== 4. session loss: server restarted while reads are outstanding (WAN proxy)"
start_proxy $WAN
T0=$(date +%s)
if run --disc 127.0.0.1:$PD --expect-lost --hook-at $((4 * MIB)) --hook-cmd "$WORK/server.sh" read big.bin "$WORK/out4"; then
  echo "test 4 took $(( $(date +%s) - T0 )) s"; pass 4; else fail 4; fi
stop_proxy

echo "=== 5. probe: proxy drops datagrams > 1300 B"
start_proxy -max-size 1300
OUT=$(run --disc 127.0.0.1:$PD read big.bin "$WORK/out5"); RC=$?
echo "$OUT"
if [ $RC = 0 ] && check_sha probe "$WORK/out5" && echo "$OUT" | grep -Eq 'connected: .*payload (1280|1152)'; then pass 5; else fail 5; fi
proxy_stats; stop_proxy

fi # ONLY=new skips 1-5
srv_stats() { kill -USR1 "$(cat "$WORK/server.pid")"; sleep 0.3; grep "udpfsd2 stats" "$WORK/server.log" | tail -1; }
statval() { echo "$1" | sed -n "s/.* $2=\([0-9]*\).*/\1/p"; }
udpctl() { echo "bash -c 'printf \"$1\" > /dev/udp/127.0.0.1/$CTL'"; }

# down: 16 KiB WRITEs (12 packets, inside the 16-packet window) so the
# request after the hook reaches the server whole while its reply is lost:
# the re-issue must hit the dedupe ring. both: 64 KiB WRITEs, full outage.
for dir in down both; do
  if [ $dir = down ]; then CH=16384; TOT=$((2 * MIB)); else CH=65536; TOT=$((4 * MIB)); fi
  echo "=== 6-$dir. WRITE stream $TOT B in $CH B WRITEs (WAN), blackhole 5 s ($dir) at 1 MiB"
  "$WORK/server.sh"   # fresh counters
  start_proxy $WAN
  OUT=$(run --disc 127.0.0.1:$PD --chunk $CH --hook-at $((1 * MIB)) --hook-cmd "$(udpctl "blackhole 5000 $dir")" \
    write ws-$dir.bin $TOT); RC=$?
  echo "$OUT"
  ST=$(srv_stats); echo "server: $ST"
  W=$(echo "$OUT" | sed -n 's/^writes=//p'); DUPS=$(statval "$ST" write_dups); APPLIED=$(statval "$ST" writes_applied)
  echo "client WRITEs $W, server writes_applied $APPLIED, write_dups $DUPS"
  OK=1
  [ $RC = 0 ] || OK=0
  echo "$OUT" | grep -q 'resumes=[1-9]' || OK=0
  [ "$APPLIED" = "$W" ] || OK=0          # every WRITE applied exactly once
  if [ $dir = down ]; then [ "${DUPS:-0}" -gt 0 ] || OK=0; fi  # reply lost: re-issue hit the dedupe ring
  if [ $OK = 1 ]; then pass 6-$dir; else fail 6-$dir; fi
  proxy_stats; stop_proxy
done

echo "=== 7a. server restart + first HELLO_ACK dropped: must end in ESESSION, never re-issue"
"$WORK/server.sh"
start_proxy $WAN
OUT=$(run --disc 127.0.0.1:$PD --expect-lost --hook-at $((4 * MIB)) \
  --hook-cmd "$(udpctl "drophelloack 1"); $WORK/server.sh" read big.bin "$WORK/out7a"); RC=$?
echo "$OUT"; grep "HELLO_ACK" "$WORK/proxy.log" | tail -2
if [ $RC = 0 ] && echo "$OUT" | grep -q 'reissued=0' && grep -q "dropped a HELLO_ACK" "$WORK/proxy.log"; then pass 7a; else fail 7a; fi
stop_proxy

echo "=== 7b. server restart with a reordering link (-reorder 0.3): must end in ESESSION"
start_proxy $WAN -reorder 0.3
OUT=$(run --disc 127.0.0.1:$PD --expect-lost --hook-at $((4 * MIB)) --hook-cmd "$WORK/server.sh" read big.bin "$WORK/out7b"); RC=$?
echo "$OUT"
if [ $RC = 0 ] && echo "$OUT" | grep -q 'reissued=0'; then pass 7b; else fail 7b; fi
proxy_stats; stop_proxy

echo "=== 7c. server restart + every HELLO_ACK dropped for 3.5 s (epoch advance, R21): ESESSION, never re-issue"
"$WORK/server.sh"
start_proxy $WAN
OUT=$(run --disc 127.0.0.1:$PD --expect-lost --hook-at $((4 * MIB)) \
  --hook-cmd "$(udpctl "drophelloackfor 3500"); $WORK/server.sh" read big.bin "$WORK/out7c"); RC=$?
echo "$OUT"; grep "HELLO_ACK" "$WORK/proxy.log" | tail -3
if [ $RC = 0 ] && echo "$OUT" | grep -q 'reissued=0' && echo "$OUT" | grep -q 'reprobes=[1-9]'; then pass 7c; else fail 7c; fi
stop_proxy

fi # ONLY

if [ "${EXTRA:-0}" = 1 ] || [ "${ONLY:-}" = extra ]; then
  echo "=== info: Go reference client (udpfs2client), same WAN proxy, 64 KiB x depth 4"
  start_proxy $WAN
  timeout 180 "$BIN/udpfs2-client" -server 127.0.0.1:$PD -chunk 65536 -depth 4 big.bin 2>&1 | tail -3
  stop_proxy
  for d in 8; do
    echo "=== info: WAN read depth $d (server default QueuedReplies 2)"
    start_proxy $WAN
    run --disc 127.0.0.1:$PD --depth $d read big.bin "$WORK/outd$d" && check_sha "depth$d" "$WORK/outd$d"
    stop_proxy
  done
  for cfg in "4 4 65536" "8 8 65536" "4 4 262144"; do
    set -- $cfg
    echo "=== info: WAN read $3 B x depth $2, server -queued-replies $1"
    SERVER_ARGS="-queued-replies $1" "$WORK/server.sh"
    start_proxy $WAN
    run --disc 127.0.0.1:$PD --depth $2 --chunk $3 read big.bin "$WORK/outq$1" && check_sha "qr$1-d$2-c$3" "$WORK/outq$1"
    stop_proxy
  done
  "$WORK/server.sh"
fi

"$WORK/server.sh" stop
echo "--- server log (resume/session lines)"
grep -E "new session|rebound|idle|panic" "$WORK/server.log" | tail -20
echo "--- proxy log"; grep -v "^$" "$WORK/proxy.log" | tail -12
[ $FAIL = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit $FAIL
