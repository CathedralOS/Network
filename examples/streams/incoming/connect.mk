# Called only after tap.mk has verified an empty network namespace,
# brought up the private TAP and started its own QEMU guest.
define connect_workers
export -f isolated
export guest_address peer LC_ALL=C
timeout 80 bash <<'CONNECT'
set -euo pipefail
namespace=$$(readlink /proc/self/ns/net)
test -n "$$namespace" && test "$$namespace" != "$$parent_namespace" || exit 1
isolated
wait_for() {
    until grep -aFq "$$1" streams.log; do
        if grep -aq 'user bundle exited' streams.log; then tail -n18 streams.log; exit 1; fi
        sleep .03
    done
}
wait_for 'Network incoming listener ready'
endpoint="TCP4:$$guest_address:18185"
if test "$$IP_VERSION" = 6; then
    ip -6 route replace 2001:db8:1::/64 dev guest-tap src "$$peer" metric 256
    endpoint="TCP6:[$$guest_address]:18185"
fi
isolated
ip -"$$IP_VERSION" route get "$$guest_address" >streams/route.log
grep -Fq "src $$peer " streams/route.log
exec 3<>"/dev/tcp/$$guest_address/18185"
printf HOLD >&3
wait_for 'Network held worker paused after four bytes'
head -c 8192 /dev/zero >&3
# Linux can enter persist before offering the last 344 bytes of
# a small window. Wait for exactly half of the 8192-byte send.
until ss -Htno 'dport = :18185' | tee streams/held.txt | awk '$$1=="ESTAB" && $$3==4096 && $$0 ~ /timer:\(persist,/ {held++} END {exit held!=1}'; do
    if grep -aq 'user bundle exited' streams.log; then tail -n18 streams.log; exit 1; fi
    sleep .02
done
# Each socat closes only its write direction on stdin EOF. Wait for
# the full reply before releasing the Linux connection.
answer() {
    isolated
    "$$SOCAT" -t 18 -T 25 - "$$endpoint,sourceport=$$1" >"streams/reply-$$1"
    printf '%s-ok\r\n' "$$2" | cmp - "streams/reply-$$1"
}
printf 'ONE\n' | answer 28201 one
wait_for 'Network first reply closed while held receive window full'
{
    printf 'TWO\n'
    wait_for 'Network held socket reset with second reply pending'
} | answer 28202 two
status=0
timeout 3 dd bs=1 count=1 status=none <&3 >streams/held.bytes 2>streams/held.error || status=$$?
exec 3>&-
test "$$status" = 1 && test ! -s streams/held.bytes || exit 1
grep -Fq 'Connection reset by peer' streams/held.error
printf 'END\n' | answer 28203 end
isolated
CONNECT
endef
