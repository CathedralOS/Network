# Run after the private namespace has closed. Check both peer logs,
# dropped packets and QEMU's wire view of the actual guest exchange.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: verify
verify:
	@case "$$MODE" in
	    recover) sends=2; responses=1; answer=10.0.2.2;;
	    denied) sends=2; responses=1; answer=10.0.2.9;;
	    silent) sends=3; responses=0; answer=;;
	    *) exit 1;;
	esac
	test "$$(grep -Fc 'query[A] omega.invalid' "$$MODE-dns.log")" = "$$sends"
	capture="$$MODE.pcap"
	read_capture() {
	    timeout 10 tshark -r "$$capture" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -Y "$$1" -Tfields -e "$$2" </dev/null
	}
	test -z "$$(read_capture 'ip.checksum.status == 0 || udp.checksum.status == 0 || tcp.checksum.status == 0' frame.number)"
	read_capture 'dns.flags.response == 0 && dns.qry.name == "omega.invalid" && udp.srcport == 41674 && udp.dstport == 53 && udp.checksum.status == 1' udp.payload >"$$MODE-queries.txt"
	test "$$(wc -l <"$$MODE-queries.txt")" = "$$sends"
	test "$$(sort -u "$$MODE-queries.txt" | wc -l)" = 1
	test "$$(read_capture 'dns.flags.response == 1' frame.number | wc -l)" = "$$responses"
	test "$$(read_capture 'dns.flags.response == 1' dns.a)" = "$$answer"
	inspect="$$NETWORK/build/inspect/inspect"
	if test "$$MODE" = recover; then
	    first=$$(read_capture 'tcp.flags.syn == 1 && tcp.flags.ack == 0' frame.number)
	    timeout 10 "$$inspect" "$$capture" --follow "$$first" --object 1 </dev/null >recover.body
	    printf 'NET-HTTP%.0s' {1..1024} | cmp - recover.body
	else
	    timeout 10 "$$inspect" "$$capture" --where tcp </dev/null >"$$MODE-tcp.jsonl"
	    test ! -s "$$MODE-tcp.jsonl"
	fi
