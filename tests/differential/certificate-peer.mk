# The peer and recorder only see an isolated loopback device.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
D := build/differential
.PHONY: offline live verify

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/certificate-live.XXXXXXXX")
	echo "$$dir"
	timeout 25 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo mtu 1500 up
	umask 077
	recorder="$$PWD/build/capture/capture"
	cd "$$dir"
	peer=''
	monitor=''
	cleanup() {
	    kill "$$peer" "$$monitor" 2>/dev/null || :
	    wait "$$peer" 2>/dev/null || :
	    wait "$$monitor" 2>/dev/null || :
	    rm -f leaf.key issuer.key
	}
	trap cleanup EXIT
	openssl req -x509 -newkey rsa:2048 -nodes -keyout issuer.key -out issuer.pem -subj '/CN=Test issuer' -days 1 -addext basicConstraints=critical,CA:TRUE 2>issuer.log
	openssl req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj '/CN=fixture.test' 2>leaf.log
	openssl x509 -req -in leaf.csr -CA issuer.pem -CAkey issuer.key -days 1 -out leaf.pem -extfile <(echo 'subjectAltName=DNS:fixture.test')
	openssl s_server -accept 127.0.0.1:18443 -tls1_2 -cert leaf.pem -cert_chain issuer.pem -key leaf.key -www -max_send_frag 512 >server.log 2>&1 &
	peer=$$!
	"$$recorder" --loopback 18443 128 4 >peer.pcap 2>stats &
	monitor=$$!
	sleep .5
	kill -0 "$$peer" || { cat server.log; exit 1; }
	printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect 127.0.0.1:18443 -tls1_2 -verify_return_error -verify_hostname fixture.test -servername fixture.test -CAfile issuer.pem -quiet >response
	grep -q '200 ok' response
	wait "$$monitor"
	monitor=''
	jq -e '.written>0 and .written<128 and .dropped==0 and .interface_dropped==0' stats
	LAB
	$(MAKE) -s -f tests/differential/certificate-peer.mk verify DIR="$$dir"
	for cert in leaf issuer; do openssl x509 -in "$$dir/$$cert.pem" -outform DER | cmp - "$$dir/$$cert.der"; done

offline:
	mkdir -p $(D)/certificate
	gzip -dc tests/differential/certificate-peer.pcap.gz >$(D)/certificate/peer.pcap
	$(MAKE) -s -f tests/differential/certificate-peer.mk verify DIR=$(D)/certificate

verify:
	test -n "$(DIR)"
	ulimit -s 6144
	dir='$(DIR)'
	hello=tools/inspect/fixtures/hello.pcap
	inspect=(timeout 10 $(INSPECT))
	peer=("$${inspect[@]}" "$$dir/peer.pcap" --follow 1 --tls)
	"$${peer[@]}" --certificates >"$$dir/chain"
	timeout 10 $(TSHARK) -n -r "$$dir/peer.pcap" -d tcp.port==18443,tls -Y 'tls.handshake.type==11' -T fields -e tls.handshake.certificate_length -e x509af.version -e x509af.serialNumber -e tls.handshake.certificate >"$$dir/reference"
	awk -F'\t' '{split($$1,sizes,","); split($$2,versions,","); split($$3,serials,","); for (cert=1;cert<=2;cert++) print cert,sizes[cert],versions[cert],length(serials[cert])/2}' "$$dir/reference" >"$$dir/meta"
	jq -r '[.number,.length,.x509_version,.serial_length] | join(" ")' "$$dir/chain" | diff -u "$$dir/meta" -
	jq -es 'length==2 and all(.[]; .kind=="tls_certificate" and .from=="b" and .first==1 and .count==2 and .wire_length>.length and .start_packet>1 and .end_packet>=.start_packet and (has("serial")|not))' "$$dir/chain"
	"$${peer[@]}" --certificate 1 >"$$dir/leaf.der"
	"$${peer[@]}" --certificate 2 >"$$dir/issuer.der"
	for number in 1 2; do
	    if test "$$number" = 1; then cert=leaf; else cert=issuer; fi
	    openssl x509 -inform DER -in "$$dir/$$cert.der" -noout
	    cut -f4 "$$dir/reference" | cut -d, -f"$$number" | tr -d ':\n' | cmp - <(od -An -tx1 -v "$$dir/$$cert.der" | tr -d ' \n')
	done
	"$${inspect[@]}" "$$hello" --follow 14 --tls --certificates | jq -es 'length==1 and .[0].number==1 and .[0].start_packet==19 and .[0].end_packet==19 and .[0].length==416 and .[0].wire_length==416'
	"$${inspect[@]}" "$$hello" --follow 14 --tls --certificate 1 >"$$dir/single.der"
	timeout 10 $(TSHARK) -n -r "$$hello" -d tcp.port==38443,tls -Y 'tls.handshake.type==11' -T fields -e tls.handshake.certificate | tr -d ':\n' | cmp - <(od -An -tx1 -v "$$dir/single.der" | tr -d ' \n')
	refuse() {
	    expected=$$1; shift
	    result=0
	    "$${inspect[@]}" "$$@" >"$$dir/refused" 2>"$$dir/reason" || result=$$?
	    test "$$result" = "$$expected" && test ! -s "$$dir/refused" || { cat "$$dir/reason"; exit 1; }
	}
	refuse 20 "$$hello" --follow 1 --tls --certificate 1
	refuse 21 "$$hello" --follow 14 --tls --certificate 2
	for option in '--messages' '--certificate' '--certificate 0' '--certificate 17' '--certificate 2x' '--certificates 1' '--certificate 1 extra'; do
	    refuse 2 "$$hello" --follow 14 --tls $$option
	done
	refuse 2 "$$hello" --follow 14 --mqtt --certificates
	timeout 10 $(EDITCAP) "$$hello" "$$dir/gap.pcapng" 19
	refuse 9 "$$dir/gap.pcapng" --follow 14 --tls --certificate 1
	# An invalid later envelope must block even a request for the first.
	prefix=$$(od -An -tx1 -N16 -v "$$dir/issuer.der" | tr -d ' \n')
	offset=$$(od -An -tx1 -v "$$dir/peer.pcap" | tr -d ' \n' | awk -v prefix="$$prefix" '{print (index($$0,prefix)-1)/2}')
	test "$$offset" -gt 0
	cp "$$dir/peer.pcap" "$$dir/broken.pcap"
	printf '\x31' | dd of="$$dir/broken.pcap" bs=1 seek="$$offset" conv=notrunc status=none
	refuse 20 "$$dir/broken.pcap" --follow 1 --tls --certificate 1

	# Streaming counts are evidence of opaque wire lengths. They remain
	# available even when the selected DER envelope would fail inspection.
	columns='tcp.stream,tls.handshake.certificates_length,tls.handshake.certificate_count,tls.handshake.certificate_leaf_length'
	for trace in "$$hello" "$$dir/peer.pcap"; do
	    if test "$$trace" = "$$hello"; then port=38443; else port=18443; fi
	    timeout 10 $(TSHARK) -n -r "$$trace" -d tcp.port==$$port,tls -Y tls.handshake.certificates_length -T fields -e frame.number -e tcp.stream -e tls.handshake.certificates_length -e tls.handshake.certificate_length |
	    awk -F'\t' 'BEGIN{OFS="\t"} {count=split($$4,lengths,","); print $$1,$$2,$$3,count,lengths[1]}' >"$$dir/lengths"
	    test "$$(wc -l <"$$dir/lengths")" = 1
	    "$${inspect[@]}" "$$trace" --decode tls "$$port" --tsv "$$columns" --where 'tls.handshake.certificate_status=1 && tls.handshake.certificate_count>=1' | tail -n+2 | diff -u "$$dir/lengths" -
	done
	"$${inspect[@]}" "$$dir/peer.pcap" --follow 1 --large --decode tls --tsv "$$columns" --where 'tls.handshake.certificate_count=2' | tail -n+2 | diff -u "$$dir/lengths" -
	"$${inspect[@]}" "$$dir/broken.pcap" --decode tls 18443 --where tls.handshake.certificate_status |
	jq -es 'length==2 and .[1].certificate_lists==1 and .[0]["tls.handshake.certificate_records"]==4 and .[0]["tls.handshake.certificate_count"]==2 and .[0]["tls.handshake.certificate_start_packet"]<=.[0].packet'
	# In the synthetic peer the leaf follows the 10-byte list prefix.
	prefix=$$(od -An -tx1 -N16 -v "$$dir/leaf.der" | tr -d ' \n')
	offset=$$(od -An -tx1 -v "$$dir/peer.pcap" | tr -d ' \n' | awk -v prefix="$$prefix" '{print (index($$0,prefix)-1)/2}')
	test "$$offset" -gt 10
	cp "$$dir/peer.pcap" "$$dir/bad-list.pcap"
	printf '\x7f' | dd of="$$dir/bad-list.pcap" bs=1 seek="$$((offset-6))" conv=notrunc status=none
	"$${inspect[@]}" "$$dir/bad-list.pcap" --decode tls 18443 --where tls.handshake.certificate_status |
	jq -es 'length==2 and .[1].certificate_errors==1 and .[0]["tls.handshake.certificate_status"]==3 and (.[0]|has("tls.handshake.certificate_count")|not)'
	cp "$$dir/peer.pcap" "$$dir/limit.pcap"
	printf '\x02' | dd of="$$dir/limit.pcap" bs=1 seek="$$((offset-9))" conv=notrunc status=none
	result=0
	"$${inspect[@]}" "$$dir/limit.pcap" --decode tls 18443 --where tls.handshake.certificate_status >"$$dir/limit" 2>"$$dir/limit.err" || result=$$?
	test "$$result" = 4
	jq -es 'length==2 and .[1].certificate_limits==1 and .[1].hello_limits==0 and .[0]["tls.handshake.certificate_status"]==4 and (.[0]|has("tls.handshake.certificate_count")|not)' "$$dir/limit"
	"$${inspect[@]}" "$$dir/bad-list.pcap" --decode tls 18443 --expert --where stream.invalid |
	jq -es 'length==2 and .[0].issue=="tls_certificate_error" and .[0]."stream.start_in"==.[0]."tls.handshake.certificate_start_packet"'
	result=0
	"$${inspect[@]}" "$$dir/limit.pcap" --decode tls 18443 --expert --where stream.limit >"$$dir/diagnostic" 2>"$$dir/limit.err" || result=$$?
	test "$$result" = 4
	jq -es 'length==2 and .[0].issue=="tls_certificate_limit" and .[0]."stream.limit"==1 and .[1].certificate_limits==1' "$$dir/diagnostic"
