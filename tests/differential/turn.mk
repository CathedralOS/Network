.PHONY: turn
compare: turn
turn:
	mkdir -p $(D)
	gzip -dc tests/turn/standard.pcap.gz >$(D)/turn.pcap
	timeout 10 $(TSHARK) -n -r $(D)/turn.pcap -T fields -e frame.number -e stun.type \
	  -e stun.att.type -e stun.att.length -e stun.att.port -e stun.att.family -e stun.att.ipv4 \
	  -e stun.att.ipv6 -e stun.att.lifetime -e stun.att.transp -e stun.att.crc32.status \
	  -e stun.att.error | awk -f $(SRC)/turn.awk >$(D)/turn.expected
	timeout 10 $(INSPECT) $(D)/turn.pcap --tsv stun.type,stun.mapped.port,turn.relayed.port,turn.relayed.ipv4,turn.relayed.ipv6.high,turn.relayed.ipv6.low,turn.peer.port,turn.peer.ipv4,turn.peer.ipv6.high,turn.peer.ipv6.low,turn.lifetime,turn.requested_family,turn.transport,turn.data_length,stun.fingerprint_valid,stun.error.number --where 'stun && frame.status=ok' | tail -n +2 >$(D)/turn.actual
	diff -u $(D)/turn.expected $(D)/turn.actual
	timeout 10 $(TSHARK) -n -r $(D)/turn.pcap -Y 'stun.att.ipv6 == ::1 && stun.att.type == 0x13' -T fields -e frame.number -e stun.att.port >$(D)/turn.ipv6
	timeout 10 $(INSPECT) $(D)/turn.pcap --tsv turn.peer.port --where 'turn.peer.ipv6=::1 && turn.data_length' | tail -n +2 | diff -u $(D)/turn.ipv6 -
	test "$$(wc -l <$(D)/turn.ipv6)" = 4
	timeout 10 $(INSPECT) $(D)/turn.pcap --tsv stun.mapped.port --where 'turn.relayed.ipv6=::/64 && stun.mapped.ipv4=127.0.0.0/8' | tail -n +2 | cmp - <(printf '28\t30640\n')
