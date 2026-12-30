.PHONY: quic
quic:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(SRC)/quic.pcap -Y 'quic.header_form==1' -T fields -E occurrence=f -e frame.number -e quic.version -e quic.fixed_bit -e quic.long.packet_type -e quic.long.packet_type_v2 -e quic.dcil -e quic.scil -e quic.token_length -e quic.length -e quic.packet_length | sed -e 's/0x00000001/1/g;s/0x6b3343cf/1798521807/g;s/True/1/g;s/False/0/g' >$(D)/quic.first
	timeout 10 $(INSPECT) $(SRC)/quic.pcap --tsv 'quic.version[0],quic.fixed_bit[0],quic.long.packet_type[0],quic.long.packet_type_v2[0],quic.dcil[0],quic.scil[0],quic.token_length[0],quic.length[0],quic.packet_length[0]' --where 'quic' | tail -n +2 | diff -u $(D)/quic.first -
	test "$$(wc -l <$(D)/quic.first)" = 6
	timeout 10 $(INSPECT) $(SRC)/quic.pcap --tree --where quic >$(D)/quic.trees
	jq -r -f $(SRC)/quic.jq $(D)/quic.trees | LC_ALL=C sort | diff -u $(SRC)/quic.received -
	jq -es 'length==6 and all(.[]; .layers[-1].name=="quic" and .layers[-1].parent==.layers[-2].id)' $(D)/quic.trees
	timeout 10 $(INSPECT) $(SRC)/quic.pcap --tsv 'quic.version[1]@offset,quic.length,quic.packet_length' --where 'quic.fixed_bit=false && quic.long.packet_type_v2=3 && udp.dst_port=443' | tail -n +2 | cmp - <(printf '10\t122\t32,74\t79,120\n')
