# Packet clocks can disagree. Compare the complete set of Ethernet frames
# and independently check the application messages in capture order.
define compare
	protocol=udp
	if test "$$profile" = http; then protocol=tcp; fi
	case "$$family" in
	    4) left=192.0.2.1; right=192.0.2.2;;
	    6) left=2001:db8:2::1; right=2001:db8:2::2;;
	    *) exit 1;;
	esac
	for station in alice bob; do
	    capture="$$prefix$$station.pcap"
	    out="$$result$$station"
	    inspect() { timeout 15 "$$tool" "$$capture" "$$@" </dev/null; }
	    inspect --tsv frame.number --where "$$protocol && !((ipv$$family.src==$$left && ipv$$family.dst==$$right) || (ipv$$family.src==$$right && ipv$$family.dst==$$left))" >"$$out.foreign"
	    test "$$(wc -l <"$$out.foreign")" = 1
	    inspect --tsv frame.offset,frame.length,frame.captured,eth.src,eth.dst,eth.type,icmp.type,icmp.checksum_status,$${protocol}.checksum_status,$${protocol}.payload,arp.operation,arp.sender_ip,arp.target_ip,ndp.target.low,$${protocol}.src_port,$${protocol}.dst_port >"$$out.tsv"
	    awk -F '\t' -v profile="$$profile" -v family="$$family" -v size="$$(wc -c <"$$capture")" \
	        -v base_mac="$$((0x525400123456))" -v solicited_mac="$$((0x3333ff000000))" \
	        -v firmware_mac="$$((0x3333ff123456))" -v broadcast="$$((0xffffffffffff))" \
	        -v base_ip="$$((0xc0000200))" '
	        BEGIN {
	            first=base_mac + (profile=="refused" ? 2 : 0)
	            offset=40
	        }
	        NR==1 {next}
	        {
	            if ($$2!=offset || $$3!=$$4 || $$3>(profile=="http" ? 1514 : 86) || $$3<42) bad=1
	            offset+=$$3+16
	            local_id=$$5-first+1
	            remote_id=3-local_id
	            remote_mac=first+remote_id-1
	            if (local_id!=1 && local_id!=2) bad=1
	        }
	        # OVMF sometimes checks its link-local address before starting
	        # the kernel. Verify the packet bytes below on both profiles.
	        $$8==131 || ($$8==135 && $$3==78) {
	            if ($$7!=34525 || $$9!=2 || $$6!=firmware_mac+($$5-base_mac)) bad=1
	            if ($$8==131 && ($$3!=86 || ++reports[local_id]>2)) bad=1
	            if ($$8==135 && ++probes[local_id]>1) bad=1
	            next
	        }
	        profile=="refused" {bad=1; next}
	        family==4 && $$7==2054 {
	            if ($$3!=42 || $$13!=base_ip+local_id || $$14!=base_ip+remote_id) bad=1
	            if ($$12==1 && $$6==broadcast) requests[local_id]++
	            else if ($$12==2 && $$6==remote_mac) replies[local_id]++
	            else bad=1
	            next
	        }
	        family==6 && $$8!="" {
	            if ($$7!=34525 || $$3!=86 || $$9!=2) bad=1
	            if ($$8==135 && $$6==solicited_mac+remote_id && $$15==remote_id) requests[local_id]++
	            else if ($$8==136 && $$6==remote_mac && $$15==local_id) replies[local_id]++
	            else bad=1
	            next
	        }
	        profile=="http" {
	            if ($$10!=2 || $$6!=remote_mac || $$7!=(family==4 ? 2048 : 34525)) bad=1
	            client=(local_id==1 ? $$16 : $$17)
	            if ((client!=41910 && client!=41911) || (local_id==1 ? $$17 : $$16)!=18184) bad=1
	            messages++
	            next
	        }
	        {
	            messages++
	            if ($$10!=2 || $$6!=remote_mac || local_id!=messages || $$16!=41929+local_id || $$17!=41929+remote_id) bad=1
	            if ($$7!=(family==4 ? 2048 : 34525) || $$3!=(family==4 ? 42 : 62)+length($$11)/2) bad=1
	            if ("x" $$11!=(local_id==1 ? "x68656c6c6f" : "x6f6b")) bad=1
	        }
	        END {
	            if (bad || offset!=size+16) exit 1
	            if (profile=="refused") exit messages!=0
	            if ((profile=="http" ? messages==0 : messages!=2) || !requests[1] || !requests[2] || !replies[1] || !replies[2]) exit 1
	        }
	    ' "$$out.tsv"
	    tail -n +2 "$$out.tsv" | cut -f2,3,8 | while read -r offset length kind; do
	        frame=$$(od -An -v -tx1 -j "$$offset" -N "$$length" "$$capture" | tr -d ' \n')
	        # Require an unspecified source, the station's solicited-node
	        # group and the exact MLDv1 or duplicate-address payload. The
	        # inspector verified the two checksum bytes represented by ????.
	        if test "$$kind" = 131 || { test "$$kind" = 135 && test "$$length" = 78; }; then
	            suffix="$${frame:22:2}"
	            ethernet="3333ff1234$${suffix}5254001234$${suffix}86dd"
	            group="ff0200000000000000000001ff1234$$suffix"
	            addresses="00000000000000000000000000000000$$group"
	            if test "$$kind" = 131; then
	                [[ "$$frame" = "$${ethernet}6000000000200001$${addresses}3a000502000001008300"????"00000000$$group" ]]
	            else
	                [[ "$$frame" = "$${ethernet}6000000000183aff$${addresses}8700"????"00000000fe80000000000000505400fffe1234$$suffix" ]]
	            fi
	        fi
	        echo "$$frame"
	    done | LC_ALL=C sort >"$$out.frames"
	done
	cmp "$${result}alice.frames" "$${result}bob.frames"
	echo "PASS: direct $$protocol IPv$$family $$profile, $$(wc -l <"$${result}alice.frames") matching Ethernet frames"
endef
