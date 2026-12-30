# Measure on the packet clock after validating the complete guest run.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := sample
.PHONY: sample compare check
ROUNDS ?= 4
IP_VERSION ?= 4
NGINX_BIN ?= nginx
DNSMASQ ?= dnsmasq
export NETWORK := $(CURDIR)
export TAP_GUEST := resources
export IP_VERSION NGINX_BIN DNSMASQ

define measure
	timeout 15 tshark -r "$$capture" -o tcp.relative_sequence_numbers:TRUE \
	    -Y 'tcp || (eth.src == 52:54:00:12:34:56 && (udp.srcport == 68 || icmpv6.type == 133))' -Tfields \
	    -e frame.time_relative -e tcp.srcport -e tcp.dstport -e tcp.seq -e tcp.ack -e tcp.len -e tcp.flags -e udp.srcport -e icmpv6.type \
	    </dev/null >"$$packets"
	awk -F '\t' '
	    {now=int($$1*1000000+0.5)}
	    ($$8==68 || $$9==133) && !acquired {acquired=1; start=now}
	    $$2==41910 && $$7=="0x0002" && !asset_syn {asset_syn=now}
	    $$2==41911 && $$7=="0x0002" && !page_syn {page_syn=now}
	    $$2==18184 && $$3==41911 && $$7=="0x0012" && !syn_ack {syn_ack=now}
	    $$2==18184 && $$3==41911 && $$6 && !page {
	        page=now
	        page_end=$$4+$$6
	    }
	    $$2==41911 && page && $$5>=page_end && !page_ack {page_ack=now}
	    $$2==41910 && $$5>acknowledged {acknowledged=$$5}
	    $$2==18184 && $$3==41910 && $$6 {
	        end=$$4+$$6
	        # Sample a new range after a pause. Retransmissions do not
	        # refresh the start of an outstanding measurement.
	        if (!asset) asset=now
	        if (last && now-last>=250000 && end>high && !pending) {
	            pending=now
	            goal=end
	            quiet=acknowledged>=high
	        }
	        if (end>high) high=end
	        last=now
	    }
	    $$2==41910 && pending && $$5>=goal {
	        delay=now-pending
	        idle_count++
	        if (quiet) {
	            quiet_count++
	            if (delay>slowest) slowest=delay
	        }
	        if (delay>worst) worst=delay
	        pending=0
	    }
	    $$2==41910 && ($$7=="0x0011" || $$7=="0x0019") && !fin {fin=now}
	    $$2==41911 && ($$7=="0x0011" || $$7=="0x0019") && !page_fin {page_fin=now}
	    END {
	        if (!acquired || start>=asset_syn || !asset_syn || !page_syn || asset<asset_syn || syn_ack<page_syn || page<syn_ack || page_ack<page || !idle_count || pending || !fin || page_ack>=fin) exit 1
	        printf "%d\t%d\t%d\t%d\t%d\t%s\t%d\t%s\t%d\t%d\n",page_ack-page,idle_count,worst+0,page_ack-page_syn,fin-asset_syn,page_fin ? page_fin-page_syn : "-",
	            quiet_count+0,quiet_count ? slowest+0 : "-",fin-start,syn_ack-page_syn
	    }' "$$packets"
endef

export CAPTURE
sample:
	@export LC_ALL=C
	mkdir -p build
	set -- examples/resources/{resources,encoded}-{4,6}.pcap
	if test -n "$${CAPTURE:-}"; then set -- "$$CAPTURE"; fi
	for capture; do
	    packets="build/$$(basename -- "$$capture" .pcap).times"
	    printf '%s\t' "$$capture"
	    $(measure)
	done

define count_turns
awk -v build="$$build" '
    BEGIN {
        waits="-\t-\t-\t-\t-\t-\t-"
        reads=waits "\t-\t-"
    }
    /^Network resource waits / {
        for (field=4;field<=NF;field++) if ($$field !~ /^[0-9]+$$/) exit 1
        if (++seen_waits!=1 || NF!=10 || $$4<=0 || $$5<=0 || $$6<=0 || $$7<$$8 || $$8<=0) exit 1
        overlap=$$8
        asset_calls=$$9
        page_calls=$$10
        waits=$$4 "\t" $$5 "\t" $$6 "\t" $$7 "\t" $$8 "\t" $$9 "\t" $$10
    }
    /^Network resource reads / {
        for (field=4;field<=NF;field++) if ($$field !~ /^[0-9]+$$/) exit 1
        if (++seen_reads!=1 || NF!=12 || $$4!=$$5+$$6 || $$7!=$$8+$$9 || $$4<1) exit 1
        if ($$10>$$11 || $$10>$$12 || ($$12>0 && !$$7)) exit 1
        asset_waiting=$$11
        page_waiting=$$12
        reads=$$4 "\t" $$5 "\t" $$6 "\t" $$7 "\t" $$8 "\t" $$9 "\t" $$10 "\t" $$11 "\t" $$12
    }
    END {
        if (!seen_waits && (seen_reads || build=="candidate")) exit 1
        # A held request can cover the whole overlap.
        if (seen_waits && (asset_calls+asset_waiting<1 || page_calls+page_waiting<1)) exit 1
        if (asset_calls+asset_waiting>overlap || page_calls+page_waiting>overlap) exit 1
        print waits "\t" reads
    }'
endef

# Synthetic turns. The asset worker can wait on one read during the
# entire overlap. Both workers must receive service in at least one turn.
check:
	@build=candidate
	waits='Network resource waits 739 41 2 465 16 0 4'
	reads='Network resource reads 30 1 29 0 0 0 0'
	printf '%s\n%s\n' "$$waits" "$$reads 16 0" | $(count_turns) >/dev/null
	reject() {
	    if printf '%s\n' "$$@" | $(count_turns) >/dev/null; then
	        echo "Accepted invalid service counters" >&2
	        exit 1
	    fi
	}
	reject "$$waits"
	reject "$$waits" "$$reads 0 0"
	reject "$$waits" "$$reads 17 0"
	reject "$$waits" "$$reads 1 0" "$$reads 1 0"
	reject "$$waits" 'Network resource reads 30 1 28 0 0 0 0 16 0'
	reject "$$waits" 'Network resource reads 30 1 29 0 0 0 1 16 0'
	reject 'Network resource waits 739 41 2 465 16 1 0'
	reject 'Network resource waits 739 41 2 465 16 bad 1'

# Both inputs must come from trusted guest builds for the selected family.
compare: check
	@export LC_ALL=C
	test "$${DELAY_MANIFEST:-0}" = 0
	case "$(ROUNDS)" in 3|4|5|6|7) ;; *) exit 1;; esac
	case "$$IP_VERSION" in 4|6) ;; *) exit 1;; esac
	case "$$LAB" in /*) ;; *) exit 1;; esac
	test -x "$$QEMU"
	test -s "$$OVMF"
	test -x "$$NETWORK/build/inspect/inspect"
	for tool in "$$DNSMASQ" "$$NGINX_BIN" tshark ip unshare; do command -v "$$tool" >/dev/null; done
	before=$$(realpath -e -- "$(BASELINE)")
	after=$$(realpath -e -- "$(CANDIDATE)")
	test "$$before" != "$$after"
	kernel=esp/EFI/BOOT/BOOTX64.EFI
	bundle=esp/EFI/CATHEDRAL/BUNDLE.BIN
	for image in "$$before" "$$after"; do
	    for file in "$$kernel" "$$bundle"; do
	        test -s "$$image/$$file"
	        grep -Fxq "$$(sha256sum "$$image/$$file")" "$$image/build.txt"
	    done
	    test "$$(grep -c '^Network ' "$$image/build.txt")" = 1
	done
	cmp "$$before/$$kernel" "$$after/$$kernel"
	if cmp -s "$$before/$$bundle" "$$after/$$bundle"; then echo 'Choose two different builds' >&2; exit 1; fi
	cmp <(sed -n '2,3p' "$$before/build.txt") <(sed -n '2,3p' "$$after/build.txt")
	out=$$(mktemp -d "$$LAB/comparison.XXXXXXXX")
	echo "Comparison directory: $$out"
	cp "$$before/build.txt" "$$out/baseline.txt"
	cp "$$after/build.txt" "$$out/candidate.txt"
	{
	    uname -sr
	    id -u
	    "$$QEMU" --version
	    "$$NGINX_BIN" -v 2>&1
	    LD_LIBRARY_PATH="$${DNS_LIB:-$${LD_LIBRARY_PATH:-}}" "$$DNSMASQ" --version
	    tshark --version
	    sha256sum "$$NETWORK/build/inspect/inspect" "$$NETWORK/examples/sharing/tap.mk" "$$NETWORK/examples/resources/"{peer,compare}.mk
	} >"$$out/tools.txt"
	{
	    printf 'round\tbuild\tmode\tcpu_us\telapsed_us\t'
	    printf 'manifest_ack_us\tidle_samples\tmax_idle_ack_us\tmanifest_total_us\tasset_total_us\tpage_close_us\t'
	    printf 'quiet_samples\tmax_quiet_ack_us\tnetwork_total_us\tpage_syn_ack_us\t'
	    printf 'timers\tipc\tmax_ticks\tturns\toverlap\tasset_calls\tpage_calls\t'
	    printf 'asset_deferred\tasset_resumed\tasset_timeout\tpage_deferred\tpage_resumed\tpage_timeout\t'
	    printf 'read_overlap\tasset_waiting\tpage_waiting\t'
	    printf 'supervisor_cpu_us\tsupervisor_elapsed_us\tasset_cpu_us\tasset_elapsed_us\n'
	} >"$$out/times.tsv"
	for ((round=1;round<=$(ROUNDS);round++)); do
	    order='baseline candidate'
	    if ((round%2==0)); then order='candidate baseline'; fi
	    for build in $$order; do
	        image="$$before"
	        if test "$$build" = candidate; then image="$$after"; fi
	        run="$$out/$$round-$$build"
	        mkdir -p "$$run/esp/EFI/BOOT" "$$run/esp/EFI/CATHEDRAL"
	        cp "$$image/$$kernel" "$$run/$$kernel"
	        cp "$$image/$$bundle" "$$run/$$bundle"
	        $(MAKE) -C "$$run" --no-print-directory -f "$$NETWORK/examples/sharing/tap.mk" run >"$$run/run.log" 2>&1 || { tail -n25 "$$run/run.log"; exit 1; }
	        for mode in resources encoded; do
	            capture="$$run/$$mode.pcap"
	            packets="$$run/$$mode/times.tsv"
	            costs=$$(awk '$$1==1 {print $$2 "\t" $$3}' "$$run/$$mode/observed.costs")
	            test -n "$$costs"
	            clients=$$(awk '
	                $$1==0 {supervisor=$$2 "\t" $$3}
	                $$1==2 {asset=$$2 "\t" $$3}
	                END {if (!supervisor || !asset) exit 1; print supervisor "\t" asset}
	            ' "$$run/$$mode/observed.costs")
	            $(measure) >"$$run/$$mode/latency.tsv"
	            times=$$(cat "$$run/$$mode/latency.tsv")
	            counters=$$($(count_turns) "$$run/$$mode.log")
	            printf '%d\t%s\t%s\t%s\t%s\t%s\t%s\n' "$$round" "$$build" "$$mode" "$$costs" "$$times" "$$counters" "$$clients" | tee -a "$$out/times.tsv"
	        done
	    done
	done
