# Measure on the packet clock after validating the complete guest run.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := sample
.PHONY: sample compare
ROUNDS ?= 4
IP_VERSION ?= 4
NGINX_BIN ?= nginx
DNSMASQ ?= dnsmasq
export NETWORK := $(CURDIR)
export TAP_GUEST := resources
export IP_VERSION NGINX_BIN DNSMASQ

define measure
	timeout 15 tshark -r "$$capture" -o tcp.relative_sequence_numbers:TRUE -Y tcp -Tfields \
	    -e frame.time_relative -e tcp.srcport -e tcp.dstport -e tcp.seq -e tcp.ack -e tcp.len -e tcp.flags \
	    </dev/null >"$$packets"
	awk -F '\t' '
	    {now=int($$1*1000000+0.5)}
	    $$2==41910 && $$7=="0x0002" && !asset_syn {asset_syn=now}
	    $$2==41911 && $$7=="0x0002" && !page_syn {page_syn=now}
	    $$2==18184 && $$3==41911 && $$6 && !page {
	        page=now
	        page_end=$$4+$$6
	    }
	    $$2==41911 && page && $$5>=page_end && !page_ack {page_ack=now}
	    $$2==18184 && $$3==41910 && $$6 {
	        end=$$4+$$6
	        # Sample a new range after a pause. Retransmissions do not
	        # refresh the start of an outstanding measurement.
	        if (!asset) asset=now
	        if (last && now-last>=250000 && end>high && !pending) {
	            pending=now
	            goal=end
	        }
	        if (end>high) high=end
	        last=now
	    }
	    $$2==41910 && pending && $$5>=goal {
	        delay=now-pending
	        idle_count++
	        if (delay>worst) worst=delay
	        pending=0
	    }
	    $$2==41910 && ($$7=="0x0011" || $$7=="0x0019") && !fin {fin=now}
	    $$2==41911 && ($$7=="0x0011" || $$7=="0x0019") && !page_fin {page_fin=now}
	    END {
	        if (!asset_syn || !page_syn || asset<asset_syn || page<page_syn || page_ack<page || !idle_count || pending || !fin || page_ack>=fin) exit 1
	        printf "%d\t%d\t%d\t%d\t%d\t%s\n",page_ack-page,idle_count,worst+0,page_ack-page_syn,fin-asset_syn,page_fin ? page_fin-page_syn : "-"
	    }' "$$packets"
endef

sample:
	@export LC_ALL=C
	mkdir -p build
	for family in 4 6; do
	    for mode in resources encoded; do
	        capture="examples/resources/$$mode-$$family.pcap"
	        packets="build/$$mode-$$family.times"
	        printf '%s\t' "$$capture"
	        $(measure)
	    done
	done

# Both inputs must come from trusted guest builds for the selected family.
compare:
	@export LC_ALL=C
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
	printf 'round\tbuild\tmode\tcpu_us\telapsed_us\tmanifest_ack_us\tidle_samples\tmax_idle_ack_us\tmanifest_total_us\tasset_total_us\tpage_close_us\ttimers\tipc\tmax_ticks\tturns\toverlap\tasset_calls\tpage_calls\n' >"$$out/times.tsv"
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
	            $(measure) >"$$run/$$mode/latency.tsv"
	            times=$$(cat "$$run/$$mode/latency.tsv")
	            waits=$$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s' - - - - - - -)
	            if test "$$build" = candidate; then
	                waits=$$(awk '/^Network resource waits / {
	                    if (NF!=10 || $$4<=0 || $$5<=0 || $$6<=0 || $$7<$$8 || $$8<=0 || $$9<=0 || $$10<=0) exit 1
	                    print $$4 "\t" $$5 "\t" $$6 "\t" $$7 "\t" $$8 "\t" $$9 "\t" $$10
	                    found++
	                } END {if (found!=1) exit 1}' "$$run/$$mode.log")
	            fi
	            printf '%d\t%s\t%s\t%s\t%s\t%s\n' "$$round" "$$build" "$$mode" "$$costs" "$$times" "$$waits" | tee -a "$$out/times.tsv"
	        done
	    done
	done
