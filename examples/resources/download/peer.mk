SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: prepare verify replay
.DEFAULT_GOAL := replay
NETWORK ?= $(CURDIR)
APP := $(NETWORK)/examples/resources/download

define fixture
	representation() {
	    for label in 1 2 3 4; do
	        printf "$$label\000\377~%.0s" {1..1024}
	    done
	    printf '5\000\377~%.0s' {1..9}
	    printf 5
	}
endef

prepare:
	@mkdir site
	printf 'resource%.0s' {1..1024} >site/asset
	$(fixture)
	representation >site/original.bin
	test "$$(stat -c %s site/original.bin)" = 16421
	touch -d @1700000000 site/original.bin
	printf 'changed!' >site/changed.bin
	touch -d @1700000010 site/changed.bin
	case "$$MODE" in
	    ranges|missing|changed) echo 'default /original.bin;' >choice.conf;;
	    replacement) echo 'default /changed.bin;' >choice.conf;;
	    *) exit 1;;
	esac
	if test "$$MODE" = missing; then echo 'etag off;' >validator.conf
	else echo 'etag on;' >validator.conf; fi
	: >invalid.conf
	if test "$$MODE" = changed; then
	    # A deliberately inconsistent peer. Keep the 206 and exact
	    # range but return a different strong tag on the resumed GET.
	    echo 'if ($$http_if_range != "") { return 418; }' >>validator.conf
	    {
	        echo 'error_page 418 = @changed;'
	        echo 'location @changed {'
	        printf '    set $$part "'
	        printf 'Q%.0s' {1..512}
	        echo '";'
	        echo '    add_header Content-Range "bytes 4096-8191/16421";'
	        echo '    add_header ETag "\"6553f100-4026\"";'
	        echo '    return 206 "$$part$$part$$part$$part$$part$$part$$part$$part";'
	        echo '}'
	    } >invalid.conf
	fi

include $(NETWORK)/examples/streams/capture.mk

define evidence
	case "$$mode" in
	    ranges) count=5; status=0;;
	    replacement|changed) count=2; status=66;;
	    missing) count=1; status=65;;
	    *) exit 1;;
	esac
	$(inspect_segments)
	timeout 10 "$$inspect" "$$capture" --tsv tcp.src_port,tcp.options.mss --where 'tcp.flags==2' </dev/null >"$$summary.syn"
	awk -v resume="$$resume" -v family="$$family" -v sized="$$sized" -F '\t' '
	    NR==1 {next}
	    $$2==41910 && $$3==536 {asset++;next}
	    $$2==41911 && $$3==(sized ? (family==4 ? 1460 : 1440) : 536) {page++;next}
	    resume && $$2==41912 && $$3==(family==4 ? 1460 : 1440) {fresh++;next}
	    {bad=1}
	    END {exit bad || asset!=1 || page!=1 || fresh+0!=resume}' "$$summary.syn"
	awk -v resume="$$resume" -v sized="$$sized" -v family="$$family" -v mode="$$mode" -v prefix="$$summary" -f "$(APP)/sequence.awk" "$$summary.dns" "$$summary" >"$$summary.flows"
	read -r late late_bytes <"$$summary.late"
	read -r offered largest segments sent received asset_bytes <"$$summary.sizes"
	read -r asset page reset repeats repeated <"$$summary.flows"
	awk -v mode="$$mode" -f "$(APP)/replies.awk" "$$summary.replies.hex"
	for ((part=1;part<=count;part++)); do
	    first=$$(((part-1)*4096))
	    last=$$((first+4095))
	    if test "$$part" = 5; then last=16420; fi
	    printf 'GET /records.bin HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\n'
	    if test "$$part" = 5; then printf 'Connection: close\r\n'; fi
	    printf 'Range: bytes=%s-%s\r\n' "$$first" "$$last"
	    if test "$$part" -gt 1; then printf 'If-Range: "6553f100-4025"\r\n'; fi
	    printf '\r\n'
	done >"$$summary.expected"
	{ od -An -tx1 -v "$$summary.expected"|tr -d ' \n'; echo; } | cmp - "$$summary.requests.hex"
	follow() { timeout 15 "$$inspect" "$$capture" --follow "$$@" </dev/null; }
	incomplete() {
	    local result=0
	    follow "$$1" --large --object 1 >"$$summary.refusal" 2>"$$summary.error" || result=$$?
	    test "$$result" = 9
	    test ! -s "$$summary.refusal"
	    grep -q 'incomplete or conflicting' "$$summary.error"
	}
	follow "$$asset" --raw-a >"$$summary.asset"
	printf 'GET /asset HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n' | cmp - "$$summary.asset"
	follow "$$asset" --object 1 >"$$summary.concurrent"
	printf 'resource%.0s' {1..1024} | cmp - "$$summary.concurrent"
	if test "$$resume" = 1; then
	    read -r original resumed first_write first_read <"$$summary.prefix"
	    test "$$resumed" = "$$page"
	    incomplete "$$original"
	    timeout 10 "$$inspect" "$$capture" --decode http 18184 --tsv http.request.method,http.response.code,http.content_length \
	        --where 'tcp.port=41911 || tcp.port=41912' </dev/null >"$$summary.http"
	    if test "$$mode" = ranges; then
	        for part in {1..4}; do follow "$$page" --large --object "$$part"; done >"$$summary.suffix"
	        representation | tail -c +4097 | cmp - "$$summary.suffix"
	    else
	        incomplete "$$resumed"
	    fi
	elif test "$$mode" = ranges; then
	    follow "$$page" --large --raw-a | cmp - "$$summary.expected"
	    follow "$$page" --large --decode http --tsv http.request.method,http.response.code,http.content_length >"$$summary.http"
	    for part in {1..5}; do follow "$$page" --large --object "$$part"; done >"$$summary.download"
	    representation | cmp - "$$summary.download"
	else
	    # Reset streams are ineligible for complete object export.
	    incomplete "$$page"
	    timeout 10 "$$inspect" "$$capture" --decode http 18184 --tsv http.request.method,http.response.code,http.content_length \
	        --where 'tcp.port=41911' </dev/null >"$$summary.http"
	fi
	test "$$(wc -l <"$$summary.http")" = $$((1+2*count))
	echo "IPv$$family $$mode download MSS $$offered largest $$largest segments $$segments HTTP bytes $$sent $$received asset $$asset_bytes late $$late $$late_bytes"
	echo "PASS: IPv$$family $$mode SYNs $$asset $$page reset $$reset verified repeats $$repeats bytes $$repeated"
endef

verify:
	@mode="$$MODE"
	sized=$${PATH_MSS:-0}
	resume=$${RESUME:-0}
	family="$$IP_VERSION"
	summary="$$mode/trace"
	capture="$$mode.pcap"
	inspect="$(NETWORK)/build/inspect/inspect"
	$(fixture)
	$(evidence)
	timeout 12 tshark -nr "$$capture" -Y 'tcp.flags==2' -Tfields -e frame.number -e tcp.srcport -e tcp.options.mss_val </dev/null >"$$summary.mss"
	tail -n+2 "$$summary.syn" | cmp - "$$summary.mss"
	if test "$$resume" = 1; then
	    awk -v mode="$$mode" -v first_write="$$first_write" -v first_read="$$first_read" -v sent="$$sent" \
	        -v received="$$received" -v asset="$$asset_bytes" -f "$(APP)/resume.awk" "$$mode.log"
	elif test "$$sized" = 1; then
	    awk -v mode="$$mode" -v sent="$$sent" -v received="$$received" -v asset_bytes="$$asset_bytes" '
	        /^Network download account / {
	            if ($$4!=1 || $$5!=0 || $$6!=sent || $$7<=0 || $$7>received || (mode=="ranges" && $$7!=received) ||
	                $$8!=asset_bytes || $$9!=(mode=="ranges" ? 0 : 1) || $$10!=0) bad=1
	            count++
	        }
	        END {exit bad || count!=1}' "$$mode.log"
	fi
	# TShark operates on the complete pcap independently of inspector.
	timeout 12 tshark -nr "$$capture" -d tcp.port==18184,http -Y 'http && (tcp.port==41911 || tcp.port==41912)' \
	    -Tfields -e frame.number -e http.request.method -e http.response.code -e http.content_length </dev/null >"$$summary.tshark"
	tail -n+2 "$$summary.http" | cmp - "$$summary.tshark"
	timeout 12 tshark -nr "$$capture" -o tcp.check_checksum:TRUE -Y 'tcp && tcp.checksum.status!=1' \
	    -Tfields -e frame.number </dev/null >"$$summary.invalid"
	test ! -s "$$summary.invalid"
	for marker in 'Network reader has no device' 'Network supervisor has no device' 'Network concurrent HTTP asset verified' \
	    "Cathedral kernel: initial program stopped: Returned($$status)"; do
	    test "$$(grep -acF "$$marker" "$$mode.log")" = 1
	done
	if test "$$resume" = 0; then grep -aFq 'Network cross-origin range denied before write' "$$mode.log"; fi
	awk -v mode="$$mode" -v resume="$$resume" '
	    /^Network verified interval / {
	        if ($$4!=4096*parts || $$5!=(parts==4 ? 37 : 4096) || $$6!=$$4+$$5) bad=1
	        parts++
	    }
	    /^Network resuming download/ {if (parts!=1) bad=1; resumes++}
	    /^Network HTTP resets / {if ($$4!=(mode=="ranges" ? 0 : 1)) bad=1; resets++}
	    /^Network resource waits / {if ($$8>0 && $$10>0) overlap++}
	    END {exit bad || parts!=(mode=="ranges" ? 5 : mode=="missing" ? 0 : 1) ||
	        resumes!=((resume || mode=="missing") ? 0 : 1) || resets!=1 || overlap!=1}
	' "$$mode.log"
	case "$$mode" in
	    ranges) grep -aFq 'Network HTTP service released two orderly connections' "$$mode.log";;
	    replacement|changed) grep -aFq 'Network refused replacement and kept 4096 bytes' "$$mode.log";;
	    missing) grep -aFq 'Network refused interval without strong validator' "$$mode.log";;
	esac
	if test "$$mode" != ranges; then
	    grep -aFq 'Network HTTP service released one orderly connection and one cancelled session' "$$mode.log"
	fi
	{
	    echo '41910|1|GET /asset HTTP/1.1|omega.invalid:18184|200|8192|identity|close|-|-|-|-'
	    for ((part=1;part<=count;part++)); do
	        first=$$(((part-1)*4096))
	        size=4096
	        close=-
	        if test "$$part" = 5; then size=37; close=close; fi
	        bounds="$$first-$$((first+size-1))"
	        tag='\x226553f100-4025\x22'
	        validator="$$tag"
	        if test "$$part" = 1; then validator=-; fi
	        if test "$$mode" = missing; then tag=-; fi
	        code=206
	        interval="bytes $$bounds/16421"
	        if test "$$mode:$$part" = replacement:2; then
	            code=200; size=8; interval=-; tag='\x226553f10a-8\x22'
	        fi
	        if test "$$mode:$$part" = changed:2; then tag='\x226553f100-4026\x22'; fi
	        port=41911
	        request=$$part
	        if test "$$resume" = 1 && test "$$part" -gt 1; then port=41912; request=$$((part-1)); fi
	        echo "$$port|$$request|GET /records.bin HTTP/1.1|omega.invalid:18184|$$code|$$size|identity|$$close|bytes=$$bounds|$$validator|$$interval|$$tag"
	    done
	} | cmp - <(LC_ALL=C sort "$$mode/access.log")
	echo 'PASS: byte intervals, broker, nginx and TShark agree'

replay:
	@inspect="$(NETWORK)/build/inspect/inspect"
	$(fixture)
	resume=0
	for sized in 0 1; do
	    prefix=""
	    if test "$$sized" = 1; then prefix=path-; fi
	    for family in 4 6; do
	        for mode in ranges replacement missing; do
	            summary="build/guest-download-$$prefix$$mode-$$family"
	            capture="$$summary.pcap"
	            gzip -dc "$(APP)/$$prefix$$mode-$$family.pcap.gz" >"$$capture"
	            $(evidence)
	        done
	    done
	done
	resume=1
	sized=1
	for family in 4 6; do
	    for mode in ranges replacement changed; do
	        summary="build/guest-download-resume-$$mode-$$family"
	        capture="$$summary.pcap"
	        gzip -dc "$(APP)/resume-$$mode-$$family.pcap.gz" >"$$capture"
	        $(evidence)
	    done
	done
	# One repeated server segment crossed the client reset. The late
	# copy is evidence only. Altering any field below must fail replay.
	summary="build/guest-download-path-missing-6"
	printf '1 27\n' | cmp - "$$summary.late"
	for column in 4 5 6 7 9; do
	    awk -v column="$$column" -F '\t' 'BEGIN{OFS=FS}
	        $$1==71 {$$column=column==9 ? ("ff" substr($$9,3)) : $$column+1}
	        {print}' "$$summary" >"$$summary.changed"
	    if awk -v family=6 -v sized=1 -v mode=missing -v prefix="$$summary.negative" -f "$(APP)/sequence.awk" \
	          "$$summary.dns" "$$summary.changed" >/dev/null; then
	        echo "Accepted changed late field $$column" >&2
	        exit 1
	    fi
	done
