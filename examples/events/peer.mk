# Invoked inside a fresh per-boot directory by examples/cathedral/guest.mk.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: prepare verify

prepare:
	@mkdir site
	if [[ $$MODE = media ]]; then
	    : >site/extra-header
	    printf 'data: refused\n\n' >site/initial.sse
	else
	    {
	        printf 'retry: 150\r\nid: first\r\nevent: progress\r\ndata: started\r\n\r\n'
	        # A pair of long heartbeats forces delivery across several pages.
	        for _ in 1 2; do printf ':'; printf 'pulse%.0s' {1..600}; printf '\n'; done
	        printf 'id: second\ndata: left\ndata: right\n\n'
	        if [[ $$MODE = unsafe ]]; then printf 'id:  unsafe\n\n'; fi
	        printf 'id: forgotten\ndata: incomplete\n'
	    } >site/initial.sse
	fi
	printf 'id: final\nevent: complete\ndata: resumed\n\n' >site/continued.sse

verify:
	@case "$$MODE" in
	    allowed) files=(initial.sse continued.sse stop);;
	    media|unsafe) files=(initial.sse);;
	    refused) files=();;
	    *) exit 1;;
	esac
	for file in "$${files[@]}"; do
	    case "$$file" in
	        initial.sse) code=200; length=$$(wc -c <site/initial.sse); id=-;;
	        continued.sse) code=200; length=$$(wc -c <site/continued.sse); id=second;;
	        stop) code=204; length=0; id=final;;
	    esac
	    printf 'GET /events HTTP/1.1|omega.invalid:18181|%s|%s|text/event-stream|no-cache|%s\n' "$$code" "$$length" "$$id"
	done >expected.log
	cmp expected.log access.log
	test "$$(grep -c 'query\[' "../$$MODE-dns.log")" = 1
	timeout 12 tshark -r "../$$MODE.pcap" -d tcp.port==18181,http -Y 'http.response' \
	    -T fields -e http.response.code -e http.content_type </dev/null >responses.tsv
	case "$$MODE" in
	    allowed) printf '200\ttext/event-stream\n200\ttext/event-stream\n204\t\n';;
	    unsafe) printf '200\ttext/event-stream\n';;
	    media) printf '200\ttext/event-stream,text/plain\n';;
	    refused) ;;
	esac | cmp - responses.tsv
	timeout 12 tshark -r "../$$MODE.pcap" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE \
	    -Y '(ip && !(ip.checksum.status == 1)) || (tcp && !(tcp.checksum.status == 1)) || (udp && !(udp.checksum.status == 1))' \
	    -T fields -e frame.number </dev/null >invalid.tsv
	test ! -s invalid.tsv
	timeout 12 tshark -r "../$$MODE.pcap" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e frame.number </dev/null >connections.tsv
	mapfile -t records <connections.tsv
	test "$${#records[@]}" = "$${#files[@]}"
	for i in "$${!files[@]}"; do
	    if [[ $${files[i]} = stop ]]; then
	        timeout 10 "$$NETWORK/build/inspect/inspect" "../$$MODE.pcap" --follow "$${records[i]}" --http </dev/null >"$$i.jsonl"
	        grep -E '"payload":0,.*"status_code":204,' "$$i.jsonl" >/dev/null
	    else
	        timeout 10 "$$NETWORK/build/inspect/inspect" "../$$MODE.pcap" --follow "$${records[i]}" --object 1 </dev/null >"$$i.body"
	        cmp "site/$${files[i]}" "$$i.body"
	    fi
	done
