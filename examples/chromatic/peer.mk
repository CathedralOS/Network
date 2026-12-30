# The isolated smoke fixture owns its per-boot working directory.
# This recipe prepares files and checks evidence. It launches no network.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: prepare verify

prepare:
	@mkdir -p site/guide site/assets
	mark='../assets/./mark.svg#badge'
	color=green
	if [[ $$MODE = duplicate ]]; then : >site/extra-header; fi
	if [[ $$MODE = offorigin ]]; then mark='http://other.invalid:18181/assets/mark.svg'; fi
	if [[ $$MODE = altered ]]; then color=black; fi
	printf '<!doctype html><link rel="stylesheet" href="../assets/theme.css#style"><img src="%s">\n' "$$mark" >site/guide/start.html
	{ printf '/*'; printf 'NET-HTTP%.0s' {1..1000}; printf '*/body{color:#246}\n'; } >site/assets/theme.css
	printf '<svg xmlns="http://www.w3.org/2000/svg"><title>%s</title></svg>\n' "$$color" >site/assets/mark.svg

verify:
	@files=()
	case "$$MODE" in
	    allowed|altered) files=(guide/start.html assets/theme.css assets/mark.svg);;
	    duplicate) files=(guide/start.html assets/theme.css);;
	    offorigin) files=(guide/start.html);;
	    refused) ;;
	    *) exit 1;;
	esac
	for file in "$${files[@]}"; do
	    printf 'GET /%s HTTP/1.1|omega.invalid:18181|200|%s\n' "$$file" "$$(wc -c <"site/$$file")"
	done >expected.log
	cmp expected.log access.log
	timeout 12 tshark -r "../$$MODE.pcap" -d tcp.port==18181,http -Y 'http.response.code == 200' \
	    -T fields -e http.content_type </dev/null >types.tsv
	case "$$MODE" in
	    allowed|altered) printf 'text/html\ntext/css\nimage/svg+xml\n';;
	    duplicate) printf 'text/html\ntext/css,text/plain\n';;
	    offorigin) printf 'text/html\n';;
	    refused) ;;
	esac | cmp - types.tsv
	# Only the initial name should reach the resolver.
	test "$$(grep -c 'query\[' "../$$MODE-dns.log")" = 1
	timeout 12 tshark -r "../$$MODE.pcap" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE \
	    -Y '(ip && !(ip.checksum.status == 1)) || (tcp && !(tcp.checksum.status == 1)) || (udp && !(udp.checksum.status == 1))' \
	    -T fields -e frame.number </dev/null >invalid.tsv
	test ! -s invalid.tsv
	timeout 12 tshark -r "../$$MODE.pcap" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e frame.number </dev/null >connections.tsv
	mapfile -t records <connections.tsv
	test "$${#records[@]}" = "$${#files[@]}"
	for i in "$${!files[@]}"; do
	    timeout 10 "$$NETWORK/build/inspect/inspect" "../$$MODE.pcap" --follow "$${records[i]}" --object 1 </dev/null >"$$i.body"
	    cmp "site/$${files[i]}" "$$i.body"
	done
