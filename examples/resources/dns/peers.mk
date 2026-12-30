# Included only by the isolated TAP runner. Linux answers TCP using
# dnsmasq behind a local relay. UDP returns TC with the guest's question.
define start_dns_tcp
	printf '%s\n' \
	    'set -eu' \
	    'dd bs=31 count=1 iflag=fullblock status=none >"$$MODE/query"' \
	    'test "$$(wc -c <"$$MODE/query")" = 31' \
	    '{ if test "$$MODE" = wrongid; then printf "\000\001"; else head -c2 "$$MODE/query"; fi; printf "\203\200"; tail -c+5 "$$MODE/query"; } >"$$MODE/answer"' \
	    'cat "$$MODE/answer"' >"$$MODE/udp"
	"$$SOCAT" -T10 "UDP$$IP_VERSION-RECVFROM:53,bind=$$endpoint" "EXEC:/bin/sh $$MODE/udp" </dev/null >"$$MODE/udp.log" 2>&1 &
	peers+=($$!)
	options=(-T45)
	case "$$MODE" in
	    resources|fallback|alternate|wrongid) responder="TCP$$IP_VERSION:$$endpoint:1053";;
	    silence) options+=(-u); responder='OPEN:/dev/null';;
	    truncated|oversize)
	        printf '%s\n' \
	            'set -eu' \
	            'dd bs=33 count=1 iflag=fullblock status=none >"$$MODE/request"' \
	            'test "$$(wc -c <"$$MODE/request")" = 33' \
	            'case "$$MODE" in' \
	            '    truncated) head -c4 "$$MODE/request"; printf "\203\200"; tail -c+7 "$$MODE/request";;' \
	            '    oversize) printf "\004\261";;' \
	            'esac' >"$$MODE/tcp"
	        responder="EXEC:/bin/sh $$MODE/tcp";;
	    *) exit 1;;
	esac
	"$$SOCAT" "$${options[@]}" "TCP$$IP_VERSION-LISTEN:53,bind=$$endpoint,reuseaddr" "$$responder" </dev/null >"$$MODE/tcp.log" 2>&1 &
	peers+=($$!)
endef
