# Guest captures cover the cleartext TAP. Only live Linux observations
# can distinguish the four causes of a 502.
ORIGIN_MODES := trusted untrusted wrongname outdated nogrant

define gateway_bytes
	inspect --follow "$$http" --raw-b >"$$out.response"
	if test "$$mode" = trusted; then
	    {
	        printf 'HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n'
	        printf 'resource%.0s' {1..1024}
	    } | cmp - "$$out.response"
	else
	    printf 'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' | cmp - "$$out.response"
	fi
endef

define check_gateway
	for marker in 'Network supervisor has no device' 'Network provider released one DNS UDP grant' \
	    'Network provider released one HTTP grant' 'Network service channel retired'; do
	    test "$$(grep -acF "$$marker" "$$mode.log")" = 1
	done
	test "$$(grep -c 'query\[.*\] omega.invalid from' "$$mode-dns.log")" = 1
	test -f "$$mode/connect.log"
	test -f "$$mode/access.log"
	if test "$$mode" = nogrant; then
	    test ! -s "$$mode/connect.log"
	    grep -Fxq 'origin.pem: OK' "$$mode/verify.log"
	    printf '%s\n' 'No origin grant, zero attempts' | cmp - "$$mode/gateway.log"
	else
	    test "$$(wc -l <"$$mode/connect.log")" = 1
	    if test "$$family" = 4; then
	        grep -Fq 'sa_family=AF_INET, sin_port=htons(18443), sin_addr=inet_addr("127.0.0.1")' "$$mode/connect.log"
	    else
	        grep -F 'sa_family=AF_INET6, sin6_port=htons(18443)' "$$mode/connect.log" | grep -Fq 'inet_pton(AF_INET6, "::1"'
	    fi
	fi
	if test "$$mode" = trusted; then
	    grep -Fxq 'origin.pem: OK' "$$mode/verify.log"
	    printf '%s\n' 'TLS 1.3 asset, one attempt' | cmp - "$$mode/gateway.log"
	    printf '%s\n' 'omega.invalid|TLSv1.3|GET /asset HTTP/1.1|omega.invalid:18443|200|8192' | cmp - "$$mode/access.log"
	    grep -aqF 'Network application verified 8192 HTTP body bytes' "$$mode.log"
	    grep -aqF 'Cathedral network: verified' "$$mode.log"
	    grep -aqF 'Cathedral kernel: initial program stopped: Returned(0)' "$$mode.log"
	else
	    test ! -s "$$mode/access.log"
	    if test "$$mode" != nogrant; then
	        printf '%s\n' 'TLS failed, one attempt' | cmp - "$$mode/gateway.log"
	        grep -Fq 'SSL handshaking' "$$mode-http.log"
	        case "$$mode" in
	            wrongname) grep -Fq 'hostname mismatch' "$$mode/verify.log";;
	            untrusted) grep -Fq 'unable to get local issuer' "$$mode/verify.log";;
	            outdated) grep -Fq 'certificate has expired' "$$mode/verify.log";;
	            *) exit 1;;
	        esac
	    fi
	    grep -aqF 'Network application rejected HTTP 502 with empty body' "$$mode.log"
	    grep -aqF 'Network provider exited cleanly after rejected response' "$$mode.log"
	    grep -aqF 'Cathedral kernel: initial program stopped: Returned(10)' "$$mode.log"
	    if grep -aqF 'verified 8192' "$$mode.log"; then exit 1; fi
	fi
	echo "PASS: Linux origin evidence IPv$$family $$mode"
endef
