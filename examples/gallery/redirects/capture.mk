include $(NETWORK)/examples/gallery/connections.mk

# Independent HTTP oracle. Never read nginx configuration or access
# logs to choose a target, a status or the expected response content.
capture:
	@cancelled=1
	case "$$MODE" in
	    follow) cancelled=0; status=0; hops=4; delivered=4;;
	    foreign|credentials) status=53; hops=1; delivered=0;;
	    ambiguous) status=52; hops=1; delivered=0;;
	    loop) status=54; hops=1; delivered=0;;
	    limit) status=55; hops=3; delivered=0;;
	    class) status=53; hops=3; delivered=2;;
	    *) exit 1;;
	esac
	stall=any
	$(check_connections)
	printf '2 %s %s %s\n1 2 4 0\n' "$$hops" "$$delivered" "$$status" >counters
	hex() { od -An -tx1 -v | tr -d ' \n'; }
	redirect_body() {
	    case "$$1" in
	        301) title='301 Moved Permanently';;
	        302) title='302 Found';;
	        303) title='303 See Other';;
	        307) title='307 Temporary Redirect';;
	        308) title='308 Permanent Redirect';;
	        *) exit 1;;
	    esac
	    printf '<html>\r\n<head><title>%s</title></head>\r\n<body>\r\n<center><h1>%s</h1></center>\r\n' "$$title" "$$title"
	    printf '<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n'
	}
	exchange() {
	    local path="$$1" code="$$2" close=- header body expected size data mime
	    shift 2
	    request=$$((request+1))
	    if test "$$path" = /cards/poster.svg; then close=close; fi
	    {
	        printf 'GET %s HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\n' "$$path"
	        if test "$$close" = close; then printf 'Connection: close\r\n'; fi
	        printf '\r\n'
	    } >>"$$port.expected"
	    [[ "$$replies" = "$$(printf 'HTTP/1.1 %s ' "$$code" | hex)"*0d0a0d0a* ]]
	    header=$${replies%%0d0a0d0a*}0d0a
	    replies=$${replies#*0d0a0d0a}
	    if test "$$code" = 200; then body="site$$path"
	    else
	        body=redirect.body
	        redirect_body "$$code" >"$$body"
	    fi
	    size=$$(wc -c <"$$body")
	    case "$$path" in
	        *.svg) mime=image/svg+xml;;
	        *.css) mime=text/css;;
	        *) mime=text/html;;
	    esac
	    if test "$$code" != 200; then mime=text/html; fi
	    # Only decode retained header bytes to count all occurrences.
	    printf '%b' "$$(sed 's/../\\x&/g' <<<"$$header")" | awk -v expected="$$#" -v mime="$$mime" '
	        tolower($$1)=="location:" {locations++}
	        tolower($$1)=="content-type:" {types++; if ($$2!=mime "\r" || NF!=2) bad=1}
	        END {exit bad || types!=1 || locations+0!=expected}
	    '
	    # The controlled nginx peer emits Location at the end, after
	    # Connection. Check both lines of the duplicate case in order.
	    if test "$$code" != 200; then
	        expected=$$({ printf '\r\nContent-Length: %s\r\nConnection: keep-alive\r\n' "$$size"; printf 'Location: %s\r\n' "$$@"; } | hex)
	        [[ "$$header" = *"$$expected" ]]
	    else
	        [[ "$$header" = *"$$(printf '\r\nContent-Length: %s\r\n' "$$size" | hex)"* ]]
	    fi
	    data=$$(hex <"$$body")
	    [[ "$$replies" = "$$data"* ]]
	    replies=$${replies#"$$data"}
	    echo "$$port|$$request|GET $$path HTTP/1.1|omega.invalid:18184|$$code|$$size|identity|$$close|-|-" >>expected.log
	    if test "$$abandoned" = 0; then
	        inspect --follow "$$first" --object "$$request" >"$$port.body"
	        cmp "$$port.body" "$$body"
	    fi
	}
	media() {
	    exchange /cards/start 302 './path/next#start'
	    case "$$MODE" in
	        foreign) exchange /cards/path/next 307 '//other.invalid:18184/cards/index.html'; return;;
	        credentials) exchange /cards/path/next 307 'http://user@omega.invalid:18184/cards/index.html'; return;;
	        ambiguous) exchange /cards/path/next 307 '../two' '/cards/index.html'; return;;
	        loop) exchange /cards/path/next 307 '.././start#again'; return;;
	    esac
	    exchange /cards/path/next 307 '../two'
	    if test "$$MODE" = limit; then
	        exchange /cards/two 308 three
	        exchange /cards/three 307 index.html
	        return
	    fi
	    exchange /cards/two 308 'HTTP://OMEGA.INVALID:18184/cards/index.html#page'
	    exchange /cards/index.html 200
	    exchange /cards/theme.css 200
	    if test "$$MODE" = class; then exchange /cards/1.svg 302 theme.css; return; fi
	    exchange /cards/1.svg 302 './3.svg#portrait'
	    exchange /cards/3.svg 200
	    exchange /cards/poster.svg 200
	}
	guide() {
	    exchange /guide/start 301 './path/next#step'
	    exchange /guide/path/next 303 '../index.html#guide'
	    exchange /guide/index.html 200
	    exchange /cards/theme.css 200
	    exchange /cards/2.svg 200
	    exchange /cards/poster.svg 200
	}
	for port in 41910 41911; do
	    first=$$(cat "$$port.syn")
	    abandoned=0
	    if test "$$port" = 41910 && test "$$cancelled" = 1; then abandoned=1; fi
	    if test "$$abandoned" = 1; then
	        refusal=0
	        inspect --follow "$$first" --object 1 >refusal.body 2>refusal.log || refusal=$$?
	        test "$$refusal" = 9 && test ! -s refusal.body || exit 1
	        replies=$$(cat 41910.received)
	    else
	        inspect --follow "$$first" --raw-a >"$$port.request"
	        inspect --follow "$$first" --raw-b >"$$port.response"
	        replies=$$(hex <"$$port.response")
	    fi
	    received=$$(($${#replies}/2))
	    : >"$$port.expected"
	    request=0
	    if test "$$port" = 41910; then media; else guide; fi
	    test -z "$$replies"
	    if test "$$abandoned" = 1; then test "$$(hex <41910.expected)" = "$$(cat 41910.sent)"
	    else cmp "$$port.request" "$$port.expected"
	    fi
	    echo "$$(wc -c <"$$port.expected") $$received $$abandoned" >>accounts
	done
