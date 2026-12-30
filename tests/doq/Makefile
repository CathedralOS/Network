SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
KNOTD ?= knotd
GTLSSERVER ?= gtlsserver
.PHONY: check trace
check:
	timeout 150 $(OMEGA) --check --verify tests/doq/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/doq tests/doq/build.omg </dev/null
	@umask 077; lab=$$(mktemp -d); output=$$PWD/build/doq; peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$lab"; }; \
	  trap cleanup EXIT; cp tests/doq/{server.conf,zone,secondary} "$$lab"; cd "$$lab"; \
	  sed -i "s%: resolver\\.%: $$PWD/resolver.%g;s%: \\.$$%: $$PWD%g;s%^    file: %    file: $$PWD/%" server.conf; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=ResolverCA -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  printf 'subjectAltName=DNS:resolver.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=resolver.test -keyout resolver.key -out resolver.csr; \
	  openssl x509 -req -in resolver.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out resolver.pem -days 1 -extfile san; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=OtherCA -addext basicConstraints=critical,CA:true -keyout other.key -out other.pem; \
	  printf 'subjectAltName=DNS:page.example.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=page.example.test -keyout page.key -out page.csr; \
	  openssl x509 -req -in page.csr -CA other.pem -CAkey other.key -CAcreateserial -out page.pem -days 1 -extfile san; \
	  mkdir public; printf 'text/html\thtml\n' >mime.types; printf confirmed >public/index.html; \
	  for host in 127.0.0.1 ::1; do \
	    $(GTLSSERVER) --mime-types-file=mime.types -d public "$$host" 18856 page.key page.pem >"site-$$host.log" 2>&1 & peers+=($$!); \
	  done; \
	  $(GTLSSERVER) --mime-types-file=mime.types -d public 127.0.0.1 18854 resolver.key resolver.pem >http.log 2>&1 & peers+=($$!); \
	  $(KNOTD) -c "$$lab/server.conf" >server.log 2>&1 & peers+=($$!); \
	  for attempt in {1..100}; do grep -q 'server started' server.log && break; sleep .05; done; \
	  for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat *.log; exit 1; }; done; \
	  for peer in 127.0.0.1 ::1; do \
	    query=(timeout 5 kdig +quic +tls-ca=ca.pem +tls-hostname=resolver.test +short -p 18853 "@$$peer"); \
	    test "$$("$${query[@]}" www.example.test A)" = 192.0.2.89; \
	    test "$$("$${query[@]}" www.example.test AAAA)" = 2001:db8::89; \
	    test "$$("$${query[@]}" external.example.test A)" = www.other.test.; \
	    test "$$("$${query[@]}" www.other.test A)" = 192.0.2.77; \
	  done; \
	  timeout 30 $(TRACE) "$$output/doq" "$$lab/ca.pem" "$$lab/other.pem" </dev/null || { code=$$?; cat *.log; exit "$$code"; }; \
	  grep -q 'CRYPTO_ERROR(0x178)' http.log

trace: TRACE = strace -qq -e trace=network,close -o "$$output/connect.log"
trace: check
	test "$$(grep -c 'socket(AF_INET' build/doq/connect.log)" = 26
	test "$$(grep -c 'bind(.*sa_family=AF_INET6' build/doq/connect.log)" = 2
	! grep -E 'SOCK_STREAM|connect\(' build/doq/connect.log
	! grep -E 'send(to|msg|mmsg)\(' build/doq/connect.log | grep -Ev 'sin_port=htons\(1885[3456]\).*inet_addr\("127.0.0.1"\)|sin6_port=htons\(1885[36]\).*inet_pton\(AF_INET6, "::1"'
	awk -F '[(),]' '/bind\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 26) }' build/doq/connect.log
	awk '/^bind\(/ { socket_id++ } /^sendto\(/ && /sin6?_port=htons\(18856\)/ { sites[socket_id]=1 } END { exit (length(sites) != 3) }' build/doq/connect.log
