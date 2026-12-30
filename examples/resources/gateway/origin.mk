# Used in isolated Linux namespaces. Keep fixture keys only until
# nginx has loaded its server identity. Pass the CA path to the gateway.
define origin_identity
	(
	    cd "$$MODE"
	    umask 077
	    mkdir site
	    printf 'resource%.0s' {1..1024} >site/asset
	    loopback=127.0.0.1
	    if test "$$IP_VERSION" = 6; then loopback='[::1]'; fi
	    sed "s/listen 127.0.0.1/listen $$loopback/" "$$NETWORK/examples/resources/gateway/nginx.conf" >nginx.conf
	    key=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes)
	    root() {
	        openssl req -x509 "$${key[@]}" -days 1 -subj "/CN=$$1" -addext basicConstraints=critical,CA:true -keyout "$$1.key" -out "$$1.pem"
	    }
	    root issuer
	    name=omega.invalid
	    validity=(-days 1)
	    case "$$MODE" in
	        trusted|nogrant) ;;
	        wrongname) name=other.invalid;;
	        untrusted) root unrelated;;
	        outdated) validity=(-startdate 20200101000000Z -enddate 20210101000000Z);;
	        *) exit 1;;
	    esac
	    printf 'subjectAltName=DNS:%s\n' "$$name" >san
	    openssl req -new "$${key[@]}" -subj "/CN=$$name" -keyout origin.key -out leaf.csr
	    : >issued
	    printf '%s\n' '[ca]' 'default_ca=fixture' '[fixture]' 'certificate=issuer.pem' 'private_key=issuer.key' \
	        'new_certs_dir=.' 'database=issued' 'serial=serial' 'default_md=sha256' 'policy=names' '[names]' 'commonName=supplied' >issuer.cnf
	    openssl ca -batch -notext -rand_serial -config issuer.cnf -in leaf.csr "$${validity[@]}" -extfile san -out origin.pem
	    rm issuer.key
	    if test "$$MODE" = untrusted; then
	        rm unrelated.key
	        cp unrelated.pem trust.pem
	    else cp issuer.pem trust.pem; fi
	    if openssl verify -CAfile trust.pem -no-CApath -no-CAstore -purpose sslserver -verify_hostname omega.invalid origin.pem >verify.log 2>&1; then
	        test "$$MODE" = trusted || test "$$MODE" = nogrant
	    else
	        case "$$MODE" in
	            wrongname) grep -Fq 'hostname mismatch' verify.log;;
	            untrusted) grep -Fq 'unable to get local issuer' verify.log;;
	            outdated) grep -Fq 'certificate has expired' verify.log;;
	            *) exit 1;;
	        esac
	    fi
	) >"$$MODE/cert.log" 2>&1
endef

define start_gateway
	grant=allow
	if test "$$MODE" = nogrant; then grant=deny; fi
	timeout 105 strace -f -qq -e trace=connect -o "$$MODE/connect.log" "$$NETWORK/build/gateway/guest_gateway" \
	    "$$PWD/$$MODE/trust.pem" "$$IP_VERSION" "$$grant" </dev/null >"$$MODE/gateway.log" 2>&1 &
	gateway=$$!
	peers+=($$gateway)
	for attempt in {1..50}; do
	    if ss -Htnl 'sport = :18184' | grep -q 18184; then break; fi
	    sleep .06
	done
	ss -Htnl 'sport = :18184' | grep -q 18184
endef
