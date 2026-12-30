# The Linux helper owns no socket. Two private FIFOs connect only its
# standard streams to the guest's second UART. The first UART stays the
# original serial log. Keep a copy of this public token for comparison.
define start_token
	case "$$TOKEN_CASE" in
	    absent) serial=(-serial null);;
	    supplied|malformed|zero|partial)
	        serial=(-serial pipe:streams/token)
	        mkfifo -m 600 streams/token.in streams/token.out
	        timeout 100 make --no-print-directory -f "$$NETWORK/examples/streams/sntp/token/peer.mk" handoff </dev/null >streams/token.log 2>&1 &
	        token_peer=$$!
	        peers+=($$token_peer);;
	    *) exit 1;;
	esac
endef
