SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: handoff check
.DEFAULT_GOAL := check

handoff:
	@test -p streams/token.in && test -p streams/token.out
	# OVMF emits terminal setup and the loader banner on both UARTs.
	# Consume at most 4095 preamble bytes before the request delimiter.
	exec 3<streams/token.out
	IFS= read -r -n 4096 -d '' preamble <&3
	test "$${#preamble}" -lt 4096
	dd of=streams/request bs=1 count=4 status=none <&3
	printf 'CT1?' | cmp - streams/request
	size=12
	case "$$TOKEN_CASE" in
	    supplied) "$$NETWORK/build/public-token/public_token" <streams/request >streams/reply;;
	    partial) size=7; printf 'CT1!pre' >streams/reply;;
	    malformed) printf 'CT2!refused!' >streams/reply;;
	    zero) printf 'CT1!\0\0\0\0\0\0\0\0' >streams/reply;;
	    *) exit 1;;
	esac
	test "$$(stat -c %s streams/reply)" = "$$size"
	cat streams/reply >streams/token.in

check:
	@tool="$(DIR)/public_token"
	printf 'CT1?' | timeout 4 "$$tool" >"$(DIR)/sample"
	test "$$(stat -c %s "$(DIR)/sample")" = 12
	printf 'CT1!' | cmp - <(head -c4 "$(DIR)/sample")
	for request in '' CT1 'CT1!' 'CT2?'; do
	    refused=0
	    printf '%s' "$$request" | timeout 4 "$$tool" >"$(DIR)/invalid" || refused=$$?
	    test "$$refused" = 1
	    test ! -s "$(DIR)/invalid"
	done
	echo 'PASS: one public token, four refused commands'
