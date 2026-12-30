# Replace the client process after each interrupted exchange. Pass the
# journal through private files, never through text shell variables.
.PHONY: handoff
handoff:
	@umask 077; work=$$(mktemp -d "$$PWD/build/handoff/records.XXXXXXXX"); \
	  trap 'rm -rf -- "$$work"' EXIT; \
	  for version in 4 5; do \
	    printf '%s1' "$$version" | timeout 5 build/handoff/handoff >"$$work/first"; \
	    test -s "$$work/first"; \
	    code=0; { printf '%s3' "$$version"; cat "$$work/first"; } | timeout 5 build/handoff/handoff >"$$work/rejected" || code=$$?; \
	    test "$$code" = 3; test ! -s "$$work/rejected"; \
	    { printf '%s2' "$$version"; cat "$$work/first"; } | timeout 5 build/handoff/handoff >"$$work/second"; \
	    test -s "$$work/second"; \
	    { printf '%s3' "$$version"; cat "$$work/second"; } | timeout 5 build/handoff/handoff >"$$work/final"; \
	    test ! -s "$$work/final"; \
	  done
