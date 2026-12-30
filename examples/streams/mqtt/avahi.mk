# Include only from the unshared TAP runner after checking routes.
# Use a private runtime directory and an empty service catalog. The
# root user in this chroot maps to the unprivileged invoking user.
define start_mdns
	isolated
	daemon=$$(command -v "$$AVAHI")
	root="$$PWD/streams/avahi"
	mkdir "$$root"
	mkdir -p "$$root"/{etc/avahi/services,run/avahi-daemon,lib/x86_64-linux-gnu,lib64}
	cp "$$daemon" "$$root/avahi-daemon"
	cp -L /lib64/ld-linux-x86-64.so.2 "$$root/lib64/"
	LD_LIBRARY_PATH="$${AVAHI_LIB:-}" ldd "$$daemon" >streams/libraries
	if grep -q 'not found' streams/libraries; then exit 1; fi
	awk '$$2=="=>" {print $$3}' streams/libraries |
	    while read -r library; do cp -L "$$library" "$$root/lib/x86_64-linux-gnu/"; done
	echo 'avahi:x:0:0:Fixture:/run/avahi-daemon:/bin/false' >"$$root/etc/passwd"
	echo 'avahi:x:0:' >"$$root/etc/group"
	v4=yes
	v6=no
	if test "$$IP_VERSION" = 6; then v4=no; v6=yes; fi
	printf '%s\n' '[server]' 'host-name=lab' 'domain-name=local' "use-ipv4=$$v4" "use-ipv6=$$v6" \
	    'allow-interfaces=guest-tap' 'enable-dbus=no' '[publish]' 'publish-workstation=no' \
	    'publish-hinfo=no' 'publish-addresses=no' 'publish-a-on-ipv6=no' 'publish-aaaa-on-ipv4=no' \
	    '[wide-area]' 'enable-wide-area=no' >"$$root/etc/avahi/avahi-daemon.conf"
	record="$$peer"
	if test "$${MDNS_CASE:-approved}" = alternate; then
	    if test "$$IP_VERSION" = 6; then record=2001:db8:1::9; else record=10.0.2.9; fi
	fi
	printf '%s fixture.local\n' "$$record" >"$$root/etc/avahi/hosts"
	: >streams/avahi.log
	timeout 125 chroot "$$root" /avahi-daemon --debug --no-rlimits --no-drop-root --no-chroot --no-proc-title \
	    </dev/null >streams/avahi.log 2>&1 &
	peers+=($$!)
	for attempt in {1..80}; do
	    if grep -Fq 'Static host name "fixture.local" successfully established.' streams/avahi.log; then break; fi
	    sleep .1
	done
	grep -Fq 'Static host name "fixture.local" successfully established.' streams/avahi.log || { cat streams/avahi.log;exit 1; }
	isolated
endef
