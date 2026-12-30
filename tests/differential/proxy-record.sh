#!/bin/bash
# Invoked by tests/proxy/Makefile inside the isolated proxy peer lab.
set -eu
timeout 12 "$recorder" --loopback 30660 1024 7 >"$dir/peer.pcap" 2>"$dir/capture.log" &
capture=$!
trap 'kill "$capture" 2>/dev/null || :' EXIT
sleep .4
kill -0 "$capture"
"$@"
wait "$capture"
trap - EXIT
