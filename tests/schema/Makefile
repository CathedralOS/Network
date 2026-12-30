# Run from the repository root. The application reads no input.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
PROTOC ?= protoc
SCHEMA := tests/schema
OUT := build/check/tests/schema
REPORT := network.example.Report

.PHONY: check
check:
	$(MAKE) check-tests/schema
	timeout 10 $(OUT)/schema </dev/null > $(OUT)/actual.bin
	$(PROTOC) -I$(SCHEMA) --encode=$(REPORT) report.proto < $(SCHEMA)/report.textproto > $(OUT)/reference.bin
	cmp $(OUT)/reference.bin $(OUT)/actual.bin
	$(PROTOC) -I$(SCHEMA) --decode=$(REPORT) report.proto < $(OUT)/actual.bin | diff -u $(SCHEMA)/report.textproto -
