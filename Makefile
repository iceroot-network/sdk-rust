# The end-to-end run of the SDK lives in the TypeScript repository (sdk-typescript): it runs the
# scenario in Node and in Chromium, then the native run of this repository (crates/iceroot-sdk/tests/e2e.rs)
# and judges them together. These targets call it, so that `make sdk-3b-e2e` works from here too.
#
#   make sdk-3b-e2e E2E_ENV=<environment file>   the live run (see sdk-typescript's docs/e2e.md)
#   make sdk-3b-e2e-dry                          the dry run: recorded answers, no chain
#   make sdk-3b-e2e-rust                         only the native part, with the environment already set
#
# The native part needs the ICEROOT_E2E_* variables the run sets (ICEROOT_E2E_ARTIFACTS at least);
# started from the TypeScript repository it has them.

SDK_TYPESCRIPT_DIR ?= ../sdk-typescript

.PHONY: sdk-3b-e2e sdk-3b-e2e-plan sdk-3b-e2e-dry sdk-3b-e2e-rust

sdk-3b-e2e sdk-3b-e2e-plan sdk-3b-e2e-dry:
	$(MAKE) -C $(SDK_TYPESCRIPT_DIR) $@ SDK_RUST_DIR=$(CURDIR)

sdk-3b-e2e-rust:
	cargo test -p iceroot-sdk --features e2e --test e2e -- --nocapture --test-threads=1
