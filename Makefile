# The end-to-end run of the SDK lives in the TypeScript repository (sdk-typescript): it runs the
# scenario in Node and in Chromium, then the native run of this repository (crates/iceroot-sdk/tests/e2e.rs)
# and judges them together. These targets call it, so that `make e2e` works from here too.
#
#   make e2e E2E_ENV=<environment file>   the live run (see sdk-typescript's docs/e2e.md)
#   make e2e-dry                          the dry run: recorded answers, no chain
#   make e2e-rust                         only the native part, with the environment already set
#
# The native part needs the ICEROOT_E2E_* variables the run sets (ICEROOT_E2E_ARTIFACTS at least);
# started from the TypeScript repository it has them.

SDK_TYPESCRIPT_DIR ?= ../sdk-typescript

.PHONY: e2e e2e-plan e2e-dry e2e-rust

e2e e2e-plan e2e-dry:
	$(MAKE) -C $(SDK_TYPESCRIPT_DIR) $@ SDK_RUST_DIR=$(CURDIR)

e2e-rust:
	cargo test -p iceroot-sdk --features e2e --test e2e -- --nocapture --test-threads=1
