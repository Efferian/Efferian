include .devkit/runtime/devkit.mk

.PHONY: gate_crate_dag gate_banned_crates gate_unsafe_and_clippy gate_no_internal_leaks gate_sqlite_hygiene gate_openapi_drift report_loc_stats
.PHONY: e2e_cli_hub

ifeq ($(strip $(value app)$(value package)),)
check: gate_no_internal_leaks gate_crate_dag gate_banned_crates gate_unsafe_and_clippy gate_sqlite_hygiene gate_openapi_drift report_loc_stats
test: e2e_cli_hub
endif

# The Hub's CLI integration test launches the separately built executable.
test-hub: build-cli

e2e_cli_hub: build-hub build-cli
	+@$(MAKE) exec toolchain=rust command='sh scripts/e2e_cli_hub.sh'

# Workspace gates run in the same offline Cargo container and reuse its target.
gate_crate_dag gate_banned_crates gate_sqlite_hygiene gate_openapi_drift: test/packages/efferian-authz

gate_unsafe_and_clippy: $(call devkit_targets,check) test/packages/efferian-platform

gate_no_internal_leaks:
	@sh scripts/gate_no_internal_leaks.sh
	@sh scripts/test_no_internal_leaks.sh

report_loc_stats:
	-@sh scripts/report_loc_stats.sh
