ifneq ($(filter ci-% test-recovery test_ssh_e2e e2e_cli_hub rerun,$(MAKECMDGOALS)),)
ifneq ($(strip $(value app)$(value package)$(value component)),)
$(error CI and isolated targets do not accept component selectors)
endif
endif

# Read each graph with the caller's environment, before project exports can
# change what Make sees. The inspection itself must not start another one.
ifneq ($(filter ci-% test-recovery,$(MAKECMDGOALS)),)
ifndef EFFERIAN_CI_INSPECT
ifneq ($(shell MAKELEVEL=$(MAKELEVEL) bash scripts/ci/plan.sh >&2 && echo ok),ok)
$(error Invalid CI plan)
endif
endif
endif

include .devkit/runtime/devkit.mk

# Run the local test images on the Docker host's architecture, as DevKit does.
unexport DOCKER_DEFAULT_PLATFORM

cargo_gates := gate_crate_dag gate_banned_crates gate_sqlite_hygiene gate_openapi_drift
gates := gate_no_internal_leaks $(cargo_gates) gate_unsafe_and_clippy
end_to_end := e2e_cli_hub test_ssh_e2e
.PHONY: $(gates) report_loc_stats $(end_to_end) ci-plan ci-checks ci-applications test-recovery rerun

# Each group runs in one Make process so shared prerequisites run only once.
ci-checks: gate_no_internal_leaks ci-plan check $(addprefix test/packages/,$(devkit_packages))
	@$(devkit_task) snapshot

ci-applications: ci-plan $(call devkit_app_leaves,test,$(devkit_apps)) $(end_to_end) build

# Make finishes normalizing MFLAGS after parsing. Check only the leading
# compact switches. The "t" in -Otarget belongs to the option's argument.
# Force expansion even in touch mode and fail before .IGNORE can mask it.
ci_flags = $(filter-out --% -I% -j% -l% -O%,$(firstword $(MFLAGS)))
ci_skip = $(strip $(foreach mode,i n q t,$(findstring $(mode),$(ci_flags))))
ci-plan:
	+@$(if $(or $(EFFERIAN_CI_INSPECT),$(ci_skip)),$(error CI must run all commands and propagate errors))
	@echo 'CI plan covers the full Make graph'

ifeq ($(strip $(value app)$(value package)),)
check: $(gates) report_loc_stats
test: $(end_to_end)

SSH_TEST_RECIPE := tests/ssh-image/Dockerfile
SSH_TEST_IMAGE := efferian-ssh-test:$(shell sha256sum $(SSH_TEST_RECIPE) | cut -d ' ' -f 1)
SSH_TEST_SETUP_HINT := OpenSSH test image is missing. Run make setup with network access.
.PHONY: setup_ssh_e2e doctor_ssh_e2e
setup: setup_ssh_e2e
doctor: doctor_ssh_e2e

setup_ssh_e2e:
	@docker image inspect $(SSH_TEST_IMAGE) >/dev/null 2>&1 || docker build --tag $(SSH_TEST_IMAGE) -f $(SSH_TEST_RECIPE) tests/ssh-image

doctor_ssh_e2e:
	@docker image inspect $(SSH_TEST_IMAGE) >/dev/null 2>&1 || { echo '$(SSH_TEST_SETUP_HINT)' >&2; exit 1; }

test_ssh_e2e: test-node build-hub build-node doctor_ssh_e2e
	@bash scripts/ci/isolated.sh ssh_e2e $(SSH_TEST_IMAGE)

test-recovery: ci-plan test-hub doctor_ssh_e2e
	@bash scripts/ci/isolated.sh hub_cli $(SSH_TEST_IMAGE)
endif

# Keep DevKit's admission, manifest check and native test command intact.
# Bind the Cargo executables reported by that command to this invocation.
$(call devkit_targets,test): private devkit_loader := scripts/ci/test-component.sh
# These tests drive required checks. Discovery alone cannot detect a missing driver.
test/packages/efferian-authz: private export EFFERIAN_REQUIRED_TESTS := $(cargo_gates)
test/packages/efferian-platform: private export EFFERIAN_REQUIRED_TESTS := \
	all_members_enforce_the_production_lints platform_has_at_most_ten_unsafe_blocks_across_all_sources \
	clippy_checks_the_opt_in_library_features production_platform_builds_with_and_without_process_support \
	default_test_target_runs_the_process_group_suite
test/packages/efferian-protocol: private export EFFERIAN_REQUIRED_TESTS := openapi_contracts_pass_with_the_feature_enabled
test-hub: private export EFFERIAN_REQUIRED_TESTS := execution::invoke::tests::sdk::apply::cli_apply_converges_on_two_hubs_with_discovery_and_member_bindings

test_run := $(shell cat /proc/sys/kernel/random/uuid)
test-node test-hub test_ssh_e2e test-recovery: private export EFFERIAN_TEST_RUN := $(test_run)

# The Hub's CLI integration test launches the separately built executable.
test-hub: build-cli

e2e_cli_hub: build-hub build-cli
	@exec sh .devkit/runtime/devkit.sh exec --toolchain rust --network none -- sh scripts/e2e_cli_hub.sh

rerun: private export TEST_CASE := $(value case)
rerun:
	@bash scripts/ci/rerun.sh

# Workspace gates run in the same offline Cargo container and reuse its target.
$(cargo_gates): test/packages/efferian-authz

gate_unsafe_and_clippy: $(call devkit_targets,check) test/packages/efferian-platform

gate_no_internal_leaks:
	@sh scripts/gate_no_internal_leaks.sh
	@sh scripts/test_no_internal_leaks.sh

report_loc_stats:
	-@sh scripts/report_loc_stats.sh
