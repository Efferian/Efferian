include .devkit/runtime/devkit.mk

.PHONY: gate_crate_dag gate_banned_crates gate_unsafe_and_clippy gate_no_internal_leaks gate_sqlite_hygiene gate_openapi_drift report_loc_stats
.PHONY: e2e_cli_hub

ifeq ($(strip $(value app)$(value package)),)
check: gate_no_internal_leaks gate_crate_dag gate_banned_crates gate_unsafe_and_clippy gate_sqlite_hygiene gate_openapi_drift report_loc_stats
test: e2e_cli_hub

SSH_TEST_RECIPE := tests/ssh-image/Dockerfile
SSH_TEST_IMAGE := efferian-ssh-test:$(shell sha256sum $(SSH_TEST_RECIPE) | cut -d ' ' -f 1)
.PHONY: setup_ssh_e2e doctor_ssh_e2e test_ssh_e2e
setup: setup_ssh_e2e
doctor: doctor_ssh_e2e
test: test_ssh_e2e

setup_ssh_e2e:
	@docker image inspect $(SSH_TEST_IMAGE) >/dev/null 2>&1 || docker build --tag $(SSH_TEST_IMAGE) -f $(SSH_TEST_RECIPE) tests/ssh-image

doctor_ssh_e2e:
	@docker image inspect $(SSH_TEST_IMAGE) >/dev/null 2>&1 || { echo 'OpenSSH test image is missing. Run make setup with network access.' >&2; exit 1; }

test_ssh_e2e: test-node build-hub build-node doctor_ssh_e2e
	@binary=$$(cat target/debug/.ssh_e2e_bin) && test -x "target/debug/$$binary" && \
	docker run --rm --network none --mount "type=bind,source=$(CURDIR),target=/workspace,readonly" \
		-e EFFERIAN_HUB_BIN=/workspace/target/debug/efferian-hub \
		-e EFFERIAN_NODE_BIN=/workspace/target/debug/efferian-node \
		$(SSH_TEST_IMAGE) "/workspace/target/debug/$$binary" --ignored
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
