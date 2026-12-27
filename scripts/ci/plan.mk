ifneq ($(filter ci-% test-recovery test_ssh_e2e e2e_cli_hub rerun,$(MAKECMDGOALS)),)
ifneq ($(strip $(value app)$(value package)$(value component)),)
$(error CI and isolated targets do not accept component selectors)
endif
endif

# Read each graph with the caller's environment, before project exports can
# change what Make sees. The inspection itself must not start another one.
ifneq ($(filter ci-% test-recovery,$(MAKECMDGOALS)),)
ifndef EFFERIAN_CI_INSPECT
# A pipe can hide Make's terminal marker. A fresh Bash can also export
# variables that were absent in Make. Pass only their names for removal.
override ci_tty := $(if $(filter default,$(origin MAKE_TERMOUT)),MAKE_TERMOUT=$(MAKE_TERMOUT))
override ci_bash_exports := $(shell env -i bash -c 'compgen -e')
override ci_added := $(foreach v,$(ci_bash_exports),$(if $(filter undefined,$(origin $(v))),$(v)))
ifneq ($(shell env MAKELEVEL=$(MAKELEVEL) $(ci_tty) bash scripts/ci/plan.sh $(ci_added)),ok)
$(error Invalid CI plan)
endif
endif
endif

# Make finishes normalizing MFLAGS after parsing. Check only the leading
# compact switches. The "t" in -Otarget belongs to the option's argument.
# Force expansion even in touch mode and fail before .IGNORE can mask it.
ci_flags = $(filter-out --% -I% -j% -l% -O%,$(firstword $(MFLAGS)))
ci_skip = $(strip $(foreach mode,i n q t,$(findstring $(mode),$(ci_flags))))

.PHONY: ci-plan
ci-plan:
	+@$(if $(or $(EFFERIAN_CI_INSPECT),$(ci_skip)),$(error CI must run all commands and propagate errors))
	@echo 'CI plan covers the full Make graph'
