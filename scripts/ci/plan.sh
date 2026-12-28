#!/bin/bash
set -euo pipefail

# GNU Make 4.4 passes project exports to $(shell ...). Inspect before any of them.
if [[ $(grep -m1 -vE '^[[:space:]]*(#|$)' Makefile) != 'include scripts/ci/plan.mk' ]]; then
    echo 'CI plan: include scripts/ci/plan.mk before all other Makefile directives' >&2
    exit 1
fi

# Remove Bash's additions after exec has adjusted the shell depth.
unset_args=()
for name; do unset_args+=(-u "$name"); done

validate() {
    awk -f scripts/ci/plan.awk .devkit/project.mk .devkit/runtime/devkit.mk -
}

# Give Make the actual goals and environment. -o marks each goal as already
# updated, so no task runs. Enable -p only after parsing the project.
# Read Make syntax independently of localized headings. Make prints vpath
# after all file rules, so we can detect a truncated database in any locale.
read_rules() {
    local goal options=()
    for goal in $goals; do options+=(-o "$goal" "$goal"); done
    EFFERIAN_CI_INSPECT=1 exec env "${unset_args[@]}" make -f Makefile -f /dev/stdin "${options[@]}" "$@" <<'RULES' |
override MAKEFLAGS += -p
vpath %.ci-plan-end scripts
RULES
    sed -nE '
        /^define /,/^endef$/d
        /^MFLAGS = -[[:alpha:]]*[inqt]/ { s/.*/# Skipped commands or errors/p; d; }
        /^(devkit_loader|devkit_task|SHELL|[.]SHELLFLAGS) /p
        /^[^[:space:]]+ :$/p
        s/^# (devkit_loader|devkit_task|DEVKIT_TARGET_COMPONENT|SHELL|[.]SHELLFLAGS) .*/# Override \1/p
        /^vpath %[.]ci-plan-end scripts$/p
        /^\t/ { p; d; }
        /^[.[:alnum:]_\/-]+: (DEVKIT_TARGET_COMPONENT|devkit_loader|devkit_task|SHELL|[.]SHELLFLAGS) / { p; d; }
        /=/d
        /^[.[:alnum:]_\/-]+:/p'
}

for goals in check test build 'check test build' ci-plan ci-checks ci-applications test-recovery; do
    rules=$(read_rules)
    validate <<<"$rules" || { echo "Invalid graph for make $goals" >&2; exit 1; }
done

# Exercise Make's own representation of options, special targets and bindings.
for option in -i -n -t '--eval=.IGNORE: test_ssh_e2e' \
    "--eval=test: \$(filter default,\$(origin MAKECMDGOALS))" \
    "--eval=.SHELLFLAGS = \$(if \$@,-n) -c" \
    '--eval=test/packages/%: private devkit_task := true' \
    '--eval=e2e_cli_hub: private .SHELLFLAGS := -n -c' \
    '--eval=test-%: private SHELL := /bin/true'; do
    invalid=$(read_rules "$option")
    if validate <<<"$invalid" >/dev/null 2>&1; then
        echo "CI plan accepted an invalid Make option: $option" >&2
        exit 1
    fi
done

# Keep these mutations on the real graph so a new Make format fails closed.
reject() {
    if sed "$1" <<<"$rules" | validate >/dev/null 2>&1; then
        echo "CI plan accepted an invalid graph: $1" >&2
        exit 1
    fi
}
reject 'd'
reject '/^vpath /d'
reject '/^test-recovery:/s/ ci-plan//'
reject '/^test:/s/$/ new_required_action/'
reject '/^ci-applications:/s/ test-hub//'
reject '/^ci-applications:/s/$/ unknown/'
reject '/^check:/s/ gate_crate_dag//'
reject '/^gate_crate_dag:/s/:.*/:/'
reject '/^test-cli:/s/$/ test\/packages\/efferian-client/'
reject '/^test-cli: DEVKIT_TARGET_COMPONENT /s/apps/packages/'
reject '/^test\/packages\/efferian-authz: devkit_loader /d'
reject '/isolated.sh ssh_e2e/s/^\t/\t# /'
reject '/isolated.sh ssh_e2e/s/^\t/\t-/'
reject '/isolated.sh ssh_e2e/s/$/ 2>\&1 | tee ssh.log/'
reject '/^e2e_cli_hub:/s/ build-node//'
reject '/^test_ssh_e2e:/s/ build-cli//'
reject 's|sh scripts/e2e_cli_hub.sh|true|'
reject '/sh scripts\/gate_no_internal_leaks.sh/d'

echo ok
