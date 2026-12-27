#!/bin/bash
set -euo pipefail

apps=$1 packages=$2 flags=$3
validate() {
    awk -v apps="$apps" -v packages="$packages" -f scripts/ci/plan.awk .devkit/runtime/devkit.mk -
}

# Give Make the actual goals and environment. -o marks each goal as already
# updated, so no task runs. Enable -p only after parsing the project.
# Read Make syntax independently of localized headings. Make prints vpath
# after all file rules, so we can detect a truncated database in any locale.
read_rules() {
    local goal options=()
    for goal in $goals; do options+=(-o "$goal" "$goal"); done
    {
        printf 'MFLAGS = %s\n' "$flags"
        make -f Makefile -f /dev/stdin "${options[@]}" "$@" <<'RULES'
override MAKEFLAGS += -p
vpath %.ci-plan-end scripts
RULES
    } | sed -nE '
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
reject 's|sh scripts/e2e_cli_hub.sh|true|'
reject '/sh scripts\/gate_no_internal_leaks.sh/d'
echo 'CI plan covers the full Make graph'
