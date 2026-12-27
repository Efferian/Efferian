#!/bin/bash
set -euo pipefail

apps=$1 packages=$2 flags=$3
validate() {
    awk -v apps="$apps" -v packages="$packages" -f scripts/ci/plan.awk .devkit/runtime/devkit.mk -
}

# Keep Make's built-ins and pass the requested goals. Enable database output
# after reading the project so its conditions on MAKEFLAGS don't see -p.
# Run an empty target and keep task bindings, never the environment dump.
read_rules() {
    {
        printf 'MFLAGS = %s\n' "$flags"
        LC_ALL=C MAKECMDGOALS="$goals" make -f Makefile -f /dev/stdin ci-database "$@" <<'RULES'
.PHONY: ci-database
override MAKEFLAGS += -p
RULES
    } | sed -nE '
        /^MFLAGS = -[[:alpha:]]*[inqt]/ { s/.*/# Skipped commands or errors/p; d; }
        /^devkit_(loader|task) /p
        /^# Pattern-specific Variable Values$/,/^# Directories$/ {
            / :$/p
            s/^# (devkit_loader|devkit_task|DEVKIT_TARGET_COMPONENT|SHELL|[.]SHELLFLAGS) .*/# Override \1/p
        }
        /^# Files$/,/^# Finished Make data base/ {
            /^# Files$/p
            /^# Finished Make data base/p
            /^\t/ { p; d; }
            /^[.[:alnum:]_\/-]+: (DEVKIT_TARGET_COMPONENT|devkit_loader|devkit_task|SHELL|[.]SHELLFLAGS) / { p; d; }
            /=/d
            /^[.[:alnum:]_\/-]*:/p
        }'
}

for goals in check test build 'check test build' ci-plan ci-checks ci-applications test-recovery; do
    rules=$(read_rules)
    validate <<<"$rules" || { echo "Invalid graph for make $goals" >&2; exit 1; }
done

# Exercise Make's own representation of options, special targets and bindings.
for option in -i -n -t '--eval=.IGNORE: test_ssh_e2e' \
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
reject '/^# Finished/d'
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
