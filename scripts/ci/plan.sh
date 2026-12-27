#!/bin/bash
set -euo pipefail

apps=$1 packages=$2
validate() {
    awk -v apps="$apps" -v packages="$packages" -v goals="$goals" \
        -f scripts/ci/plan.awk .devkit/runtime/devkit.mk -
}

# Expand conditional rules for the real goals, including the recursive CLI
# check. Only dry-run help. Keep task bindings, never the environment dump.
for goals in check test build 'check test build' ci-plan ci-checks ci-applications test-recovery exec; do
    args=()
    if [[ $goals == exec ]]; then
        args=(toolchain=rust network=none write=0 prepare=0 command='sh scripts/e2e_cli_hub.sh')
    fi
    rules=$(LC_ALL=C make --no-print-directory -nrRp help MAKECMDGOALS="$goals" "${args[@]}" |
        sed -nE '
        /^MAKEFLAGS = [[:alpha:]]*i/ { s/.*/# Ignore errors/p; d; }
        /^devkit_(loader|task) /p
        /^DEVKIT_EXEC_(COMMAND|TOOLCHAIN|NETWORK|WRITE|PREPARE) := /p
        /^# Files$/,/^# Finished Make data base/ {
            /^# Files$/p
            /^# Finished Make data base/p
            /^\t/ { p; d; }
            /^[.[:alnum:]_\/-]+: (DEVKIT_TARGET_COMPONENT|devkit_loader|devkit_task|DEVKIT_EXEC_[A-Z_]+) / { p; d; }
            /=/d
            /^[.[:alnum:]_\/-]*:/p
        }')
    validate <<<"$rules" || { echo "Invalid graph for make $goals" >&2; exit 1; }
done

# Mutate the last graph (exec) so a new Make format fails closed.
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
reject '/^exec:$/s/$/ test-cli/'
reject '/^DEVKIT_EXEC_COMMAND /d'
reject '/isolated.sh ssh_e2e/s/^\t/\t# /'
reject '/isolated.sh ssh_e2e/s/^\t/\t-/'
reject '/isolated.sh ssh_e2e/s/$/ 2>\&1 | tee ssh.log/'
reject 's|sh scripts/e2e_cli_hub.sh|true|'
reject '/^# Files$/a .IGNORE: test_ssh_e2e'
reject '/^# Files$/a # Ignore errors'
reject '/sh scripts\/gate_no_internal_leaks.sh/d'
echo 'CI plan covers the full Make graph'
