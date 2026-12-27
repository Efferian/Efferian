#!/bin/bash
set -euo pipefail

apps=$1 packages=$2
validate() {
    awk -v apps="$apps" -v packages="$packages" -f scripts/ci/plan.awk
}

# Expand conditional rules for the real goals. Only dry-run help so recursive
# Make recipes cannot execute. Discard Make's environment and variable dump.
for goals in check test build 'check test build' ci-checks ci-applications test-recovery; do
    rules=$(LC_ALL=C make --no-print-directory -nrRp help MAKECMDGOALS="$goals" |
        sed -n '/^# Files$/,/^# Finished Make data base/ {
            /^# Files$/p
            /^# Finished Make data base/p
            /^\t/ { p; d; }
            /=/d
            /^[.[:alnum:]_\/-]*:/p
        }')
    validate <<<"$rules" || { echo "Invalid graph for make $goals" >&2; exit 1; }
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
reject '/isolated.sh ssh_e2e/s/^\t/\t# /'
reject '/isolated.sh ssh_e2e/s/^\t/\t-/'
reject '/isolated.sh ssh_e2e/s/$/ 2>\&1 | tee ssh.log/'
reject 's|sh scripts/e2e_cli_hub.sh|true|'
reject '/^# Files$/a .IGNORE: test_ssh_e2e'
reject '/sh scripts\/gate_no_internal_leaks.sh/d'
echo 'CI plan covers the full Make graph'
