#!/bin/bash
set -euo pipefail

# Inspect the expanded rules without running recursive recipes or retaining
# Make's environment and variable dump.
rules=$(LC_ALL=C make --no-print-directory -nrRp help |
    sed -n '/^# Files$/,/^# Finished Make data base/ {
        /^# Files$/p
        /^# Finished Make data base/p
        /^\t/ { s/.*/# recipe/; p; d; }
        /=/d
        /^[[:alnum:]_\/-]*:/p
    }')
validate() {
    awk -v apps="$1" -v packages="$2" -f scripts/ci/plan.awk
}
validate "$@" <<<"$rules"

# Keep these mutations on the real graph so a new Make format fails closed.
reject() {
    if sed "$1" <<<"$rules" | validate "$apps" "$packages" >/dev/null 2>&1; then
        echo "CI plan accepted an invalid graph: $1" >&2
        exit 1
    fi
}
apps=$1 packages=$2
reject 'd'
reject '/^# Finished/d'
reject '/^test:/s/$/ new_required_action/'
reject '/^ci-applications:/s/ test-hub//'
reject '/^ci-applications:/s/$/ unknown/'
reject '/^check:/s/ gate_crate_dag//'
reject '/^gate_crate_dag:/s/:.*/:/'
reject '/^test-cli:/s/$/ test\/packages\/efferian-client/'
reject '/^test_ssh_e2e:/,/^[^#]/{/^# recipe/d;}'
