#!/bin/bash
# DevKit calls its loader via sh. Use Bash for pipefail.
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail

component=${DEVKIT_TARGET_COMPONENT:?}
[[ $1 == test ]]
mkdir -p .artifacts/ci
log=$(mktemp -d .artifacts/ci/native.XXXXXXXX)
trap 'rm -rf -- "$log"' EXIT
echo "Testing $component (default features)"
# Stream both channels. Cargo's stderr can arrive mid-line in libtest stdout.
{
    sh .devkit/runtime/devkit.sh test 2>&1 1>&3 | tee "$log/cargo" >&2
} 3>&1 | tee "$log/results" || {
    status=$?
    echo "Failed component: $component (default features)" >&2
    # Match the UTF-8 bytes of Rust names even with a byte-oriented awk.
    LC_ALL=C awk -v package="${component#packages/}" '
        BEGIN { sub(/^apps\//, "efferian-", package) }
        function hint(pkg, target, features, name) {
            if (target) print "Rerun: make rerun case=" pkg "/" target "/" features "/" name
        }
        /^---- (openapi_contracts_pass_with_the_feature_enabled|schema_regex_passes_with_the_feature_enabled) stdout ----$/ { enclosing = $2 }
        /^error: test failed, to rerun pass / {
            sub(/`$/, "")
            target = ""
            if ($NF == "--lib") target = "lib"
            if ($(NF-1) == "--bin") target = "bin:" $NF
            if ($(NF-1) == "--test") target = "test:" $NF
            if (FILENAME == ARGV[1]) { outer = target; next }
            # Nested Cargo failures appear in the captured test output.
            if ($7 == "`-p" && $8 ~ /^efferian-[a-z-]+$/) {
                mode = "default"
                if ($8 == "efferian-platform") mode = "process"
                if ($8 == "efferian-protocol") {
                    mode = (enclosing == "schema_regex_passes_with_the_feature_enabled") ? "schema-regex" : "openapi"
                }
                for (i = 1; i <= count; i++) hint($8, target, mode, inner[i])
            }
            count = 0
        }
        /^failures:/ { details = 1 }
        /^test [[:alnum:]_:#\200-\377]+( - should panic)? \.\.\. FAILED$/ {
            if (details) inner[++count] = $2
            else hint(package, outer, "default", $2)
        }
    ' "$log/cargo" "$log/results" >&2
    exit "$status"
}

# Discovery counts include doctests. Only explicitly owned harnesses may
# contribute ignored cases. Check their names in the current binary below.
case "$component" in
    apps/node) suite=ssh_e2e ;;
    apps/hub) suite=hub_cli ;;
    *) suite= ;;
esac
expected=0
if [[ -n $suite ]]; then
    expected=$(wc -l < "scripts/ci/$suite.tests")
    (( expected > 0 ))
fi
# Only count complete harnesses. Some tests re-execute a filtered child.
LC_ALL=C awk -v component="$component" -v expected="$expected" '
    /^devkit: Rust native test cases: [1-9][0-9]* non-ignored, [0-9]+ ignored;/ {
        rows++; discovered = $6; ignored = $8
    }
    /^test result: ok\. .* 0 filtered out;/ { passed += $4; skipped += $8 }
    /^test [[:alnum:]_:#\200-\377]+ \.\.\. ok$/ { ran[$2]++ }
    END {
        n = split(ENVIRON["EFFERIAN_REQUIRED_TESTS"], required)
        for (i = 1; i <= n; i++)
            if (ran[required[i]] != 1) {
                print component ": expected one successful run of " required[i]
                exit 1
            }
        if (rows != 1 || passed != discovered || ignored != expected || skipped != expected) {
            printf "%s: discovered %d plus %d ignored, passed %d plus %d ignored (assigned %d)\n", component, discovered, ignored, passed, skipped, expected
            exit 1
        }
    }
' "$log/results" >&2
[[ -n $suite ]] || exit 0

# Cargo prints the same executable during discovery and execution. Never
# select a file by timestamp or glob in a target shared by local builds.
binary=$(sed -nE "s|^ +Running tests/${suite}[.]rs [(](target/debug/deps/$suite-[0-9a-f]+)[)]$|\\1|p" "$log/cargo" | sort -u)
if [[ ! -f $binary || ! -x $binary || $binary == *$'\n'* ]]; then
    echo "$component: missing or ambiguous $suite test executable" >&2
    exit 1
fi
# This is a root toolchain command, even when called by a component test.
unset DEVKIT_APP DEVKIT_PACKAGE DEVKIT_TARGET_COMPONENT
sh .devkit/runtime/devkit.sh exec --toolchain rust --network none -- \
    "/workspace/$binary" --ignored --list --format=terse |
    sed 's/: test$//' | LC_ALL=C sort | diff -u "scripts/ci/$suite.tests" -
printf '%s %s\n' "${EFFERIAN_TEST_RUN:?}" "$binary" > "$log/path"
mv -T -- "$log/path" ".artifacts/ci/$suite"
