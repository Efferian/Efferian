# Check the expanded GNU Make graph and the recipes that implement its actions.
function fail(reason) {
    print "CI plan: " reason > "/dev/stderr"
    exit 1
}
function recipe(target, body, loader,     key,p,parts) {
    key = " " target " "
    if (!index(" " rules[".PHONY"] " ", key)) fail(target " must be phony")
    if (index(" " rules[".IGNORE"] " ", key)) fail(target " must propagate errors")
    if (overrides[target]) fail(target " overrides " overrides[target])
    # Make requires a nonempty stem between the literal prefix and suffix.
    for (p in patterns) {
        if (split(p, parts, "%") != 2 || length(p) > length(target)) continue
        if (substr(target, 1, length(parts[1])) == parts[1] &&
            substr(target, length(target) - length(parts[2]) + 1) == parts[2])
            fail(p " overrides " patterns[p] " for " target)
    }
    if (bindings[target,"devkit_loader"] != loader)
        fail("unexpected task binding for " target)
    if (recipes[target] != body) fail("unexpected recipe for " target " (check scripts/ci/plan.awk)")
}
function expect(target, list, body,     i,n,names,seen) {
    if (!(target in rules)) fail("missing rule for " target)
    recipe(target, body)
    n = split(list, names)
    for (i = 1; i <= n; i++) seen[names[i]]++
    n = split(rules[target], names)
    for (i = 1; i <= n; i++)
        if (!seen[names[i]]--) fail(target " has unexpected or duplicate prerequisite " names[i])
    for (i in seen)
        if (seen[i]) fail(target " is missing " i)
}
function visit(group, target,     i,n,children) {
    if (visited[group,target]++) return
    if (!(target in rules)) fail("no definition for " target)
    if (target !~ /^(check|test|build|ci-checks|ci-applications|ci-plan)$/)
        actions[target] = 1
    n = split(rules[target], children)
    for (i = 1; i <= n; i++) visit(group, children[i])
}
# Read the trusted registration and task definitions before the expanded rules.
FILENAME != "-" {
    if (sub(/^DEVKIT_REGISTERED_APPS := /, "")) apps = $0
    if (sub(/^DEVKIT_REGISTERED_PACKAGES := /, "")) packages = $0
    if (/^devkit_(loader|task) /) native[$0] = 1
    next
}
# An intact recipe can still use a different component, loader or shell.
/^devkit_(loader|task) / && ($0 in native) { matched++ }
/^SHELL :?= \/bin\/sh$/ { shell = 1 }
/^[.]SHELLFLAGS :?= -c$/ { shellflags = 1 }
/^[^[:space:]]+ :$/ { pattern = $1 }
/^# Override / { patterns[pattern] = $3 }
/^# Skipped commands or errors$/ { suppressed = 1 }
/^vpath %[.]ci-plan-end scripts$/ { complete = 1 }
/^\t/ {
    # Compare complete commands. A trailing pipeline can hide an earlier failure.
    sub(/^[[:space:]@]+/, "")
    sub(/[[:space:]]+$/, "")
    if ($0 == "" || /^#/) next
    recipes[target] = recipes[target] (recipes[target] ? "\n" : "") $0
    next
}
/^[.[:alnum:]_\/-]+:/ && /=/ {
    target = substr($1, 1, length($1)-1)
    if ($2 == "DEVKIT_TARGET_COMPONENT" || $2 == "devkit_loader")
        bindings[target,$2] = substr($0, length($1)+2)
    else overrides[target] = $2
    next
}
/^[.[:alnum:]_\/-]+:/ {
    target = $1
    sub(/:$/, "", target)
    $1 = ""
    rules[target] = $0
}
END {
    if (!complete || !apps || !packages) fail("incomplete or empty Make database")
    if (matched != 2) fail("expected native DevKit task bindings")
    if (!shell || !shellflags) fail("required commands must use the default shell and flags")
    if (suppressed || ".ONESHELL" in rules || (".IGNORE" in rules && !rules[".IGNORE"]))
        fail("each required command must run and propagate its own exit status")
    n = split(apps, names)
    for (i = 1; i <= n; i++) {
        app_tests = app_tests " test-" names[i]
        checks = checks " check-" names[i]
        builds = builds " build-" names[i]
    }
    n = split(packages, names)
    for (i = 1; i <= n; i++) {
        lib_tests = lib_tests " test/packages/" names[i]
        checks = checks " check/packages/" names[i]
        builds = builds " build/packages/" names[i]
    }
    e2e = " e2e_cli_hub test_ssh_e2e"
    authz = " gate_crate_dag gate_banned_crates gate_sqlite_hygiene gate_openapi_drift"
    gates = " gate_no_internal_leaks gate_unsafe_and_clippy report_loc_stats" authz
    snapshot = "$(devkit_task) snapshot"
    expect("check", checks gates, snapshot)
    n = split(authz, names)
    for (i = 1; i <= n; i++) expect(names[i], "test/packages/efferian-authz")
    expect("gate_unsafe_and_clippy", checks " test/packages/efferian-platform")
    expect("test", app_tests lib_tests e2e, snapshot)
    expect("build", builds, snapshot)
    expect("ci-checks", "gate_no_internal_leaks ci-plan check" lib_tests, snapshot)
    expect("ci-applications", "ci-plan build" app_tests e2e)
    if (rules["test-hub"] !~ /(^| )build-cli( |$)/)
        fail("test-hub must build the CLI first")
    expect("e2e_cli_hub", "build-hub build-cli",
           "exec sh .devkit/runtime/devkit.sh exec --toolchain rust --network none -- sh scripts/e2e_cli_hub.sh")
    expect("test_ssh_e2e", "test-node build-hub build-node doctor_ssh_e2e",
           "bash scripts/ci/isolated.sh ssh_e2e $(SSH_TEST_IMAGE)")
    expect("test-recovery", "ci-plan test-hub doctor_ssh_e2e",
           "bash scripts/ci/isolated.sh hub_cli $(SSH_TEST_IMAGE)")
    expect("gate_no_internal_leaks", "",
           "sh scripts/gate_no_internal_leaks.sh\nsh scripts/test_no_internal_leaks.sh")
    expect("report_loc_stats", "", "-@sh scripts/report_loc_stats.sh")
    expect("ci-plan", "",
           "+@$(if $(or $(EFFERIAN_CI_INSPECT),$(ci_skip)),$(error CI must run all commands and propagate errors))\necho 'CI plan covers the full Make graph'")
    expect("doctor_ssh_e2e", "",
           "docker image inspect $(SSH_TEST_IMAGE) >/dev/null 2>&1 || { echo '$(SSH_TEST_SETUP_HINT)' >&2; exit 1; }")
    n = split(checks builds app_tests lib_tests, names)
    for (i = 1; i <= n; i++) {
        action = names[i]
        sub(/[-\/].*$/, "", action)
        loader = action == "test" ? "devkit_loader := scripts/ci/test-component.sh" : ""
        recipe(names[i], "$(devkit_task) " action, loader)
        dir = names[i] ~ /\/packages\// ? "packages" : "apps"
        if (bindings[names[i],"DEVKIT_TARGET_COMPONENT"] != "DEVKIT_TARGET_COMPONENT = " dir "/$*")
            fail("wrong component for " names[i])
    }
    n = split(checks builds app_tests lib_tests gates e2e " doctor_ssh_e2e", names)
    for (i = 1; i <= n; i++) known[names[i]] = 1
    visit("full", "check")
    visit("full", "test")
    visit("full", "build")
    visit("libs", "ci-checks")
    visit("apps", "ci-applications")
    for (t in actions) {
        if (!(t in known)) fail("unrecognized action " t)
        if (!visited["full",t] || !(visited["libs",t] || visited["apps",t]))
            fail("unmatched action " t)
        if (visited["libs",t] && visited["apps",t] && t !~ /^build\/packages\//)
            fail("two owners for " t)
    }
}
