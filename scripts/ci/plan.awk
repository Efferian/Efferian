# Check the expanded GNU Make graph and the entry points of its actions.
function fail(reason) {
    print "CI plan: " reason > "/dev/stderr"
    exit 1
}
function expect(target, list,     i,n,names,seen) {
    if (!(target in rules)) fail("missing rule for " target)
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
function require_command(target, command) {
    if (!index(recipes[target], "\n" command " ")) fail(target " must run " command)
}
/^# Files$/ { files = 1 }
/^# Finished Make data base/ { complete = 1 }
files && /^\t/ {
    # Keep '-' significant. Only the informational report can ignore errors.
    sub(/^[[:space:]@+]+/, "")
    recipes[target] = recipes[target] "\n" $0 " "
    next
}
files && /^[[:alnum:]_\/-]+:/ && !/=/ {
    target = $1
    sub(/:$/, "", target)
    $1 = ""
    rules[target] = $0
}
END {
    if (!files || !complete || !apps || !packages) fail("incomplete or empty Make database")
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
    expect("check", checks gates)
    n = split(authz, names)
    for (i = 1; i <= n; i++) expect(names[i], "test/packages/efferian-authz")
    expect("gate_unsafe_and_clippy", checks " test/packages/efferian-platform")
    expect("test", app_tests lib_tests e2e)
    expect("build", builds)
    expect("ci-checks", "gate_no_internal_leaks ci-plan check" lib_tests)
    expect("ci-applications", "ci-plan build" app_tests e2e)
    if (rules["test-hub"] !~ /(^| )build-cli( |$)/)
        fail("test-hub must build the CLI first")
    expect("e2e_cli_hub", "build-hub build-cli")
    expect("test_ssh_e2e", "test-node build-hub build-node doctor_ssh_e2e")
    expect("test-recovery", "test-hub doctor_ssh_e2e")
    # A phony rule with all its prerequisites but no command succeeds silently.
    n = split(checks builds app_tests lib_tests, names)
    for (i = 1; i <= n; i++) {
        action = names[i]
        sub(/[-\/].*$/, "", action)
        require_command(names[i], "$(devkit_task) " action)
    }
    n = split("check test build ci-checks", names)
    for (i = 1; i <= n; i++) require_command(names[i], "$(devkit_task) snapshot")
    require_command("gate_no_internal_leaks", "sh scripts/gate_no_internal_leaks.sh")
    require_command("gate_no_internal_leaks", "sh scripts/test_no_internal_leaks.sh")
    require_command("report_loc_stats", "-@sh scripts/report_loc_stats.sh")
    require_command("ci-plan", "bash scripts/ci/plan.sh")
    require_command("e2e_cli_hub", "$(MAKE) exec")
    require_command("doctor_ssh_e2e", "docker image inspect")
    require_command("test_ssh_e2e", "bash scripts/ci/isolated.sh ssh_e2e")
    require_command("test-recovery", "bash scripts/ci/isolated.sh hub_cli")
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
