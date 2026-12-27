# Read the expanded GNU Make database. Compare actions, not command strings.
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
/^# Files$/ { files = 1 }
/^# Finished Make data base/ { complete = 1 }
/^# recipe$/ { recipes[target] = 1 }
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
    # A phony rule with all its prerequisites but no recipe succeeds silently.
    n = split(checks builds app_tests lib_tests e2e " check test build ci-checks ci-plan test-recovery doctor_ssh_e2e gate_no_internal_leaks", names)
    for (i = 1; i <= n; i++)
        if (!(names[i] in recipes)) fail("missing recipe for " names[i])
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
    print "CI plan covers the full Make graph"
}
