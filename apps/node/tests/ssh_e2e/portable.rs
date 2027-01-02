use std::process::Command;

#[test]
#[ignore = "requires all three production binaries and Python in the offline test container"]
fn portable_tools_on_two_nodes() {
    let status = Command::new("python3")
        .args(["-IB", "/workspace/tests/portable.py"])
        .status()
        .unwrap();
    assert!(
        status.success(),
        "portable tool scenario exited with {status}"
    );
}

#[test]
#[ignore = "requires all three production binaries and Python in the offline test container"]
fn managed_local_services() {
    let status = Command::new("python3")
        .args(["-IB", "/workspace/tests/local_services.py"])
        .status()
        .unwrap();
    assert!(status.success(), "local services exited with {status}");
}
