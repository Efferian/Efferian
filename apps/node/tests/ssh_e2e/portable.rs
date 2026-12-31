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
