#[cfg(windows)]
fn main() {
    mnscloud_agent_svc::windows_runtime::run();
}

#[cfg(not(windows))]
fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "version" {
        println!("{}", env!("MNSCLOUD_VERSION"));
    } else {
        eprintln!("mnscloud-agent-svc: Windows-only service (use agent, helper, or version)");
        std::process::exit(2);
    }
}
