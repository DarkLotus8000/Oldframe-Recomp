use std::{env,process::Command};

fn main(){
    println!("cargo:rerun-if-changed=build.rs");
    let variables=["RUSTC","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS",
        "TARGET","HOST","PROFILE","OPT_LEVEL","DEBUG"];
    let mut identity=Vec::new();
    for variable in variables{
        // Cargo itself manages the target/profile-specific build-script outputs.
        if !matches!(variable,"TARGET"|"HOST"|"PROFILE"|"OPT_LEVEL"|"DEBUG"){
            println!("cargo:rerun-if-env-changed={variable}");
        }
        identity.push((variable,env::var_os(variable)));
    }
    let version=Command::new(env::var_os("RUSTC").expect("Cargo rustc"))
        .args(["--version","--verbose"]).output().expect("rustc version");
    assert!(version.status.success(),"rustc version check failed");
    // Debug formatting escapes line breaks and control characters in compiler flags.
    println!("cargo:rustc-env=OLDFRAME_REFERENCE_BUILD={identity:?} {:?}",String::from_utf8_lossy(&version.stdout));
}
