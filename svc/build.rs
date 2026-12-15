use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let manifest_path = root.join("../windows/ps/manifest.json");
    let manifest = fs::read_to_string(&manifest_path).expect("read PowerShell manifest");
    let json: serde_json::Value =
        serde_json::from_str(&manifest).expect("parse PowerShell manifest");
    let mut output = String::from("pub static SCRIPTS: &[Script] = &[\n");
    for script in json["scripts"].as_array().expect("scripts array") {
        let id = script["id"].as_str().expect("script id");
        let file = script["file"].as_str().expect("script file");
        let expected = script["sha256"].as_str().expect("script hash");
        let path = root.join("../windows/ps").join(file);
        let source = fs::read_to_string(&path).expect("read PowerShell script");
        let actual = format!("{:x}", Sha256::digest(source.as_bytes()));
        assert_eq!(actual, expected, "hash mismatch for {file}");
        let params = serde_json::to_string(&script["params"]).expect("serialize script schema");
        output.push_str(&format!(
            "    Script {{ id: {id:?}, params: {params:?}, source: include_str!({path:?}) }},\n"
        ));
    }
    output.push_str("];\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("scripts.rs");
    fs::write(out, output).expect("write generated script table");
    println!("cargo:rerun-if-changed={}", manifest_path.display());
    println!(
        "cargo:rerun-if-changed={}",
        root.join("../VERSION").display()
    );
    let version = fs::read_to_string(root.join("../VERSION")).expect("read VERSION");
    println!("cargo:rustc-env=MNSCLOUD_VERSION={}", version.trim());
}
