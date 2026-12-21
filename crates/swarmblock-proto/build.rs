fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protos = [
        "common",
        "signal",
        "decision",
        "blocklist",
        "client",
        "enrollment",
        "peer",
        "access",
    ]
    .map(|n| format!("proto/swarmblock/v1/{n}.proto"));
    tonic_prost_build::configure().compile_protos(&protos, &["proto".to_string()])?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}
