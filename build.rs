//! Puts the exporter for the Go versions' database (`migrate/`) into the
//! relay, when `NOSCAT_RELAY_EXPORT` names one built for the same target.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(exporter)");
    println!("cargo::rerun-if-env-changed=NOSCAT_RELAY_EXPORT");
    if let Some(path) = std::env::var_os("NOSCAT_RELAY_EXPORT").filter(|p| !p.is_empty()) {
        let path = std::fs::canonicalize(path).expect("NOSCAT_RELAY_EXPORT");
        println!("cargo::rerun-if-changed={}", path.display());
        println!("cargo::rustc-env=EXPORTER={}", path.display());
        println!("cargo::rustc-cfg=exporter");
    }
}
