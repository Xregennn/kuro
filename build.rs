//! With the `pcap` feature on Windows, `wpcap.dll` is delay-loaded so that the
//! executable still starts when the Npcap runtime is not installed.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    let is = |name: &str, value: &str| std::env::var(name).is_ok_and(|v| v == value);
    if std::env::var_os("CARGO_FEATURE_PCAP").is_some()
        && is("CARGO_CFG_TARGET_OS", "windows")
        && is("CARGO_CFG_TARGET_ENV", "msvc")
    {
        println!("cargo::rustc-link-arg=/DELAYLOAD:wpcap.dll");
        println!("cargo::rustc-link-arg=delayimp.lib");
    }
}
