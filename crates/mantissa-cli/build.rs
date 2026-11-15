/// Retains the guest executable so every installation carries the supervisor
/// that matches its host client, independently of the selected guest kernel.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!(
            "cargo:rustc-link-arg-bin=mantissa=-Wl,--undefined=MANTISSA_EMBEDDED_GUEST_PROGRAM"
        );
    }
}
