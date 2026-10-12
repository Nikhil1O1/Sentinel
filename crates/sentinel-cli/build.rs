// The web UI is embedded from ui/dist; rebuild when it changes.
fn main() {
    println!("cargo:rerun-if-changed=../../ui/dist");
}
