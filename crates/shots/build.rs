//! Compiles Yeager's own UI (crates/app/ui/app.slint) for the headless
//! renderer, with the same settings as the app's build script.

fn main() {
    println!("cargo:rerun-if-changed=../app/ui");
    slint_build::compile_with_config(
        "../app/ui/app.slint",
        slint_build::CompilerConfiguration::new()
            .with_library_paths(cino_ui::library_paths())
            .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles)
            .with_style("fluent".into()),
    )
    .expect("Slint UI failed to compile");
}
