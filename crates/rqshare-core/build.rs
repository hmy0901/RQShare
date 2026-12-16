fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use vendored protoc binary so builds work out-of-the-box on Windows, macOS, and Linux
    // without requiring a system-wide protoc installation.
    if std::env::var_os("PROTOC").is_none() {
        if let Ok(protoc_path) = protoc_bin_vendored::protoc_bin_path() {
            std::env::set_var("PROTOC", protoc_path);
        }
    }

    let proto_files = &[
        "proto/offline_wire_formats.proto",
        "proto/ukey.proto",
        "proto/securemessage.proto",
        "proto/device_to_device_messages.proto",
        "proto/wire_format.proto",
    ];

    for proto in proto_files {
        println!("cargo:rerun-if-changed={proto}");
    }

    prost_build::Config::new()
        .compile_protos(proto_files, &["proto"])?;

    Ok(())
}
