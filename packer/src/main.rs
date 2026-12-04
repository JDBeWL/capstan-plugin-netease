//! 将 `wasm32-unknown-unknown` 编译出的核心 `.wasm` 封装为标准 WIT Component（`plugin.wasm`），
//! 并打包为可直接导入 Capstan 或发布到 GitHub Release 的 `.capstan-pkg` 与 `SHA256SUMS`。

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let out_dir = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map_or_else(|| PathBuf::from("dist"), |w| PathBuf::from(&w[1]));

    let root = Path::new(".");
    let manifest_path = root.join("manifest.toml");
    let manifest_text = fs::read_to_string(&manifest_path)?;
    let version = extract_manifest_version(&manifest_text).unwrap_or_else(|| "0.1.0".to_owned());

    let core_wasm_path = root
        .join("target")
        .join("wasm32-unknown-unknown")
        .join("release")
        .join("capstan_plugin_netease.wasm");
    let core_bytes = fs::read(&core_wasm_path).map_err(|err| {
        format!(
            "读取核心 WASM 失败（{}）：{err}；请先执行 `cargo build --release --target wasm32-unknown-unknown`",
            core_wasm_path.display()
        )
    })?;

    let component_bytes = wit_component::ComponentEncoder::default()
        .module(&core_bytes)?
        .validate(true)
        .encode()?;

    fs::create_dir_all(&out_dir)?;

    let icon_path = root.join("icon.png");
    let icon_bytes = icon_path
        .is_file()
        .then(|| fs::read(&icon_path))
        .transpose()?;

    // 同时输出解压目录，方便本地开发直接按目录导入
    let unpacked_dir = out_dir.join("unpacked");
    fs::create_dir_all(&unpacked_dir)?;
    fs::write(unpacked_dir.join("manifest.toml"), &manifest_text)?;
    fs::write(unpacked_dir.join("plugin.wasm"), &component_bytes)?;
    if let Some(bytes) = &icon_bytes {
        fs::write(unpacked_dir.join("icon.png"), bytes)?;
    }

    let pkg_name = format!("capstan-plugin-netease-v{version}.capstan-pkg");
    let pkg_path = out_dir.join(&pkg_name);
    {
        let file = File::create(&pkg_path)?;
        let mut zip = zip::ZipWriter::new(file);
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("manifest.toml", options)?;
        zip.write_all(manifest_text.as_bytes())?;
        zip.start_file("plugin.wasm", options)?;
        zip.write_all(&component_bytes)?;
        if let Some(bytes) = &icon_bytes {
            zip.start_file("icon.png", options)?;
            zip.write_all(bytes)?;
        }
        zip.finish()?;
    }

    let pkg_bytes = fs::read(&pkg_path)?;
    let sha_hex = sha256_hex(&pkg_bytes);
    let sums_path = out_dir.join("SHA256SUMS");
    fs::write(&sums_path, format!("{sha_hex}  {pkg_name}\n"))?;

    println!("Component: {} bytes", component_bytes.len());
    println!(
        "Package:   {} ({} bytes)",
        pkg_path.display(),
        pkg_bytes.len()
    );
    println!("SHA-256:   {sha_hex}");
    Ok(())
}

fn extract_manifest_version(toml_text: &str) -> Option<String> {
    for line in toml_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let cleaned = val.trim().trim_matches('"');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_owned());
                }
            }
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
