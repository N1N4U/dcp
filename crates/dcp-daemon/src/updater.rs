use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/N1N4U/dcp/releases/latest/download/latest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatestManifest {
    pub version: String,
    pub tag: String,
    pub pub_date: String,
    #[serde(default)]
    pub notes: String,
    pub platforms: BTreeMap<String, UpdateAsset>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub pub_date: String,
    pub notes: String,
    pub update_available: bool,
    pub asset: Option<UpdateAsset>,
    pub platform_key: String,
}

pub fn current_platform_key() -> &'static str {
    if cfg!(windows) {
        "windows-x86_64-portable"
    } else if cfg!(target_os = "macos") {
        "macos-universal"
    } else if cfg!(target_arch = "aarch64") {
        "linux-aarch64"
    } else {
        "linux-x86_64"
    }
}

pub async fn fetch_manifest() -> Result<LatestManifest> {
    let client = reqwest::Client::builder()
        .user_agent("dcp-updater/0.1")
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let resp = client
        .get(DEFAULT_MANIFEST_URL)
        .send()
        .await
        .context("failed to reach GitHub latest.json")?;
    if !resp.status().is_success() {
        return Err(anyhow!("GitHub returned HTTP {}", resp.status()));
    }
    Ok(resp.json::<LatestManifest>().await?)
}

pub fn current_version() -> String {
    let base = env!("CARGO_PKG_VERSION");
    let sha = env!("DCP_BUILD_SHA");
    if sha.is_empty() {
        base.to_string()
    } else {
        format!("{base}-dev+{sha}")
    }
}

pub async fn check_for_update() -> Result<UpdateCheckResult> {
    let manifest = fetch_manifest().await?;
    let current = current_version();
    let platform_key = current_platform_key().to_string();
    let asset = manifest.platforms.get(&platform_key).cloned();
    // Treat identical version OR identical short commit SHA as up to date.
    let same_sha = {
        let sha = env!("DCP_BUILD_SHA");
        !sha.is_empty() && manifest.version.ends_with(sha)
    };
    let update_available = manifest.version != current && !same_sha;

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: manifest.version,
        tag: manifest.tag,
        pub_date: manifest.pub_date,
        notes: manifest.notes,
        update_available,
        asset,
        platform_key,
    })
}

pub async fn download_and_verify(asset: &UpdateAsset, dest: &std::path::Path) -> Result<String> {
    let client = reqwest::Client::builder()
        .user_agent("dcp-updater/0.1")
        .timeout(std::time::Duration::from_secs(180))
        .build()?;
    let bytes = client.get(&asset.url).send().await?.bytes().await?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    if !hex.eq_ignore_ascii_case(asset.sha256.trim()) {
        return Err(anyhow!(
            "SHA-256 mismatch: expected {}, got {}",
            asset.sha256,
            hex
        ));
    }
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(dest, &bytes).await?;
    Ok(hex)
}
