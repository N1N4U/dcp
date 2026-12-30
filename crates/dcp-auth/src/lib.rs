use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use uuid::Uuid;

const MASTER_KEY_FILE: &str = "master.key";
const VAULT_FILE: &str = "vault.enc";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub label: String,
    /// Public prefix (e.g. `dcp_ab12cd34`) for identifying keys without revealing them.
    pub prefix: String,
    /// Argon2id hash of the full raw key.
    pub hash: String,
    /// Scope: `"*"` for global `/mcp`, or `"d/<slug>"` for repo-jailed routes.
    pub scope: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyPublic {
    pub id: String,
    pub label: String,
    pub prefix: String,
    pub scope: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl From<&ApiKeyRecord> for ApiKeyPublic {
    fn from(r: &ApiKeyRecord) -> Self {
        Self {
            id: r.id.clone(),
            label: r.label.clone(),
            prefix: r.prefix.clone(),
            scope: r.scope.clone(),
            created_at: r.created_at,
            expires_at: r.expires_at,
            last_used_at: r.last_used_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthCode {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub scope: String,
    pub resource: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshToken {
    pub client_id: String,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedToken {
    /// Random opaque token hash (SHA-256 hex) so raw tokens are not stored in plaintext.
    pub token_sha256: String,
    pub client_id: String,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExternalOAuthSecrets {
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    pub discord_client_id: Option<String>,
    pub discord_client_secret: Option<String>,
    pub cloudflare_tunnel_token: Option<String>,
    pub ngrok_authtoken: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultData {
    pub api_keys: Vec<ApiKeyRecord>,
    pub admin_username: Option<String>,
    pub admin_password_hash: Option<String>,
    pub oauth_clients: BTreeMap<String, OAuthClient>,
    pub auth_codes: BTreeMap<String, AuthCode>,
    pub refresh_tokens: BTreeMap<String, RefreshToken>,
    pub access_tokens: Vec<IssuedToken>,
    pub secrets: ExternalOAuthSecrets,
}

#[derive(Debug)]
pub struct AuthStore {
    master_key: [u8; 32],
    vault_path: PathBuf,
    state: RwLock<VaultData>,
}

impl AuthStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let key_path = data_dir.join(MASTER_KEY_FILE);
        let vault_path = data_dir.join(VAULT_FILE);
        let master_key = load_or_create_master_key(&key_path)?;
        let vault = if vault_path.exists() {
            let blob = std::fs::read(&vault_path)?;
            decrypt_vault(&master_key, &blob).context("failed to decrypt vault.enc")?
        } else {
            VaultData::default()
        };

        Ok(Self {
            master_key,
            vault_path,
            state: RwLock::new(vault),
        })
    }

    async fn reload_from_disk(&self) {
        if let Ok(blob) = tokio::fs::read(&self.vault_path).await {
            if let Ok(fresh) = decrypt_vault(&self.master_key, &blob) {
                let mut data = self.state.write().await;
                *data = fresh;
            }
        }
    }

    async fn persist_locked(&self, data: &VaultData) -> Result<()> {
        let encrypted = encrypt_vault(&self.master_key, data)?;
        let tmp = self.vault_path.with_extension("enc.tmp");
        tokio::fs::write(&tmp, &encrypted).await?;
        restrict_file_permissions(&tmp);
        tokio::fs::rename(&tmp, &self.vault_path).await?;
        Ok(())
    }

    /// Create a new scoped API key. Returns `(raw_secret_key, public_record)`.
    pub async fn create_api_key(
        &self,
        label: String,
        scope: String,
        ttl: Option<Duration>,
    ) -> Result<(String, ApiKeyPublic)> {
        let mut raw_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut raw_bytes);
        let raw_key = format!("dcp-{}", URL_SAFE_NO_PAD.encode(raw_bytes));
        let prefix = raw_key.chars().take(12).collect::<String>();
        let hash = hash_secret(&raw_key)?;
        let now = Utc::now();
        // Refresh from disk so CLI changes (`dcp api create/remove`) apply immediately without restart.
        self.reload_from_disk().await;
        let record = ApiKeyRecord {
            id: Uuid::new_v4().to_string(),
            label,
            prefix,
            hash,
            scope,
            created_at: now,
            expires_at: ttl.map(|d| now + d),
            last_used_at: None,
        };
        let public = ApiKeyPublic::from(&record);

        let mut data = self.state.write().await;
        data.api_keys.push(record);
        self.persist_locked(&data).await?;
        Ok((raw_key, public))
    }

    pub async fn list_api_keys(&self) -> Vec<ApiKeyPublic> {
        let data = self.state.read().await;
        data.api_keys.iter().map(ApiKeyPublic::from).collect()
    }

    pub async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let mut data = self.state.write().await;
        let before = data.api_keys.len();
        data.api_keys.retain(|k| k.id != id);
        let changed = data.api_keys.len() != before;
        if changed {
            self.persist_locked(&data).await?;
        }
        Ok(changed)
    }

    /// Validate a bearer/query token against persisted API keys and issued OAuth access tokens.
    pub async fn validate_token(&self, token: &str, required_scope: Option<&str>) -> Option<String> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return None;
        }
        let now = Utc::now();
        // Refresh from disk so CLI changes (`dcp api create/remove`) apply immediately without restart.
        self.reload_from_disk().await;

        // 1. Check persisted OAuth access tokens (SHA-256 constant-time match).
        let sha = sha256_hex(trimmed);
        {
            let data = self.state.read().await;
            for issued in &data.access_tokens {
                if issued.expires_at > now
                    && constant_time_eq(&issued.token_sha256, &sha)
                    && scope_allows(&issued.scope, required_scope)
                {
                    return Some(format!("oauth:{}", issued.client_id));
                }
            }
        }

        // 2. Check persisted API keys (Argon2id verify, narrowed by prefix first).
        let prefix = trimmed.chars().take(12).collect::<String>();
        let candidates: Vec<(String, String, String, Option<DateTime<Utc>>)> = {
            let data = self.state.read().await;
            data.api_keys
                .iter()
                .filter(|k| k.prefix == prefix)
                .map(|k| (k.id.clone(), k.hash.clone(), k.scope.clone(), k.expires_at))
                .collect()
        };

        for (id, hash, scope, expires_at) in candidates {
            if let Some(exp) = expires_at {
                if exp <= now {
                    continue;
                }
            }
            if verify_secret(trimmed, &hash) && scope_allows(&scope, required_scope) {
                let mut data = self.state.write().await;
                if let Some(rec) = data.api_keys.iter_mut().find(|k| k.id == id) {
                    rec.last_used_at = Some(now);
                    let _ = self.persist_locked(&data).await;
                }
                return Some(format!("key:{id}"));
            }
        }

        None
    }

    pub async fn set_local_password(&self, username: String, password: &str) -> Result<()> {
        let hash = hash_secret(password)?;
        let mut data = self.state.write().await;
        data.admin_username = Some(username);
        data.admin_password_hash = Some(hash);
        self.persist_locked(&data).await
    }

    pub async fn verify_local_password(&self, username: &str, password: &str) -> bool {
        let (expected_user, hash) = {
            let data = self.state.read().await;
            (data.admin_username.clone(), data.admin_password_hash.clone())
        };
        let (Some(u), Some(h)) = (expected_user, hash) else {
            return false;
        };
        constant_time_eq(&u, username) && verify_secret(password, &h)
    }

    pub async fn register_oauth_client(
        &self,
        client_name: Option<String>,
        redirect_uris: Vec<String>,
        with_secret: bool,
    ) -> Result<OAuthClient> {
        let client_id = format!("dcp_client_{}", Uuid::new_v4());
        let client_secret = if with_secret {
            let mut b = [0u8; 24];
            OsRng.fill_bytes(&mut b);
            Some(format!("dcp_secret_{}", URL_SAFE_NO_PAD.encode(b)))
        } else {
            None
        };
        let client = OAuthClient {
            client_id: client_id.clone(),
            client_secret,
            client_name,
            redirect_uris,
            created_at: Utc::now(),
        };
        let mut data = self.state.write().await;
        data.oauth_clients.insert(client_id, client.clone());
        self.persist_locked(&data).await?;
        Ok(client)
    }

    pub async fn issue_auth_code(&self, code: AuthCode) -> Result<String> {
        let mut b = [0u8; 24];
        OsRng.fill_bytes(&mut b);
        let raw_code = format!("dcp_code_{}", URL_SAFE_NO_PAD.encode(b));
        let mut data = self.state.write().await;
        data.auth_codes.insert(raw_code.clone(), code);
        self.persist_locked(&data).await?;
        Ok(raw_code)
    }

    pub async fn exchange_auth_code(
        &self,
        code: &str,
        code_verifier: Option<&str>,
    ) -> Result<(String, String, String)> {
        let now = Utc::now();
        // Refresh from disk so CLI changes (`dcp api create/remove`) apply immediately without restart.
        self.reload_from_disk().await;
        let mut data = self.state.write().await;
        let entry = data
            .auth_codes
            .remove(code)
            .ok_or_else(|| anyhow!("invalid authorization code"))?;
        if entry.expires_at <= now {
            self.persist_locked(&data).await?;
            return Err(anyhow!("authorization code expired"));
        }
        if let Some(challenge) = &entry.code_challenge {
            let method = entry.code_challenge_method.as_deref().unwrap_or("S256");
            if !method.eq_ignore_ascii_case("S256") {
                return Err(anyhow!("only S256 PKCE is supported"));
            }
            let verifier = code_verifier.unwrap_or("");
            if !verify_pkce_s256(verifier, challenge) {
                return Err(anyhow!("PKCE verification failed"));
            }
        }

        let mut at_bytes = [0u8; 32];
        let mut rt_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut at_bytes);
        OsRng.fill_bytes(&mut rt_bytes);
        let access_token = format!("dcp_at_{}", URL_SAFE_NO_PAD.encode(at_bytes));
        let refresh_token = format!("dcp_rt_{}", URL_SAFE_NO_PAD.encode(rt_bytes));

        data.access_tokens.push(IssuedToken {
            token_sha256: sha256_hex(&access_token),
            client_id: entry.client_id.clone(),
            scope: entry.scope.clone(),
            expires_at: now + Duration::hours(24),
        });
        data.refresh_tokens.insert(
            sha256_hex(&refresh_token),
            RefreshToken {
                client_id: entry.client_id,
                scope: entry.scope.clone(),
                expires_at: now + Duration::days(30),
            },
        );
        prune_expired(&mut data, now);
        self.persist_locked(&data).await?;
        Ok((access_token, refresh_token, entry.scope))
    }

    pub async fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<(String, String, String)> {
        let now = Utc::now();
        // Refresh from disk so CLI changes (`dcp api create/remove`) apply immediately without restart.
        self.reload_from_disk().await;
        let token_key = sha256_hex(refresh_token);
        let mut data = self.state.write().await;
        let entry = data
            .refresh_tokens
            .get(&token_key)
            .cloned()
            .ok_or_else(|| anyhow!("invalid refresh token"))?;
        if entry.expires_at <= now {
            data.refresh_tokens.remove(&token_key);
            self.persist_locked(&data).await?;
            return Err(anyhow!("refresh token expired"));
        }

        let mut at_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut at_bytes);
        let access_token = format!("dcp_at_{}", URL_SAFE_NO_PAD.encode(at_bytes));
        data.access_tokens.push(IssuedToken {
            token_sha256: sha256_hex(&access_token),
            client_id: entry.client_id,
            scope: entry.scope.clone(),
            expires_at: now + Duration::hours(24),
        });
        prune_expired(&mut data, now);
        self.persist_locked(&data).await?;
        Ok((access_token, refresh_token.to_string(), entry.scope))
    }

    pub async fn is_redirect_uri_allowed(&self, client_id: &str, redirect_uri: &str) -> bool {
        let data = self.state.read().await;
        let Some(client) = data.oauth_clients.get(client_id) else {
            return false;
        };
        client.redirect_uris.iter().any(|u| u == redirect_uri)
    }

    pub async fn list_oauth_clients(&self) -> Vec<OAuthClient> {
        let data = self.state.read().await;
        data.oauth_clients.values().cloned().collect()
    }

    pub async fn get_secrets(&self) -> ExternalOAuthSecrets {
        self.state.read().await.secrets.clone()
    }

    pub async fn update_secrets(&self, secrets: ExternalOAuthSecrets) -> Result<()> {
        let mut data = self.state.write().await;
        data.secrets = secrets;
        self.persist_locked(&data).await
    }
}

pub fn parse_ttl(spec: &str) -> Result<Option<Duration>> {
    let s = spec.trim().to_lowercase();
    if s.is_empty() || s == "never" || s == "none" {
        return Ok(None);
    }
    let (num_str, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = num_str.parse().context("invalid TTL number (e.g. 10m, 24h, 30d, never)")?;
    match unit {
        "s" => Ok(Some(Duration::seconds(n))),
        "m" => Ok(Some(Duration::minutes(n))),
        "h" => Ok(Some(Duration::hours(n))),
        "d" => Ok(Some(Duration::days(n))),
        _ => Err(anyhow!("unsupported TTL unit '{unit}' (use s, m, h, d, or never)")),
    }
}

fn scope_allows(key_scope: &str, required: Option<&str>) -> bool {
    if key_scope == "*" || key_scope == "mcp:tools" {
        return true;
    }
    match required {
        Some(req) => key_scope == req,
        None => false,
    }
}

fn prune_expired(data: &mut VaultData, now: DateTime<Utc>) {
    data.auth_codes.retain(|_, v| v.expires_at > now);
    data.refresh_tokens.retain(|_, v| v.expires_at > now);
    data.access_tokens.retain(|v| v.expires_at > now);
}

fn load_or_create_master_key(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        let raw = std::fs::read_to_string(path)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(raw.trim())
            .context("invalid base64 master.key")?;
        if bytes.len() != 32 {
            return Err(anyhow!("master.key must decode to 32 bytes"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    std::fs::write(path, URL_SAFE_NO_PAD.encode(key))?;
    restrict_file_permissions(path);
    Ok(key)
}

fn encrypt_vault(key: &[u8; 32], data: &VaultData) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("invalid AES key"))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = serde_json::to_vec(data)?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_vault(key: &[u8; 32], blob: &[u8]) -> Result<VaultData> {
    if blob.len() < 12 {
        return Err(anyhow!("vault blob truncated"));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("invalid AES key"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| anyhow!("AES-256-GCM decryption failed"))?;
    Ok(serde_json::from_slice(&plaintext)?)
}

fn hash_secret(secret: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map_err(|e| anyhow!("argon2 hash failed: {e}"))?;
    Ok(hash.to_string())
}

fn verify_secret(secret: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(secret.as_bytes(), &parsed)
        .is_ok()
}

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    constant_time_eq(&computed, challenge)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn api_key_roundtrip_and_encrypt() {
        let dir = std::env::temp_dir().join(format!("dcp_auth_test_{}", Uuid::new_v4()));
        let store = AuthStore::open(&dir).unwrap();
        let (raw, meta) = store
            .create_api_key("test".into(), "*".into(), parse_ttl("10m").unwrap())
            .await
            .unwrap();
        assert!(store.validate_token(&raw, None).await.is_some());
        assert!(store.validate_token(&raw, Some("d/app")).await.is_some());

        // Re-open from disk to prove persistence + encryption work.
        let reopened = AuthStore::open(&dir).unwrap();
        assert!(reopened.validate_token(&raw, None).await.is_some());
        assert!(reopened.revoke_api_key(&meta.id).await.unwrap());
        assert!(reopened.validate_token(&raw, None).await.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
