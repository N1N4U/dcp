pub mod audit;
pub mod config;
pub mod paths;
pub mod security;

pub use audit::{AuditEntry, AuditLog};
pub use config::{
    default_config_dir, default_config_path, default_data_dir, AuthConfig, DcpConfig,
    ProfileConfig, RouteConfig, SensitiveMode, TunnelConfig, TunnelMode, DEFAULT_ADMIN_PORT,
    DEFAULT_MCP_PORT, DEFAULT_RETRY_SECS,
};
pub use paths::{normalize_display, normalize_lexical, AccessScope, PathError};
pub use security::{
    classify_command, is_protected_delete, is_sensitive_path, redact_secrets, truncate_utf8,
    CommandCheck, CommandRisk,
};
