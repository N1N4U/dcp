use crate::config::SensitiveMode;
use crate::paths::normalize_display;
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

const SENSITIVE_BASENAMES: &[&str] = &[
    "credentials.json",
    "secrets.json",
    "service-account.json",
    "id_rsa",
    "id_ed25519",
    "id_dsa",
    "master.key",
];

const SENSITIVE_EXTENSIONS: &[&str] = &["pem", "key", "p12", "pfx", "keystore", "jks"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRisk {
    Safe,
    AllowInTurbo,
    Block,
}

#[derive(Debug, Clone)]
pub struct CommandCheck {
    pub risk: CommandRisk,
    pub reason: Option<String>,
}

pub fn is_sensitive_path(path: &str) -> bool {
    let normalized = normalize_display(path).to_lowercase();
    let base = Path::new(&normalized)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if base == ".env" || base.starts_with(".env.") {
        return true;
    }
    if SENSITIVE_BASENAMES.contains(&base) {
        return true;
    }
    if let Some(ext) = Path::new(base).extension().and_then(|s| s.to_str()) {
        if SENSITIVE_EXTENSIONS.contains(&ext) {
            return true;
        }
    }
    let patterns = [
        ".git/config",
        ".docker/config.json",
        "/.ssh/",
        "secrets/",
        "credentials/",
    ];
    patterns.iter().any(|p| normalized.contains(p)) || normalized.starts_with(".ssh/")
}

pub fn is_protected_delete(path: &str, mode: SensitiveMode) -> bool {
    if mode == SensitiveMode::Idc {
        return false;
    }
    let normalized = normalize_display(path).to_lowercase();
    normalized == ".git"
        || normalized.starts_with(".git/")
        || normalized.ends_with("/.git")
        || normalized.contains("/.git/")
}

pub fn classify_command(command: &str, mode: SensitiveMode) -> CommandCheck {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return CommandCheck {
            risk: CommandRisk::Block,
            reason: Some("Empty command".into()),
        };
    }

    // In `idc` mode, user explicitly asked for unrestricted power (auth still enforced).
    if mode == SensitiveMode::Idc {
        return CommandCheck {
            risk: CommandRisk::AllowInTurbo,
            reason: None,
        };
    }

    static BLOCK_RES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let blocks = BLOCK_RES.get_or_init(|| {
        vec![
            (
                Regex::new(r"(?i)169\.254\.169\.254|metadata\.google\.internal").unwrap(),
                "Cloud metadata endpoints are blocked in strict mode.",
            ),
            (
                Regex::new(r"(?i)\b(printenv|Get-ChildItem\s+Env:|gci\s+env:)\b|^\s*env\s*$").unwrap(),
                "Dumping environment variables is blocked in strict mode.",
            ),
            (
                Regex::new(r"(?i)\brm\s+-rf\s+/\s*$|\bformat\s+[a-z]:|\bdiskpart\b").unwrap(),
                "Destructive system-wide command is blocked in strict mode.",
            ),
            (
                Regex::new(r"(?i)\b(cat|type|Get-Content|gc)\s+[^\s|&;]*\.env\b").unwrap(),
                "Reading .env via shell is blocked in strict mode.",
            ),
        ]
    });

    for (re, reason) in blocks {
        if re.is_match(trimmed) {
            return CommandCheck {
                risk: CommandRisk::Block,
                reason: Some((*reason).to_string()),
            };
        }
    }

    CommandCheck {
        risk: CommandRisk::AllowInTurbo,
        reason: None,
    }
}

pub fn redact_secrets(text: &str) -> String {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            Regex::new(r"\b(sk-[a-zA-Z0-9]{20,})\b").unwrap(),
            Regex::new(r"\b(ghp_[a-zA-Z0-9]{20,})\b").unwrap(),
            Regex::new(r"\b(gho_[a-zA-Z0-9]{20,})\b").unwrap(),
            Regex::new(r"\b(xox[baprs]-[a-zA-Z0-9-]{10,})\b").unwrap(),
            Regex::new(r"\b(AKIA[0-9A-Z]{16})\b").unwrap(),
            Regex::new(r"\b(dcp[-_][a-zA-Z0-9_-]{20,})\b").unwrap(),
            Regex::new(r"(?i)Bearer\s+[a-zA-Z0-9._~+/=-]+").unwrap(),
            Regex::new(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*\S+")
                .unwrap(),
        ]
    });

    let mut out = text.to_string();
    for re in patterns {
        out = re.replace_all(&out, "[REDACTED]").to_string();
    }
    out
}

pub fn truncate_utf8(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    (format!("{}\n… [truncated]", &text[..end]), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_detection_works() {
        assert!(is_sensitive_path(".env"));
        assert!(is_sensitive_path("apps/api/.env.local"));
        assert!(is_sensitive_path(".ssh/id_ed25519"));
        assert!(!is_sensitive_path("src/main.rs"));
    }

    #[test]
    fn idc_mode_allows_strict_blocked_command() {
        assert_eq!(
            classify_command("printenv", SensitiveMode::Strict).risk,
            CommandRisk::Block
        );
        assert_eq!(
            classify_command("printenv", SensitiveMode::Idc).risk,
            CommandRisk::AllowInTurbo
        );
    }
}
