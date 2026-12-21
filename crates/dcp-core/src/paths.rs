use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PathError {
    #[error("path escapes allowed workspace root: {0}")]
    EscapesRoot(String),
    #[error("invalid path: {0}")]
    Invalid(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub enum AccessScope {
    /// Default `/mcp` endpoint: starts at `home`, optionally allows other drives/partitions.
    Global {
        home: PathBuf,
        allow_all_partitions: bool,
    },
    /// Hard-jailed `/mcp/d/{slug}` endpoint: never escapes `root`, including via symlinks.
    Jailed { slug: String, root: PathBuf },
}

impl AccessScope {
    pub fn base_dir(&self) -> &Path {
        match self {
            AccessScope::Global { home, .. } => home.as_path(),
            AccessScope::Jailed { root, .. } => root.as_path(),
        }
    }

    pub fn slug(&self) -> Option<&str> {
        match self {
            AccessScope::Global { .. } => None,
            AccessScope::Jailed { slug, .. } => Some(slug.as_str()),
        }
    }

    /// Resolve a user/AI-supplied path safely under this scope.
    pub fn resolve(&self, requested: &str) -> Result<PathBuf, PathError> {
        let trimmed = requested.trim();
        let req_path = if trimmed.is_empty() || trimmed == "." {
            return Ok(self.base_dir().to_path_buf());
        } else {
            Path::new(trimmed)
        };

        match self {
            AccessScope::Global {
                home,
                allow_all_partitions,
            } => {
                let candidate = if req_path.is_absolute() {
                    if !*allow_all_partitions {
                        return ensure_within(home, req_path);
                    }
                    normalize_lexical(req_path)
                } else {
                    normalize_lexical(&home.join(req_path))
                };
                if !*allow_all_partitions {
                    return ensure_within(home, &candidate);
                }
                Ok(candidate)
            }
            AccessScope::Jailed { root, .. } => {
                let candidate = if req_path.is_absolute() {
                    req_path.to_path_buf()
                } else {
                    root.join(req_path)
                };
                ensure_within(root, &candidate)
            }
        }
    }
}

fn ensure_within(root: &Path, candidate: &Path) -> Result<PathBuf, PathError> {
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| normalize_lexical(root));

    // If the target exists, canonicalize directly to catch symlink escapes.
    let resolved = if candidate.exists() {
        std::fs::canonicalize(candidate)?
    } else {
        // Walk up to the nearest existing ancestor so new files still block symlink escapes.
        let mut ancestor = candidate;
        let mut tail = Vec::new();
        while !ancestor.exists() {
            if let Some(name) = ancestor.file_name() {
                tail.push(name.to_os_string());
            } else {
                break;
            }
            match ancestor.parent() {
                Some(parent) => ancestor = parent,
                None => break,
            }
        }
        let mut base = std::fs::canonicalize(ancestor)
            .unwrap_or_else(|_| normalize_lexical(ancestor));
        for part in tail.into_iter().rev() {
            base.push(part);
        }
        normalize_lexical(&base)
    };

    if !resolved.starts_with(&canon_root) {
        return Err(PathError::EscapesRoot(candidate.display().to_string()));
    }
    Ok(resolved)
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn normalize_display(path: &str) -> String {
    path.replace('\\', "/").trim_start_matches("./").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jailed_scope_blocks_parent_escape() {
        let dir = std::env::temp_dir().join("dcp_path_test_jail");
        let _ = std::fs::create_dir_all(&dir);
        let scope = AccessScope::Jailed {
            slug: "demo".into(),
            root: dir.clone(),
        };
        assert!(scope.resolve("../../etc/passwd").is_err());
        assert!(scope.resolve("src/main.rs").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn global_scope_allows_absolute_when_enabled() {
        let home = std::env::temp_dir();
        let scope = AccessScope::Global {
            home: home.clone(),
            allow_all_partitions: true,
        };
        let resolved = scope.resolve(&home.display().to_string()).unwrap();
        assert_eq!(resolved, normalize_lexical(&home));
    }
}
