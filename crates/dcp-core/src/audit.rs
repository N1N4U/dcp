use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: DateTime<Utc>,
    pub event: String,
    pub tool: Option<String>,
    pub route: Option<String>,
    pub actor: Option<String>,
    pub ok: bool,
    pub detail: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub args: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("audit.jsonl"),
        }
    }

    pub async fn append(&self, entry: AuditEntry) {
        if let Some(parent) = self.path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let Ok(mut line) = serde_json::to_string(&entry) else {
            return;
        };
        line.push('\n');
        if let Ok(mut file) = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
        {
            let _ = file.write_all(line.as_bytes()).await;
        }
    }

    pub async fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let Ok(file) = tokio::fs::File::open(&self.path).await else {
            return Vec::new();
        };
        let mut lines = BufReader::new(file).lines();
        let mut entries = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                entries.push(entry);
            }
        }
        let start = entries.len().saturating_sub(limit);
        entries.into_iter().skip(start).rev().collect()
    }

    pub async fn clear_all(&self) -> anyhow::Result<usize> {
        let count = self.recent(usize::MAX).await.len();
        if self.path.exists() {
            tokio::fs::write(&self.path, "").await?;
        }
        Ok(count)
    }

    pub async fn clear_last_days(&self, days: i64) -> anyhow::Result<usize> {
        let Ok(file) = tokio::fs::File::open(&self.path).await else {
            return Ok(0);
        };
        let cutoff = Utc::now() - chrono::Duration::days(days);
        let mut lines = BufReader::new(file).lines();
        let mut kept = Vec::new();
        let mut removed = 0usize;
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                if entry.ts >= cutoff {
                    removed += 1;
                    continue;
                }
            }
            kept.push(line);
        }
        let body = if kept.is_empty() {
            String::new()
        } else {
            format!("{}\n", kept.join("\n"))
        };
        tokio::fs::write(&self.path, body).await?;
        Ok(removed)
    }
}
