
//! RBAC authentication and authorization for multi-user access control.
//!
//! The AuthManager maps platform user identities (Telegram ID, Discord ID, etc.)
//! to OpenFang users with roles, then enforces permission checks on actions.

use chrono::Utc;
use dashmap::DashMap;
use openfang_types::agent::UserId;
use openfang_types::config::{DashboardAccountStatus, UserConfig};
use openfang_types::error::{OpenFangError, OpenFangResult};
use rusqlite::{params, Connection};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// User roles with hierarchical permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UserRole {
    /// Read-only access — can view agent output but cannot interact.
    Viewer = 0,
    /// Standard user — can chat with agents.
    User = 1,
    /// Admin — can spawn/kill agents, install skills, view usage.
    Admin = 2,
    /// Owner — full access including user management and config changes.
    Owner = 3,
}

impl fmt::Display for UserRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UserRole::Viewer => write!(f, "viewer"),
            UserRole::User => write!(f, "user"),
            UserRole::Admin => write!(f, "admin"),
            UserRole::Owner => write!(f, "owner"),
        }
    }
}

impl UserRole {
    /// Parse a role from a string.
    pub fn from_str_role(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "owner" => UserRole::Owner,
            "admin" => UserRole::Admin,
            "viewer" => UserRole::Viewer,
            _ => UserRole::User,
        }
    }
}

/// Actions that can be authorized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Chat with an agent.
    ChatWithAgent,
    /// Spawn a new agent.
    SpawnAgent,
    /// Kill a running agent.
    KillAgent,
    /// Install a skill.
    InstallSkill,
    /// View kernel configuration.
    ViewConfig,
    /// Modify kernel configuration.
    ModifyConfig,
    /// View usage/billing data.
    ViewUsage,
    /// Manage users (create, delete, change roles).
    ManageUsers,
}

impl Action {
    /// Minimum role required for this action.
    fn required_role(&self) -> UserRole {
        match self {
            Action::ChatWithAgent => UserRole::User,
            Action::ViewConfig => UserRole::User,
            Action::ViewUsage => UserRole::Admin,
            Action::SpawnAgent => UserRole::Admin,
            Action::KillAgent => UserRole::Admin,
            Action::InstallSkill => UserRole::Admin,
            Action::ModifyConfig => UserRole::Owner,
            Action::ManageUsers => UserRole::Owner,
        }
    }
}

fn dashboard_status_to_str(status: DashboardAccountStatus) -> &'static str {
    match status {
        DashboardAccountStatus::Pending => "pending",
        DashboardAccountStatus::Approved => "approved",
        DashboardAccountStatus::Rejected => "rejected",
    }
}

fn dashboard_status_from_str(status: &str) -> DashboardAccountStatus {
    match status.trim().to_lowercase().as_str() {
        "pending" => DashboardAccountStatus::Pending,
        "rejected" => DashboardAccountStatus::Rejected,
        _ => DashboardAccountStatus::Approved,
    }
}

fn current_timestamp() -> String {
    Utc::now().to_rfc3339()
}

fn ensure_dashboard_user_schema(conn: &Connection) -> OpenFangResult<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS dashboard_users (
            name TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            channel_bindings TEXT NOT NULL DEFAULT '{}',
            api_key_hash TEXT,
            password_hash TEXT,
            dashboard_status TEXT NOT NULL DEFAULT 'approved',
            dashboard_requested_at TEXT,
            dashboard_approved_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        "#,
    )
    .map_err(|e| OpenFangError::Internal(format!("dashboard user schema init failed: {e}")))?;

    let mut existing_columns = std::collections::HashSet::new();
    let mut stmt = conn
        .prepare("PRAGMA table_info(dashboard_users)")
        .map_err(|e| OpenFangError::Internal(format!("inspect dashboard user schema failed: {e}")))?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| OpenFangError::Internal(format!("read dashboard user columns failed: {e}")))?;
    for column in columns {
        existing_columns.insert(
            column.map_err(|e| OpenFangError::Internal(format!("read dashboard user column failed: {e}")))?,
        );
    }

    for (column, ddl) in [
        ("dashboard_status", "TEXT NOT NULL DEFAULT 'approved'"),
        ("dashboard_requested_at", "TEXT"),
        ("dashboard_approved_at", "TEXT"),
    ] {
        if !existing_columns.contains(column) {
            conn.execute(
                &format!("ALTER TABLE dashboard_users ADD COLUMN {column} {ddl}"),
                [],
            )
            .map_err(|e| {
                OpenFangError::Internal(format!("migrate dashboard user column '{column}' failed: {e}"))
            })?;
        }
    }

    Ok(())
}

pub fn dashboard_db_path_for(home_dir: &Path) -> PathBuf {
    home_dir.join("data").join("openfang.db")
}

pub fn load_dashboard_users_from_db(db_path: &Path) -> OpenFangResult<Vec<UserConfig>> {
    if !db_path.exists() {
        return Ok(Vec::new());
    }
    let conn = Connection::open(db_path)
        .map_err(|e| OpenFangError::Internal(format!("open dashboard db failed: {e}")))?;
    ensure_dashboard_user_schema(&conn)?;

    let mut stmt = conn
        .prepare(
            "SELECT name, role, channel_bindings, api_key_hash, password_hash, dashboard_status, dashboard_requested_at, dashboard_approved_at FROM dashboard_users ORDER BY lower(name)",
        )
        .map_err(|e| OpenFangError::Internal(format!("prepare dashboard user query failed: {e}")))?;

    let rows = stmt
        .query_map([], |row| {
            let bindings_json: String = row.get(2)?;
            let channel_bindings: std::collections::HashMap<String, String> =
                serde_json::from_str(&bindings_json).unwrap_or_default();
            let dashboard_status = row
                .get::<_, String>(5)
                .map(|s| dashboard_status_from_str(&s))
                .unwrap_or(DashboardAccountStatus::Approved);
            Ok(UserConfig {
                name: row.get(0)?,
                role: row.get(1)?,
                channel_bindings,
                api_key_hash: row.get(3)?,
                password_hash: row.get(4)?,
                dashboard_status,
                dashboard_requested_at: row.get(6)?,
                dashboard_approved_at: row.get(7)?,
            })
        })
        .map_err(|e| OpenFangError::Internal(format!("load dashboard users failed: {e}")))?;

    let mut users = Vec::new();
    for row in rows {
        users.push(row.map_err(|e| OpenFangError::Internal(format!("read dashboard users failed: {e}")))?);
    }
    Ok(users)
}

pub fn save_dashboard_users_to_db(db_path: &Path, users: &[UserConfig]) -> OpenFangResult<()> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| OpenFangError::Internal(format!("create dashboard db dir failed: {e}")))?;
    }
    let conn = Connection::open(db_path)
        .map_err(|e| OpenFangError::Internal(format!("open dashboard db failed: {e}")))?;
    ensure_dashboard_user_schema(&conn)?;
    conn.execute_batch("BEGIN IMMEDIATE TRANSACTION;")
        .map_err(|e| OpenFangError::Internal(format!("begin dashboard user tx failed: {e}")))?;
    conn.execute("DELETE FROM dashboard_users", [])
        .map_err(|e| OpenFangError::Internal(format!("clear dashboard users failed: {e}")))?;
    let now = current_timestamp();
    for user in users {
        let bindings = serde_json::to_string(&user.channel_bindings)
            .map_err(|e| OpenFangError::Internal(format!("serialize dashboard bindings failed: {e}")))?;
        let requested_at = user.dashboard_requested_at.clone().or_else(|| Some(now.clone()));
        let approved_at = match user.dashboard_status {
            DashboardAccountStatus::Approved => user
                .dashboard_approved_at
                .clone()
                .or_else(|| Some(now.clone())),
            DashboardAccountStatus::Pending | DashboardAccountStatus::Rejected => user.dashboard_approved_at.clone(),
        };
        conn.execute(
            r#"
            INSERT INTO dashboard_users (
                name, role, channel_bindings, api_key_hash, password_hash,
                dashboard_status, dashboard_requested_at, dashboard_approved_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, datetime('now'))
            ON CONFLICT(name) DO UPDATE SET
                role = excluded.role,
                channel_bindings = excluded.channel_bindings,
                api_key_hash = excluded.api_key_hash,
                password_hash = excluded.password_hash,
                dashboard_status = excluded.dashboard_status,
                dashboard_requested_at = excluded.dashboard_requested_at,
                dashboard_approved_at = excluded.dashboard_approved_at,
                updated_at = datetime('now')
            "#,
            params![
                user.name,
                user.role,
                bindings,
                user.api_key_hash,
                user.password_hash,
                dashboard_status_to_str(user.dashboard_status),
                requested_at,
                approved_at,
            ],
        )
        .map_err(|e| OpenFangError::Internal(format!("save dashboard user failed: {e}")))?;
    }
    conn.execute_batch("COMMIT;")
        .map_err(|e| OpenFangError::Internal(format!("commit dashboard user tx failed: {e}")))?;
    Ok(())
}

/// A resolved user identity.
#[derive(Debug, Clone)]
pub struct UserIdentity {
    /// OpenFang user ID.
    pub id: UserId,
    /// Display name.
    pub name: String,
    /// Role.
    pub role: UserRole,
    /// Optional Argon2id hash used for dashboard login.
    pub dashboard_password_hash: Option<String>,
    /// Dashboard approval state.
    pub dashboard_status: DashboardAccountStatus,
}

/// Opaque dashboard session information stored server-side.
#[derive(Debug, Clone)]
pub struct DashboardSession {
    pub user_id: UserId,
    pub username: String,
    pub role: UserRole,
    pub expires_at: i64,
}

/// Server-side dashboard session store.
#[derive(Debug, Default)]
pub struct DashboardSessionStore {
    sessions: DashMap<String, DashboardSession>,
}

impl DashboardSessionStore {
    pub fn new() -> Self {
        Self {
            sessions: DashMap::new(),
        }
    }

    pub fn issue(&self, session: DashboardSession) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        self.sessions.insert(token.clone(), session);
        token
    }

    pub fn verify(&self, token: &str) -> Option<DashboardSession> {
        let entry = self.sessions.get(token)?;
        if entry.expires_at < Utc::now().timestamp() {
            drop(entry);
            self.sessions.remove(token);
            return None;
        }
        Some(entry.clone())
    }

    pub fn revoke(&self, token: &str) {
        self.sessions.remove(token);
    }
}

/// RBAC authentication and authorization manager.
pub struct AuthManager {
    /// Known users by their OpenFang user ID.
    users: DashMap<UserId, UserIdentity>,
    /// Username index: normalized username → UserId.
    user_index: DashMap<String, UserId>,
    /// Original user configs keyed by username for config file persistence.
    user_configs: DashMap<String, UserConfig>,
    /// Channel binding index: "channel_type:platform_id" → UserId.
    channel_index: DashMap<String, UserId>,
    /// Dashboard session store (opaque tokens).
    dashboard_sessions: Arc<DashboardSessionStore>,
    /// Optional SQLite file used to persist dashboard accounts.
    dashboard_db_path: Option<PathBuf>,
}

impl AuthManager {
    /// Create a new AuthManager from kernel user configuration.
    pub fn new(user_configs: &[UserConfig]) -> Self {
        Self::new_with_db(user_configs, None)
    }

    /// Create a new AuthManager and optionally persist dashboard users in SQLite.
    pub fn new_with_db(user_configs: &[UserConfig], dashboard_db_path: Option<PathBuf>) -> Self {
        let manager = Self {
            users: DashMap::new(),
            user_index: DashMap::new(),
            user_configs: DashMap::new(),
            channel_index: DashMap::new(),
            dashboard_sessions: Arc::new(DashboardSessionStore::new()),
            dashboard_db_path,
        };

        let mut loaded_users = if let Some(ref db_path) = manager.dashboard_db_path {
            load_dashboard_users_from_db(db_path).unwrap_or_default()
        } else {
            Vec::new()
        };
        if loaded_users.is_empty() {
            loaded_users = user_configs.to_vec();
            if let Some(ref db_path) = manager.dashboard_db_path {
                if !loaded_users.is_empty() {
                    let _ = save_dashboard_users_to_db(db_path, &loaded_users);
                }
            }
        }

        manager.replace_users(&loaded_users);
        manager
    }

    /// Returns the shared dashboard session store.
    pub fn dashboard_sessions(&self) -> Arc<DashboardSessionStore> {
        self.dashboard_sessions.clone()
    }

    /// Identify a user from a channel identity.
    ///
    /// Returns the OpenFang UserId if a matching channel binding exists,
    /// or None for unrecognized users.
    pub fn identify(&self, channel_type: &str, platform_id: &str) -> Option<UserId> {
        let key = format!("{channel_type}:{platform_id}");
        self.channel_index.get(&key).map(|r| *r.value())
    }

    /// Get a user's identity by their UserId.
    pub fn get_user(&self, user_id: UserId) -> Option<UserIdentity> {
        self.users.get(&user_id).map(|r| r.value().clone())
    }

    /// Get a user by username.
    pub fn get_user_by_name(&self, username: &str) -> Option<UserIdentity> {
        let user_id = self.user_index.get(username).map(|r| *r.value())?;
        self.get_user(user_id)
    }

    /// Authenticate a dashboard login attempt.
    pub fn authenticate_dashboard(&self, username: &str, password: &str) -> Option<UserIdentity> {
        let user = self.get_user_by_name(username)?;
        if user.dashboard_status != DashboardAccountStatus::Approved {
            return None;
        }
        let stored_hash = user.dashboard_password_hash.as_deref()?;
        if verify_password(password, stored_hash) {
            Some(user)
        } else {
            None
        }
    }

    /// Issue a dashboard session token for a successfully authenticated user.
    pub fn issue_dashboard_session(&self, user: &UserIdentity, ttl_hours: u64) -> String {
        let expires_at = Utc::now().timestamp() + (ttl_hours as i64 * 3600);
        self.dashboard_sessions.issue(DashboardSession {
            user_id: user.id,
            username: user.name.clone(),
            role: user.role,
            expires_at,
        })
    }

    /// Verify a dashboard session token.
    pub fn verify_dashboard_session(&self, token: &str) -> Option<UserIdentity> {
        let session = self.dashboard_sessions.verify(token)?;
        self.get_user(session.user_id).or(Some(UserIdentity {
            id: session.user_id,
            name: session.username,
            role: session.role,
            dashboard_password_hash: None,
            dashboard_status: DashboardAccountStatus::Approved,
        }))
    }

    /// Revoke a dashboard session token.
    pub fn revoke_dashboard_session(&self, token: &str) {
        self.dashboard_sessions.revoke(token);
    }

    /// Authorize a user for an action.
    ///
    /// Returns Ok(()) if the user has sufficient permissions, or AuthDenied error.
    pub fn authorize(&self, user_id: UserId, action: &Action) -> OpenFangResult<()> {
        let identity = self
            .users
            .get(&user_id)
            .ok_or_else(|| OpenFangError::AuthDenied("Unknown user".to_string()))?;

        let required = action.required_role();
        if identity.role >= required {
            Ok(())
        } else {
            Err(OpenFangError::AuthDenied(format!(
                "User '{}' (role: {}) lacks permission for {:?} (requires: {})",
                identity.name, identity.role, action, required
            )))
        }
    }

    fn replace_users(&self, user_configs: &[UserConfig]) {
        self.users.clear();
        self.user_index.clear();
        self.channel_index.clear();
        self.user_configs.clear();

        for config in user_configs {
            let user_id = UserId::new();
            let role = UserRole::from_str_role(&config.role);
            let identity = UserIdentity {
                id: user_id,
                name: config.name.clone(),
                role,
                dashboard_password_hash: config.password_hash.clone(),
                dashboard_status: config.dashboard_status,
            };

            self.users.insert(user_id, identity);
            self.user_index.insert(config.name.clone(), user_id);
            self.user_configs.insert(config.name.clone(), config.clone());
            for (channel_type, platform_id) in &config.channel_bindings {
                let key = format!("{channel_type}:{platform_id}");
                self.channel_index.insert(key, user_id);
            }
        }
    }

    /// Reload users from config after a hot reload or dashboard edit.
    pub fn reload_users(&self, user_configs: &[UserConfig]) {
        let mut users = if user_configs.is_empty() {
            if let Some(ref db_path) = self.dashboard_db_path {
                load_dashboard_users_from_db(db_path).unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            user_configs.to_vec()
        };

        if users.is_empty() {
            users = user_configs.to_vec();
        }

        self.replace_users(&users);
        if !user_configs.is_empty() {
            if let Some(ref db_path) = self.dashboard_db_path {
                let _ = save_dashboard_users_to_db(db_path, &users);
            }
        }
    }

    /// Replace all dashboard users and persist them when a SQLite backing store is available.
    pub fn set_users(&self, user_configs: Vec<UserConfig>) -> OpenFangResult<()> {
        if let Some(ref db_path) = self.dashboard_db_path {
            save_dashboard_users_to_db(db_path, &user_configs)?;
        }
        self.replace_users(&user_configs);
        Ok(())
    }

    /// Check if RBAC is configured (any users registered).
    pub fn is_enabled(&self) -> bool {
        !self.users.is_empty()
    }

    /// Get the count of registered users.
    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// List all registered users.
    pub fn list_users(&self) -> Vec<UserIdentity> {
        let mut users: Vec<UserIdentity> = self.users.iter().map(|r| r.value().clone()).collect();
        users.sort_by_key(|a| a.name.to_lowercase());
        users
    }

    /// Return a snapshot of the current user configs for persistence.
    pub fn user_configs(&self) -> Vec<UserConfig> {
        let mut users: Vec<UserConfig> = self.user_configs.iter().map(|r| r.value().clone()).collect();
        users.sort_by_key(|a| a.name.to_lowercase());
        users
    }
}

fn verify_password(password: &str, stored_hash: &str) -> bool {
    use argon2::{password_hash::PasswordHash, Argon2, PasswordVerifier};
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn hash_password(password: &str) -> String {
        use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
        let salt = SaltString::generate(&mut rand::thread_rng());
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .expect("hashing should not fail")
            .to_string()
    }

    fn test_configs() -> Vec<UserConfig> {
        vec![
            UserConfig {
                name: "Alice".to_string(),
                role: "owner".to_string(),
                channel_bindings: {
                    let mut m = HashMap::new();
                    m.insert("telegram".to_string(), "123456".to_string());
                    m.insert("discord".to_string(), "987654".to_string());
                    m
                },
                api_key_hash: None,
                password_hash: Some(hash_password("alice-password")),
                ..Default::default()
            },
            UserConfig {
                name: "Guest".to_string(),
                role: "user".to_string(),
                channel_bindings: {
                    let mut m = HashMap::new();
                    m.insert("telegram".to_string(), "999999".to_string());
                    m
                },
                api_key_hash: None,
                password_hash: Some(hash_password("guest-password")),
                ..Default::default()
            },
            UserConfig {
                name: "ReadOnly".to_string(),
                role: "viewer".to_string(),
                channel_bindings: HashMap::new(),
                api_key_hash: None,
                password_hash: Some(hash_password("viewer-password")),
                ..Default::default()
            },
        ]
    }

    #[test]
    fn test_user_registration() {
        let manager = AuthManager::new(&test_configs());
        assert!(manager.is_enabled());
        assert_eq!(manager.user_count(), 3);
    }

    #[test]
    fn test_identify_from_channel() {
        let manager = AuthManager::new(&test_configs());

        let owner_tg = manager.identify("telegram", "123456");
        assert!(owner_tg.is_some());

        let owner_dc = manager.identify("discord", "987654");
        assert!(owner_dc.is_some());

        assert_eq!(owner_tg.unwrap(), owner_dc.unwrap());

        assert!(manager.identify("telegram", "unknown").is_none());
    }

    #[test]
    fn test_owner_can_do_everything() {
        let manager = AuthManager::new(&test_configs());
        let owner_id = manager.identify("telegram", "123456").unwrap();

        assert!(manager.authorize(owner_id, &Action::ChatWithAgent).is_ok());
        assert!(manager.authorize(owner_id, &Action::SpawnAgent).is_ok());
        assert!(manager.authorize(owner_id, &Action::KillAgent).is_ok());
        assert!(manager.authorize(owner_id, &Action::ManageUsers).is_ok());
        assert!(manager.authorize(owner_id, &Action::ModifyConfig).is_ok());
    }

    #[test]
    fn test_user_limited_access() {
        let manager = AuthManager::new(&test_configs());
        let guest_id = manager.identify("telegram", "999999").unwrap();

        assert!(manager.authorize(guest_id, &Action::ChatWithAgent).is_ok());
        assert!(manager.authorize(guest_id, &Action::ViewConfig).is_ok());

        assert!(manager.authorize(guest_id, &Action::SpawnAgent).is_err());
        assert!(manager.authorize(guest_id, &Action::KillAgent).is_err());
        assert!(manager.authorize(guest_id, &Action::ManageUsers).is_err());
    }

    #[test]
    fn test_viewer_read_only() {
        let manager = AuthManager::new(&test_configs());
        let users = manager.list_users();
        let viewer = users.iter().find(|u| u.name == "ReadOnly").unwrap();

        assert!(manager
            .authorize(viewer.id, &Action::ChatWithAgent)
            .is_err());
    }

    #[test]
    fn test_unknown_user_denied() {
        let manager = AuthManager::new(&test_configs());
        let fake_id = UserId::new();
        assert!(manager.authorize(fake_id, &Action::ChatWithAgent).is_err());
    }

    #[test]
    fn test_no_users_means_disabled() {
        let manager = AuthManager::new(&[]);
        assert!(!manager.is_enabled());
        assert_eq!(manager.user_count(), 0);
    }

    #[test]
    fn test_role_parsing() {
        assert_eq!(UserRole::from_str_role("owner"), UserRole::Owner);
        assert_eq!(UserRole::from_str_role("admin"), UserRole::Admin);
        assert_eq!(UserRole::from_str_role("viewer"), UserRole::Viewer);
        assert_eq!(UserRole::from_str_role("user"), UserRole::User);
        assert_eq!(UserRole::from_str_role("OWNER"), UserRole::Owner);
        assert_eq!(UserRole::from_str_role("unknown"), UserRole::User);
    }

    #[test]
    fn test_dashboard_login_and_session_roundtrip() {
        let manager = AuthManager::new(&test_configs());
        let user = manager
            .authenticate_dashboard("Alice", "alice-password")
            .expect("dashboard login should succeed");
        let token = manager.issue_dashboard_session(&user, 1);
        let verified = manager
            .verify_dashboard_session(&token)
            .expect("session should verify");
        assert_eq!(verified.name, "Alice");
        assert_eq!(verified.role, UserRole::Owner);
    }
}
