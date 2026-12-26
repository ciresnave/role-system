//! Database storage backend for the role system.

#[cfg(feature = "database")]
use crate::{
    error::{Error, Result},
    role::Role,
    storage::Storage,
};

#[cfg(not(feature = "database"))]
use crate::error::Error;

#[cfg(feature = "database")]
use sqlx::{PgPool, Row};

#[cfg(feature = "database")]
/// PostgreSQL storage backend for the role system.
pub struct DatabaseStorage {
    pool: PgPool,
    table_prefix: String,
}

/// Advisory-lock key serialising schema creation across processes and connections.
#[cfg(feature = "database")]
const SCHEMA_LOCK_KEY: i64 = 0x524f_4c45_5359_5301;

/// Check that a table prefix is safe to splice into SQL identifiers.
///
/// This is what makes the `sqlx::AssertSqlSafe` wrappers below sound: every dynamic SQL string
/// in this module is built from literals plus a table name derived from a validated prefix.
#[cfg(feature = "database")]
fn validate_table_prefix(prefix: &str) -> Result<()> {
    let valid = !prefix.is_empty()
        && prefix.len() <= 32
        && !prefix.starts_with(|c: char| c.is_ascii_digit())
        && prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(Error::Storage(format!(
            "Invalid table prefix {prefix:?}: use 1-32 ASCII letters, digits or underscores, not starting with a digit"
        )))
    }
}

#[cfg(feature = "database")]
impl DatabaseStorage {
    /// Create a new database storage backend.
    pub async fn new(database_url: &str) -> Result<Self> {
        let pool = PgPool::connect(database_url)
            .await
            .map_err(|e| Error::Storage(format!("Database connection failed: {}", e)))?;

        let storage = Self {
            pool,
            table_prefix: "rbac_".to_string(),
        };

        // Initialize database schema
        storage.initialize_schema().await?;

        Ok(storage)
    }

    /// Create a new database storage backend with custom table prefix.
    ///
    /// The prefix is interpolated into SQL identifiers, so it must be 1-32 ASCII letters,
    /// digits or underscores and must not start with a digit; anything else is rejected.
    pub async fn new_with_prefix(database_url: &str, table_prefix: String) -> Result<Self> {
        validate_table_prefix(&table_prefix)?;
        let pool = PgPool::connect(database_url)
            .await
            .map_err(|e| Error::Storage(format!("Database connection failed: {}", e)))?;

        let storage = Self { pool, table_prefix };

        // Initialize database schema
        storage.initialize_schema().await?;

        Ok(storage)
    }

    /// Initialize the database schema.
    async fn initialize_schema(&self) -> Result<()> {
        let roles_table = format!("{}roles", self.table_prefix);
        let role_permissions_table = format!("{}role_permissions", self.table_prefix);
        let subjects_table = format!("{}subjects", self.table_prefix);
        let subject_roles_table = format!("{}subject_roles", self.table_prefix);

        // Create roles table
        let create_roles = format!(
            r#"
            CREATE TABLE IF NOT EXISTS {} (
                name VARCHAR(255) PRIMARY KEY,
                description TEXT,
                active BOOLEAN NOT NULL DEFAULT true,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
            )
            "#,
            roles_table
        );

        // Create role permissions table
        let create_role_permissions = format!(
            r#"
            CREATE TABLE IF NOT EXISTS {} (
                id SERIAL PRIMARY KEY,
                role_name VARCHAR(255) NOT NULL REFERENCES {}(name) ON DELETE CASCADE,
                action VARCHAR(255) NOT NULL,
                resource_type VARCHAR(255) NOT NULL,
                instance_id VARCHAR(255),
                condition_json JSONB,
                negated BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                UNIQUE(role_name, action, resource_type, instance_id)
            )
            "#,
            role_permissions_table, roles_table
        );

        // Create subjects table
        let create_subjects = format!(
            r#"
            CREATE TABLE IF NOT EXISTS {} (
                id VARCHAR(255) PRIMARY KEY,
                subject_type VARCHAR(50) NOT NULL,
                display_name VARCHAR(255),
                metadata JSONB,
                created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
            )
            "#,
            subjects_table
        );

        // Create subject roles table
        let create_subject_roles = format!(
            r#"
            CREATE TABLE IF NOT EXISTS {} (
                id SERIAL PRIMARY KEY,
                subject_id VARCHAR(255) NOT NULL REFERENCES {}(id) ON DELETE CASCADE,
                role_name VARCHAR(255) NOT NULL REFERENCES {}(name) ON DELETE CASCADE,
                assigned_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
                assigned_by VARCHAR(255),
                UNIQUE(subject_id, role_name)
            )
            "#,
            subject_roles_table, subjects_table, roles_table
        );

        // Execute schema creation in one transaction under an advisory lock: concurrent
        // `CREATE TABLE IF NOT EXISTS` calls race inside PostgreSQL and one of them fails with
        // a duplicate-key error on `pg_type`, so initialisers take turns.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Error::Storage(format!("Failed to start transaction: {}", e)))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SCHEMA_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::Storage(format!("Failed to lock schema creation: {}", e)))?;

        sqlx::query(sqlx::AssertSqlSafe(create_roles.as_str()))
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::Storage(format!("Failed to create roles table: {}", e)))?;

        sqlx::query(sqlx::AssertSqlSafe(create_role_permissions.as_str()))
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                Error::Storage(format!("Failed to create role_permissions table: {}", e))
            })?;

        // Tables made before deny rules existed lack the column; without it a stored deny
        // would load back as a grant.
        let add_negated = format!(
            "ALTER TABLE {} ADD COLUMN IF NOT EXISTS negated BOOLEAN NOT NULL DEFAULT FALSE",
            self.role_permissions_table()
        );
        sqlx::query(sqlx::AssertSqlSafe(add_negated.as_str()))
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::Storage(format!("Failed to add negated column: {}", e)))?;

        sqlx::query(sqlx::AssertSqlSafe(create_subjects.as_str()))
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::Storage(format!("Failed to create subjects table: {}", e)))?;

        sqlx::query(sqlx::AssertSqlSafe(create_subject_roles.as_str()))
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::Storage(format!("Failed to create subject_roles table: {}", e)))?;

        tx.commit()
            .await
            .map_err(|e| Error::Storage(format!("Failed to commit schema creation: {}", e)))?;

        Ok(())
    }

    /// Get the roles table name.
    fn roles_table(&self) -> String {
        format!("{}roles", self.table_prefix)
    }

    /// Get the role permissions table name.
    fn role_permissions_table(&self) -> String {
        format!("{}role_permissions", self.table_prefix)
    }

    /// Get the subjects table name.
    #[allow(dead_code)]
    fn subjects_table(&self) -> String {
        format!("{}subjects", self.table_prefix)
    }

    /// Get the subject roles table name.
    #[allow(dead_code)]
    fn subject_roles_table(&self) -> String {
        format!("{}subject_roles", self.table_prefix)
    }

    /// Store role permissions in the database.
    async fn store_role_permissions(
        &self,
        conn: &mut sqlx::PgConnection,
        role_name: &str,
        role: &Role,
    ) -> Result<()> {
        let table = self.role_permissions_table();

        // A condition is a closure and is not stored; storing the rule without it would load
        // back as an unconditional one.
        if role
            .permissions()
            .permissions()
            .iter()
            .any(|p| p.has_condition())
        {
            return Err(Error::Storage(format!(
                "role '{}' has a conditional permission, which cannot be stored",
                role_name
            )));
        }

        // Delete existing permissions for this role
        let delete_query = format!("DELETE FROM {} WHERE role_name = $1", table);
        sqlx::query(sqlx::AssertSqlSafe(delete_query.as_str()))
            .bind(role_name)
            .execute(&mut *conn)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete old permissions: {}", e)))?;

        // Insert new permissions
        for permission in role.permissions().permissions() {
            let insert_query = format!(
                "INSERT INTO {} (role_name, action, resource_type, instance_id, negated) VALUES ($1, $2, $3, $4, $5)",
                table
            );

            sqlx::query(sqlx::AssertSqlSafe(insert_query.as_str()))
                .bind(role_name)
                .bind(permission.action())
                .bind(permission.resource_type())
                .bind(permission.instance())
                .bind(permission.is_deny())
                .execute(&mut *conn)
                .await
                .map_err(|e| Error::Storage(format!("Failed to insert permission: {}", e)))?;
        }

        Ok(())
    }

    /// Load role permissions from the database.
    async fn load_role_permissions(
        &self,
        role_name: &str,
    ) -> Result<Vec<crate::permission::Permission>> {
        let table = self.role_permissions_table();
        let query = format!(
            "SELECT action, resource_type, instance_id, negated FROM {} WHERE role_name = $1",
            table
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
            .bind(role_name)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to load permissions: {}", e)))?;

        let mut permissions = Vec::new();
        for row in rows {
            let action: String = row.get("action");
            let resource_type: String = row.get("resource_type");
            let instance_id: Option<String> = row.get("instance_id");

            let negated: bool = row.get("negated");

            let permission = match (instance_id, negated) {
                (Some(instance), false) => {
                    crate::permission::Permission::with_instance(action, resource_type, instance)
                }
                (Some(instance), true) => {
                    crate::permission::Permission::deny_instance(action, resource_type, instance)
                }
                (None, false) => crate::permission::Permission::new(action, resource_type),
                (None, true) => crate::permission::Permission::deny(action, resource_type),
            };

            permissions.push(permission);
        }

        Ok(permissions)
    }

    /// Store a role in the database (async implementation).
    pub async fn store_role_async(&mut self, role: Role) -> Result<()> {
        let roles_table = self.roles_table();

        // Start a transaction
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Error::Storage(format!("Failed to start transaction: {}", e)))?;

        // Insert or update role
        let upsert_query = format!(
            r#"
            INSERT INTO {} (name, description, active, updated_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (name) DO UPDATE SET
                description = EXCLUDED.description,
                active = EXCLUDED.active,
                updated_at = NOW()
            "#,
            roles_table
        );

        sqlx::query(sqlx::AssertSqlSafe(upsert_query.as_str()))
            .bind(role.name())
            .bind(role.description())
            .bind(role.is_active())
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::Storage(format!("Failed to store role: {}", e)))?;

        // Store permissions
        // Use the transaction's connection: the role row is not visible to other connections
        // until commit, so inserting its permissions through the pool violates the foreign key.
        self.store_role_permissions(&mut tx, role.name(), &role)
            .await?;

        // Commit transaction
        tx.commit()
            .await
            .map_err(|e| Error::Storage(format!("Failed to commit transaction: {}", e)))?;

        Ok(())
    }

    /// Get a role from the database (async implementation).
    pub async fn get_role_async(&self, name: &str) -> Result<Option<Role>> {
        let roles_table = self.roles_table();
        let query = format!(
            "SELECT name, description, active FROM {} WHERE name = $1 AND active = true",
            roles_table
        );

        let row = sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to get role: {}", e)))?;

        if let Some(row) = row {
            let role_name: String = row.get("name");
            let description: Option<String> = row.get("description");
            let is_active: bool = row.get("active");

            let mut role = Role::new(role_name);
            if let Some(desc) = description {
                role = role.with_description(desc);
            }
            if !is_active {
                role = role.deactivate();
            }

            // Load permissions
            let permissions = self.load_role_permissions(name).await?;
            for permission in permissions {
                role = role.add_permission(permission);
            }

            Ok(Some(role))
        } else {
            Ok(None)
        }
    }

    /// Delete a role from the database (async implementation).
    pub async fn delete_role_async(&mut self, name: &str) -> Result<bool> {
        let roles_table = self.roles_table();

        // Soft delete by setting active = false
        let update_query = format!(
            "UPDATE {} SET active = false, updated_at = NOW() WHERE name = $1 AND active = true",
            roles_table
        );

        let result = sqlx::query(sqlx::AssertSqlSafe(update_query.as_str()))
            .bind(name)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to delete role: {}", e)))?;

        Ok(result.rows_affected() > 0)
    }

    /// Check if a role exists in the database (async implementation).
    pub async fn role_exists_async(&self, name: &str) -> Result<bool> {
        let roles_table = self.roles_table();
        let query = format!(
            "SELECT 1 FROM {} WHERE name = $1 AND active = true LIMIT 1",
            roles_table
        );

        let row = sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to check role existence: {}", e)))?;

        Ok(row.is_some())
    }

    /// List all roles in the database (async implementation).
    pub async fn list_roles_async(&self) -> Result<Vec<String>> {
        let roles_table = self.roles_table();
        let query = format!(
            "SELECT name FROM {} WHERE active = true ORDER BY name",
            roles_table
        );

        let rows = sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to list roles: {}", e)))?;

        let roles: Vec<String> = rows.into_iter().map(|row| row.get("name")).collect();
        Ok(roles)
    }

    /// Get the number of roles in the database (async implementation).
    pub async fn role_count_async(&self) -> Result<usize> {
        let roles_table = self.roles_table();
        let query = format!(
            "SELECT COUNT(*) as count FROM {} WHERE active = true",
            roles_table
        );

        let row = sqlx::query(sqlx::AssertSqlSafe(query.as_str()))
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to count roles: {}", e)))?;

        let count: i64 = row.get("count");
        Ok(count as usize)
    }
}

#[cfg(feature = "database")]
impl Storage for DatabaseStorage {
    fn store_role(&mut self, _role: Role) -> Result<()> {
        Err(Error::Storage(
            "Use store_role_async for database storage".to_string(),
        ))
    }

    fn get_role(&self, _name: &str) -> Result<Option<Role>> {
        Err(Error::Storage(
            "Use get_role_async for database storage".to_string(),
        ))
    }

    fn role_exists(&self, _name: &str) -> Result<bool> {
        Err(Error::Storage(
            "Use role_exists_async for database storage".to_string(),
        ))
    }

    fn delete_role(&mut self, _name: &str) -> Result<bool> {
        Err(Error::Storage(
            "Use delete_role_async for database storage".to_string(),
        ))
    }

    fn list_roles(&self) -> Result<Vec<String>> {
        Err(Error::Storage(
            "Use list_roles_async for database storage".to_string(),
        ))
    }

    fn update_role(&mut self, role: Role) -> Result<()> {
        // For database storage, update is the same as store
        self.store_role(role)
    }

    fn role_count(&self) -> usize {
        // For database storage, this should use the async method
        // Return 0 as a placeholder since we can't use async here
        0
    }
}

#[cfg(feature = "database")]
impl DatabaseStorage {
    /// Perform a health check on the database connection.
    pub async fn health_check(&self) -> Result<bool> {
        let result = sqlx::query("SELECT 1").fetch_optional(&self.pool).await;

        match result {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(_) => Ok(false),
        }
    }

    /// Get database connection statistics.
    pub fn connection_stats(&self) -> DatabaseStats {
        DatabaseStats {
            active_connections: self.pool.size() as usize,
            idle_connections: self.pool.num_idle(),
            max_connections: self.pool.options().get_max_connections() as usize,
        }
    }

    /// Close all database connections.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(feature = "database")]
/// Database connection statistics.
#[derive(Debug, Clone)]
pub struct DatabaseStats {
    pub active_connections: usize,
    pub idle_connections: usize,
    pub max_connections: usize,
}

#[cfg(not(feature = "database"))]
/// Placeholder when database feature is not enabled.
pub struct DatabaseStorage;

#[cfg(not(feature = "database"))]
impl DatabaseStorage {
    /// Create a new database storage (disabled).
    pub async fn new(_database_url: &str) -> std::result::Result<Self, Error> {
        Err(Error::Storage(
            "Database storage not available. Enable 'database' feature.".to_string(),
        ))
    }
}

#[cfg(all(test, feature = "database"))]
mod tests {
    use super::*;
    use crate::{permission::Permission, role::Role};

    // Note: These tests require a running PostgreSQL database
    // and the DATABASE_URL environment variable to be set (CI starts a Postgres service
    // container for them)

    async fn setup_test_db() -> DatabaseStorage {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://postgres:password@localhost/rbac_test".to_string());

        DatabaseStorage::new(&database_url)
            .await
            .expect("Failed to setup test database")
    }

    /// Pins what the README says: the synchronous `Storage` methods of `DatabaseStorage`
    /// return an error (use the `*_async` methods). Needs no server: the pool is lazy.
    #[tokio::test]
    async fn sync_storage_methods_return_err_and_do_not_touch_the_database() {
        let mut storage = DatabaseStorage {
            pool: PgPool::connect_lazy("postgresql://nobody:none@127.0.0.1:1/none")
                .expect("lazy pool"),
            table_prefix: "rbac_".to_string(),
        };
        let role = Role::new("r");
        assert!(Storage::store_role(&mut storage, role.clone()).is_err());
        assert!(Storage::get_role(&storage, "r").is_err());
        assert!(Storage::role_exists(&storage, "r").is_err());
        assert!(Storage::delete_role(&mut storage, "r").is_err());
        assert!(Storage::list_roles(&storage).is_err());
        assert!(Storage::update_role(&mut storage, role).is_err());
        assert_eq!(Storage::role_count(&storage), 0);
    }

    #[tokio::test]
    async fn test_database_storage_role_operations() {
        let mut storage = setup_test_db().await;

        let role = Role::new("test_role")
            .with_description("Test role for database storage")
            .add_permission(Permission::new("read", "documents"))
            .add_permission(Permission::new("write", "documents"));

        // Store role
        storage.store_role_async(role.clone()).await.unwrap();

        // Check existence
        assert!(storage.role_exists_async("test_role").await.unwrap());

        // Get role
        let retrieved = storage.get_role_async("test_role").await.unwrap().unwrap();
        assert_eq!(retrieved.name(), "test_role");
        assert_eq!(
            retrieved.description(),
            Some("Test role for database storage")
        );
        assert_eq!(retrieved.permissions().permissions().len(), 2);

        // List roles
        let roles = storage.list_roles_async().await.unwrap();
        assert!(roles.contains(&"test_role".to_string()));

        // Delete role
        assert!(storage.delete_role_async("test_role").await.unwrap());
        assert!(!storage.role_exists_async("test_role").await.unwrap());
    }

    #[tokio::test]
    async fn deny_rules_round_trip_and_conditions_are_refused() {
        let mut storage = setup_test_db().await;

        let role = Role::new("deny_role")
            .add_permission(Permission::new("*", "system"))
            .add_permission(Permission::deny("shutdown", "system"));
        storage.store_role_async(role).await.unwrap();
        let loaded = storage.get_role_async("deny_role").await.unwrap().unwrap();
        let ctx = std::collections::HashMap::new();
        assert!(!loaded.has_permission("shutdown", "system", &ctx));
        assert!(loaded.has_permission("read", "system", &ctx));

        // A condition cannot be stored, so storing it must fail instead of loading back
        // as an unconditional grant.
        let conditional = Role::new("cond_role").add_permission(Permission::with_condition(
            "read",
            "docs",
            |_| false,
        ));
        assert!(storage.store_role_async(conditional).await.is_err());
        assert!(!storage.role_exists_async("cond_role").await.unwrap());

        storage.delete_role_async("deny_role").await.unwrap();
    }

    #[tokio::test]
    async fn test_database_health_check() {
        let storage = setup_test_db().await;
        assert!(storage.health_check().await.unwrap());
    }

    #[test]
    fn table_prefix_validation() {
        for ok in ["rbac_", "a", "App_1_", &"x".repeat(32)] {
            assert!(validate_table_prefix(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "1abc",
            "a b",
            "a;DROP TABLE x;--",
            "a\"b",
            "a-b",
            "é",
            &"x".repeat(33),
        ] {
            assert!(validate_table_prefix(bad).is_err(), "{bad:?}");
        }
    }
}
