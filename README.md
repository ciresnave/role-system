# Role System

A flexible and powerful role-based access control (RBAC) library for Rust applications.

[![Crates.io](https://img.shields.io/crates/v/role-system.svg)](https://crates.io/crates/role-system)
[![Documentation](https://docs.rs/role-system/badge.svg)](https://docs.rs/role-system)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](https://github.com/ciresnave/role-system)
[![Security Audit](https://github.com/ciresnave/role-system/actions/workflows/audit.yml/badge.svg)](https://github.com/ciresnave/role-system/actions/workflows/audit.yml)
[![CI](https://github.com/ciresnave/role-system/actions/workflows/ci.yml/badge.svg)](https://github.com/ciresnave/role-system/actions/workflows/ci.yml)
[![Coverage](https://codecov.io/gh/ciresnave/role-system/branch/main/graph/badge.svg)](https://codecov.io/gh/ciresnave/role-system)

🚀 Production-ready RBAC system with hierarchical roles, conditional permissions, and async support.

## Features

✨ **Core Features**

- Hierarchical Roles with inheritance
- Subject types: user, group, service, device, custom
- Fine-grained Permissions with wildcards
- Dynamic Role Management and elevation
- Context-based Conditional Permissions
- Shared state in concurrent maps; permission checks take `&self`

🔒 **Security**

- Fail-safe Default Deny
- Audit logging through the `log` crate (see Audit logging below)
- Validation of permission strings (see Permissions below)
- Security-first Design

⚡ **Performance**

- Built-in Permission Caching
- Concurrent maps (`DashMap`) for shared state
- Pattern matching on whole-field `*` wildcards (see Permissions below)
- [Detailed Performance Analysis](https://github.com/ciresnave/role-system/blob/main/PERFORMANCE.md)

🔧 **Integration**

- [Middleware Examples](https://github.com/ciresnave/role-system/tree/main/examples/middleware) (actix-web, axum, rocket, warp; in the repository, not in the published crate)
- [Web Framework Examples](https://github.com/ciresnave/role-system/tree/main/examples/web-frameworks) (older actix, axum and rocket sketches; not built by CI)
- Storage backends: in-memory and JSON file, plus your own (a PostgreSQL `DatabaseStorage` exists but cannot back a `RoleSystem` directly; see Storage Backends)
- Async/Await Support
- Custom Storage Adapters

📚 **Documentation**

- [API documentation on docs.rs](https://docs.rs/role-system)
- [Versioning Policy](https://github.com/ciresnave/role-system/blob/main/VERSIONING.md) and [Changelog](https://github.com/ciresnave/role-system/blob/main/CHANGELOG.md) (2.0 moved date handling from `chrono` to `jiff`; `role_system::jiff` is re-exported)
- [Security Policy](https://github.com/ciresnave/role-system/blob/main/SECURITY.md)
- [Contributing Guide](https://github.com/ciresnave/role-system/blob/main/CONTRIBUTING.md)

## Quick Start

Add this to your `Cargo.toml`:

```toml
[dependencies]
role-system = "2.0"
```

### ⚡ 5-Minute Integration

For web applications, the [middleware examples](https://github.com/ciresnave/role-system/tree/main/examples/middleware) show how to wire the role system into popular frameworks. They live in the repository (clone it or browse on GitHub; they are not part of the published crate), and each one is a complete program you adapt:

- **[Actix Web](https://github.com/ciresnave/role-system/blob/main/examples/middleware/actix_middleware.rs)** - Custom middleware with Transform trait
- **[Axum](https://github.com/ciresnave/role-system/blob/main/examples/middleware/axum_middleware.rs)** - Type-safe extractors and layers  
- **[Rocket](https://github.com/ciresnave/role-system/blob/main/examples/middleware/rocket_middleware.rs)** - Request guards and fairings
- **[Warp](https://github.com/ciresnave/role-system/blob/main/examples/middleware/warp_middleware.rs)** - Filter-based authorization

Each example decodes a JWT, maps its claims to a `Subject`, checks permissions, and returns error responses.

### Basic Example

```rust
use role_system::{RoleSystem, Role, Permission, Subject, Resource};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize the role system
    let mut role_system = RoleSystem::new();
    
    // Define permissions
    let read_docs = Permission::new("read", "documents");
    let write_docs = Permission::new("write", "documents");
    
    // Define roles with permissions
    let reader = Role::new("reader").add_permission(read_docs.clone());
    let writer = Role::new("writer")
        .add_permission(read_docs.clone())
        .add_permission(write_docs.clone());
    
    // Register roles
    role_system.register_role(reader)?;
    role_system.register_role(writer)?;
    
    // Create hierarchical roles (writer inherits from reader)
    role_system.add_role_inheritance("writer", "reader")?;
    
    // Assign roles to subjects
    let user = Subject::new("user1");
    role_system.assign_role(&user, "reader")?;
    
    // Check permissions
    let document = Resource::new("doc1", "documents");
    let can_read = role_system.check_permission(&user, "read", &document)?;
    let can_write = role_system.check_permission(&user, "write", &document)?;
    
    println!("User can read: {}", can_read);   // true
    println!("User can write: {}", can_write); // false
    
    Ok(())
}
```

### Advanced Example with Conditional Permissions

```rust
use role_system::{RoleSystem, Role, Permission, Subject, Resource};
use std::collections::HashMap;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut role_system = RoleSystem::new();
    
    // Create a conditional permission that only works during business hours
    let conditional_print = Permission::with_condition("print", "documents", |context| {
        context.get("time") == Some(&"business_hours".to_string()) && 
        context.get("location") == Some(&"office".to_string())
    });
    
    let office_worker = Role::new("office_worker")
        .add_permission(Permission::new("read", "documents"))
        .add_permission(conditional_print);
    
    role_system.register_role(office_worker)?;
    
    let user = Subject::new("employee1");
    role_system.assign_role(&user, "office_worker")?;
    
    let document = Resource::new("report.pdf", "documents");
    
    // Create context
    let mut context = HashMap::new();
    context.insert("time".to_string(), "business_hours".to_string());
    context.insert("location".to_string(), "office".to_string());
    
    // Check permission with context
    let can_print = role_system.check_permission_with_context(
        &user, "print", &document, &context
    )?;
    
    println!("Can print during business hours at office: {}", can_print); // true
    
    // Change context - now at home
    context.insert("location".to_string(), "home".to_string());
    let can_print_home = role_system.check_permission_with_context(
        &user, "print", &document, &context
    )?;
    
    println!("Can print from home: {}", can_print_home); // false
    
    Ok(())
}
```

### Async Example

```rust
use role_system::{
    async_support::{AsyncRoleSystem, AsyncRoleSystemBuilder},
    Role, Permission, Subject, Resource,
    storage::MemoryStorage,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create async role system
    let async_system = AsyncRoleSystemBuilder::<MemoryStorage>::new()
        .enable_caching(true) // already the default; shown for illustration
        .build();
    
    // Define role and permissions
    let admin_role = Role::new("admin")
        .add_permission(Permission::super_admin()); // Grants access to everything
    
    async_system.register_role(admin_role).await?;
    
    // Assign role to user
    let admin_user = Subject::user("admin1");
    async_system.assign_role(&admin_user, "admin").await?;
    
    // Check permission
    let sensitive_data = Resource::new("secrets.txt", "files");
    let can_access = async_system
        .check_permission(&admin_user, "read", &sensitive_data)
        .await?;
    
    println!("Admin can access sensitive data: {}", can_access); // true
    
    Ok(())
}
```

## Features and Configuration

### Feature Flags

The default set is `async` + `audit`. Features you list add to the defaults; to drop them (for example Tokio), write `default-features = false` and list what you want.

- `async` (default): async/await support with Tokio (`AsyncRoleSystem`)
- `audit` (default): audit logging through the `log` crate
- `persistence`: serialization with Serde, and `FileStorage`
- `database`: `DatabaseStorage` (PostgreSQL through `sqlx`); implies `async`. It exposes its own async methods; see Storage Backends
- `telemetry`: pulls in the `opentelemetry` crates. The `role_system::telemetry` module (`TelemetryProvider`: counters for checks, grants, denials, role operations, cache hits and timings, read with `get_metrics()`) is compiled with or without this feature, nothing in the crate calls it, and no code uses the OpenTelemetry crates yet: you call its `record_*` methods yourself
- `all`: all of the above

```toml
[dependencies]
role-system = { version = "2.0", features = ["persistence"] }
# without Tokio or logging:
# role-system = { version = "2.0", default-features = false }
```

The crate uses Rust edition 2024, so it needs Rust 1.85 or newer; it declares no `rust-version`, and CI builds on current stable.

### Storage Backends

The role system ships an in-memory backend and a JSON file backend (`persistence`), and accepts your own. A `Storage` holds **roles only**: subject assignments, the role hierarchy and elevations live in memory inside `RoleSystem` and are not persisted by any backend, and the library has no export or import for them. After a restart, your application re-creates them (`assign_role`, `add_role_inheritance`) from its own records. `RoleSystem::new()` exists for `MemoryStorage` (the default type parameter); other backends use `with_storage`.

`DatabaseStorage` (feature `database`) connects with `DatabaseStorage::new(database_url)` or `new_with_prefix`, creates its tables (default prefix `rbac_`) on connect, and offers async methods of its own (`store_role_async`, `get_role_async`, `list_roles_async`, and so on). Its implementation of the synchronous `Storage` trait returns an error from every method (a unit test, `sync_storage_methods_return_err_and_do_not_touch_the_database`, pins this), so today it cannot be the storage of a `RoleSystem`; use its async methods directly, or load roles from it and register them in a memory-backed system. Without the `database` feature, `DatabaseStorage::new` returns an error.

To keep roles in PostgreSQL, wrap the database in `DatabaseBackedRoleSystem` (features `database` and `async`):

```rust
# #[cfg(feature = "database")]
# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
use role_system::{Permission, Role, Subject};
use role_system::database::{DatabaseBackedRoleSystem, DatabaseStorage};

let db = DatabaseStorage::new("postgresql://user:pass@localhost/app").await?;
// Loads every stored role into memory; an error (not a smaller set) if one cannot be loaded.
let system = DatabaseBackedRoleSystem::from_database(db).await?;

// Roles are written to the database first, and to memory only if that succeeded.
system.register_role(Role::new("reader").add_permission(Permission::new("read", "documents"))).await?;

// Assignments, hierarchy and elevations are in memory only (see below).
system.system().assign_role(&Subject::user("alice"), "reader").await?;
# Ok(())
# }
```

Only roles are stored. Subject assignments, the role hierarchy and elevations live in memory, so a restart loses them: re-create them from your own records.

#### Memory Storage (Default)

```rust
use role_system::{RoleSystem, storage::MemoryStorage};

let role_system = RoleSystem::<MemoryStorage>::new();
```

#### File Storage (with `persistence` feature)

`FileStorage` keeps all roles in one JSON file (a map of role name to role) and rewrites the whole file, truncating it first, after every change. The write is not atomic and is not synced to disk: a crash or power loss part-way through leaves a truncated file, and the next `FileStorage::new` on it returns an `Err` (it does not repair or skip the file), so keep a backup copy if the roles matter. It is meant for one process: two processes sharing a file will overwrite each other. A permission that carries a condition cannot be saved: `register_role` for such a role returns an error, and the role stays in the backend's in-memory copy while the file is not updated. Roles with conditions therefore cannot be persisted with this backend; register them at startup. `RoleSystemConfig` fields: `max_hierarchy_depth` (10), `enable_caching` (true), `cache_ttl_seconds` (300), `enable_audit` (true).

```rust
# #[cfg(feature = "persistence")]
# fn demo() -> Result<(), Box<dyn std::error::Error>> {
use role_system::{RoleSystem, storage::FileStorage, core::RoleSystemConfig};

let storage = FileStorage::new("./roles.json")?;
let config = RoleSystemConfig::default();
let role_system = RoleSystem::with_storage(storage, config);
# Ok(())
# }
```

#### Custom Storage

Implement the synchronous `Storage` trait to create your own storage backend (there is no async storage trait). `Storage` requires `Send + Sync`, which a struct of plain collections satisfies. Pass an instance to `RoleSystem::with_storage(storage, config)` or `AsyncRoleSystemBuilder::with_storage(storage)`. `RoleSystem` calls the writing methods while it holds `&mut self`, so your implementation needs no locking of its own for that:

```rust
use role_system::{Role, error::Result, storage::Storage};
use std::collections::HashMap;

#[derive(Default)]
struct MyStorage {
    // Stand-in for your database connection
    roles: HashMap<String, Role>,
}

impl Storage for MyStorage {
    fn store_role(&mut self, role: Role) -> Result<()> {
        self.roles.insert(role.name().to_string(), role);
        Ok(())
    }

    fn get_role(&self, name: &str) -> Result<Option<Role>> {
        Ok(self.roles.get(name).cloned())
    }

    fn role_exists(&self, name: &str) -> Result<bool> {
        Ok(self.roles.contains_key(name))
    }

    fn delete_role(&mut self, name: &str) -> Result<bool> {
        Ok(self.roles.remove(name).is_some())
    }

    fn list_roles(&self) -> Result<Vec<String>> {
        Ok(self.roles.keys().cloned().collect())
    }

    fn update_role(&mut self, role: Role) -> Result<()> {
        self.roles.insert(role.name().to_string(), role);
        Ok(())
    }
}
```

## Behaviour reference

### Subjects

`Subject::new(id)` makes a **user**. `Subject::user`, `group`, `service`, `device` and `custom(id, kind)` set the type explicitly. The type is a label: the library has no group membership, so assigning a role to a group subject does not give it to the group's members. Assign roles to each member's own subject.

### Assignments

`assign_role` adds a role to a subject and is idempotent: assigning a role the subject already holds is not an error. `remove_role` takes a role away from a subject only; it never deletes the role's definition, and removing a role the subject does not hold is not an error. `RoleSystem` has no method that deletes a role definition.

```rust
use role_system::{Permission, Resource, Role, RoleSystem, Subject};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut rs = RoleSystem::new();
rs.register_role(Role::new("reader").add_permission(Permission::new("read", "documents")))?;
let bob = Subject::user("bob");
rs.assign_role(&bob, "reader")?;
rs.assign_role(&bob, "reader")?; // again: fine
rs.remove_role(&bob, "reader")?;
rs.remove_role(&bob, "reader")?; // not held any more: fine
assert!(!rs.check_permission(&bob, "read", &Resource::new("d", "documents"))?);
assert!(rs.get_role("reader")?.is_some()); // the definition is still there
# Ok(())
# }
```

### Permissions and matching

A permission is `action:resource_type`, or `action:resource_type:instance`. `Permission::parse("read:documents:doc7")` builds one from a string (`Err` if the format is wrong), `Permission::try_new` builds one from parts, and `Permission::new` and `Permission::with_instance` panic on invalid parts: use `parse` or `try_new` for input you do not control, and `Resource::new_checked` in place of `Resource::new`. A field may be `*` as a whole (`*:documents`, `admin:*`); partial patterns such as `doc*` are not wildcards. `Resource::matches_pattern` (which does understand `documents/*` and one `*` in a path) is a separate helper: `check_permission` never calls it, so those patterns do not affect what is granted. `Permission::super_admin()` is `*:*` with no condition: it works in the sync and async APIs, so hand it out as you would root. Fields must be non-empty, at most 255 characters, and free of control characters, `'` `"` `;` `{` `}` `[` `]` `\` `<` `>` and `..`; otherwise `Error::ValidationError { field, reason, invalid_value }`. `Resource::new` panics, and `Resource::new_checked` returns `Error::ValidationError`, when the id or type contains `..` or a NUL character. Role and subject names are not validated by the library.

A resource id is used in matching. A permission without an instance covers every instance of its type; one with an instance (`Permission::with_instance`) covers only that id (`*` covers all). An empty resource id is allowed and means "no specific instance": it matches only permissions without an instance (or with the `*` instance).

```rust
use role_system::{Error, Permission, Resource, Role, RoleSystem, Subject};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let mut rs = RoleSystem::new();
rs.register_role(Role::new("doc7-editor").add_permission(Permission::with_instance("write", "documents", "doc7")))?;
rs.register_role(Role::new("admin").add_permission(Permission::super_admin()))?;

let alice = Subject::user("alice");
// An unknown subject is denied with Ok(false), not an error
assert!(!rs.check_permission(&alice, "write", &Resource::new("doc7", "documents"))?);
// Assigning a role that was never registered is an error
assert!(matches!(rs.assign_role(&alice, "nope"), Err(Error::RoleNotFound(_))));

rs.assign_role(&alice, "doc7-editor")?;
assert!(rs.check_permission(&alice, "write", &Resource::new("doc7", "documents"))?);
assert!(!rs.check_permission(&alice, "write", &Resource::new("doc8", "documents"))?);

assert_eq!(Permission::parse("read:documents:doc7")?.instance(), Some("doc7"));
assert!(Permission::parse("read").is_err());
assert!(Permission::try_new("re;ad", "documents").is_err());

rs.elevate_role(&alice, "admin", None)?; // None: no expiry
assert!(rs.check_permission(&alice, "delete", &Resource::new("x", "anything"))?);
# Ok(())
# }
```

### Conditions

A condition is a closure `Fn(&HashMap<String, String>) -> bool + Send + Sync + 'static`, passed to `Permission::with_condition`. It receives the context map. `check_permission` runs it with an empty map; `check_permission_with_context` passes yours. The library does not read the clock or verify the context: whatever the caller puts in the map is what the closure sees, so build the context from trusted data. A panic inside a closure is not caught and unwinds into the caller. Conditions cannot be persisted.

### Threads and mutability

`register_role`, `update_role`, `assign_role`, `remove_role`, `add_role_inheritance`, `remove_role_inheritance` and `elevate_role` take `&mut self`; `check_permission`, `check_permission_with_context`, `get_subject_roles` and `get_role` take `&self`. `RoleSystem<MemoryStorage>` is `Send + Sync`, so the same `Arc<RwLock<..>>` wrapper below works across threads (the `DashMap`s let `&self` checks run concurrently; writes still need `&mut`). To share one `RoleSystem` between threads, put it in `Arc<RwLock<..>>`. `AsyncRoleSystem` is that wrapper: it owns an `Arc<tokio::sync::RwLock<RoleSystem<S>>>`, all its methods take `&self`, and you share it by wrapping it in an `Arc`. `AsyncRoleSystemBuilder` offers `config`, `max_hierarchy_depth`, `enable_caching`, `cache_ttl_seconds`, `enable_audit`, `build` and `build_with_storage`. Calls apply in order and the last one wins: `config(..)` replaces every field, so call it first and the single-field setters after it. `build` uses the storage given to `with_storage`, else `S::default()`; `build_with_storage(s)` uses `s` and discards any earlier `with_storage`. `AsyncRoleSystem` locks with `tokio::sync::RwLock` and is tested only under Tokio (1.55 or newer); other executors are not tested.

```rust
fn assert_send_sync<T: Send + Sync>() {}
assert_send_sync::<role_system::RoleSystem>();
```

### Caching

Each answer is cached per subject, action, resource (type and id) and context, and expires after `cache_ttl_seconds` (default 300). The cache has no size limit. A subject's entries are cleared when you assign, remove or elevate a role for it, and all entries are cleared by `update_role`. `update_role`, `add_role_inheritance` and `remove_role_inheritance` clear the whole cache, so a changed role or hierarchy shows in the next check. Ended elevations are dropped at the next check. The one case where an answer can be up to `cache_ttl_seconds` old is a condition closure that reads state from outside the context map you pass; turn `enable_caching` off for that. `RoleSystem` has no method that removes a role definition, so there is no removal to invalidate; `remove_role` changes one subject, and that subject's entries are cleared.

### Audit logging

With the `audit` feature the crate writes through the `log` crate: `info` for role registration, update, assignment, removal, inheritance changes and elevation; `info` for each granted check and `warn` for each denied one, naming the subject id, action and resource id (context values are not logged). Nothing is written until a `log` implementation is installed: call `role_system::init_audit_logger()` once at startup (it exists only with the `audit` feature, uses `env_logger`, honours `RUST_LOG`, and panics if a logger is already installed, so skip it if you install your own). `RoleSystemConfig::enable_audit` is accepted and stored but not read, so it has no effect today: the `audit` Cargo feature is what compiles the logging in.

### Errors

`check_permission` returns `Ok(true)` or `Ok(false)`; `Err` is for faults such as a storage failure or a hierarchy deeper than the limit; treat `Err` as a denial in your own code (the library does not decide that for you). Registering a name twice gives `Error::RoleAlreadyExists`. The full list of variants is in the [`Error` documentation](https://docs.rs/role-system/latest/role_system/enum.Error.html).

### Middleware examples

`examples/middleware/` has one program per framework (actix-web 4, axum 0.8, rocket 0.5, warp 0.4). They are in the repository, not shipped in the crate, and no middleware crate is provided: copy and adapt. Each decodes a JWT and maps its role claims to subjects itself; the library only sees the resulting `Subject`.

## Architecture

### Core Components

- **RoleSystem**: Main entry point for role-based access control
- **Role**: Represents a collection of permissions that can be assigned to subjects
- **Permission**: Represents an action that can be performed on a resource type
- **Subject**: Represents an entity that can have roles (user, group, service, device)
- **Resource**: Represents something that can be accessed or acted upon
- **Storage**: Pluggable storage backend for persisting role data

### Permission Model

Permissions follow the format `action:resource_type`:

- `read:documents` - Read access to documents
- `write:users` - Write access to user records
- `admin:*` - Admin access to all resource types
- `*:documents` - All actions on documents

### Role Hierarchy

Roles can inherit from other roles, creating a hierarchy:

```rust
# use role_system::{Permission, Resource, Role, RoleSystem, Subject};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let mut role_system = RoleSystem::new();
# role_system.register_role(Role::new("reader").add_permission(Permission::new("read", "documents")))?;
# role_system.register_role(Role::new("writer"))?;
# role_system.register_role(Role::new("admin"))?;
// admin inherits all permissions from writer (the first name inherits from the second)
role_system.add_role_inheritance("admin", "writer")?;

// writer inherits all permissions from reader
role_system.add_role_inheritance("writer", "reader")?;

// A subject holding only `admin` can read, through two levels of inheritance
let boss = Subject::user("boss");
role_system.assign_role(&boss, "admin")?;
assert!(role_system.check_permission(&boss, "read", &Resource::new("doc1", "documents"))?);
# Ok(())
# }
```

Both roles must be registered first (`Error::RoleNotFound` otherwise). A cycle is refused with `Error::CircularDependency`, and a chain deeper than `max_hierarchy_depth` (default 10) with `Error::MaxDepthExceeded`.

### Subject Types

The system supports different types of subjects:

- **User**: Human users
- **Group**: A subject standing for a group (the library does not track members)
- **Service**: Applications or services
- **Device**: IoT devices or systems
- **Custom**: User-defined subject types

### Temporary Role Elevation

Subjects can be temporarily granted additional roles. `elevate_role(&subject, role, duration)` takes `Option<std::time::Duration>`; the role must be registered (`Error::RoleNotFound` otherwise), and an elevation differs from `assign_role` only in that it can expire and cannot be removed early (`get_subject_roles` includes the roles of unexpired elevations). A `Some(duration)` elevation stops counting once the duration has passed (checked when permissions are computed; no background task). `None` never expires. There is no call to revoke an elevation early, and the library does not decide who may elevate: authorise the caller before calling it.

```rust
# use role_system::{Role, RoleSystem, Subject};
# use std::time::Duration;
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let mut role_system = RoleSystem::new();
# role_system.register_role(Role::new("admin"))?;
# let user = Subject::new("user1");
// Elevate user to admin role for 1 hour
role_system.elevate_role(&user, "admin", Some(Duration::from_secs(3600)))?;
# Ok(())
# }
```

## Limits

`max_hierarchy_depth` (default 10) bounds inheritance chains (`Error::MaxDepthExceeded`). Permission fields are at most 255 characters. Nothing else is bounded: the number of roles, subjects, assignments and cache entries is limited only by memory, and expired cache entries are replaced when the same question is asked again, not swept. No benchmark numbers are published here; measure with your own roles.

## Performance

- **Caching**: Built-in permission caching to avoid repeated calculations
- **Concurrent maps**: `DashMap` (sharded locks) holds shared state, so checks run from several threads through `&self`
- **Efficient hierarchy**: Smart hierarchy traversal with cycle detection
- **Lazy evaluation**: Permissions are only calculated when needed

## Security Considerations

- **Fail-safe defaults**: Permissions are denied by default
- **Explicit grants**: All permissions must be explicitly granted
- **Hierarchy validation**: Prevents circular dependencies in role hierarchy
- **Audit logging**: Optional comprehensive audit trail
- **Context-dependent grants**: conditional permissions see the context map you supply (the library does not verify it)

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request. For major changes, please open an issue first to discuss what you would like to change.

## License

This project is licensed under either of

- Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

## Acknowledgments

This library was extracted and evolved from the role management system originally developed for the COAD (Code Organization and Analysis Dashboard) project, providing a standalone, reusable RBAC solution for the Rust ecosystem.
