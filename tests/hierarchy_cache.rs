//! A hierarchy change must be visible to the very next check, not after the cache TTL.
use role_system::{Permission, Resource, Role, RoleSystem, Subject};

fn system() -> RoleSystem {
    let mut rs = RoleSystem::new(); // caching on, 300 s TTL
    rs.register_role(Role::new("base").add_permission(Permission::new("read", "documents")))
        .unwrap();
    rs.register_role(Role::new("staff")).unwrap();
    rs
}

#[test]
fn removing_inheritance_revokes_access_on_the_next_check() {
    let mut rs = system();
    let (alice, doc) = (Subject::user("alice"), Resource::new("doc1", "documents"));
    rs.add_role_inheritance("staff", "base").unwrap();
    rs.assign_role(&alice, "staff").unwrap();
    assert!(rs.check_permission(&alice, "read", &doc).unwrap());
    rs.remove_role_inheritance("staff", "base").unwrap();
    assert!(!rs.check_permission(&alice, "read", &doc).unwrap());
}

#[test]
fn adding_inheritance_grants_access_on_the_next_check() {
    let mut rs = system();
    let (alice, doc) = (Subject::user("alice"), Resource::new("doc1", "documents"));
    rs.assign_role(&alice, "staff").unwrap();
    assert!(!rs.check_permission(&alice, "read", &doc).unwrap());
    rs.add_role_inheritance("staff", "base").unwrap();
    assert!(rs.check_permission(&alice, "read", &doc).unwrap());
}
