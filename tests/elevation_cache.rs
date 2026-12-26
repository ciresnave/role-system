//! An elevation that has ended must stop granting on the next check, not after the cache TTL.
use role_system::{
    Permission, Resource, Role, RoleSystem, Subject, core::RoleSystemConfig, storage::MemoryStorage,
};
use std::{thread::sleep, time::Duration};

fn system(caching: bool) -> RoleSystem {
    let config = RoleSystemConfig {
        enable_caching: caching,
        cache_ttl_seconds: 2,
        ..Default::default()
    };
    let mut rs = RoleSystem::with_storage(MemoryStorage::new(), config);
    rs.register_role(Role::new("admin").add_permission(Permission::new("delete", "documents")))
        .unwrap();
    rs
}

#[test]
fn control_without_an_elevation_is_denied() {
    let rs = system(true);
    let (u, d) = (Subject::user("u"), Resource::new("d", "documents"));
    assert!(!rs.check_permission(&u, "delete", &d).unwrap());
}

#[test]
fn control_with_caching_off_denies_right_after_the_elevation_ends() {
    let mut rs = system(false);
    let (u, d) = (Subject::user("u"), Resource::new("d", "documents"));
    rs.elevate_role(&u, "admin", Some(Duration::from_millis(300)))
        .unwrap();
    assert!(
        rs.check_permission(&u, "delete", &d).unwrap(),
        "granted while the elevation is live"
    );
    sleep(Duration::from_millis(600));
    assert!(
        !rs.check_permission(&u, "delete", &d).unwrap(),
        "denied once it has ended"
    );
}

#[test]
fn with_caching_on_an_ended_elevation_denies_on_the_next_check() {
    let mut rs = system(true);
    let (u, d) = (Subject::user("u"), Resource::new("d", "documents"));
    rs.elevate_role(&u, "admin", Some(Duration::from_millis(300)))
        .unwrap();
    assert!(
        rs.check_permission(&u, "delete", &d).unwrap(),
        "granted while the elevation is live"
    );
    sleep(Duration::from_millis(600)); // elevation over, cache TTL (2 s) not
    assert!(
        !rs.check_permission(&u, "delete", &d).unwrap(),
        "must be denied once the elevation has ended"
    );
}

#[test]
fn control_with_caching_on_denies_after_the_cache_ttl() {
    let mut rs = system(true);
    let (u, d) = (Subject::user("u"), Resource::new("d", "documents"));
    rs.elevate_role(&u, "admin", Some(Duration::from_millis(300)))
        .unwrap();
    assert!(rs.check_permission(&u, "delete", &d).unwrap());
    sleep(Duration::from_millis(3200)); // past the 2 s TTL
    assert!(!rs.check_permission(&u, "delete", &d).unwrap());
}
