//! The permission cache serves an answer within its TTL and recomputes after it. A condition that
//! reads state outside the context makes the difference visible.
use role_system::{
    Permission, Resource, Role, RoleSystem, Subject, core::RoleSystemConfig, storage::MemoryStorage,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::sleep,
    time::Duration,
};

#[test]
fn a_cached_answer_is_served_within_the_ttl_and_recomputed_after_it() {
    let open = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&open);
    let config = RoleSystemConfig {
        cache_ttl_seconds: 2,
        ..Default::default()
    };
    let mut rs = RoleSystem::with_storage(MemoryStorage::new(), config);
    rs.register_role(
        Role::new("reader").add_permission(Permission::with_condition("read", "docs", move |_| {
            flag.load(Ordering::SeqCst)
        })),
    )
    .unwrap();
    let (u, d) = (Subject::user("u"), Resource::new("d", "docs"));
    rs.assign_role(&u, "reader").unwrap();

    assert!(
        rs.check_permission(&u, "read", &d).unwrap(),
        "computed: open"
    );
    open.store(false, Ordering::SeqCst);
    assert!(
        rs.check_permission(&u, "read", &d).unwrap(),
        "within the TTL the cached answer is served"
    );
    sleep(Duration::from_millis(2400));
    assert!(
        !rs.check_permission(&u, "read", &d).unwrap(),
        "after the TTL the answer is recomputed"
    );
}
