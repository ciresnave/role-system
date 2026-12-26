//! Pins `BatchResult` arithmetic, the batch operations and `CacheEntry::has_tag`
//! (all were surviving mutants).
use role_system::batch::{BatchOperations, BatchPermissionCheck, BatchResult, BatchRoleAssignment};
use role_system::cache::{CacheEntry, CacheTag};
use role_system::core::UserPermissions;
use role_system::{Error, Permission, Resource, Role, RoleSystem, Subject};
use std::collections::{HashMap, HashSet};

fn result(successes: usize, failures: usize) -> BatchResult<u8> {
    let mut r = BatchResult::new();
    for i in 0..successes {
        r.add_success(i, 7);
    }
    for i in 0..failures {
        r.add_failure(successes + i, Error::RoleNotFound("x".to_string()));
    }
    r
}

#[test]
fn add_success_and_add_failure_record_index_and_payload() {
    let mut r: BatchResult<&str> = BatchResult::new();
    r.add_success(3, "ok");
    r.add_failure(5, Error::RoleNotFound("gone".to_string()));
    assert_eq!(r.successes, vec![(3, "ok")]);
    assert_eq!(r.failures.len(), 1);
    assert_eq!(r.failures[0].0, 5);
    assert!(matches!(&r.failures[0].1, Error::RoleNotFound(n) if n == "gone"));
}

#[test]
fn success_rate_is_a_percentage_of_all_operations() {
    assert_eq!(result(0, 0).success_rate(), 0.0);
    assert_eq!(result(3, 1).success_rate(), 75.0);
    assert_eq!(result(1, 0).success_rate(), 100.0);
    assert_eq!(result(0, 2).success_rate(), 0.0);
    assert!((result(1, 2).success_rate() - 100.0 / 3.0).abs() < 1e-9);
}

#[test]
fn all_succeeded_and_total_operations_count_both_lists() {
    assert!(result(2, 0).all_succeeded());
    assert!(result(0, 0).all_succeeded());
    assert!(!result(2, 1).all_succeeded());
    assert_eq!(result(3, 2).total_operations(), 5);
    assert_eq!(result(0, 0).total_operations(), 0);
    assert_eq!(result(4, 0).total_operations(), 4);
}

fn system() -> RoleSystem {
    let mut rs = RoleSystem::new();
    rs.register_role(Role::new("reader").add_permission(Permission::new("read", "documents")))
        .unwrap();
    rs
}

#[test]
fn batch_check_permissions_reports_each_check_by_index() {
    let mut rs = system();
    let (alice, bob) = (Subject::user("alice"), Subject::user("bob"));
    rs.assign_role(&alice, "reader").unwrap();
    let doc = Resource::new("doc1", "documents");
    let read = Permission::new("read", "documents");
    let out = rs
        .batch_check_permissions(vec![
            BatchPermissionCheck::new(alice, read.clone(), doc.clone()),
            BatchPermissionCheck::new(bob, read, doc),
        ])
        .unwrap();
    assert_eq!(out.successes, vec![(0, true), (1, false)]);
    assert!(out.failures.is_empty());
}

#[test]
fn batch_role_operations_apply_assign_and_revoke_and_record_failures() {
    let mut rs = system();
    let alice = Subject::user("alice");
    let doc = Resource::new("doc1", "documents");
    let reader = Role::new("reader");

    let out = rs
        .batch_role_operations(vec![
            BatchRoleAssignment::new_assignment(alice.clone(), reader.clone()),
            BatchRoleAssignment::new_assignment(alice.clone(), Role::new("ghost")),
        ])
        .unwrap();
    assert_eq!(out.successes, vec![(0, ())]);
    assert_eq!(out.failures.len(), 1);
    assert_eq!(out.failures[0].0, 1);
    assert!(rs.check_permission(&alice, "read", &doc).unwrap());

    let out = rs
        .batch_role_operations(vec![BatchRoleAssignment::new_revocation(
            alice.clone(),
            reader,
        )])
        .unwrap();
    assert_eq!(out.successes, vec![(0, ())]);
    assert!(!rs.check_permission(&alice, "read", &doc).unwrap());
}

#[test]
fn cache_entry_has_tag_is_true_only_for_its_own_tags() {
    let tags: HashSet<CacheTag> = [
        CacheTag::Subject("alice".to_string()),
        CacheTag::ContextDependent,
    ]
    .into_iter()
    .collect();
    let entry = CacheEntry::new(UserPermissions::new(HashMap::new()), tags);
    assert!(entry.has_tag(&CacheTag::Subject("alice".to_string())));
    assert!(entry.has_tag(&CacheTag::ContextDependent));
    assert!(!entry.has_tag(&CacheTag::Subject("bob".to_string())));
    assert!(!entry.has_tag(&CacheTag::Role("alice".to_string())));
}
