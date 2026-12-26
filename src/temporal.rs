//! Temporal and time-based permission management.

use crate::{
    error::{Error, Result},
    permission::Permission,
};
use jiff::{
    SignedDuration, Timestamp,
    civil::{Time, Weekday},
    tz::TimeZone,
};

/// Time-based permission that includes temporal constraints.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "persistence", derive(serde::Serialize, serde::Deserialize))]
pub struct TemporalPermission {
    /// The base permission
    permission: Permission,
    /// When this permission becomes valid
    valid_from: Option<Timestamp>,
    /// When this permission expires
    valid_until: Option<Timestamp>,
    /// Recurring schedule for this permission
    schedule: Option<Schedule>,
    /// Maximum usage count (for consumable permissions)
    max_usage: Option<u32>,
    /// Current usage count
    usage_count: u32,
}

/// Recurring schedule for permissions.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "persistence", derive(serde::Serialize, serde::Deserialize))]
pub struct Schedule {
    /// Days of the week this permission is active
    #[cfg_attr(feature = "persistence", serde(with = "weekday_names"))]
    weekdays: Vec<Weekday>,
    /// Start time each day (in UTC)
    start_time: Time,
    /// End time each day (in UTC)
    end_time: Time,
    /// Time zone for schedule interpretation
    timezone: String,
}

/// Writes weekdays as `"Mon"` .. `"Sun"` (jiff has no serde support for its `Weekday`), which is
/// the form schedules persisted by 1.x hold. Full names are accepted too.
#[cfg(feature = "persistence")]
mod weekday_names {
    use jiff::civil::Weekday::{self, *};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    const NAMES: [(Weekday, &str, &str); 7] = [
        (Monday, "Mon", "Monday"),
        (Tuesday, "Tue", "Tuesday"),
        (Wednesday, "Wed", "Wednesday"),
        (Thursday, "Thu", "Thursday"),
        (Friday, "Fri", "Friday"),
        (Saturday, "Sat", "Saturday"),
        (Sunday, "Sun", "Sunday"),
    ];

    pub fn serialize<S: Serializer>(days: &[Weekday], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            days.iter()
                .map(|day| NAMES[day.to_monday_zero_offset() as usize].1),
        )
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Weekday>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .iter()
            .map(|name| {
                NAMES
                    .iter()
                    .find(|(_, short, long)| {
                        name.eq_ignore_ascii_case(short) || name.eq_ignore_ascii_case(long)
                    })
                    .map(|(day, ..)| *day)
                    .ok_or_else(|| D::Error::custom(format!("unknown weekday: {name}")))
            })
            .collect()
    }
}

/// Time-based access control policy.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "persistence", derive(serde::Serialize, serde::Deserialize))]
pub struct TemporalPolicy {
    /// Policy name
    name: String,
    /// Description
    description: Option<String>,
    /// List of temporal permissions
    permissions: Vec<TemporalPermission>,
    /// Policy effective date
    effective_from: Timestamp,
    /// Policy expiration date
    expires_at: Option<Timestamp>,
}

impl TemporalPermission {
    /// Create a new temporal permission.
    pub fn new(permission: Permission) -> Self {
        Self {
            permission,
            valid_from: None,
            valid_until: None,
            schedule: None,
            max_usage: None,
            usage_count: 0,
        }
    }

    /// Set the valid from time.
    pub fn valid_from(mut self, from: Timestamp) -> Self {
        self.valid_from = Some(from);
        self
    }

    /// Set the valid until time.
    pub fn valid_until(mut self, until: Timestamp) -> Self {
        self.valid_until = Some(until);
        self
    }

    /// Set a recurring schedule.
    pub fn with_schedule(mut self, schedule: Schedule) -> Self {
        self.schedule = Some(schedule);
        self
    }

    /// Set maximum usage count.
    pub fn with_max_usage(mut self, max_usage: u32) -> Self {
        self.max_usage = Some(max_usage);
        self
    }

    /// Check if the permission is valid at the given time.
    pub fn is_valid_at(&self, time: Timestamp) -> bool {
        // Check absolute time bounds
        if let Some(from) = self.valid_from
            && time < from
        {
            return false;
        }

        if let Some(until) = self.valid_until
            && time > until
        {
            return false;
        }

        // Check usage limits
        if let Some(max_usage) = self.max_usage
            && self.usage_count >= max_usage
        {
            return false;
        }

        // Check recurring schedule
        if let Some(ref schedule) = self.schedule {
            return schedule.is_valid_at(time);
        }

        true
    }

    /// Check if the permission is currently valid.
    pub fn is_currently_valid(&self) -> bool {
        self.is_valid_at(Timestamp::now())
    }

    /// Record usage of this permission.
    pub fn record_usage(&mut self) -> Result<()> {
        if let Some(max_usage) = self.max_usage
            && self.usage_count >= max_usage
        {
            return Err(Error::ValidationError {
                field: "usage_limit".to_string(),
                reason: "Permission usage limit exceeded".to_string(),
                invalid_value: Some(self.usage_count.to_string()),
            });
        }

        self.usage_count += 1;
        Ok(())
    }

    /// Get the underlying permission.
    pub fn permission(&self) -> &Permission {
        &self.permission
    }

    /// Get usage statistics.
    pub fn usage_stats(&self) -> (u32, Option<u32>) {
        (self.usage_count, self.max_usage)
    }

    /// Get time until this permission becomes valid (if not yet valid).
    pub fn time_until_valid(&self) -> Option<SignedDuration> {
        if let Some(valid_from) = self.valid_from {
            let now = Timestamp::now();
            if now < valid_from {
                return Some(valid_from.duration_since(now));
            }
        }
        None
    }

    /// Get time until this permission expires.
    pub fn time_until_expiry(&self) -> Option<SignedDuration> {
        if let Some(valid_until) = self.valid_until {
            let now = Timestamp::now();
            if now < valid_until {
                return Some(valid_until.duration_since(now));
            }
        }
        None
    }
}

impl Schedule {
    /// Create a new schedule.
    pub fn new(weekdays: Vec<Weekday>, start_time: Time, end_time: Time, timezone: String) -> Self {
        Self {
            weekdays,
            start_time,
            end_time,
            timezone,
        }
    }

    /// Create a business hours schedule (Monday-Friday, 9 AM - 5 PM).
    pub fn business_hours(timezone: String) -> Self {
        use Weekday::*;
        Self::new(
            vec![Monday, Tuesday, Wednesday, Thursday, Friday],
            Time::constant(9, 0, 0, 0),
            Time::constant(17, 0, 0, 0),
            timezone,
        )
    }

    /// Create a 24/7 schedule.
    pub fn always(timezone: String) -> Self {
        use Weekday::*;
        Self::new(
            vec![
                Monday, Tuesday, Wednesday, Thursday, Friday, Saturday, Sunday,
            ],
            Time::constant(0, 0, 0, 0),
            Time::constant(23, 59, 59, 0),
            timezone,
        )
    }

    /// Create a weekend-only schedule.
    pub fn weekends(timezone: String) -> Self {
        use Weekday::*;
        Self::new(
            vec![Saturday, Sunday],
            Time::constant(0, 0, 0, 0),
            Time::constant(23, 59, 59, 0),
            timezone,
        )
    }

    /// Check if the schedule is valid at the given time.
    pub fn is_valid_at(&self, time: Timestamp) -> bool {
        // An unknown zone name falls back to UTC. The IANA database is jiff's bundled copy.
        let target_tz = TimeZone::get(&self.timezone).unwrap_or(TimeZone::UTC);
        let local_time = target_tz.to_datetime(time);

        let weekday = local_time.weekday();
        if !self.weekdays.contains(&weekday) {
            return false;
        }

        let time_of_day = local_time.time();
        if self.start_time <= self.end_time {
            // Same day schedule
            time_of_day >= self.start_time && time_of_day <= self.end_time
        } else {
            // Overnight schedule (e.g., 22:00 - 06:00)
            time_of_day >= self.start_time || time_of_day <= self.end_time
        }
    }
}

impl TemporalPolicy {
    /// Create a new temporal policy.
    pub fn new(name: String, effective_from: Timestamp) -> Self {
        Self {
            name,
            description: None,
            permissions: Vec::new(),
            effective_from,
            expires_at: None,
        }
    }

    /// Get the policy name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get the policy description.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Set the policy description.
    pub fn with_description(mut self, description: String) -> Self {
        self.description = Some(description);
        self
    }

    /// Set the expiration time.
    pub fn expires_at(mut self, expires_at: Timestamp) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// Add a temporal permission to this policy.
    pub fn add_permission(mut self, permission: TemporalPermission) -> Self {
        self.permissions.push(permission);
        self
    }

    /// Check if the policy is currently active.
    pub fn is_active(&self) -> bool {
        self.is_active_at(Timestamp::now())
    }

    /// Check if the policy is active at the given time.
    pub fn is_active_at(&self, time: Timestamp) -> bool {
        if time < self.effective_from {
            return false;
        }

        if let Some(expires_at) = self.expires_at
            && time > expires_at
        {
            return false;
        }

        true
    }

    /// Get all valid permissions at the current time.
    pub fn valid_permissions(&self) -> Vec<&Permission> {
        self.valid_permissions_at(Timestamp::now())
    }

    /// Get all valid permissions at the given time.
    pub fn valid_permissions_at(&self, time: Timestamp) -> Vec<&Permission> {
        if !self.is_active_at(time) {
            return Vec::new();
        }

        self.permissions
            .iter()
            .filter(|tp| tp.is_valid_at(time))
            .map(|tp| tp.permission())
            .collect()
    }

    /// Get policy statistics.
    pub fn stats(&self) -> PolicyStats {
        let total_permissions = self.permissions.len();
        let currently_valid = self.valid_permissions().len();
        let expired_permissions = self
            .permissions
            .iter()
            .filter(|tp| !tp.is_currently_valid())
            .count();

        PolicyStats {
            total_permissions,
            currently_valid,
            expired_permissions,
            is_active: self.is_active(),
        }
    }
}

/// Statistics for a temporal policy.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "persistence", derive(serde::Serialize, serde::Deserialize))]
pub struct PolicyStats {
    pub total_permissions: usize,
    pub currently_valid: usize,
    pub expired_permissions: usize,
    pub is_active: bool,
}

/// Builder for creating temporal permissions easily.
pub struct TemporalPermissionBuilder {
    permission: Permission,
}

impl TemporalPermissionBuilder {
    /// Create a new builder.
    pub fn new(action: &str, resource_type: &str) -> Self {
        Self {
            permission: Permission::new(action, resource_type),
        }
    }

    /// Set valid time range.
    pub fn valid_between(self, from: Timestamp, until: Timestamp) -> TemporalPermission {
        TemporalPermission::new(self.permission)
            .valid_from(from)
            .valid_until(until)
    }

    /// Set business hours schedule.
    pub fn business_hours(self, timezone: String) -> TemporalPermission {
        TemporalPermission::new(self.permission).with_schedule(Schedule::business_hours(timezone))
    }

    /// Set weekend schedule.
    pub fn weekends_only(self, timezone: String) -> TemporalPermission {
        TemporalPermission::new(self.permission).with_schedule(Schedule::weekends(timezone))
    }

    /// Set usage limit.
    pub fn with_usage_limit(self, max_usage: u32) -> TemporalPermission {
        TemporalPermission::new(self.permission).with_max_usage(max_usage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rfc3339: &str) -> Timestamp {
        rfc3339.parse().unwrap()
    }

    fn all_days() -> Vec<Weekday> {
        use Weekday::*;
        vec![
            Monday, Tuesday, Wednesday, Thursday, Friday, Saturday, Sunday,
        ]
    }

    #[test]
    fn absolute_bounds_are_inclusive_at_the_exact_instant() {
        let from = at("2026-12-01T00:00:00Z");
        let until = at("2026-12-02T00:00:00Z");
        let p = TemporalPermission::new(Permission::new("read", "docs"))
            .valid_from(from)
            .valid_until(until);
        assert!(p.is_valid_at(from), "valid exactly at valid_from");
        assert!(p.is_valid_at(until), "valid exactly at valid_until");
        assert!(!p.is_valid_at(from - SignedDuration::from_secs(1)));
        assert!(!p.is_valid_at(until + SignedDuration::from_secs(1)));
    }

    #[test]
    fn overnight_schedule_includes_both_ends_and_excludes_the_day_gap() {
        // 22:00 - 06:00 UTC, every day.
        let s = Schedule::new(
            all_days(),
            Time::new(22, 0, 0, 0).unwrap(),
            Time::new(6, 0, 0, 0).unwrap(),
            "UTC".to_string(),
        );
        assert!(
            s.is_valid_at(at("2026-12-28T22:00:00Z")),
            "start is inclusive"
        );
        assert!(s.is_valid_at(at("2026-12-28T23:30:00Z")), "late evening");
        assert!(s.is_valid_at(at("2026-12-28T03:00:00Z")), "early morning");
        assert!(
            s.is_valid_at(at("2026-12-28T06:00:00Z")),
            "end is inclusive"
        );
        assert!(!s.is_valid_at(at("2026-12-28T06:00:01Z")), "just after end");
        assert!(
            !s.is_valid_at(at("2026-12-28T21:59:59Z")),
            "just before start"
        );
        assert!(!s.is_valid_at(at("2026-12-28T12:00:00Z")), "midday gap");
    }

    #[test]
    fn same_day_schedule_includes_both_ends() {
        let s = Schedule::new(
            all_days(),
            Time::new(9, 0, 0, 0).unwrap(),
            Time::new(17, 0, 0, 0).unwrap(),
            "UTC".to_string(),
        );
        assert!(s.is_valid_at(at("2026-12-28T09:00:00Z")));
        assert!(s.is_valid_at(at("2026-12-28T17:00:00Z")));
        assert!(!s.is_valid_at(at("2026-12-28T08:59:59Z")));
        assert!(!s.is_valid_at(at("2026-12-28T17:00:01Z")));
    }

    #[test]
    fn test_temporal_permission_time_bounds() {
        let permission = Permission::new("read", "documents");
        let now = Timestamp::now();
        let future = now + SignedDuration::from_hours(1);
        let past = now - SignedDuration::from_hours(1);

        let temp_perm = TemporalPermission::new(permission)
            .valid_from(past)
            .valid_until(future);

        assert!(temp_perm.is_valid_at(now));
        assert!(!temp_perm.is_valid_at(past - SignedDuration::from_mins(1)));
        assert!(!temp_perm.is_valid_at(future + SignedDuration::from_mins(1)));
    }

    #[test]
    fn test_usage_limits() {
        let permission = Permission::new("delete", "files");
        let mut temp_perm = TemporalPermission::new(permission).with_max_usage(2);

        assert!(temp_perm.is_currently_valid());

        temp_perm.record_usage().unwrap();
        assert!(temp_perm.is_currently_valid());

        temp_perm.record_usage().unwrap();
        assert!(!temp_perm.is_currently_valid());

        assert!(temp_perm.record_usage().is_err());
    }

    #[test]
    fn test_business_hours_schedule() {
        let schedule = Schedule::business_hours("UTC".to_string());

        // Monday 10 AM should be valid
        let monday_10am = at("2024-01-01T10:00:00Z"); // Jan 1, 2024 was a Monday
        assert!(schedule.is_valid_at(monday_10am));

        // Saturday 10 AM should not be valid
        let saturday_10am = at("2024-01-06T10:00:00Z"); // Jan 6, 2024 was a Saturday
        assert!(!schedule.is_valid_at(saturday_10am));

        // Monday 6 PM should not be valid (after business hours)
        let monday_6pm = at("2024-01-01T18:00:00Z");
        assert!(!schedule.is_valid_at(monday_6pm));
    }

    #[test]
    fn test_schedule_converts_to_the_named_zone_with_dst() {
        let schedule = Schedule::business_hours("America/New_York".to_string());

        // Jan 1, 2024 (Monday), EST = UTC-5: 14:00Z is 09:00 local, 13:59Z is 08:59 local.
        assert!(schedule.is_valid_at(at("2024-01-01T14:00:00Z")));
        assert!(!schedule.is_valid_at(at("2024-01-01T13:59:00Z")));

        // Jul 1, 2024 (Monday), EDT = UTC-4: 13:00Z is 09:00 local, 12:59Z is 08:59 local.
        assert!(schedule.is_valid_at(at("2024-07-01T13:00:00Z")));
        assert!(!schedule.is_valid_at(at("2024-07-01T12:59:00Z")));

        // 03:00Z on Tuesday Jan 2 is 22:00 Monday local: after hours.
        assert!(!schedule.is_valid_at(at("2024-01-02T03:00:00Z")));
    }

    #[test]
    fn test_schedule_unknown_zone_falls_back_to_utc() {
        let schedule = Schedule::business_hours("Not/AZone".to_string());
        assert!(schedule.is_valid_at(at("2024-01-01T10:00:00Z")));
        assert!(!schedule.is_valid_at(at("2024-01-01T18:00:00Z")));
    }

    #[test]
    fn test_temporal_policy() {
        let now = Timestamp::now();
        let permission = Permission::new("read", "documents");
        let temp_perm = TemporalPermission::new(permission)
            .valid_from(now - SignedDuration::from_hours(1))
            .valid_until(now + SignedDuration::from_hours(1));

        let policy = TemporalPolicy::new(
            "test_policy".to_string(),
            now - SignedDuration::from_hours(2),
        )
        .add_permission(temp_perm);

        assert!(policy.is_active());
        assert_eq!(policy.valid_permissions().len(), 1);

        let stats = policy.stats();
        assert_eq!(stats.total_permissions, 1);
        assert_eq!(stats.currently_valid, 1);
        assert!(stats.is_active);
    }

    #[test]
    fn test_temporal_permission_builder() {
        let now = Timestamp::now();
        let temp_perm = TemporalPermissionBuilder::new("read", "documents")
            .valid_between(now, now + SignedDuration::from_hours(2));

        assert!(temp_perm.is_currently_valid());
        assert_eq!(temp_perm.permission().action(), "read");
    }

    /// JSON exactly as the chrono-based 1.x releases wrote it.
    #[cfg(feature = "persistence")]
    #[test]
    fn test_reads_and_writes_the_1x_persisted_form() {
        let old = r#"{"weekdays":["Mon","Sun"],"start_time":"09:00:00","end_time":"17:00:00","timezone":"UTC"}"#;
        let schedule: Schedule = serde_json::from_str(old).unwrap();
        assert_eq!(schedule.weekdays, vec![Weekday::Monday, Weekday::Sunday]);
        assert_eq!(serde_json::to_string(&schedule).unwrap(), old);

        let old = r#"{"name":"p","description":null,"permissions":[],"effective_from":"2024-01-01T10:00:00.123456789Z","expires_at":null}"#;
        let policy: TemporalPolicy = serde_json::from_str(old).unwrap();
        assert_eq!(serde_json::to_string(&policy).unwrap(), old);

        let bad = r#"{"weekdays":["Noday"],"start_time":"09:00:00","end_time":"17:00:00","timezone":"UTC"}"#;
        assert!(serde_json::from_str::<Schedule>(bad).is_err());
    }
}
