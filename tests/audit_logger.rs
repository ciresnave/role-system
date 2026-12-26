//! `init_audit_logger` installs the global logger (env_logger refuses a second install).
//! Own test binary: nothing else in this process may have installed a logger first.
#![cfg(feature = "audit")]

use role_system::init_audit_logger;

#[test]
fn init_audit_logger_installs_the_global_logger() {
    init_audit_logger();
    // A logger is now installed: a second install must be refused.
    let second = std::panic::catch_unwind(init_audit_logger);
    assert!(
        second.is_err(),
        "a second init must fail because the first installed a logger"
    );
    assert!(log::set_logger(&NoopLogger).is_err());
}

struct NoopLogger;
impl log::Log for NoopLogger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        false
    }
    fn log(&self, _: &log::Record) {}
    fn flush(&self) {}
}
