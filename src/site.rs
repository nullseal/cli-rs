//! The web app's base URL the CLI prints links with (`CLI_APPS_USER_URL`).
//!
//! Tests set it per thread so a flow test can assert the link a user sees
//! without touching the process environment, which a compile-time default
//! (baked in from the project's local settings) would otherwise decide.

#[cfg(test)]
thread_local! {
    static OVERRIDE: std::cell::RefCell<Option<Option<String>>> = const { std::cell::RefCell::new(None) };
}

/// Make [`user_url`] return `value` on this thread (`None` = no site URL).
#[cfg(test)]
pub fn set_for_this_thread(value: Option<&str>) {
    OVERRIDE.with(|o| *o.borrow_mut() = Some(value.map(str::to_owned)));
}

/// The runtime value wins over the compiled-in default.
fn resolve(runtime: Option<String>, compiled: Option<&str>) -> Option<String> {
    runtime.or(compiled.map(str::to_owned))
}

/// The configured site URL: the runtime variable first, then the compiled-in one.
pub fn user_url() -> Option<String> {
    #[cfg(test)]
    if let Some(forced) = OVERRIDE.with(|o| o.borrow().clone()) {
        return forced;
    }
    resolve(std::env::var("CLI_APPS_USER_URL").ok(), option_env!("CLI_APPS_USER_URL"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_thread_override_wins_in_both_directions() {
        set_for_this_thread(Some("https://site.test"));
        assert_eq!(user_url().as_deref(), Some("https://site.test"));
        set_for_this_thread(None);
        assert_eq!(user_url(), None);
    }

    #[test]
    fn the_runtime_value_wins_over_the_compiled_in_one() {
        assert_eq!(resolve(Some("https://run.time".into()), Some("https://baked.in")).as_deref(), Some("https://run.time"));
        assert_eq!(resolve(None, Some("https://baked.in")).as_deref(), Some("https://baked.in"));
        assert_eq!(resolve(Some("https://run.time".into()), None).as_deref(), Some("https://run.time"));
        assert_eq!(resolve(None, None), None);
    }

    #[test]
    fn a_fresh_thread_has_no_override() {
        // The override belongs to the thread that set it: another thread asks
        // the environment, so one test's value never leaks into another's.
        set_for_this_thread(Some("https://only.here"));
        let other = std::thread::spawn(user_url).join().unwrap();
        assert_ne!(other.as_deref(), Some("https://only.here"));
    }
}
