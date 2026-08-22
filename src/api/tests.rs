use super::*;

fn uid(s: &str) -> UserId {
    UserId::new(s).unwrap()
}

#[test]
fn brute_force_is_capped_per_login() {
    let limiter = AttemptLimiter::new();
    let alice = uid("alice");

    for attempt in 0..LOGIN_RATE_LIMIT {
        assert!(
            limiter.allow(alice.as_str()),
            "attempt {attempt} has to be allowed"
        );
    }
    assert!(!limiter.allow(alice.as_str()), "the limit did not kick in");

    // The limit is per login, not per server: the neighbour is unaffected.
    assert!(limiter.allow(uid("bob").as_str()));
}

#[test]
fn a_successful_login_clears_the_counter() {
    let limiter = AttemptLimiter::new();
    let alice = uid("alice");

    for _ in 0..LOGIN_RATE_LIMIT - 1 {
        assert!(limiter.allow(alice.as_str()));
    }
    limiter.reset(alice.as_str());

    for _ in 0..LOGIN_RATE_LIMIT {
        assert!(
            limiter.allow(alice.as_str()),
            "after a successful sign-in the counter is empty"
        );
    }
}

#[test]
fn phone_probing_has_its_own_budget() {
    let limiter = AttemptLimiter::new();
    let key = "phone:alice";

    for attempt in 0..PHONE_CHANGE_LIMIT {
        assert!(
            limiter.allow_with(key, PHONE_CHANGE_LIMIT, PHONE_CHANGE_WINDOW),
            "attempt {attempt} has to be allowed"
        );
    }
    assert!(
        !limiter.allow_with(key, PHONE_CHANGE_LIMIT, PHONE_CHANGE_WINDOW),
        "enumerating numbers was not stopped"
    );

    // The phone-change limit is stricter than the sign-in one and lives in a
    // key space of its own: exhausting the first still leaves signing in open.
    assert!(limiter.allow(uid("alice").as_str()));
}

#[test]
fn login_flood_does_not_grow_the_map_without_bound() {
    let limiter = AttemptLimiter::new();
    for n in 0..5000 {
        limiter.allow(uid(&format!("user-{n:06}")).as_str());
    }
    let size = limiter.attempts.lock().unwrap().len();
    assert!(size <= MAX_TRACKED_LOGINS, "the attempt map grew to {size}");
}
