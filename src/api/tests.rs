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
            "попытка {attempt} должна проходить"
        );
    }
    assert!(!limiter.allow(alice.as_str()), "лимит не сработал");

    // Лимит на логин, а не на сервер: сосед по учётке не страдает.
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
            "после удачного входа счётчик пуст"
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
            "попытка {attempt} должна проходить"
        );
    }
    assert!(
        !limiter.allow_with(key, PHONE_CHANGE_LIMIT, PHONE_CHANGE_WINDOW),
        "перебор номеров не остановлен"
    );

    // Лимит смены номера жёстче лимита входа и живёт в своём пространстве
    // ключей: исчерпав первый, войти всё ещё можно.
    assert!(limiter.allow(uid("alice").as_str()));
}

#[test]
fn login_flood_does_not_grow_the_map_without_bound() {
    let limiter = AttemptLimiter::new();
    for n in 0..5000 {
        limiter.allow(uid(&format!("user-{n:06}")).as_str());
    }
    let size = limiter.attempts.lock().unwrap().len();
    assert!(
        size <= MAX_TRACKED_LOGINS,
        "карта попыток разрослась до {size}"
    );
}
