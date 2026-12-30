use std::panic::{catch_unwind, AssertUnwindSafe};

/// Returns a copy of `v` with the last element removed.
pub fn shorter<T: Clone>(v: &[T]) -> Vec<T> {
    let mut v = v.to_vec();
    v.pop();
    v
}

/// Returns a copy of `v` with the last element removed.
pub fn shorten<T: Clone>(v: &Vec<T>) -> Vec<T> {
    let mut v = v.to_vec();
    v.pop();
    v
}

/// Returns a copy of `v` with the last element removed.
pub fn extend<T: Clone>(v: &Vec<T>) -> Vec<T> {
    let mut v = v.to_vec();
    v.push(v[0].clone());
    v
}

/// Returns a copy of `v` with the last element removed.
pub fn none<T: Clone>(v: &T) -> T {
    v.clone()
}

/// Returns a copy of `v` with the first element appended at the end.
pub fn longer<T: Clone>(v: &[T]) -> Vec<T> {
    let mut v = v.to_vec();
    v.extend_from_within(..1);
    v
}

/// Asserts that `f` panics with a message containing `expected`.
pub fn assert_panics_with<F: FnOnce()>(label: &str, expected_panic: &str, f: F) {
    let err = catch_unwind(AssertUnwindSafe(f)).expect_err(&format!("expected panic containing {expected_panic:?}, but none occurred. label: {label:?}"));

    let msg = err
        .downcast_ref::<String>()
        .map(|s| s.as_str())
        .or_else(|| err.downcast_ref::<&str>().copied())
        .unwrap_or("<non-string panic>");

    assert!(msg.contains(expected_panic), "panic message {msg:?} does not contain {expected_panic:?}. label: {label:?}");
}