use crate::protocols::Message;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Splits `messages` by receiver: entry `i` of the result contains all messages addressed to trustee `i`, in their original order.
pub fn split_by_receiver<P: Clone>(messages: &[Message<P>]) -> Vec<Vec<Message<P>>> {
    let n = messages.iter().map(|m| m.receiver.iter().max().unwrap_or(&0)).max().unwrap_or(&0) + 1;
    (0..n).map(|i| messages.iter().filter(|m| m.receiver.contains(&i)).cloned().collect()).collect()
}

/// Returns a copy of `v`.
pub fn none<T: Clone>(v: &T) -> T {
    v.clone()
}

/// Returns a copy of `v` with the last element removed.
pub fn shorten<T: Clone>(v: &Vec<T>) -> Vec<T> {
    let mut v = v.to_vec();
    v.pop();
    v
}

/// Returns a copy of `v` with the first element added at the end.
pub fn extend<T: Clone>(v: &Vec<T>) -> Vec<T> {
    let mut v = v.to_vec();
    v.push(v[0].clone());
    v
}

// Applies `f` to the first entry of v.
pub fn mutate_inner<T: Clone>(v: &Vec<T>, f: fn(&mut T)) -> Vec<T> {
    let mut v = v.clone();
    f(&mut v[0]);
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
