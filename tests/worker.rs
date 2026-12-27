#![forbid(unsafe_code)]
use cedar_dfa_gate::{Decision, PersistentGatePool};
use serde_json::json;
#[test]
fn timeout_reaps_and_resets() {
    let mut p = PersistentGatePool::open(env!("CARGO_BIN_EXE_cedar-dfa-gate"), 2000).unwrap();
    let rule = json!({"resource_id":1,"blast_mask":1,"q4_min":12});
    let install = json!({"op":"replace","epoch":7,"rules":[rule]});
    let req = json!({"op":"check","epoch":7,"packed":(12<<14)+1025});
    assert_eq!(p.check(install.clone()), Decision::Allow);
    assert_eq!(p.check(req.clone()), Decision::Allow);
    let pid = p.pid().unwrap();
    p.deadline_ms = 0;
    assert_eq!(p.check(req.clone()), Decision::Deny);
    assert_ne!(p.pid().unwrap(), pid);
    p.deadline_ms = 2000;
    assert_eq!(p.check(req.clone()), Decision::Deny);
    assert_eq!(p.check(install), Decision::Allow);
    assert_eq!(p.check(req), Decision::Allow);
    assert_eq!(p.request_id(), 6);
}
