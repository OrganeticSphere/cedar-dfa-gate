//! Symbolic control properties. Native tests cover the same predicates.
//! Process lifetime and the Python binding are tested separately.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Prefix {
    Start,
    Null(u8),
    Number(u8, Option<u16>),
    Complete,
    End,
}
const EOS: u16 = 256;

fn advance(s: Prefix, b: u16) -> Option<Prefix> {
    use Prefix::*;
    match s {
        Start if b == 91 => Some(Number(0, None)),
        Start if b == 110 => Some(Null(1)),
        Null(1) if b == 117 => Some(Null(2)),
        Null(2) if b == 108 => Some(Null(3)),
        Null(3) if b == 108 => Some(Complete),
        Number(i, n) => {
            let cap = if i == 2 { 1023 } else { 15 };
            if (48..=57).contains(&b) && n != Some(0) {
                let value = n.unwrap_or(0) * 10 + (b - 48);
                (value <= cap && !(i == 1 && value == 0)).then_some(Number(i, Some(value)))
            } else if n.is_some() && i < 2 && b == 44 {
                Some(Number(i + 1, None))
            } else if n.is_some() && i == 2 && b == 93 {
                Some(Complete)
            } else {
                None
            }
        }
        Complete if b == EOS => Some(End),
        _ => None,
    }
}

fn grammar(bytes: [u16; 14]) {
    use Prefix::*;
    let mut s = Start;
    for b in bytes {
        let next = match s {
            Start => 91,
            Null(1) => 117,
            Null(_) => 108,
            Number(_, None) => 49,
            Number(2, _) => 93,
            Number(_, _) => 44,
            Complete => EOS,
            End => {
                assert!(advance(s, b).is_none());
                break;
            }
        };
        assert!(advance(s, next).is_some());
        let Some(t) = advance(s, b) else { return };
        match t {
            Number(i, Some(x)) => {
                assert!(i <= 2 && x <= if i == 2 { 1023 } else { 15 });
                assert!(i != 1 || x > 0);
                assert!((48..=57).contains(&b) && !matches!(s, Number(_, Some(0))));
            }
            Number(i, None) => assert!(i == 0 && b == 91 || i > 0 && b == 44),
            Complete => {
                assert!(s == Null(3) && b == 108 || matches!(s, Number(2, Some(_))) && b == 93)
            }
            End => assert!(s == Complete && b == EOS),
            Null(_) => assert!(matches!(b, 110 | 117 | 108)),
            Start => unreachable!(),
        }
        s = t;
    }
    assert!(s == End);
}

fn epoch(e: u64, f: u64, k: u32) {
    if e != f || k >= STATES {
        assert!(!valid_key(e, f, k))
    } else {
        let (q, m, r) = unpack(k);
        assert!(valid_key(e, f, k) && pack(q, m, r) == Some(k));
    }
    if f > e {
        assert!(!valid_key(f, e, k))
    }
}

fn admission(p: Permit, k: u32) {
    let c = QfbvCertifier(Limits::default());
    let ok = c.verify_admission(p);
    let (q, m, r) = unpack(k & (STATES - 1));
    if ok && p.covers(q, m, r) {
        assert!(r < 18 && q >= 10 && m > 0 && m <= 3);
    }
    if p.valid() && !ok {
        assert!(p.covers(p.q4_min, p.blast_mask, p.resource_id));
        assert!(p.resource_id >= 18 || p.q4_min < 10 || p.blast_mask > 3);
    }
    if !p.valid() {
        assert!(!ok)
    }
}
fn reduction(a: Permit, b: Permit, p: Permit, k: u32) {
    let c = QfbvCertifier(Limits::default());
    let (q, m, r) = unpack(k & (STATES - 1));
    if c.verify_reduction_non_expansion(&[a, b], &[p]) && p.covers(q, m, r) {
        assert!(a.covers(q, m, r) || b.covers(q, m, r));
        assert!(r < 18 && q >= 10 && m > 0 && m <= 3);
    }
}
fn sequence(id: u64, reply: u64) {
    assert!(!accept_reply(id, reply, false));
    assert!(complete(id, None) == Completion::DenyAndRestart);
    if let Some(next) = id.checked_add(1) {
        assert!(complete(next, Some((id, true))) == Completion::DenyAndRestart);
        assert!(complete(next, Some((next, true))) == Completion::Allow);
        assert!(complete(next, Some((next, false))) == Completion::Deny);
        assert!(!accept_reply(next, id, true));
        assert!(accept_reply(next, next, true));
        assert_eq!(accept_reply(next, reply, true), reply == next);
    }
}

#[cfg(kani)]
fn rule() -> Permit {
    Permit {
        q4_min: kani::any(),
        blast_mask: kani::any(),
        resource_id: kani::any(),
    }
}
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(18)]
fn proof_dfa_tuple_grammar_soundness_and_no_deadlock() {
    grammar(kani::any())
}
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(18)]
fn proof_epoch_table_monotonicity_and_fail_closed() {
    epoch(kani::any(), kani::any(), kani::any())
}
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(18)]
fn proof_qfbv_admission_equivalence() {
    admission(rule(), kani::any())
}
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(18)]
fn proof_qfbv_reduction_non_expansion_soundness() {
    reduction(rule(), rule(), rule(), kani::any())
}
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(18)]
fn proof_persistent_pool_timeout_respawn_no_shift() {
    sequence(kani::any(), kani::any())
}

#[cfg(all(test, not(kani)))]
mod native {
    use super::*;
    const P: Permit = Permit {
        q4_min: 10,
        blast_mask: 3,
        resource_id: 9,
    };
    #[test]
    fn grammar_cases() {
        for word in [
            "[15,15,1023]",
            "[0,1,0]",
            "null",
            "[00,1,0]",
            "[0,0,0]",
            "[1,1,1024]",
        ] {
            let mut a = [EOS; 14];
            for (v, b) in a.iter_mut().zip(word.bytes()) {
                *v = b as u16
            }
            grammar(a);
        }
        assert!(advance(Prefix::Number(0, Some(0)), 49).is_none());
        assert!(advance(Prefix::Complete, 93).is_none());
    }
    #[test]
    fn epochs() {
        epoch(1, 1, 3);
        epoch(1, 2, 3);
        epoch(4, 4, STATES)
    }
    #[test]
    fn admissions() {
        admission(P, pack(13, 1, 9).unwrap());
        admission(Permit { q4_min: 1, ..P }, 0)
    }
    #[test]
    fn reductions() {
        reduction(P, P, Permit { blast_mask: 1, ..P }, pack(13, 1, 9).unwrap())
    }
    #[test]
    fn sequence_cases() {
        sequence(0, 0);
        sequence(3, 2);
        sequence(u64::MAX, 0)
    }
}
