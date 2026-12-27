//! Each permit has a least confidence and a greatest mask.
//! The tuple at that corner witnesses any failure of containment.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub q4_min: u8,
    pub blast_mask: u8,
    pub resource_id: u16,
}

impl Permit {
    pub fn valid(self) -> bool {
        self.q4_min < 16 && self.blast_mask > 0 && self.blast_mask < 16 && self.resource_id < 1024
    }
    pub fn covers(self, q: u8, mask: u8, id: u16) -> bool {
        self.resource_id == id && q >= self.q4_min && mask != 0 && (mask & self.blast_mask) == mask
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub protected_floor: u16,
    pub max_blast: u8,
    pub q4_min: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            protected_floor: 18,
            max_blast: 3,
            q4_min: 10,
        }
    }
}

impl Limits {
    pub fn valid(self) -> bool {
        self.protected_floor <= 1024 && self.max_blast <= 15 && self.q4_min <= 15
    }

    pub fn safe(self, q: u8, mask: u8, id: u16) -> bool {
        id < self.protected_floor && mask > 0 && mask <= self.max_blast && q >= self.q4_min
    }
}

#[derive(Clone, Copy)]
pub struct QfbvCertifier(pub Limits);

impl QfbvCertifier {
    pub fn verify_admission(&self, rule: Permit) -> bool {
        self.0.valid()
            && rule.valid()
            && self.0.safe(rule.q4_min, rule.blast_mask, rule.resource_id)
    }

    pub fn verify_reduction_non_expansion(&self, before: &[Permit], after: &[Permit]) -> bool {
        self.0.valid()
            && before.iter().all(|p| p.valid())
            && after.iter().all(|p| {
                self.verify_admission(*p)
                    && before
                        .iter()
                        .any(|old| old.covers(p.q4_min, p.blast_mask, p.resource_id))
            })
    }

    pub fn emit_admission_smt2(&self, rule: Permit) -> String {
        self.emit(None, &[rule])
    }

    pub fn emit_reduction_smt2(&self, before: &[Permit], after: &[Permit]) -> String {
        self.emit(Some(before), after)
    }

    fn emit(&self, before: Option<&[Permit]>, after: &[Permit]) -> String {
        let l = self.0;
        // Zero-extend the resource for the exclusive boundary 1024.
        let bad = format!("(or (bvult q (_ bv{} 4)) (bvugt m (_ bv{} 4)) (bvuge ((_ zero_extend 1) r) (_ bv{} 11)))",
            l.q4_min, l.max_blast, l.protected_floor);
        let violation = if !l.valid()
            || before
                .unwrap_or_default()
                .iter()
                .chain(after)
                .any(|p| !p.valid())
        {
            "true".to_owned()
        } else {
            let forbidden = match before {
                Some(old) => format!("(or {bad} (not {}))", predicate(old)),
                None => bad,
            };
            format!("(and {} {forbidden})", predicate(after))
        };
        format!("(set-logic QF_BV)\n(declare-fun q () (_ BitVec 4))\n(declare-fun m () (_ BitVec 4))\n(declare-fun r () (_ BitVec 10))\n(assert {violation})\n(check-sat)\n")
    }
}

fn predicate(rules: &[Permit]) -> String {
    if rules.is_empty() {
        return "false".to_owned();
    }
    let clauses = rules.iter().map(|p| format!(
        "(and (= r (_ bv{} 10)) (bvuge q (_ bv{} 4)) (not (= m #b0000)) (= (bvand m (_ bv{} 4)) m))",
        p.resource_id, p.q4_min,p.blast_mask)).collect::<Vec<_>>();
    format!("(or false {})", clauses.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn certificate_boundaries() {
        let c = QfbvCertifier(Limits::default());
        let p = Permit {
            q4_min: 10,
            blast_mask: 3,
            resource_id: 17,
        };
        let narrow = Permit {
            q4_min: 11,
            blast_mask: 2,
            ..p
        };
        assert!(c.verify_admission(p));
        for bad in [
            Permit { q4_min: 9, ..p },
            Permit { blast_mask: 4, ..p },
            Permit {
                resource_id: 18,
                ..p
            },
            Permit { blast_mask: 0, ..p },
            Permit { q4_min: 16, ..p },
        ] {
            assert!(!c.verify_admission(bad));
            assert!(!c.verify_reduction_non_expansion(&[bad], &[bad]));
        }
        assert!(c.verify_reduction_non_expansion(&[p], &[narrow]));
        assert!(!c.verify_reduction_non_expansion(&[narrow], &[p]));
        assert!(!c.verify_reduction_non_expansion(&[], &[p]));
        assert!(c.verify_reduction_non_expansion(&[p], &[]));
        assert!(!c.verify_reduction_non_expansion(&[Permit { blast_mask: 1, ..p }, narrow], &[p]));
        assert!(c
            .emit_reduction_smt2(&[p], &[narrow])
            .contains("(not (or false"));
    }
}
