use crate::{Limits, Permit, QfbvCertifier};
pub use cedar_policy::Decision;
use cedar_policy::{
    Authorizer, Context, Entities, EntityUid, PolicySet, Request, RestrictedExpression,
};
use std::{hint::black_box, time::Instant};

pub const STATES: u32 = 1 << 18;

pub fn pack(q: u8, m: u8, r: u16) -> Option<u32> {
    (q < 16 && m < 16 && r < 1024).then_some(((q as u32) << 14) | ((m as u32) << 10) | r as u32)
}
pub fn unpack(x: u32) -> (u8, u8, u16) {
    ((x >> 14) as u8, ((x >> 10) & 15) as u8, (x & 1023) as u16)
}
pub(crate) fn valid_key(epoch: u64, requested: u64, key: u32) -> bool {
    epoch == requested && key < STATES
}

struct Reference {
    auth: Authorizer,
    entities: Entities,
    ids: [EntityUid; 3],
    policies: PolicySet,
}
impl Reference {
    fn build(l: Limits, rules: &[Permit]) -> Result<Self, String> {
        let mut text=format!("forbid(principal, action, resource) when {{ context.r >= {} || context.m == 0 || context.m > {} || context.q < {} }};\n",
            l.protected_floor,l.max_blast,l.q4_min);
        for p in rules {
            let masks = (1..=15u8)
                .filter(|&m| m & p.blast_mask == m)
                .collect::<Vec<_>>();
            text.push_str(&format!("permit(principal, action, resource) when {{ context.r == {} && context.q >= {} && {:?}.contains(context.m) }};\n",
                p.resource_id,p.q4_min,masks));
        }
        Ok(Self {
            auth: Authorizer::new(),
            entities: Entities::empty(),
            ids: [
                r#"Actor::"client""#.parse().unwrap(),
                r#"Action::"write""#.parse().unwrap(),
                r#"Object::"item""#.parse().unwrap(),
            ],
            policies: text.parse::<PolicySet>().map_err(|e| e.to_string())?,
        })
    }
    fn allow(&self, x: u32, json: bool) -> bool {
        let (q, m, r) = unpack(x);
        let ctx = if json {
            Context::from_json_str(&format!(r#"{{"q":{q},"m":{m},"r":{r}}}"#), None).unwrap()
        } else {
            Context::from_pairs(
                [("q", q as i64), ("m", m as i64), ("r", r as i64)]
                    .map(|(k, v)| (k.to_owned(), RestrictedExpression::new_long(v))),
            )
            .unwrap()
        };
        let [principal, action, resource] = self.ids.clone();
        let req = Request::new(principal, action, resource, ctx, None).unwrap();
        let result = self
            .auth
            .is_authorized(&req, &self.policies, &self.entities);
        assert!(
            result.diagnostics().errors().next().is_none(),
            "invalid policy"
        );
        result.decision() == Decision::Allow
    }
}

pub struct EpochCedarTable {
    epoch: u64,
    limits: Limits,
    bits: Vec<u64>,
    reference: Reference,
}
impl EpochCedarTable {
    /// Compile an administrative policy. Even a broad grant is bounded by forbid.
    pub fn new(epoch: u64, limits: Limits, rules: &[Permit]) -> Result<Self, String> {
        if !limits.valid() || !rules.iter().all(|p| p.valid()) {
            return Err("invalid policy".into());
        }
        let reference = Reference::build(limits, rules)?;
        let mut bits = vec![0u64; STATES as usize / 64];
        for p in rules {
            for q in p.q4_min..16 {
                for m in 1..16 {
                    if p.covers(q, m, p.resource_id) && limits.safe(q, m, p.resource_id) {
                        let i = pack(q, m, p.resource_id).unwrap() as usize;
                        bits[i / 64] |= 1u64 << (i % 64);
                    }
                }
            }
        }
        Ok(Self {
            epoch,
            limits,
            bits,
            reference,
        })
    }
    /// Atomically replace the full permit layer under the same immutable limits.
    pub fn replace(&mut self, epoch: u64, rules: &[Permit]) -> Result<(), String> {
        if epoch <= self.epoch
            || !rules
                .iter()
                .all(|p| QfbvCertifier(self.limits).verify_admission(*p))
        {
            return Err("epoch or admission denied".into());
        }
        *self = Self::new(epoch, self.limits, rules)?;
        Ok(())
    }
    pub fn check(&self, epoch_id: u64, packed_18bit: u32) -> Decision {
        let i = packed_18bit as usize;
        if valid_key(self.epoch, epoch_id, packed_18bit) && (self.bits[i / 64] >> (i % 64)) & 1 == 1
        {
            Decision::Allow
        } else {
            Decision::Deny
        }
    }
    pub fn verify_exhaustive_parity(&self) -> usize {
        (0..STATES)
            .filter(|&i| {
                self.reference.allow(i, false) != (self.check(self.epoch, i) == Decision::Allow)
            })
            .count()
    }
    pub fn parity_bench(&self) -> serde_json::Value {
        fn measure(f: impl Fn(u32) -> bool) -> (Vec<bool>, f64) {
            let start = Instant::now();
            let values = (0..STATES).map(|i| f(black_box(i))).collect::<Vec<_>>();
            (values, start.elapsed().as_secs_f64() * 1e9 / STATES as f64)
        }
        let (json, j) = measure(|i| self.reference.allow(i, true));
        let (native, n) = measure(|i| self.reference.allow(i, false));
        let (fast, t) = measure(|i| self.check(black_box(self.epoch), i) == Decision::Allow);
        let mismatches = (0..STATES as usize)
            .filter(|&i| json[i] != native[i] || native[i] != fast[i])
            .count();
        serde_json::json!({"cedar":"4.15.0","states":STATES,"mismatches":mismatches,"allowed":fast.iter().filter(|v|**v).count(),
            "json_ns":j,"native_ns":n,"table_ns":t})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries_and_rotation() {
        let p = Permit {
            q4_min: 0,
            blast_mask: 15,
            resource_id: 17,
        };
        let mut t = EpochCedarTable::new(
            7,
            Limits::default(),
            &[
                p,
                Permit {
                    resource_id: 18,
                    ..p
                },
            ],
        )
        .unwrap();
        for (q, m, r, yes) in [
            (10, 3, 17, true),
            (10, 1, 17, true),
            (10, 4, 17, false),
            (15, 0, 17, false),
            (9, 3, 17, false),
            (15, 1, 18, false),
        ] {
            let k = pack(q, m, r).unwrap();
            assert_eq!(t.check(7, k) == Decision::Allow, yes);
            assert_eq!(t.reference.allow(k, false), yes);
            assert_eq!(t.check(6, k), Decision::Deny);
            assert_eq!(t.check(7, k | STATES), Decision::Deny);
        }
        assert!(t.replace(8, &[p]).is_err());
        assert!(t.replace(7, &[]).is_err());
        let grant = Permit {
            q4_min: 12,
            blast_mask: 3,
            ..p
        };
        t.replace(8, &[grant]).unwrap();
        let edge = pack(12, 3, 17).unwrap();
        assert_eq!(t.check(8, edge), Decision::Allow);
        assert_eq!(t.check(7, edge), Decision::Deny);
        assert_eq!(t.check(8, pack(11, 3, 17).unwrap()), Decision::Deny);
        t.replace(9, &[]).unwrap();
        assert_eq!(t.check(9, edge), Decision::Deny);
    }
    #[test]
    fn sparse_mask() {
        let p = Permit {
            q4_min: 8,
            blast_mask: 5,
            resource_id: 1023,
        };
        let t = EpochCedarTable::new(
            0,
            Limits {
                protected_floor: 1024,
                max_blast: 15,
                q4_min: 0,
            },
            &[p],
        )
        .unwrap();
        for (m, ok) in [(2, false), (1, true), (4, true), (5, true), (6, false)] {
            assert_eq!(t.check(0, pack(9, m, 1023).unwrap()) == Decision::Allow, ok);
        }
    }
}
