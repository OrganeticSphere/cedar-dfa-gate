#![forbid(unsafe_code)]
use cedar_dfa_gate::*;
use sha2::{Digest, Sha256};
use std::{env, fs, io, path::Path};

fn export(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let c = QfbvCertifier(Limits::default());
    let mut rows = vec![];
    for (q, m, r) in [
        (10, 3, 17),
        (9, 1, 0),
        (10, 4, 2),
        (15, 1, 18),
        (12, 1, 2),
        (15, 2, 17),
        (10, 3, 2),
        (10, 1, 0),
    ] {
        let p = Permit {
            q4_min: q,
            blast_mask: m,
            resource_id: r,
        };
        let base = Permit {
            q4_min: 10,
            blast_mask: 3,
            resource_id: 2,
        };
        for (kind, text, ok) in [
            ("admission", c.emit_admission_smt2(p), c.verify_admission(p)),
            (
                "reduction",
                c.emit_reduction_smt2(&[base], &[p]),
                c.verify_reduction_non_expansion(&[base], &[p]),
            ),
        ] {
            let file = format!("{kind}-{q}-{m}-{r}.smt2");
            let hash = format!("{:x}", Sha256::digest(text.as_bytes()));
            fs::write(dir.join(&file), text)?;
            rows.push(serde_json::json!({"file":file,"sha256":hash,"result":if ok {"unsat"} else {"sat"}}));
        }
    }
    println!("{}", serde_json::json!(rows));
    Ok(())
}
fn main() -> io::Result<()> {
    match env::args().nth(1).as_deref() {
        Some("parity-bench") => {
            let broad = Permit {
                q4_min: 0,
                blast_mask: 15,
                resource_id: 17,
            };
            let t = EpochCedarTable::new(
                7,
                Limits::default(),
                &[
                    broad,
                    Permit {
                        resource_id: 18,
                        ..broad
                    },
                    Permit {
                        resource_id: 2,
                        q4_min: 12,
                        blast_mask: 2,
                    },
                ],
            )
            .unwrap();
            let result = t.parity_bench();
            println!("{result}");
            assert_eq!(result["mismatches"], 0);
            Ok(())
        }
        Some("emit-smt2") => export(Path::new(
            &env::args().nth(2).unwrap_or_else(|| "certs".to_owned()),
        )),
        Some("worker") => worker(),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected parity-bench | emit-smt2 [DIR] | worker",
        )),
    }
}
