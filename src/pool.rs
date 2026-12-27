use crate::{Decision, EpochCedarTable, Limits, Permit, QfbvCertifier};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Ping {
        request_id: u64,
    },
    Admission {
        request_id: u64,
        rule: Permit,
    },
    Reduction {
        request_id: u64,
        before: Vec<Permit>,
        after: Vec<Permit>,
    },
    Replace {
        request_id: u64,
        epoch: u64,
        rules: Vec<Permit>,
    },
    Check {
        request_id: u64,
        epoch: u64,
        packed: u32,
    },
}

pub fn worker() -> io::Result<()> {
    let cert = QfbvCertifier(Limits::default());
    let mut table = EpochCedarTable::new(0, cert.0, &[]).unwrap();
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let result = match serde_json::from_str::<Request>(&line?) {
            Ok(Request::Ping { request_id }) => json!({"request_id":request_id,"ready":true}),
            Ok(req) => {
                let (id, ok) = match req {
                    Request::Admission { request_id, rule } => {
                        (request_id, cert.verify_admission(rule))
                    }
                    Request::Reduction {
                        request_id,
                        before,
                        after,
                    } => (
                        request_id,
                        cert.verify_reduction_non_expansion(&before, &after),
                    ),
                    Request::Replace {
                        request_id,
                        epoch,
                        rules,
                    } => (request_id, table.replace(epoch, &rules).is_ok()),
                    Request::Check {
                        request_id,
                        epoch,
                        packed,
                    } => (request_id, table.check(epoch, packed) == Decision::Allow),
                    Request::Ping { .. } => unreachable!(),
                };
                json!({"request_id":id,"allow":ok})
            }
            Err(_) => json!({"request_id":null,"allow":false}),
        };
        writeln!(out, "{result}")?;
        out.flush()?;
    }
    Ok(())
}

pub(crate) fn accept_reply(expected: u64, got: u64, on_time: bool) -> bool {
    on_time && got == expected
}

#[derive(PartialEq, Debug)]
pub(crate) enum Completion {
    Allow,
    Deny,
    DenyAndRestart,
}

pub(crate) fn complete(id: u64, response: Option<(u64, bool)>) -> Completion {
    match response {
        Some((got, allowed)) if accept_reply(id, got, true) => {
            if allowed {
                Completion::Allow
            } else {
                Completion::Deny
            }
        }
        _ => Completion::DenyAndRestart,
    }
}

struct Pipe {
    child: Child,
    send: Sender<String>,
    recv: Receiver<String>,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Pipe {
    fn start(path: &Path) -> io::Result<Self> {
        let mut child = Command::new(path)
            .arg("worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let (send, requests) = mpsc::channel::<String>();
        let (responses, recv) = mpsc::channel();
        // Both writing and reading run off the caller's deadline path.
        thread::spawn(move || {
            for line in requests {
                let mut reply = String::new();
                if input.write_all(line.as_bytes()).is_err()
                    || input.flush().is_err()
                    || output.read_line(&mut reply).unwrap_or(0) == 0
                    || responses.send(reply).is_err()
                {
                    break;
                }
            }
        });
        let pipe = Self { child, send, recv };
        let ping = json!({"op":"ping","request_id":0});
        if pipe.exchange(&ping, 0, Duration::from_secs(10))
            != Some(json!({"request_id":0,"ready":true}))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "worker handshake failed",
            ));
        }
        Ok(pipe)
    }
    fn exchange(&self, req: &Value, id: u64, budget: Duration) -> Option<Value> {
        let start = Instant::now();
        self.send.send(format!("{req}\n")).ok()?;
        let line = self
            .recv
            .recv_timeout(budget.checked_sub(start.elapsed())?)
            .ok()?;
        let v: Value = serde_json::from_str(&line).ok()?;
        accept_reply(id, v.get("request_id")?.as_u64()?, start.elapsed() < budget).then_some(v)
    }
}

pub struct PersistentGatePool {
    path: PathBuf,
    pipe: Option<Pipe>,
    pub deadline_ms: u64,
    last: u64,
}

impl PersistentGatePool {
    pub fn open(path: impl AsRef<Path>, deadline_ms: u64) -> io::Result<Self> {
        let path = path.as_ref().to_owned();
        Ok(Self {
            pipe: Some(Pipe::start(&path)?),
            path,
            deadline_ms,
            last: 0,
        })
    }
    pub fn request_id(&self) -> u64 {
        self.last
    }
    pub fn pid(&self) -> Option<u32> {
        self.pipe.as_ref().map(|p| p.child.id())
    }

    /// Deny on timeout or malformed output. A fresh process has no permits.
    pub fn check(&mut self, mut req: Value) -> Decision {
        let Some(id) = self.last.checked_add(1) else {
            return Decision::Deny;
        };
        let Some(obj) = req.as_object_mut() else {
            return Decision::Deny;
        };
        obj.insert("request_id".into(), json!(id));
        self.last = id;
        let response = self
            .pipe
            .as_ref()
            .and_then(|p| p.exchange(&req, id, Duration::from_millis(self.deadline_ms)));
        let message = response.and_then(|reply| {
            if reply.as_object()?.len() != 2 {
                return None;
            }
            Some((
                reply.get("request_id")?.as_u64()?,
                reply.get("allow")?.as_bool()?,
            ))
        });
        match complete(id, message) {
            Completion::Allow => return Decision::Allow,
            Completion::Deny => return Decision::Deny,
            Completion::DenyAndRestart => {}
        }
        drop(self.pipe.take());
        self.pipe = Pipe::start(&self.path).ok();
        Decision::Deny
    }
}
