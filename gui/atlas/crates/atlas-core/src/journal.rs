use crate::{hash, now_ms, strict_json, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
const MAX_LOG: usize = 16 * 1024 * 1024;
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub sequence: u64,
    pub time_ms: u64,
    pub operation_id: String,
    pub method: String,
    pub phase: String,
    pub previous: String,
    pub hash: String,
}
pub struct Journal {
    path: PathBuf,
    last: String,
    sequence: u64,
    entries: Vec<Entry>,
}
impl Journal {
    pub fn open(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|_| Error::new("JOURNAL", "Cannot create audit directory"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|_| Error::new("JOURNAL", "Cannot protect audit directory"))?;
            }
        }
        let mut j = Self {
            path,
            last: "0".repeat(64),
            sequence: 0,
            entries: Vec::new(),
        };
        if j.path.exists() {
            let meta = fs::symlink_metadata(&j.path)
                .map_err(|_| Error::new("JOURNAL", "Audit metadata unavailable"))?;
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_LOG as u64 {
                return Err(Error::new(
                    "JOURNAL",
                    "Audit file is unsafe or exceeds its retention budget",
                ));
            }
            let mut data = Vec::new();
            fs::File::open(&j.path)
                .and_then(|f| f.take(MAX_LOG as u64 + 1).read_to_end(&mut data))
                .map_err(|_| Error::new("JOURNAL", "Cannot read audit journal"))?;
            if !data.is_empty() && data.last() != Some(&b'\n') {
                return Err(Error::new(
                    "JOURNAL_TRUNCATED",
                    "Audit tail is incomplete; preserve and repair before issuing more operations",
                ));
            }
            for line in data.split(|b| *b == b'\n').filter(|x| !x.is_empty()) {
                let value = strict_json::parse(line, 8192)?;
                let e: Entry = serde_json::from_value(value)
                    .map_err(|_| Error::new("JOURNAL", "Invalid audit row"))?;
                if e.sequence != j.sequence + 1 || e.previous != j.last || entry_hash(&e) != e.hash
                {
                    return Err(Error::new(
                        "JOURNAL_INTEGRITY",
                        "Audit chain does not verify",
                    ));
                }
                j.sequence = e.sequence;
                j.last = e.hash.clone();
                j.entries.push(e);
            }
        }
        Ok(j)
    }
    pub fn append(&mut self, id: &str, method: &str, phase: &str) -> Result<()> {
        if id.len() > 128 || method.len() > 96 || phase.len() > 32 {
            return Err(Error::new("JOURNAL", "Invalid event identity"));
        }
        let mut e = Entry {
            sequence: self.sequence + 1,
            time_ms: now_ms(),
            operation_id: id.into(),
            method: method.into(),
            phase: phase.into(),
            previous: self.last.clone(),
            hash: String::new(),
        };
        e.hash = entry_hash(&e);
        let mut line =
            serde_json::to_vec(&e).map_err(|_| Error::new("JOURNAL", "Cannot serialize event"))?;
        line.push(b'\n');
        if fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0) + line.len() as u64
            > MAX_LOG as u64
        {
            return Err(Error::new(
                "JOURNAL_FULL",
                "Export/archive the audit log before more operations",
            ));
        }
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(Error::new("JOURNAL", "Audit symlinks are refused"));
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let f = options
            .open(&self.path)
            .map_err(|_| Error::new("JOURNAL", "Cannot open audit log"))?;
        append_or_restore(&self.path, &f, |mut f| {
            f.write_all(&line).and_then(|_| f.sync_all())
        })
        .map_err(|_| {
            Error::new(
                "JOURNAL",
                "Audit persistence failed; mutation is not authorized",
            )
        })?;
        self.sequence = e.sequence;
        self.last = e.hash.clone();
        self.entries.push(e);
        Ok(())
    }
    pub fn tail(&self, limit: usize) -> Vec<Entry> {
        self.entries
            .iter()
            .rev()
            .take(limit.min(512))
            .cloned()
            .collect()
    }
    pub fn unresolved(&self) -> Vec<Entry> {
        let mut state = std::collections::BTreeMap::new();
        for e in &self.entries {
            state.insert(e.operation_id.clone(), e);
        }
        state
            .values()
            .filter(|e| matches!(e.phase.as_str(), "SUBMITTED" | "UNKNOWN"))
            .map(|e| (*e).clone())
            .collect()
    }
    pub fn checkpoint(&self) -> &str {
        &self.last
    }
}
pub fn failure_phase(error: &Error) -> &'static str {
    if error.outcome_unknown {
        "UNKNOWN"
    } else {
        "REJECTED"
    }
}
fn entry_hash(e: &Entry) -> String {
    hash(
        format!(
            "BTX_ATLAS_AUDIT_1\0{}\0{}\0{}\0{}\0{}\0{}",
            e.sequence, e.time_ms, e.operation_id, e.method, e.phase, e.previous
        )
        .as_bytes(),
    )
}
/// A full disk can take part of a line. Left in the file, that part makes the
/// next event unreadable and `open` refuse the journal, so cut it off again.
/// Windows does not let a handle opened for appending shorten the file, so
/// that is done with a second one.
fn append_or_restore(
    path: &Path,
    f: &fs::File,
    write: impl FnOnce(&fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let length = f.metadata()?.len();
    write(f).inspect_err(|_| {
        let _ = OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_len(length).and_then(|_| f.sync_all()));
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_partly_written_line_is_cut_off_again() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let mut j = Journal::open(p.clone()).unwrap();
        j.append("one", "walletlock", "SUCCEEDED").unwrap();

        // What a full disk does: some bytes arrive, then the write fails.
        let f = OpenOptions::new().append(true).open(&p).unwrap();
        let failed = append_or_restore(&p, &f, |mut f| {
            f.write_all(b"{\"sequence\":2,\"time_ms\":17")?;
            Err(io::ErrorKind::StorageFull.into())
        });
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::StorageFull);

        j.append("two", "walletlock", "SUCCEEDED").unwrap();
        let reopened = Journal::open(p).unwrap();
        assert_eq!(reopened.checkpoint(), j.checkpoint());
        assert_eq!(reopened.tail(8).len(), 2);
    }
    #[test]
    fn reload() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let mut j = Journal::open(p.clone()).unwrap();
        j.append("id", "walletlock", "SUBMITTED").unwrap();
        assert_eq!(j.unresolved().len(), 1);
        j.append("id", "walletlock", "SUCCEEDED").unwrap();
        assert!(j.unresolved().is_empty());
        let r = Journal::open(p).unwrap();
        assert_eq!(j.checkpoint(), r.checkpoint());
    }
    #[test]
    fn clean_rejection_clears_unresolved_while_unknown_remains_unresolved() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.jsonl");
        let mut j = Journal::open(p).unwrap();

        let clean_err = Error::new("RPC_-6", "Insufficient funds");
        assert_eq!(failure_phase(&clean_err), "REJECTED");
        j.append("op-clean", "sendrawtransaction", "SUBMITTED")
            .unwrap();
        assert_eq!(j.unresolved().len(), 1);
        j.append("op-clean", "sendrawtransaction", failure_phase(&clean_err))
            .unwrap();
        assert!(j.unresolved().is_empty());

        let unknown_err = Error::unknown("RPC deadline expired");
        assert_eq!(failure_phase(&unknown_err), "UNKNOWN");
        j.append("op-unknown", "sendrawtransaction", "SUBMITTED")
            .unwrap();
        j.append(
            "op-unknown",
            "sendrawtransaction",
            failure_phase(&unknown_err),
        )
        .unwrap();
        let unresolved = j.unresolved();
        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0].operation_id, "op-unknown");
        assert_eq!(unresolved[0].phase, "UNKNOWN");
    }
    #[test]
    fn corrupt() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a");
        fs::write(&p, b"{\"truncated\":").unwrap();
        assert!(Journal::open(p).is_err());
    }
}
