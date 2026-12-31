//! Optimistic, owner-selected configuration edits. Never silently rewrite an existing
//! file after an external edit. Native review covers the complete key/value patch.
use crate::{files, hash, strict_json, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, io::Write, path::Path};
const CATALOG: &str = include_str!("../../../schemas/node-settings.json");
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub expected_hash: String,
    pub section: String,
    pub values: BTreeMap<String, String>,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub hash: String,
    pub bytes: usize,
    pub values: BTreeMap<String, String>,
    pub section: String,
}
fn allowed(key: &str) -> bool {
    serde_json::from_str::<Value>(CATALOG)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .is_some_and(|a| a.iter().any(|s| s["key"] == key))
}
const SECTIONS: [&str; 6] = ["", "main", "test", "testnet4", "signet", "regtest"];
fn section(s: &str) -> Result<()> {
    if !SECTIONS.contains(&s) {
        return Err(Error::new("SECTION", "Unrecognized network config section"));
    }
    Ok(())
}
/// One line as btxd reads it (GetConfigOptions in src/common/config.cpp): text
/// after '#' is a comment, also after a section header, and `regtest.key=` above
/// the first header is `key=` in [regtest].
enum Line<'a> {
    Section(&'a str),
    Option(&'a str, &'a str, &'a str),
    Other,
}
fn read_line<'a>(line: &'a str, current: &'a str) -> Line<'a> {
    let line = line.split('#').next().unwrap_or("").trim();
    if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Line::Section(name);
    }
    let Some((key, value)) = line.split_once('=') else {
        return Line::Other;
    };
    let (key, value) = (key.trim(), value.trim());
    if current.is_empty() {
        if let Some((prefix, name)) = key.split_once('.') {
            if SECTIONS.contains(&prefix) {
                return Line::Option(prefix, name, value);
            }
        }
    }
    Line::Option(current, key, value)
}
fn parse_values(text: &str, wanted: &str) -> BTreeMap<String, String> {
    let mut current = "";
    let mut values = BTreeMap::new();
    for line in text.lines() {
        match read_line(line, current) {
            Line::Section(name) => current = name,
            // btxd uses the first value of an option that is given twice.
            Line::Option(at, key, value) if at == wanted && allowed(key) => {
                values.entry(key.into()).or_insert_with(|| value.into());
            }
            _ => {}
        }
    }
    values
}
pub fn inspect(path: &Path, wanted: &str) -> Result<Snapshot> {
    section(wanted)?;
    let b = files::read_bounded(path, 1_048_576)?;
    let text = std::str::from_utf8(&b).map_err(|_| Error::new("CONFIG", "Config is not UTF-8"))?;
    Ok(Snapshot {
        hash: hash(&b),
        bytes: b.len(),
        values: parse_values(text, wanted),
        section: wanted.into(),
    })
}
pub fn render(text: &str, edit: &Edit) -> Result<String> {
    section(&edit.section)?;
    if edit.values.len() > 64 {
        return Err(Error::new("CONFIG", "Too many settings in one edit"));
    }
    for (k, v) in &edit.values {
        if !allowed(k) || v.len() > 1024 || v.chars().any(char::is_control) || v.contains('#') {
            return Err(Error::new(
                "CONFIG",
                "Unapproved key or multiline/comment value",
            ));
        }
    }
    // An empty value removes the setting. `key=` is not "not set" for btxd: it is
    // 0 or on for some options, and stops the start for others.
    let set: Vec<String> = edit
        .values
        .iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let mut out: Vec<String> = Vec::new();
    let mut current = "";
    let mut emitted = set.is_empty();
    for line in text.lines() {
        match read_line(line, current) {
            Line::Section(name) => {
                if current == edit.section && !emitted {
                    out.extend(set.iter().cloned());
                    emitted = true;
                }
                current = name;
            }
            Line::Option(at, key, _) if at == edit.section && edit.values.contains_key(key) => {
                continue;
            }
            _ => {}
        }
        out.push(line.to_owned());
    }
    if !emitted {
        if current != edit.section {
            out.push(format!("[{}]", edit.section));
        }
        out.extend(set);
    }
    let result = out.join("\n") + "\n";
    if result.len() > 1_048_576 {
        return Err(Error::new(
            "CONFIG_SIZE",
            "Resulting configuration exceeds budget",
        ));
    }
    Ok(result)
}
pub fn apply(path: &Path, edit: &Edit) -> Result<Snapshot> {
    let before = files::read_bounded(path, 1_048_576)?;
    if hash(&before) != edit.expected_hash {
        return Err(Error::new(
            "CONFIG_CONFLICT",
            "Configuration changed outside Atlas; read and review it again",
        ));
    }
    let text =
        std::str::from_utf8(&before).map_err(|_| Error::new("CONFIG", "Config is not UTF-8"))?;
    let after = render(text, edit)?;
    let parent = path
        .parent()
        .ok_or_else(|| Error::new("CONFIG", "Configuration has no parent directory"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| Error::new("CONFIG_WRITE", "Cannot stage config beside original"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::new("PERMISSIONS", "Cannot restrict config permissions"))?;
    }
    tmp.write_all(after.as_bytes())
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|_| Error::new("CONFIG_WRITE", "Cannot persist staged config"))?;
    if hash(&files::read_bounded(path, 1_048_576)?) != edit.expected_hash {
        return Err(Error::new(
            "CONFIG_CONFLICT",
            "Configuration changed while staging",
        ));
    }
    tmp.persist(path)
        .map_err(|_| Error::new("CONFIG_WRITE", "Atomic config replacement failed"))?;
    #[cfg(unix)]
    {
        let _ = std::fs::File::open(parent).and_then(|f| f.sync_all());
    }
    inspect(path, &edit.section)
}
pub fn parse_edit(text: &str) -> Result<Edit> {
    serde_json::from_value(strict_json::parse(text.as_bytes(), 65536)?)
        .map_err(|_| Error::new("CONFIG", "Invalid edit contract"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retains_other_sections() {
        let e = Edit {
            expected_hash: "".into(),
            section: "main".into(),
            values: BTreeMap::from([("dbcache".into(), "512".into())]),
        };
        let s = render("# user\n[main]\ndbcache=200\n[regtest]\ndbcache=100\n", &e).unwrap();
        assert!(s.contains("dbcache=512\n[regtest]\ndbcache=100"));
        assert!(!s.contains("dbcache=200"));
    }
    fn edit(section: &str, values: &[(&str, &str)]) -> Edit {
        Edit {
            expected_hash: "".into(),
            section: section.into(),
            values: values
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }
    #[test]
    fn an_empty_value_removes_the_setting() {
        let text = "server=1\n[regtest]\nmaxmempool=500\ndbcache=300\n";
        assert_eq!(
            render(text, &edit("regtest", &[("maxmempool", "")])).unwrap(),
            "server=1\n[regtest]\ndbcache=300\n"
        );
        assert_eq!(
            render(
                text,
                &edit("regtest", &[("maxmempool", " "), ("dbcache", "450")])
            )
            .unwrap(),
            "server=1\n[regtest]\ndbcache=450\n"
        );
        // Nothing to add: no section is created for it.
        assert_eq!(render(text, &edit("main", &[("par", "")])).unwrap(), text);
    }
    #[test]
    fn a_section_header_may_have_a_comment() {
        let text = "dbcache=300\n[regtest] # lab\ndbcache=200 # small\n";
        assert_eq!(parse_values(text, "")["dbcache"], "300");
        assert_eq!(parse_values(text, "regtest")["dbcache"], "200");
        assert_eq!(
            render(text, &edit("", &[("dbcache", "450")])).unwrap(),
            "dbcache=450\n[regtest] # lab\ndbcache=200 # small\n"
        );
        assert_eq!(
            render(text, &edit("regtest", &[("dbcache", "450")])).unwrap(),
            "dbcache=300\n[regtest] # lab\ndbcache=450\n"
        );
    }
    #[test]
    fn a_section_prefix_names_the_section() {
        let text = "regtest.dbcache=200\ndbcache=300\n";
        assert_eq!(parse_values(text, "")["dbcache"], "300");
        assert_eq!(parse_values(text, "regtest")["dbcache"], "200");
        assert_eq!(
            render(text, &edit("regtest", &[("dbcache", "450")])).unwrap(),
            "dbcache=300\n[regtest]\ndbcache=450\n"
        );
    }
    #[test]
    fn the_first_of_two_values_is_shown() {
        let text = "[main]\ndbcache=200\ndbcache=300\n";
        assert_eq!(parse_values(text, "main")["dbcache"], "200");
    }
    #[test]
    fn reject_injection() {
        let e = Edit {
            expected_hash: "".into(),
            section: "".into(),
            values: BTreeMap::from([("dbcache".into(), "1\nrpcpassword=x".into())]),
        };
        assert!(render("", &e).is_err());
    }
}
