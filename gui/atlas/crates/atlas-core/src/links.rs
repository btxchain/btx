//! Startup arguments become a preview only. A file is not executed.
use crate::files;
use std::path::PathBuf;

const MAX_URI: usize = 4096;
const MAX_SWAPNET_INVITE_URI: usize = 32768;
const SWAPNET_INVITE_PREFIX: &str = "btx://swapnet/v1/";

pub fn preview_target(value: &str) -> Option<String> {
    let value = value.trim();
    if uri_ok(value) {
        return Some(value.to_owned());
    }
    // macOS hands a document opened from Finder over as a file URL, not as a path.
    let path = match value.strip_prefix("file://") {
        Some(rest) => file_url_path(rest)?,
        None => {
            if is_unc_or_device_path(value) {
                return None;
            }
            PathBuf::from(value)
        }
    };
    if is_unc_or_device_path(path.to_str()?) {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    if !name.to_ascii_lowercase().ends_with(".btx") || name.len() < 5 {
        return None;
    }
    let bytes = files::read_bounded(&path, MAX_SWAPNET_INVITE_URI + 64).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let text = text.trim();
    if text.lines().count() != 1 || !uri_ok(text) {
        return None;
    }
    Some(text.to_owned())
}

fn is_unc_or_device_path(s: &str) -> bool {
    s.contains('\0')
        || s.starts_with("//")
        || s.starts_with("/\\")
        || s.starts_with("\\/")
        || s.starts_with("\\\\")
        || s.starts_with("\\\\?\\")
        || s.starts_with("\\\\.\\")
}

/// The local path of a file URL: no host but `localhost`, no query or fragment, and percent
/// escapes decoded, except an escaped `/` or NUL. After that decode, a Windows
/// `file:///D:/...` rest is `/D:/...` or `/D:\...`. Drop that one leading slash when the
/// next bytes are an ASCII letter and `:` or `\`. `/tmp` and `/home` are left as they are.
fn file_url_path(rest: &str) -> Option<PathBuf> {
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    if !rest.starts_with('/') || rest.contains(['?', '#']) {
        return None;
    }
    let mut bytes = Vec::with_capacity(rest.len());
    let mut input = rest.bytes();
    while let Some(b) = input.next() {
        if b != b'%' {
            bytes.push(b);
            continue;
        }
        let high = char::from(input.next()?).to_digit(16)?;
        let low = char::from(input.next()?).to_digit(16)?;
        let byte = u8::try_from(high * 16 + low).ok()?;
        if byte == b'/' || byte == 0 {
            return None;
        }
        bytes.push(byte);
    }
    let mut path = String::from_utf8(bytes).ok()?;
    if is_unc_or_device_path(&path) || path.starts_with("/\\\\") {
        return None;
    }
    let raw = path.as_bytes();
    if raw.len() >= 3
        && raw[0] == b'/'
        && raw[1].is_ascii_alphabetic()
        && matches!(raw[2], b':' | b'\\')
    {
        path.remove(0);
    }
    if is_unc_or_device_path(&path) {
        return None;
    }
    Some(PathBuf::from(path))
}

fn uri_ok(value: &str) -> bool {
    let max_len = if value.starts_with(SWAPNET_INVITE_PREFIX) {
        MAX_SWAPNET_INVITE_URI
    } else {
        MAX_URI
    };
    !value.is_empty()
        && value.len() <= max_len
        && (value.starts_with("btx:") || value.starts_with("btx-p2p:"))
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn uri_is_kept_and_a_btx_file_must_hold_one_uri() {
        assert_eq!(
            preview_target("btx:address?amount=0.00000001").as_deref(),
            Some("btx:address?amount=0.00000001")
        );
        assert!(preview_target("https://example.invalid").is_none());
        let dir = std::env::temp_dir().join(format!("atlas-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("request.btx");
        let mut file = std::fs::File::create(&ok).unwrap();
        writeln!(
            file,
            "btx-p2p://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst.onion:8333"
        )
        .unwrap();
        assert!(preview_target(&ok.to_string_lossy())
            .unwrap()
            .starts_with("btx-p2p://"));
        let bad = dir.join("note.btx");
        std::fs::write(&bad, "not a link\nbtx:second").unwrap();
        assert!(preview_target(&bad.to_string_lossy()).is_none());
        let other = dir.join("note.txt");
        std::fs::write(&other, "btx:address").unwrap();
        assert!(preview_target(&other.to_string_lossy()).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn a_file_url_from_finder_reads_the_same_file() {
        let dir = std::env::temp_dir().join(format!("atlas-link-url-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Atlas Request.btx"), "btx:address?amount=0.5\n").unwrap();
        let mut path = dir
            .join("Atlas Request.btx")
            .to_string_lossy()
            .replace('\\', "/");
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let path = path.replace(' ', "%20");
        for url in [format!("file://{path}"), format!("file://localhost{path}")] {
            assert_eq!(
                preview_target(&url).as_deref(),
                Some("btx:address?amount=0.5"),
                "{url}"
            );
        }
        for url in [
            format!("file://example.invalid{path}"),
            format!("file://{path}?x"),
            format!("file://{path}#x"),
            format!("file://{}", path.replace("/Atlas%20", "%2FAtlas%20")),
            format!("file://{}", path.replace("%20", "%00")),
            format!("file://{}", path.replace("%20", "%2")),
            format!("file://{}", path.replace("%20", "%zz")),
            "file://Atlas%20Request.btx".to_owned(),
        ] {
            assert!(preview_target(&url).is_none(), "{url}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn a_windows_drive_file_url_drops_one_leading_slash() {
        assert_eq!(
            file_url_path("/D:/btx/Atlas%20Request.btx"),
            Some(PathBuf::from("D:/btx/Atlas Request.btx"))
        );
        assert_eq!(
            file_url_path("/D:\\btx/Atlas%20Request.btx"),
            Some(PathBuf::from("D:\\btx/Atlas Request.btx"))
        );
        assert_eq!(
            file_url_path("/tmp/Atlas%20Request.btx"),
            Some(PathBuf::from("/tmp/Atlas Request.btx"))
        );
        assert_eq!(
            file_url_path("/home/Atlas%20Request.btx"),
            Some(PathBuf::from("/home/Atlas Request.btx"))
        );
    }
    #[test]
    fn unc_and_device_paths_are_rejected() {
        for raw in [
            r"\\server\share\a.btx",
            "//server/share/a.btx",
            r"\\?\C:\a.btx",
            r"\\.\pipe\a.btx",
            "/\\server/share/a.btx",
            "file:////server/share/a.btx",
            "file://localhost//server/share/a.btx",
            "file:///%5c%5cserver/share/a.btx",
            "file:///%5c%5c.%5cpipe%5ca.btx",
            r"file:///\\?\C:\a.btx",
        ] {
            assert!(preview_target(raw).is_none(), "{raw}");
        }
        for rest in [
            "//server/share/a.btx",
            "/\\server/share/a.btx",
            "/%5c%5cserver/share/a.btx",
            "/%5c%5c.%5cpipe%5ca.btx",
            r"/\\?\C:\a.btx",
        ] {
            assert!(file_url_path(rest).is_none(), "{rest}");
        }
    }
    #[test]
    fn swapnet_invitations_allow_pq_sizes_while_other_uris_stay_capped() {
        let prefix = "btx://swapnet/v1/";
        let invite_18k = format!("{prefix}{}", "A".repeat(18_000 - prefix.len()));
        assert_eq!(invite_18k.len(), 18_000);
        assert_eq!(
            preview_target(&invite_18k).as_deref(),
            Some(invite_18k.as_str())
        );

        let invite_max = format!("{prefix}{}", "B".repeat(32_768 - prefix.len()));
        assert_eq!(invite_max.len(), 32_768);
        assert_eq!(
            preview_target(&invite_max).as_deref(),
            Some(invite_max.as_str())
        );

        let invite_too_long = format!("{prefix}{}", "C".repeat(32_769 - prefix.len()));
        assert_eq!(invite_too_long.len(), 32_769);
        assert!(preview_target(&invite_too_long).is_none());

        let payment_max = format!("btx:{}", "a".repeat(4096 - 4));
        assert_eq!(payment_max.len(), 4096);
        assert_eq!(
            preview_target(&payment_max).as_deref(),
            Some(payment_max.as_str())
        );

        let payment_too_long = format!("btx:{}", "a".repeat(4097 - 4));
        assert_eq!(payment_too_long.len(), 4097);
        assert!(preview_target(&payment_too_long).is_none());

        let p2p_too_long = format!("btx-p2p:{}", "a".repeat(4097 - 8));
        assert_eq!(p2p_too_long.len(), 4097);
        assert!(preview_target(&p2p_too_long).is_none());

        let dir = std::env::temp_dir().join(format!("atlas-link-swapnet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ok_file = dir.join("invite.btx");
        std::fs::write(&ok_file, format!("{invite_18k}\n")).unwrap();
        assert_eq!(
            preview_target(&ok_file.to_string_lossy()).as_deref(),
            Some(invite_18k.as_str())
        );

        let max_file = dir.join("invite-max.btx");
        std::fs::write(&max_file, format!("{invite_max}\n")).unwrap();
        assert_eq!(
            preview_target(&max_file.to_string_lossy()).as_deref(),
            Some(invite_max.as_str())
        );

        let too_long_file = dir.join("invite-too-long.btx");
        std::fs::write(&too_long_file, format!("{invite_too_long}\n")).unwrap();
        assert!(preview_target(&too_long_file.to_string_lossy()).is_none());

        let payment_too_long_file = dir.join("payment-too-long.btx");
        std::fs::write(&payment_too_long_file, format!("{payment_too_long}\n")).unwrap();
        assert!(preview_target(&payment_too_long_file.to_string_lossy()).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
