//! Inert startup-link inbox. Reading an invitation never dials or authorizes funds.
use std::sync::{Mutex, OnceLock};
const PREFIX: &str = "btx://swapnet/v1/";
const MAX_LINK: usize = 32768;
static INBOX: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

pub fn is_invitation(value: &str) -> bool {
    value.starts_with(PREFIX)
}

fn admissible(value: &str) -> bool {
    is_invitation(value)
        && value.len() <= MAX_LINK
        && value.len() > PREFIX.len()
        && value[PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn inbox() -> &'static Mutex<Vec<String>> {
    INBOX.get_or_init(|| {
        let mut pending = Vec::new();
        for arg in std::env::args().skip(1).take(32) {
            // Reuse Atlas's bounded .btx/file-URL handling. This is only a preview.
            if let Some(uri) = atlas_core::links::preview_target(&arg) {
                if admissible(&uri) && pending.len() < 8 && !pending.contains(&uri) {
                    pending.push(uri);
                }
            }
        }
        Mutex::new(pending)
    })
}

/// Preview text the invitation dialog can show. This does not enqueue or dial.
pub(crate) fn admitted_preview(value: &str) -> Option<String> {
    let preview = atlas_core::links::preview_target(value)?;
    if admissible(&preview) {
        Some(preview)
    } else {
        None
    }
}

/// Startup arguments, a later single-instance launch, and deep-link delivery all
/// reach this inbox through `Host::receive_link`. This does not dial or spend.
pub fn enqueue(uri: &str) -> bool {
    if !admissible(uri) {
        return false;
    }
    let Ok(mut pending) = inbox().lock() else {
        return false;
    };
    if pending.contains(&uri.to_owned()) {
        return true;
    }
    if pending.len() == 8 {
        return false;
    }
    pending.push(uri.to_owned());
    true
}

fn take_pending() -> Vec<String> {
    match inbox().lock() {
        Ok(mut pending) => std::mem::take(&mut *pending),
        Err(_) => Vec::new(),
    }
}

#[tauri::command]
pub fn atlas_take_swapnet_invites(window: tauri::WebviewWindow) -> Result<Vec<String>, atlas_core::Error> {
    crate::host::authorize(&window)?;
    // The frontend receives untrusted text, not a verified provider or capability.
    Ok(take_pending())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_bounded_canonical_transport_text() {
        assert!(admissible("btx://swapnet/v1/Abc_-123"));
        for value in [
            "https://example.org",
            "btx://swapnet/v1/",
            "btx://swapnet/v1/a%2fb",
            "btx://swapnet/v1/a\nb",
            "btx://swapnet/v1/abc=",
        ] {
            assert!(!admissible(value));
        }
        assert!(!admissible(&format!("{}{}", PREFIX, "a".repeat(MAX_LINK))));
    }

    #[test]
    fn enqueue_keeps_only_an_admissible_invitation() {
        let uri = "btx://swapnet/v1/Invite_1";
        assert!(enqueue(uri));
        assert!(enqueue(uri));
        assert!(!enqueue("btx:addr?amount=1"));
        let pending = take_pending();
        assert_eq!(pending, vec![uri.to_owned()]);
        assert!(take_pending().is_empty());
    }

    #[test]
    fn a_later_argument_is_an_invitation_only_when_admitted() {
        assert_eq!(
            admitted_preview("btx://swapnet/v1/Invite_B2").as_deref(),
            Some("btx://swapnet/v1/Invite_B2")
        );
        assert!(admitted_preview("btx:addr?amount=1").is_none());
        assert!(admitted_preview("https://example.invalid").is_none());
    }
}
