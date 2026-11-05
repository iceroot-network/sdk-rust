//! What the plugin holds for each webview: its Solar keys.
//!
//! Every value is held for the webview that made it and is reachable only from that webview,
//! through an opaque number. When the webview loads a page (a navigation or a reload) or its
//! window is destroyed, everything it held is dropped, which wipes its keys: a key never outlives
//! the page that opened it. A command that was still working when its page went away finds a new
//! page and drops what it made instead of handing it over ([`Page`]).
//!
//! A window usually has one webview with the window's label. A window with several webviews
//! (Tauri's multi-webview windows) has webviews with labels of their own: each webview's values
//! record the window it was in when it last held one, and a destroyed window drops the values of
//! every webview recorded in it. Tauri reports no event when one webview of such a window closes
//! on its own, so its page should release its keys first. The window is recorded only by a
//! command that holds a value, so a webview moved to another window goes with its old window
//! until it next holds one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use iceroot_sdk_bindings::legacy::ProofKey;

use crate::error::{Error, Result};

/// The page a command was called from: the webview's label and the number of the page it showed
/// when the command started. Values are held only for the page that is still there.
#[derive(Debug, Clone)]
pub(crate) struct Page {
    label: String,
    number: u64,
}

/// The values one page of a webview holds.
#[derive(Default)]
pub(crate) struct Handles {
    /// The page's number, never used for another page in this process.
    page: u64,
    /// The label of the window the webview was in when it last asked to hold a value.
    window: Option<String>,
    pub(crate) proof_keys: HashMap<u64, ProofKey>,
}

/// The plugin's state: the handles of every webview.
#[derive(Default)]
pub struct Iceroot {
    next: AtomicU64,
    webviews: Mutex<HashMap<String, Handles>>,
}

impl Iceroot {
    /// A new number for a handle, never used before in this process.
    pub(crate) fn next_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Handles>> {
        // A panic while the lock was held leaves the maps consistent: every change is one
        // insertion or removal.
        self.webviews.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` with the handles of the webview `label`.
    pub(crate) fn with<T>(&self, label: &str, f: impl FnOnce(&mut Handles) -> T) -> T {
        let mut webviews = self.lock();
        let handles = webviews.entry(label.to_owned()).or_insert_with(|| Handles {
            page: self.next_id(),
            ..Handles::default()
        });
        f(handles)
    }

    /// The page the webview `label`, in the window `window`, shows now, for a command that holds
    /// a value when it is done. The window is recorded, so that destroying it drops the values.
    pub(crate) fn page(&self, label: &str, window: &str) -> Page {
        Page {
            label: label.to_owned(),
            number: self.with(label, |handles| {
                if handles.window.as_deref() != Some(window) {
                    handles.window = Some(window.to_owned());
                }
                handles.page
            }),
        }
    }

    /// Runs `insert` with the handles of `page` if the webview still shows it, and returns a new
    /// number for the value; otherwise the value is dropped (a key is wiped) and the refusal is
    /// `gone`.
    fn hold<T>(
        &self,
        page: &Page,
        value: T,
        insert: impl FnOnce(&mut Handles, u64, T),
        gone: impl FnOnce() -> Error,
    ) -> Result<u64> {
        let id = self.next_id();
        let held = self.with(&page.label, |handles| {
            if handles.page == page.number {
                insert(handles, id, value);
                None
            } else {
                Some(value)
            }
        });
        match held {
            None => Ok(id),
            Some(value) => {
                drop(value);
                Err(gone())
            }
        }
    }

    /// Drops everything the webview `label` holds; its keys are wiped.
    pub(crate) fn clear(&self, label: &str) {
        let removed = self.lock().remove(label);
        drop(removed);
    }

    /// Drops everything the webviews of the destroyed window `window` hold: the webview with the
    /// window's label and every webview recorded in it. Their keys are wiped.
    pub(crate) fn clear_window(&self, window: &str) {
        let mut webviews = self.lock();
        let gone: Vec<String> = webviews
            .iter()
            .filter(|(label, handles)| {
                label.as_str() == window || handles.window.as_deref() == Some(window)
            })
            .map(|(label, _)| label.clone())
            .collect();
        let removed: Vec<Handles> = gone
            .iter()
            .filter_map(|label| webviews.remove(label))
            .collect();
        drop(webviews);
        drop(removed);
    }

    /// Holds a Solar key for `page` and returns its number; a page that has gone gets
    /// `KeyReleased`, and the key is wiped.
    pub(crate) fn add_proof_key(&self, page: &Page, key: ProofKey) -> Result<u64> {
        self.hold(
            page,
            key,
            |handles, id, key| drop(handles.proof_keys.insert(id, key)),
            Error::key_released,
        )
    }

    /// Runs `f` with the Solar key `id` of the webview `label`; `KeyReleased` when it has none.
    pub(crate) fn with_proof_key<T>(
        &self,
        label: &str,
        id: u64,
        f: impl FnOnce(&ProofKey) -> Result<T>,
    ) -> Result<T> {
        self.with(label, |handles| match handles.proof_keys.get(&id) {
            Some(key) => f(key),
            None => Err(Error::key_released()),
        })
    }

    /// Drops the Solar key `id` of the webview `label`, which wipes it.
    pub(crate) fn release_proof_key(&self, label: &str, id: u64) {
        let removed = self.with(label, |handles| handles.proof_keys.remove(&id));
        drop(removed);
    }
}

impl std::fmt::Debug for Iceroot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never shows key material: only how many values each webview holds.
        let webviews = self.lock();
        let mut out = f.debug_map();
        for (label, handles) in webviews.iter() {
            out.entry(label, &handles.proof_keys.len());
        }
        out.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(text: &str) -> ProofKey {
        ProofKey::from_passphrase(&mut text.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn keys_belong_to_their_webview_and_go_with_its_page() {
        let state = Iceroot::default();
        let id = state
            .add_proof_key(&state.page("main", "main"), key("probe passphrase"))
            .unwrap();
        let address = state
            .with_proof_key("main", id, |key| Ok(key.address()?))
            .unwrap();
        assert!(address.starts_with('S'));
        // Another webview cannot use it.
        let error = state.with_proof_key("other", id, |_| Ok(())).unwrap_err();
        assert_eq!(error.code(), "KeyReleased");
        // A new page drops it.
        state.clear("main");
        let error = state.with_proof_key("main", id, |_| Ok(())).unwrap_err();
        assert_eq!(error.code(), "KeyReleased");

        let second = state
            .add_proof_key(&state.page("main", "main"), key("x"))
            .unwrap();
        assert_ne!(second, id);
        state.release_proof_key("main", second);
        assert!(state.with_proof_key("main", second, |_| Ok(())).is_err());
        assert!(format!("{state:?}").contains("main"));
    }

    #[test]
    fn a_command_whose_page_went_away_holds_nothing() {
        let state = Iceroot::default();
        // A command starts on a page, which loads another page before the key is derived.
        let page = state.page("main", "main");
        state.clear("main");
        assert_eq!(
            state.add_proof_key(&page, key("late")).unwrap_err().code(),
            "KeyReleased"
        );
        assert!(format!("{state:?}").contains("{}"));
        // The new page holds what it asks for.
        let fresh = state.page("main", "main");
        let id = state.add_proof_key(&fresh, key("fresh")).unwrap();
        assert!(state.with_proof_key("main", id, |_| Ok(())).is_ok());
        // A window with the same label later is another page too.
        state.clear("main");
        assert!(state.with_proof_key("main", id, |_| Ok(())).is_err());
        assert_ne!(state.page("main", "main").number, fresh.number);
    }

    #[test]
    fn a_destroyed_window_drops_the_values_of_every_webview_in_it() {
        let state = Iceroot::default();
        // A window "main" with its own webview and a child webview "panel", and another window.
        let own = state
            .add_proof_key(&state.page("main", "main"), key("a"))
            .unwrap();
        let child = state
            .add_proof_key(&state.page("panel", "main"), key("b"))
            .unwrap();
        let other = state
            .add_proof_key(&state.page("side", "side"), key("c"))
            .unwrap();
        state.clear_window("main");
        assert!(state.with_proof_key("main", own, |_| Ok(())).is_err());
        assert!(state.with_proof_key("panel", child, |_| Ok(())).is_err());
        assert!(state.with_proof_key("side", other, |_| Ok(())).is_ok());
        // A command that started before the window went away holds nothing.
        let page = state.page("panel", "main");
        state.clear_window("main");
        assert_eq!(
            state.add_proof_key(&page, key("d")).unwrap_err().code(),
            "KeyReleased"
        );
        // A webview moved to another window is dropped with that window.
        let moved = state
            .add_proof_key(&state.page("panel", "main"), key("e"))
            .unwrap();
        let later = state
            .add_proof_key(&state.page("panel", "side"), key("f"))
            .unwrap();
        state.clear_window("main");
        assert!(state.with_proof_key("panel", moved, |_| Ok(())).is_ok());
        state.clear_window("side");
        assert!(state.with_proof_key("panel", later, |_| Ok(())).is_err());
        assert!(state.with_proof_key("side", other, |_| Ok(())).is_err());
    }
}
