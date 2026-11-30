//! Push for IMAP accounts: one connection per account waits in IMAP IDLE (RFC 2177) on the inbox
//! and the server answers the moment mail arrives, a message is read elsewhere or one is removed.
//! The inbox is then synced on that same connection, with the usual events, so new mail shows (and
//! is announced) at once instead of at the next poll. A dropped connection is re-opened with a
//! growing delay; a rejected login ends the watch.

use std::sync::Arc;
use std::time::Duration;

use async_imap::extensions::idle::IdleResponse;

use crate::error::{CoreError, Result};
use crate::imap::{self, with_timeout};
use crate::Inner;

/// IDLE is renewed this often; servers log idle clients out after 30 minutes at the longest.
const RENEW: Duration = Duration::from_secs(25 * 60);
/// A burst of changes (a message moved, several arriving) is answered with one sync.
const SETTLE: Duration = Duration::from_millis(300);
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_LAST: Duration = Duration::from_secs(300);

pub async fn watch(inner: Arc<Inner>, account_id: String) {
	let mut delay = RETRY_FIRST;
	loop {
		// The account was signed out.
		if inner.store.protocol(&account_id).is_err() {
			return;
		}
		match listen(&inner, &account_id).await {
			Err(CoreError::Auth { .. }) => return,
			Ok(()) => delay = RETRY_FIRST,
			Err(_) => {}
		}
		tokio::time::sleep(delay).await;
		delay = (delay * 2).min(RETRY_LAST);
	}
}

/// Holds one connection in IDLE until it fails. `Ok` means there was nothing to listen on yet.
async fn listen(inner: &Arc<Inner>, account_id: &str) -> Result<()> {
	let ctx = inner.imap_context(account_id).await?;
	let inbox = inner.store.mailboxes(account_id)?.into_iter().find(|m| m.role.as_deref() == Some("inbox") && m.parent_id.is_some());
	// Never synced yet: its first sync comes from the app.
	let Some(path) = inbox.as_ref().and_then(|m| imap::sync::mailbox_path(&m.id)).map(str::to_string) else {
		tokio::time::sleep(Duration::from_secs(30)).await;
		return Ok(());
	};
	let mut session = ctx.connect().await?;
	loop {
		with_timeout(session.select(&path)).await?.map_err(CoreError::from)?;
		let mut handle = session.idle();
		with_timeout(handle.init()).await?.map_err(CoreError::from)?;
		let outcome = {
			let (wait, _stop) = handle.wait_with_timeout(RENEW);
			wait.await
		};
		session = handle.done().await.map_err(CoreError::from)?;
		match outcome.map_err(CoreError::from)? {
			IdleResponse::Timeout => continue,
			// Nobody here asked it to stop, so the server closed the connection.
			IdleResponse::ManualInterrupt => {
				return Err(CoreError::Network { message: "The mail server closed the connection.".into() });
			}
			IdleResponse::NewData(_) => {}
		}
		tokio::time::sleep(SETTLE).await;
		inner.idle_sync(account_id, &ctx, &mut session).await?;
	}
}
