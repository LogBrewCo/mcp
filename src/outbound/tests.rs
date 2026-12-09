//! Connection completion and ownership at the deadline boundary.

use alloc::sync::Arc;
use core::{
    future::{pending, poll_fn, ready},
    task::Poll,
    time::Duration,
};
use std::io;

use super::{ConnectError, connect};

/// Enforce connect deadlines, drop timed-out resources and preserve timely outcomes.
///
/// # Panics
/// Fails if deadline enforcement, resource release, recovery or original error
/// classification changes.
#[tokio::test]
async fn connect_enforces_deadline_and_preserves_connector_results() {
    let late = Arc::new(());
    let observed_late = Arc::downgrade(&late);
    let late_connecting = poll_fn(move |_| {
        std::thread::sleep(Duration::from_millis(20));
        Poll::Ready(Ok(Arc::clone(&late)))
    });
    assert_eq!(
        connect(Duration::from_millis(5), late_connecting)
            .await
            .map_err(|error| error.downcast_ref::<io::Error>().map(io::Error::kind)),
        Err(Some(io::ErrorKind::TimedOut))
    );
    assert!(observed_late.upgrade().is_none());

    let pending_resource = Arc::new(());
    let observed_pending = Arc::downgrade(&pending_resource);
    let pending_connecting = async move {
        let completion = pending::<Result<(), ConnectError>>().await;
        drop(pending_resource);
        completion
    };
    assert_eq!(
        connect(Duration::from_millis(5), pending_connecting)
            .await
            .map_err(|error| error.downcast_ref::<io::Error>().map(io::Error::kind)),
        Err(Some(io::ErrorKind::TimedOut))
    );
    assert!(observed_pending.upgrade().is_none());

    assert_eq!(
        connect(Duration::from_secs(1), ready(Ok(7_i32)))
            .await
            .map_err(|error| error.downcast_ref::<io::Error>().map(io::Error::kind)),
        Ok(7_i32)
    );
    let failure: ConnectError = io::Error::from(io::ErrorKind::ConnectionRefused).into();
    assert_eq!(
        connect(
            Duration::from_secs(1),
            ready(Err::<(), ConnectError>(failure))
        )
        .await
        .map_err(|error| error.downcast_ref::<io::Error>().map(io::Error::kind)),
        Err(Some(io::ErrorKind::ConnectionRefused))
    );
}
