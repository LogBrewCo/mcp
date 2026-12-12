use core::{future::Future, time::Duration};

pub async fn within<T, Work>(budget: Duration, work: Work) -> Option<T>
where
    Work: Future<Output = T>,
{
    let deadline = tokio::time::Instant::now().checked_add(budget)?;
    // Timeout polls work before its timer. Reject a late completed result too.
    match tokio::time::timeout_at(deadline, work).await {
        Ok(result) if tokio::time::Instant::now() < deadline => Some(result),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use core::{
        future::{Future, poll_fn},
        task::Poll,
        time::Duration,
    };

    use super::within;

    fn delayed_ready() -> impl Future<Output = i32> {
        poll_fn(|_| {
            std::thread::sleep(Duration::from_millis(20));
            Poll::Ready(7_i32)
        })
    }

    /// Reject a result whose poll completes after the deadline.
    ///
    /// # Panics
    /// Panics if the late completed result is accepted.
    #[tokio::test]
    async fn rejects_ready_completion_after_deadline() {
        assert_eq!(
            within(Duration::from_millis(5), delayed_ready()).await,
            None
        );
    }
}
