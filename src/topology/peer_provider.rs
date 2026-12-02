use async_trait::async_trait;

#[allow(
    clippy::double_must_use,
    reason = "async_trait adds must_use to the future"
)]
#[async_trait(?Send)]
pub trait PeerProvider {
    async fn get_peers(&self) -> Vec<super::PeerHandle>;
}
