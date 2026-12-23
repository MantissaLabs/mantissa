use anyhow::Result;
use mantissa_protocol::task::{task_attach_session, task_exec_session, task_input};

/// Ordered stdin for an attachment or command. The caller must keep the
/// session alive separately so disconnecting can cancel a blocked write.
pub struct TaskInput(task_input::Client);

impl TaskInput {
    /// Open stdin for an existing attachment without taking ownership of it.
    pub async fn for_attach(session: &task_attach_session::Client) -> Result<Self> {
        let response = session.get_input_request().send().promise.await?;
        Ok(Self(response.get()?.get_input()?))
    }

    /// Open the command's input stream for both keystrokes and terminal resizes.
    pub async fn for_exec(session: &task_exec_session::Client) -> Result<Self> {
        let response = session.get_input_request().send().promise.await?;
        Ok(Self(response.get()?.get_input()?))
    }

    /// Split large pastes into bounded writes so Cap'n Proto can apply
    /// flow control without a round trip for every chunk.
    pub async fn push(&self, bytes: &[u8]) -> Result<()> {
        for chunk in bytes.chunks(16 * 1024) {
            let mut request = self.0.push_input_request();
            request.get().set_data(chunk);
            request.send().await?;
        }

        Ok(())
    }

    /// Apply a terminal resize before sending input that depends on the new size.
    pub async fn resize(&self, width: u16, height: u16) -> Result<()> {
        let mut request = self.0.resize_request();
        request.get().set_width(width);
        request.get().set_height(height);
        request.send().promise.await?;

        Ok(())
    }

    /// Deliver EOF after the last write while keeping command output available.
    pub async fn close(self) -> Result<()> {
        self.0.close_input_request().send().promise.await?;
        Ok(())
    }
}
