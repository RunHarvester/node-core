//! Account, node name and access list calls for UIs.

use crate::{api::AccessEntry, api::AccountInfo, error::Result, node::Node};

impl Node {
    /// The signed-in account as last reported by the server.
    pub fn account(&self) -> Option<AccountInfo> {
        self.account_info.lock().expect("account lock").clone()
    }

    /// Keeps the name locally and, once the device is registered, on the server too.
    pub async fn rename(&self, name: &str) -> Result<()> {
        let name = name.trim().to_owned();

        self.update_settings(|settings| settings.node_name = Some(name.clone()))?;

        let Some(node_id) = self.settings().node_id else {
            return Ok(());
        };
        let (api, node_id, name) = (&self.account.api, &node_id, &name);

        self.account
            .authorized(|token| async move { api.rename_device(&token, node_id, name).await })
            .await
    }

    pub async fn list_access(&self) -> Result<Vec<AccessEntry>> {
        let node_id = self.ensure_device().await?;
        let (api, node_id) = (&self.account.api, &node_id);

        self.account
            .authorized(|token| async move { api.list_access(&token, node_id).await })
            .await
    }

    /// `account` is an e-mail or a numeric account id.
    pub async fn invite(&self, account: &str) -> Result<()> {
        let node_id = self.ensure_device().await?;
        let (api, node_id, account) = (&self.account.api, &node_id, account.trim());

        self.account
            .authorized(|token| async move { api.invite_access(&token, node_id, account).await })
            .await
    }

    pub async fn remove_access(&self, user_id: u64) -> Result<()> {
        let node_id = self.ensure_device().await?;
        let (api, node_id) = (&self.account.api, &node_id);

        self.account
            .authorized(|token| async move { api.remove_access(&token, node_id, user_id).await })
            .await
    }
}
