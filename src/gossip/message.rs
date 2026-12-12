use crate::cluster::ClusterViewId;
use crate::jobs::types::JobEvent;
use crate::network::types::NetworkEvent;
use crate::scheduler::digest::SchedulerDigestEvent;
use crate::secrets::types::SecretEvent;
use crate::services::types::ServiceEvent;
use crate::store::replicated::secret_key_sync::SecretMasterKeySyncRecord;
use crate::topology::TopologyEvent;
use crate::volumes::types::VolumeEvent;
use crate::workload::model::WorkloadEvent;
use uuid::Uuid;

#[derive(Clone)]
pub enum Message {
    Void {
        id: Uuid,
    },
    Topology {
        id: Uuid,
        event: TopologyEvent,
    },
    Workload {
        id: Uuid,
        event: WorkloadEvent,
        /// The view that produced the event. Global task removals can cross views.
        view: Option<ClusterViewId>,
    },
    Job {
        id: Uuid,
        event: Box<JobEvent>,
    },
    Agent {
        id: Uuid,
        origin: Uuid,
        view: ClusterViewId,
    },
    Service {
        id: Uuid,
        event: std::sync::Arc<ServiceEvent>,
        /// The view that produced the update, even if the sender has since changed views.
        view: ClusterViewId,
    },
    Network {
        id: Uuid,
        event: NetworkEvent,
        /// The view where the update was made, even after forwarding or a split.
        view: ClusterViewId,
    },
    Secret {
        id: Uuid,
        event: SecretEvent,
    },
    Volume {
        id: Uuid,
        event: VolumeEvent,
    },
    SchedulerDigest {
        id: Uuid,
        event: SchedulerDigestEvent,
    },
    SecretMasterKey {
        id: Uuid,
        record: SecretMasterKeySyncRecord,
    },
    RegistryCatalogChanged {
        id: Uuid,
    },
}

impl Message {
    /// Preserves the origin view for updates that may already be queued when a split occurs.
    pub(super) fn view_for_send(&self, active_view: ClusterViewId) -> ClusterViewId {
        match self {
            Message::Workload {
                view: Some(view), ..
            }
            | Message::Agent { view, .. }
            | Message::Service { view, .. }
            | Message::Network { view, .. } => *view,
            _ => active_view,
        }
    }

    /// Returns the stable gossip identifier attached to this message.
    pub fn id(&self) -> Uuid {
        match self {
            Message::Void { id }
            | Message::Topology { id, .. }
            | Message::Workload { id, .. }
            | Message::Job { id, .. }
            | Message::Agent { id, .. }
            | Message::Service { id, .. }
            | Message::Network { id, .. }
            | Message::Secret { id, .. }
            | Message::Volume { id, .. }
            | Message::SchedulerDigest { id, .. }
            | Message::SecretMasterKey { id, .. }
            | Message::RegistryCatalogChanged { id } => *id,
        }
    }
}
