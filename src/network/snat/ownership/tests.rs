use super::*;
use crate::network::types::{NetworkDriver, NetworkSpecDraft};
use crate::store::replicated::networks::open_network_address_store;
use mantissa_store::database::Database;
use std::collections::BTreeSet;
use std::time::Duration;
use tempfile::tempdir;

/// Open a publisher's real Redb ledger. A second open rebuilds its index from committed rows.
fn ledger(directory: &std::path::Path, node: Uuid) -> Result<Ownership> {
    let database = Arc::new(Database::create(directory.join("publisher.redb"))?);
    let store = open_network_address_store(database.clone(), node)?;
    Ok(Ownership::new(store, database))
}

/// Keep both address families small enough for two disconnected publishers to spend the pool.
fn overlay(subnet: &str, prefix: &str, initial: Uuid) -> NetworkSpecValue {
    let mut spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "payments".into(),
        description: String::new(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: subnet.into(),
        mtu: 1450,
        vni: 10,
        sealed: false,
        bpf_programs: Vec::new(),
    });
    spec.snat_source_cidrs.push(prefix.into());
    spec.snat_owners.push(initial);
    spec
}

/// Deliver just one record, as can happen when a reply or an MST page arrives out of order.
async fn deliver(recipient: &Ownership, grant: &Grant) -> Result<()> {
    let mut index = recipient.index.lock().await;
    recipient.save(&mut index, grant).await
}

/// A lost reply and a donor restart must still leave both sides able to spend their own halves.
#[tokio::test]
async fn restarted_donor_and_disconnected_recipient_never_issue_the_same_address() -> Result<()> {
    for (subnet, prefix) in [
        ("10.0.0.0/24", "10.0.0.8/30"),
        ("2001:db8::/64", "2001:db8::8/126"),
    ] {
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let first_disk = tempdir()?;
        let second_disk = tempdir()?;
        let spec = overlay(subnet, prefix, first);

        let donor = ledger(first_disk.path(), first)?;
        let share = donor
            .issue(&spec, second, 1, 0)
            .await?
            .context("initial transfer")?;
        drop(donor);
        let donor = ledger(first_disk.path(), first)?;
        assert_eq!(donor.issue(&spec, second, 1, 0).await?, Some(share.clone()));

        let recipient = ledger(second_disk.path(), second)?;
        deliver(&recipient, &share).await?;
        let mut sources = BTreeSet::new();
        for (node, id) in [(&donor, first), (&recipient, second)] {
            for ordinal in 1..=2 {
                let source = node
                    .issue(&spec, id, ordinal, 0)
                    .await?
                    .context("publisher has a free address")?;
                assert!(
                    sources.insert(source.first),
                    "each publisher must spend its own addresses"
                );
                assert_eq!(node.issue(&spec, id, ordinal, 0).await?, Some(source));
            }
            assert!(node.issue(&spec, id, 3, 0).await?.is_none());
        }
    }
    Ok(())
}

/// Return the donor's remaining capacity before delivering its earlier transfer to a third node.
#[tokio::test]
async fn a_return_cannot_reclaim_an_unseen_child_transfer() -> Result<()> {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();
    let spec = overlay("10.0.0.0/24", "10.0.0.8/29", a);
    let a_disk = tempdir()?;
    let b_disk = tempdir()?;
    let c_disk = tempdir()?;
    let first = ledger(a_disk.path(), a)?;
    let middle = ledger(b_disk.path(), b)?;
    let last = ledger(c_disk.path(), c)?;

    let first_transfer = first
        .issue(&spec, b, 1, 0)
        .await?
        .context("transfer four addresses to B")?;
    deliver(&middle, &first_transfer).await?;
    let child = middle
        .issue(&spec, c, 1, 0)
        .await?
        .context("transfer two of B's addresses to C")?;
    deliver(&last, &child).await?;
    let mut returns = middle.handoff(&spec, a, 0, 1, &BTreeMap::new()).await?;

    // Anti-entropy can deliver the returned ranges before it delivers the
    // earlier grant to C. A must still leave C's addresses alone.
    returns.grants.retain(|grant| grant.holder == a);
    first.accept_returns(returns.clone()).await?;
    drop(first);

    let first = ledger(a_disk.path(), a)?;
    first.accept_returns(returns).await?;
    let mut addresses = BTreeSet::new();
    for (issuer, id, count) in [(&first, a, 6), (&last, c, 2)] {
        for ordinal in 1..=count {
            let grant = issuer
                .issue(&spec, id, ordinal, 0)
                .await?
                .context("remaining source")?;
            assert!(
                addresses.insert(grant.first),
                "B's successor must leave C's range intact"
            );
        }
        assert!(issuer.issue(&spec, id, count + 1, 0).await?.is_none());
    }
    deliver(&first, &child).await?;
    assert!(first.issue(&spec, a, 7, 0).await?.is_none());
    Ok(())
}

/// An acknowledged return can carry a wait even when the recipient never observed the source.
#[tokio::test]
async fn an_outstanding_reply_wait_survives_transfer_and_restart() -> Result<()> {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let spec = overlay("10.0.0.0/24", "10.0.0.42/32", a);
    let a_disk = tempdir()?;
    let b_disk = tempdir()?;
    let donor = ledger(a_disk.path(), a)?;
    let recipient = ledger(b_disk.path(), b)?;
    let source = donor
        .issue(&spec, a, 1, 0)
        .await?
        .context("single source")?;
    let waits = BTreeMap::from([(source.first, Duration::from_secs(60).as_nanos() as u64)]);
    let returns = donor.handoff(&spec, b, 0, 1, &waits).await?;
    recipient.accept_returns(returns.clone()).await?;
    assert!(recipient.issue(&spec, b, 1, 0).await?.is_none());
    drop(recipient);

    let reopened = ledger(b_disk.path(), b)?;
    reopened.accept_returns(returns).await?;
    assert!(reopened.issue(&spec, b, 1, 0).await?.is_none());
    Ok(())
}
