use super::*;
use std::net::Ipv4Addr;
use tempfile::tempdir;

const SUBNET: &str = "10.44.0.0/24";
const FIRST: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 64));
const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 65));

/// Make an assignment small enough to exercise exhaustion with a single publication.
fn single_address_assignment() -> SnatAssignment {
    SnatAssignment {
        node_id: Uuid::new_v4(),
        network_id: Uuid::new_v4(),
        revision: 1,
        cidrs: vec![format!("{FIRST}/32")],
    }
}

/// Without an ownership map, withdrawal must hold the address for the full reuse delay.
/// Repeating withdrawal must preserve the first deadline.
#[tokio::test]
async fn withdrawal_without_an_ownership_map_preserves_the_first_deadline() -> Result<()> {
    assert_withdrawal_preserves_deadline(None).await
}

/// A lost pin must give the same bounded wait as a publisher with no recorded map.
#[tokio::test]
async fn withdrawal_keeps_one_bounded_wait_when_the_ownership_pin_is_missing() -> Result<()> {
    if !crate::network::privileged_networking_enabled("SNAT withdrawal with a missing pin") {
        return Ok(());
    }

    assert_withdrawal_preserves_deadline(Some(Uuid::new_v4())).await
}

/// Withdraws the only address twice to check that retrying cannot extend its reuse deadline.
async fn assert_withdrawal_preserves_deadline(ownership_map: Option<Uuid>) -> Result<()> {
    let dir = tempdir()?;
    let database = Arc::new(Database::create(dir.path().join("state.redb"))?);
    let assignment = single_address_assignment();
    let publisher = Arc::new(PublisherAddresses::new(database, assignment.node_id));
    publisher.recover().await?;
    publisher.accept(&assignment)?;
    if let Some(map) = ownership_map {
        publisher.record_ownership_map(map)?;
    }
    publisher.publish(assignment.network_id, 17, &[FIRST])?;

    let before = RecoveryClock::now()?.now_ns;
    publisher.withdraw(assignment.network_id).await?;
    let after = RecoveryClock::now()?.now_ns;
    let selection = publisher.select(&assignment, SUBNET, &[])?;
    let Selection::Exhausted(AddressWait::Until(deadline)) = selection else {
        panic!("the previously published address must be held, got {selection:?}");
    };
    assert!(
        (before + maximum_drain_ns()..=after + maximum_drain_ns()).contains(&deadline),
        "the full wait should start at the confirmed withdrawal"
    );

    publisher.withdraw(assignment.network_id).await?;
    assert_eq!(
        publisher.select(&assignment, SUBNET, &[])?,
        selection,
        "a repeated withdrawal must preserve the reuse deadline"
    );
    Ok(())
}

/// Reopen the node database between attempts to reproduce retries across daemon lifetimes.
#[tokio::test]
async fn preparing_an_address_does_not_consume_it_across_restarts() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("state.redb");
    let assignment = single_address_assignment();

    for _ in 0..3 {
        let database = Arc::new(Database::create(&path)?);
        let publisher = Arc::new(PublisherAddresses::new(database, assignment.node_id));
        publisher.recover().await?;
        publisher.accept(&assignment)?;
        assert_eq!(
            publisher.select(&assignment, SUBNET, &[])?,
            Selection::Address(FIRST)
        );
    }
    Ok(())
}

/// Losing the old map must preserve its published addresses across every subsequent restart.
#[tokio::test]
async fn a_missing_ownership_map_only_blocks_addresses_that_could_have_served() -> Result<()> {
    if !crate::network::privileged_networking_enabled("SNAT recovery from a missing map") {
        return Ok(());
    }

    let dir = tempdir()?;
    let database = Arc::new(Database::create(dir.path().join("state.redb"))?);
    let original = single_address_assignment();
    let mut expanded = original.clone();
    expanded.revision += 1;
    expanded.cidrs.push(format!("{SECOND}/32"));

    let publisher = Arc::new(PublisherAddresses::new(database.clone(), original.node_id));
    publisher.recover().await?;
    publisher.accept(&original)?;

    // On restart the publisher will find the recorded map ID, but its pin is missing.
    publisher.record_ownership_map(Uuid::new_v4())?;
    publisher.publish(original.network_id, 17, &[FIRST])?;
    drop(publisher);

    let restarted = Arc::new(PublisherAddresses::new(database.clone(), original.node_id));
    restarted.recover().await?;
    restarted.accept(&original)?;
    let wait = restarted.select(&original, SUBNET, &[])?;
    assert!(
        matches!(wait, Selection::Exhausted(AddressWait::Until(_))),
        "the old address must wait for delayed replies, got {wait:?}"
    );
    restarted.accept(&expanded)?;
    assert_eq!(
        restarted.select(&expanded, SUBNET, &[])?,
        Selection::Address(SECOND)
    );
    drop(restarted);

    let restarted = Arc::new(PublisherAddresses::new(database, original.node_id));
    restarted.recover().await?;
    assert!(
        restarted.accept(&original).is_err(),
        "a restart must reject a stale revision"
    );
    restarted.accept(&expanded)?;
    assert_eq!(
        restarted.select(&expanded, SUBNET, &[])?,
        Selection::Address(SECOND)
    );
    Ok(())
}

/// An existing assignment with missing history must never look like a first activation.
#[tokio::test]
async fn an_accepted_assignment_requires_its_address_history() -> Result<()> {
    let dir = tempdir()?;
    let database = Arc::new(Database::create(dir.path().join("state.redb"))?);
    let assignment = single_address_assignment();
    let publisher = Arc::new(PublisherAddresses::new(
        database.clone(),
        assignment.node_id,
    ));
    publisher.recover().await?;
    publisher.accept(&assignment)?;
    drop(publisher);

    let write = database.begin_write()?;
    write.open_table(HISTORIES)?.remove((
        assignment.node_id.as_bytes().as_slice(),
        assignment.network_id.as_bytes().as_slice(),
    ))?;
    write.commit()?;

    let restarted = Arc::new(PublisherAddresses::new(database, assignment.node_id));
    restarted.recover().await?;
    let error = restarted.accept(&assignment).unwrap_err();
    assert!(
        error.to_string().contains("missing address history"),
        "{error:#}"
    );
    Ok(())
}

/// Compare the exact expiry boundary across a daemon restart and a later kernel reboot.
#[test]
fn a_verified_address_returns_to_the_same_assignment_after_its_last_deadline() -> Result<()> {
    let assignment = single_address_assignment();
    let first_boot = Uuid::new_v4();
    let next_boot = Uuid::new_v4();
    let mut history = AddressHistory::default();
    let stopped = RecoveryClock {
        boot: first_boot,
        now_ns: 100,
    };
    history.held.insert(FIRST, stopped.hold_until(160));

    history.expire_holds(RecoveryClock {
        boot: first_boot,
        now_ns: 120,
    });
    assert_eq!(
        history.select(&assignment, SUBNET, &[])?,
        Selection::Exhausted(AddressWait::Until(160))
    );

    history.expire_holds(RecoveryClock {
        boot: next_boot,
        now_ns: 39,
    });
    assert_eq!(
        history.select(&assignment, SUBNET, &[])?,
        Selection::Exhausted(AddressWait::Until(40))
    );
    history.expire_holds(RecoveryClock {
        boot: next_boot,
        now_ns: 40,
    });
    assert_eq!(
        history.select(&assignment, SUBNET, &[])?,
        Selection::Address(FIRST)
    );
    Ok(())
}

/// Repeated restarts must neither shorten nor extend a confirmed wait after kernel map loss.
#[test]
fn a_lost_map_starts_one_bounded_wait_after_the_publisher_stops() -> Result<()> {
    let assignment = single_address_assignment();
    let boot = Uuid::new_v4();
    let stopped = RecoveryClock { boot, now_ns: 150 };
    let deadline = stopped.now_ns + maximum_drain_ns();
    let mut history = AddressHistory::default();
    history.published.insert(FIRST, 17);

    history.finish(None, stopped);
    let shortly_before_expiry = RecoveryClock {
        boot,
        now_ns: deadline - 1,
    };
    history.finish(None, shortly_before_expiry);
    history.expire_holds(shortly_before_expiry);
    assert_eq!(
        history.select(&assignment, SUBNET, &[])?,
        Selection::Exhausted(AddressWait::Until(deadline))
    );

    history.expire_holds(RecoveryClock {
        boot,
        now_ns: deadline,
    });
    assert_eq!(
        history.select(&assignment, SUBNET, &[])?,
        Selection::Address(FIRST)
    );
    Ok(())
}
