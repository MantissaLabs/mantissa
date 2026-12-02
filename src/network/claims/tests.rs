use super::*;
use crate::network::types::{NetworkDriver, NetworkSpecDraft};
use crate::store::replicated::networks::open_network_address_store;
use mantissa_store::database::Database;
use tempfile::TempDir;

/// Creates an overlay with the SNAT reservation at the end of the subnet.
fn overlay(subnet: &str, reserved: &str) -> NetworkSpecValue {
    let mut network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "claim-tests".into(),
        description: String::new(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: subnet.into(),
        vni: 32,
        mtu: 1450,
        sealed: false,
        bpf_programs: Vec::new(),
    });
    network.snat_source_cidrs.push(reserved.to_owned());
    network
}

/// Opens an independent Redb database so each side of the test can issue addresses in isolation.
fn publisher(directory: &TempDir, name: &str) -> Result<AddressRegistry> {
    let db = Arc::new(Database::create(directory.path().join(name))?);
    Ok(AddressRegistry::new(open_network_address_store(
        db,
        Uuid::new_v4(),
    )?))
}

/// Exchanges actual register deltas. Both peers retain any claims they made before the exchange.
async fn synchronize(left: &AddressRegistry, right: &AddressRegistry) -> Result<()> {
    let (left_rows, left_tombs) = left.store.load_all_regs()?;
    let (right_rows, right_tombs) = right.store.load_all_regs()?;
    left.store
        .apply_delta_chunk_update_mst(right_rows, right_tombs)
        .await?;
    right
        .store
        .apply_delta_chunk_update_mst(left_rows, left_tombs)
        .await?;
    assert_eq!(
        left.store.root_digest().await?,
        right.store.root_digest().await?
    );
    Ok(())
}

/// Finds two concrete owners whose preferred ranks collide in this overlay.
fn colliding_owners(
    network: Uuid,
    slots: &OverlayAddressSlots,
    owners: impl Iterator<Item = Owner>,
) -> (Owner, Owner) {
    let mut seen = BTreeMap::new();
    for owner in owners {
        let rank = owner.preferred_rank(network, slots);
        if let Some(first) = seen.insert(rank, owner.clone()) {
            return (first, owner);
        }
    }
    panic!("expected more owners than usable slots")
}

/// Two partitioned publishers can issue the same VIP. The old VIP must lead to neither service
/// after reconciliation, even when a publisher restarts and rebuilds its index from disk.
#[tokio::test]
async fn merged_service_claims_withdraw_the_disputed_vip_and_preserve_unaffected_services()
-> Result<()> {
    for (subnet, reserved) in [
        ("10.42.0.0/24", "10.42.0.192/26"),
        ("fd42::/120", "fd42::c0/122"),
    ] {
        let network = overlay(subnet, reserved);
        let slots = vip_address_slots(&network)?;
        let services = (0..=slots.available()).map(|i| Owner::Service(format!("http.service-{i}")));
        let (Owner::Service(first), Owner::Service(second)) =
            colliding_owners(network.id, &slots, services)
        else {
            panic!("expected service owners");
        };
        let third = (0..)
            .map(|i| format!("api.stable-{i}"))
            .find(|name| {
                Owner::Service(name.clone()).preferred_rank(network.id, &slots)
                    != Owner::Service(first.clone()).preferred_rank(network.id, &slots)
            })
            .unwrap();
        let directory = tempfile::tempdir()?;
        let left = publisher(&directory, "left")?;
        let right = publisher(&directory, "right")?;

        left.assign_services(&network, [first.clone(), third.clone()].into_iter())
            .await?;
        right
            .assign_services(&network, [second.clone(), third.clone()].into_iter())
            .await?;
        let disputed = left.service(&network, &first).await?.unwrap().address;
        assert_eq!(
            right.service(&network, &second).await?.unwrap().address,
            disputed
        );
        let unaffected = left.service(&network, &third).await?.unwrap();

        synchronize(&left, &right).await?;
        for publisher in [&left, &right] {
            assert_eq!(publisher.service(&network, &first).await?, None);
            assert_eq!(publisher.service(&network, &second).await?, None);
        }

        let names = [first.clone(), second.clone(), third.clone()];
        left.assign_services(&network, names.iter().cloned())
            .await?;
        right
            .assign_services(&network, names.iter().rev().cloned())
            .await?;
        synchronize(&left, &right).await?;
        drop(left);
        let restored = publisher(&directory, "left")?;
        restored.store.rebuild_mst_from_disk().await?;

        let mut assigned = BTreeSet::new();
        for name in names {
            let binding = restored.service(&network, &name).await?.unwrap();
            let vip = binding.address;
            assert_ne!(vip, disputed, "{name} reused the disputed address");
            assert!(
                assigned.insert(vip),
                "{name} shares its VIP with another service"
            );
            assert_eq!(right.service(&network, &name).await?, Some(binding));
        }
        assert_eq!(restored.service(&network, &third).await?, Some(unaffected));
    }
    Ok(())
}

/// A resolver is requested by its own node. Both sides still agree on distinct replacements
/// when they learn about a collision and each asks only for its local resolver.
#[tokio::test]
async fn merged_resolver_claims_choose_distinct_replacements_in_one_exchange() -> Result<()> {
    let network = overlay("10.42.0.0/24", "10.42.0.192/26");
    let slots = resolver_address_slots(&network)?;
    let nodes = (0..=slots.available()).map(|i| Owner::Resolver(Uuid::from_u128(i)));
    let (Owner::Resolver(a), Owner::Resolver(b)) = colliding_owners(network.id, &slots, nodes)
    else {
        panic!("expected resolver owners");
    };
    let directory = tempfile::tempdir()?;
    let left = publisher(&directory, "left")?;
    let right = publisher(&directory, "right")?;

    let old = left.resolver(&network, a).await?;
    assert_eq!(right.resolver(&network, b).await?, old);
    synchronize(&left, &right).await?;

    let new_a = left.resolver(&network, a).await?;
    let new_b = right.resolver(&network, b).await?;
    assert!(old.is_some() && new_a.is_some() && new_b.is_some());
    assert_ne!(new_a, old);
    assert_ne!(new_b, old);
    assert_ne!(new_a, new_b);
    synchronize(&left, &right).await?;
    assert_eq!(left.resolver(&network, b).await?, new_b);
    assert_eq!(right.resolver(&network, a).await?, new_a);
    Ok(())
}

/// Uses every available VIP, including the last one. Input order and repeated refreshes must
/// not change existing assignments or create another write when an additional service cannot fit.
#[tokio::test]
async fn fresh_service_claims_fill_the_pool_in_canonical_order() -> Result<()> {
    let network = overlay("10.42.0.0/24", "10.42.0.192/26");
    let slots = vip_address_slots(&network)?;
    let directory = tempfile::tempdir()?;
    let left = publisher(&directory, "left")?;
    let right = publisher(&directory, "right")?;
    let names: Vec<_> = (0..slots.available())
        .map(|i| format!("api.service-{i}"))
        .collect();

    left.assign_services(&network, names.iter().cloned())
        .await?;
    right
        .assign_services(&network, names.iter().rev().cloned())
        .await?;
    let generation = left.store.change_clock();
    left.assign_services(&network, ["another.service".to_owned()].into_iter())
        .await?;
    assert_eq!(left.store.change_clock(), generation);
    assert_eq!(left.service(&network, "another.service").await?, None);

    let mut assigned = BTreeSet::new();
    for name in &names {
        let assignment = left.service(&network, name).await?.unwrap();
        assert_eq!(right.service(&network, name).await?, Some(assignment));
        assert!(assigned.insert(assignment.address));
    }
    Ok(())
}

/// The same service can receive two VIPs if its first choice was already taken on one side.
/// Once claims merge, its other address must stay unavailable to an unrelated service.
#[tokio::test]
async fn one_service_keeps_one_uncontested_vip_after_a_merge() -> Result<()> {
    let network = overlay("10.42.0.0/24", "10.42.0.192/26");
    let slots = vip_address_slots(&network)?;
    let names = (0..=slots.available()).map(|i| Owner::Service(format!("api.service-{i}")));
    let (Owner::Service(service), Owner::Service(neighbor)) =
        colliding_owners(network.id, &slots, names)
    else {
        panic!("expected service owners");
    };
    let directory = tempfile::tempdir()?;
    let left = publisher(&directory, "left")?;
    let right = publisher(&directory, "right")?;

    let isolated = left
        .assign_services(&network, [service.clone()].into_iter())
        .await?;
    right
        .assign_services(&network, [neighbor.clone()].into_iter())
        .await?;
    let other = right
        .assign_services(&network, [service.clone()].into_iter())
        .await?;
    assert_ne!(isolated[&service], other[&service]);

    synchronize(&left, &right).await?;
    for publisher in [&left, &right] {
        let bindings = publisher
            .assign_services(&network, [service.clone(), neighbor.clone()].into_iter())
            .await?;
        assert_eq!(bindings[&service], other[&service]);
        assert_ne!(bindings[&neighbor], isolated[&service]);
        assert_ne!(bindings[&neighbor], other[&service]);
    }
    Ok(())
}
