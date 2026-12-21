//! Match the requests planned for one node against its free GPUs.
//! Only tentative choices from this batch participate in matching.

use std::cmp::Reverse;
use std::collections::VecDeque;

use super::{ExecutionPlatform, GpuCapabilities, GpuCapacity, GpuPools, GpuRequest, gpu_platform};

/// Place requests with fewer spare matching cards first, breaking ties in
/// favor of larger requests. Each request must fit on a single worker.
pub(crate) fn gpu_priority<'a, T: 'a>(
    platform: ExecutionPlatform,
    request: &GpuRequest,
    inventories: impl Iterator<Item = &'a GpuInventory<T>>,
) -> (u64, Reverse<u32>) {
    let spare = if request.is_empty() {
        u64::MAX
    } else {
        let eligible: u64 = inventories
            .map(|inventory| inventory.matching_count(platform, request))
            .filter(|&count| count >= u64::from(request.count))
            .sum();
        eligible.saturating_sub(u64::from(request.count))
    };

    (spare, Reverse(request.count))
}

/// A local offer names one card. A remote offer represents interchangeable
/// cards in a digest and never needs to expand the count into device IDs.
#[derive(Clone, Debug)]
struct Offer<T> {
    free: GpuCapacity,
    device: Option<T>,
    claims: Vec<Claim>,
}

#[derive(Clone, Copy, Debug)]
struct Claim {
    request: usize,
    count: u32,
}

/// A request can take this claim if its current owner finds another card.
#[derive(Clone, Copy)]
struct Substitution {
    request: usize,
    offer: usize,
    claim: usize,
}

impl<T> Offer<T> {
    /// Record the part of a request that fits on unused cards in this group.
    fn assign(&mut self, request: usize, needed: u32) -> u32 {
        let count = needed.min(self.free.count);
        self.free.count -= count;
        self.claims.push(Claim { request, count });
        count
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct GpuInventory<T> {
    offers: Vec<Offer<T>>,
    requests: Vec<GpuRequest>,
}

impl<T> GpuInventory<T> {
    /// Keep the local ID or snapshot index with each card until placement ends.
    pub fn local<'a>(devices: impl Iterator<Item = (&'a str, &'a GpuCapabilities, T)>) -> Self {
        Self::sorted(devices.map(|(id, capabilities, device)| {
            let group = GpuCapacity {
                platform: gpu_platform(id),
                capabilities: capabilities.clone(),
                count: 1,
            };
            (group, Some(device))
        }))
    }

    /// Simulate remote placement using only the advertised capacity groups.
    pub fn remote(capacity: impl Iterator<Item = GpuCapacity>) -> Self {
        Self::sorted(capacity.map(|group| (group, None)))
    }

    /// Prefer the smallest known memory size and preserve device order for ties.
    fn sorted(offers: impl Iterator<Item = (GpuCapacity, Option<T>)>) -> Self {
        let mut offers: Vec<_> = offers
            .map(|(free, device)| Offer {
                free,
                device,
                claims: Vec::new(),
            })
            .collect();

        offers.sort_by(|left, right| {
            let key = |gpu: &GpuCapabilities| {
                (
                    gpu.memory_bytes == 0,
                    gpu.memory_bytes,
                    gpu.compute_capability,
                )
            };
            let left = &left.free.capabilities;
            let right = &right.free.capabilities;
            key(left)
                .cmp(&key(right))
                .then_with(|| left.model.cmp(&right.model))
        });

        Self {
            offers,
            requests: Vec::new(),
        }
    }

    /// Report remaining capacity for the planner's shortlist and binpack scores.
    pub fn counts(&self) -> GpuPools<u32> {
        let mut totals = GpuPools::<u32>::default();
        for offer in &self.offers {
            let total = totals.for_platform_mut(offer.free.platform);
            *total = total.saturating_add(offer.free.count);
        }
        totals
    }

    /// Count all matching devices before ordering requests for a batch.
    fn matching_count(&self, platform: ExecutionPlatform, request: &GpuRequest) -> u64 {
        self.offers
            .iter()
            .filter(|offer| offer.free.matches(platform, request))
            .map(|offer| u64::from(offer.free.count))
            .sum()
    }

    /// Return exact bindings in the order nonempty requests were accepted.
    /// Each local offer contains one device and can have only one owner.
    pub fn into_bindings(self) -> Vec<Vec<T>> {
        let mut bindings: Vec<_> = self
            .requests
            .iter()
            .map(|request| Vec::with_capacity(request.count as usize))
            .collect();
        for offer in self.offers {
            if let (Some(device), [owner]) = (offer.device, offer.claims.as_slice()) {
                bindings[owner.request].push(device);
            }
        }
        bindings
    }
}

impl<T: Clone> GpuInventory<T> {
    /// Test a service target without consuming capacity on other candidates.
    pub fn can_supply(&self, platform: ExecutionPlatform, request: &GpuRequest) -> bool {
        self.fits_directly(platform, request) || self.rematch(platform, request).is_some()
    }

    /// Prefer unused cards. Reconsider earlier choices only if the next
    /// request cannot fit directly, and keep the original plan on failure.
    pub fn allocate(&mut self, platform: ExecutionPlatform, request: &GpuRequest) -> bool {
        if request.is_empty() {
            return true;
        }

        if !self.fits_directly(platform, request) {
            let Some(updated) = self.rematch(platform, request) else {
                return false;
            };

            *self = updated;
            return true;
        }

        // A single remote group has no alternative devices to consider.
        // Keep only its remaining count, even for large replica sets.
        if let [offer] = self.offers.as_mut_slice()
            && offer.device.is_none()
        {
            offer.free.count -= request.count;
            return true;
        }

        let index = self.requests.len();
        self.requests.push(request.clone());
        let mut remaining = request.count;
        for offer in &mut self.offers {
            if offer.free.count == 0 || !offer.free.matches(platform, request) {
                continue;
            }

            remaining -= offer.assign(index, remaining);
            if remaining == 0 {
                break;
            }
        }

        true
    }

    /// Check whether unused cards suffice before considering substitutions.
    fn fits_directly(&self, platform: ExecutionPlatform, request: &GpuRequest) -> bool {
        GpuCapacity::can_supply(
            self.offers.iter().map(|offer| &offer.free),
            platform,
            request,
        )
    }

    /// Try a different matching on a private copy. A multi-card request can
    /// require several changes before we know whether the entire request fits.
    fn rematch(&self, platform: ExecutionPlatform, request: &GpuRequest) -> Option<Self> {
        if self.requests.is_empty() || !request.is_constrained() {
            return None;
        }

        if *self.counts().for_platform(platform) < request.count {
            return None;
        }

        let mut trial = self.clone();
        let incoming = trial.requests.len();
        trial.requests.push(request.clone());
        let mut remaining = request.count;
        while remaining > 0 {
            remaining -= trial.augment(platform, incoming, remaining)?;
        }

        Some(trial)
    }

    /// Find a shortest chain of compatible substitutions ending at free
    /// capacity. Each step records which earlier request can give up a card
    /// if we find another one for it.
    fn augment(
        &mut self,
        platform: ExecutionPlatform,
        incoming: usize,
        needed: u32,
    ) -> Option<u32> {
        let mut queue = VecDeque::from([(incoming, needed)]);
        let mut visited = vec![false; self.offers.len()];
        let mut parents = vec![None; self.requests.len()];
        while let Some((request, limit)) = queue.pop_front() {
            for (index, offer) in self.offers.iter().enumerate() {
                if visited[index] || !offer.free.matches(platform, &self.requests[request]) {
                    continue;
                }
                visited[index] = true;

                if offer.free.count > 0 {
                    let count = self.offers[index].assign(request, limit);
                    self.transfer_claims(request, count, &parents);
                    return Some(count);
                }

                for (claim, owner) in offer.claims.iter().enumerate() {
                    if owner.request == incoming || parents[owner.request].is_some() {
                        continue;
                    }

                    parents[owner.request] = Some(Substitution {
                        request,
                        offer: index,
                        claim,
                    });
                    queue.push_back((owner.request, limit.min(owner.count)));
                }
            }
        }

        None
    }

    /// Work back from the request that found free cards. Each previous
    /// owner gives up exactly as many cards as it just received.
    fn transfer_claims(&mut self, mut owner: usize, count: u32, parents: &[Option<Substitution>]) {
        while let Some(step) = parents[owner] {
            let claims = &mut self.offers[step.offer].claims;
            let claim = &mut claims[step.claim];
            if claim.count == count {
                claim.request = step.request;
            } else {
                claim.count -= count;
                claims.push(Claim {
                    request: step.request,
                    count,
                });
            }

            owner = step.request;
        }
    }
}
