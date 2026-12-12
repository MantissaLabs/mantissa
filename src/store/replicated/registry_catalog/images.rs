//! Pages through published image tags in the current registry catalog.

use std::ops::Bound;

use mantissa_registry::{Digest, Error, validate_repository};
use mantissa_store::uuid_key::UuidKey;
use uuid::Uuid;

use super::{CatalogError, RegistryCatalog, Result, Row, RowType};
use crate::cluster::ClusterViewId;

const IMAGE_LIST_PAGE_SIZE: usize = 128;

/// Returns deployable tag references and a cursor that stays within the current view.
pub(crate) struct ImageListPage {
    pub images: Vec<(String, Digest)>,
    pub next: String,
}

impl RegistryCatalog {
    /// Lists tags through the same publication checks used for new workloads.
    pub(crate) fn list_images(
        &self,
        view: ClusterViewId,
        repository: &str,
        after: &str,
    ) -> Result<ImageListPage> {
        if !repository.is_empty() {
            validate_repository(repository)?;
        }

        let first = RowType::Tag.bound(0);
        let last = RowType::Tag.bound(u8::MAX);
        let cursor = read_cursor(view, after)?;
        let start = cursor
            .as_ref()
            .map_or(Bound::Included(&first), Bound::Excluded);
        let partition = self.partition(view)?;
        let mut rows = partition
            .store
            .load_regs_page(start, &last, IMAGE_LIST_PAGE_SIZE + 1)?;

        let mut next = String::new();
        if rows.len() > IMAGE_LIST_PAGE_SIZE {
            rows.pop();
            if let Some((key, _)) = rows.last() {
                next = format!("{view} {}", key.to_uuid());
            }
        }

        let mut images = Vec::with_capacity(rows.len());
        for (_, register) in rows {
            let Some(Row::Tag {
                repository: name,
                tag,
                ..
            }) = register
                .read_values()
                .into_iter()
                .find(|row| matches!(row, Row::Tag { .. }))
            else {
                continue;
            };
            if !repository.is_empty() && name != repository {
                continue;
            }

            match self.resolve_tag(view, &name, &tag) {
                Ok(Some(digest)) => images.push((format!("cluster://{name}:{tag}"), digest)),
                Ok(None) | Err(CatalogError::TagConflict) => {}
                Err(error) => return Err(error),
            }
        }

        Ok(ImageListPage { images, next })
    }
}

/// Rejects a cursor from an earlier cluster view or outside the tag range.
fn read_cursor(view: ClusterViewId, after: &str) -> Result<Option<UuidKey>> {
    if after.is_empty() {
        return Ok(None);
    }

    let Some((cursor_view, key)) = after.split_once(' ') else {
        return Err(Error::State("invalid image list cursor").into());
    };
    if cursor_view != view.to_string() {
        return Err(CatalogError::View);
    }

    let key = Uuid::parse_str(key).map_err(|_| Error::State("invalid image list cursor"))?;
    if key.as_bytes()[0] != RowType::Tag as u8 {
        return Err(Error::State("invalid image list cursor").into());
    }

    Ok(Some(key.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::ClusterViewState;
    use crate::store::replicated::registry_catalog::RegistryStorageConfig;
    use mantissa_store::database::Database;
    use std::collections::BTreeSet;

    /// Checks that the cursor makes progress across tags filtered out by publication policy.
    #[tokio::test]
    async fn image_listing_pages_past_removed_and_unrelated_tags() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let database = Database::create(directory.path().join("state.redb"))?;
        let view = ClusterViewId::legacy_default();
        let catalog = RegistryCatalog::new(
            &database,
            ClusterViewState::new(view),
            Uuid::new_v4(),
            RegistryStorageConfig::default(),
        )?;
        let repository = "examples/demo";
        let digest = Digest::of(b"active manifest");
        let tag_count = IMAGE_LIST_PAGE_SIZE + 3;
        let mut expected = BTreeSet::new();
        for version in 0..tag_count {
            let tag = format!("v{version}");
            catalog
                .record_publication(view, repository, Some(&tag), digest)
                .await?;
            expected.insert((format!("cluster://{repository}:{tag}"), digest));
        }

        catalog
            .record_publication(view, repository, Some("unlinked"), digest)
            .await?;
        catalog.unlink_tag(view, repository, "unlinked").await?;
        let retired = Digest::of(b"retired manifest");
        catalog
            .record_publication(view, repository, Some("retired"), retired)
            .await?;
        catalog.retire(view, repository, retired, None).await?;
        catalog
            .record_publication(view, "examples/other", Some("v1"), digest)
            .await?;

        let first = catalog.list_images(view, repository, "")?;
        assert!(
            !first.next.is_empty(),
            "the tag range spans more than one page"
        );
        let second = catalog.list_images(view, repository, &first.next)?;
        assert!(
            second.next.is_empty(),
            "the next page reaches the end of the tag range"
        );

        let images: Vec<_> = first.images.into_iter().chain(second.images).collect();
        assert_eq!(
            images.len(),
            tag_count,
            "each published tag is listed exactly once"
        );
        assert_eq!(images.into_iter().collect::<BTreeSet<_>>(), expected);

        Ok(())
    }
}
