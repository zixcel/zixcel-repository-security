use crate::{
    Result, digest,
    model::{Snapshot, State},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub component: String,
    pub expected_sha256: String,
    /// Desired observation, not a GitHub API payload or an execution permission.
    pub desired: Value,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub schema: String,
    pub repository_id: u64,
    pub configuration_sha256: String,
    pub changes: Vec<Change>,
}
/// Fresh state must come from a new collection, not a receipt or caller assertion.
/// Returns a review document only; separate human authorization is still required.
pub fn review(baseline: &Snapshot, fresh: &Snapshot, proposal: &Proposal) -> Result<Value> {
    if baseline.schema != "zix-repository-observation/v1"
        || fresh.schema != baseline.schema
        || proposal.schema != "zix-repository-proposal/v1"
    {
        return Err("schema_rejected");
    }
    if baseline.identity != fresh.identity || baseline.identity.id != proposal.repository_id {
        return Err("repository_identity_changed");
    }
    for snapshot in [baseline, fresh] {
        let age = observation_age_at(&snapshot.observed_at, OffsetDateTime::now_utc())?;
        if !(-60..=86400).contains(&age) {
            return Err("stale_observation");
        }
        if snapshot.configuration_hash() != snapshot.configuration_sha256 {
            return Err("observation_tampered");
        }
    }
    if proposal.configuration_sha256 != baseline.configuration_sha256
        || fresh.configuration_sha256 != baseline.configuration_sha256
    {
        return Err("configuration_drift");
    }
    if proposal.changes.is_empty() || proposal.changes.len() > 8 {
        return Err("change_count");
    }
    let mut seen = BTreeSet::new();
    for change in &proposal.changes {
        if !seen.insert(&change.component) {
            return Err("duplicate_change");
        }
        let component = fresh
            .observations
            .get(&change.component)
            .ok_or("unknown_component")?;
        if component.state != State::Supported || digest(&component.data) != change.expected_sha256
        {
            return Err("unobserved_or_changed_component");
        }
        crate::change::validate(
            &change.component,
            &component.data,
            &change.desired,
            &fresh.identity.repository,
        )?;
        if change.desired == component.data {
            return Err("no_change");
        }
    }
    Ok(
        json!({"schema":"zix-repository-review/v1", "repository":fresh.identity,
        "configuration_sha256":fresh.configuration_sha256, "proposal_sha256":digest(proposal),
        "approval_required":true, "executable":false, "changes":proposal.changes}),
    )
}

// Preserve Chrono's signed-duration semantics for its accepted leap notation.
// Normalization alone is insufficient around the represented minute boundary.
fn observation_age_at(value: &str, now: OffsetDateTime) -> Result<i64> {
    let leap = value.as_bytes().get(17..19) == Some(b"60");
    let mut normalized = value.to_owned();
    if leap {
        normalized.replace_range(17..19, "59");
    }
    let parsed = OffsetDateTime::parse(&normalized, &Rfc3339)
        .map_err(|_| "invalid_time")?
        .to_offset(time::UtcOffset::UTC);
    let mut elapsed = now - parsed;
    if leap && now.time().as_hms() <= parsed.time().as_hms() {
        elapsed -= time::Duration::seconds(1);
    }
    Ok(elapsed.whole_seconds())
}

#[cfg(test)]
mod time_contract_tests {
    use super::*;
    #[test]
    fn offsets_and_legacy_leap_seconds_preserve_signed_age_and_refusal() {
        let now = OffsetDateTime::parse("2026-12-09T12:01:00Z", &Rfc3339).unwrap();
        assert_eq!(observation_age_at("2026-12-09T12:01:00Z", now).unwrap(), 0);
        assert_eq!(
            observation_age_at("2026-12-09T21:01:00+09:00", now).unwrap(),
            0
        );
        assert_eq!(observation_age_at("2026-12-09T12:00:60Z", now).unwrap(), 1);
        let before = OffsetDateTime::parse("2026-12-09T12:00:58Z", &Rfc3339).unwrap();
        assert_eq!(
            observation_age_at("2026-12-09T12:00:60Z", before).unwrap(),
            -2
        );
        assert!(observation_age_at("2026-12-09T12:00:61Z", now).is_err());
        assert!(observation_age_at("not time", now).is_err());
    }
}
