use crate::{
    Result,
    model::{Identity, Observation, Snapshot},
};
use std::collections::BTreeMap;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
pub(crate) fn finish(
    identity: Identity,
    observations: BTreeMap<String, Observation>,
) -> Result<Snapshot> {
    let mut snapshot = Snapshot {
        schema: "zix-repository-observation/v1".into(),
        observed_at: OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| "invalid_time")?
            .replace('Z', "+00:00"),
        identity,
        observations,
        configuration_sha256: String::new(),
    };
    snapshot.configuration_sha256 = snapshot.configuration_hash();
    if serde_json::to_vec(&snapshot)
        .map_err(|_| "serialization")?
        .len()
        > 1024 * 1024
    {
        return Err("output_limit");
    }
    Ok(snapshot)
}
