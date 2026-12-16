//! Offline comparison against maintainer-reviewed snapshots. Never learns from a response.
use serde::Deserialize;

pub const CATALOG: &str = include_str!("../references/installers.json");
const WINDOW: u64 = 30 * 86_400;
const MAX_TIME: u64 = 253_402_300_799; // last second of year 9999 UTC

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Match,
    Changed,
    Revoked,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub status: Status,
    pub reason: &'static str,
    pub identity: Option<String>,
    pub actions: Option<Vec<String>>,
}

impl Assessment {
    fn unknown(reason: &'static str) -> Self {
        Self {
            status: Status::Unverified,
            reason,
            identity: None,
            actions: None,
        }
    }
}

// Parse directly into structs so duplicate fields cannot silently replace earlier values.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: u32,
    published_at: u64,
    revoked: Vec<String>,
    records: Vec<Record>,
    #[serde(default)]
    pending: Vec<Pending>,
}

// Observations have no approval or action fields and cannot produce a reviewed match.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    url: String,
    source: String,
    revision: String,
    sha256: String,
    observed_at: u64,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    url: String,
    source: String,
    revision: String,
    sha256: String,
    reviewed_at: u64,
    expires_at: u64,
    reviewer: String,
    approver: String,
    actions_version: u32,
    actions: Vec<String>,
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn label(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
}

fn valid_window(start: u64, published: u64, end: u64) -> bool {
    start <= published && start < end && end <= MAX_TIME && end - start <= WINDOW
}

impl Pending {
    fn valid(&self, published: u64) -> bool {
        crate::listed(&self.url)
            && crate::remote::host(&self.url).is_some()
            && crate::remote::host(&self.source).is_some()
            && valid_hash(&self.sha256)
            && label(&self.revision)
            && valid_window(self.observed_at, published, self.expires_at)
    }
}

impl Record {
    fn valid(&self, published: u64) -> bool {
        crate::remote::host(&self.url).is_some()
            && crate::remote::host(&self.source).is_some()
            && valid_hash(&self.sha256)
            && valid_window(self.reviewed_at, published, self.expires_at)
            && label(&self.revision)
            && label(&self.reviewer)
            && label(&self.approver)
            && !self.reviewer.eq_ignore_ascii_case(&self.approver)
    }
}

// Inputs are bounded by MAX_TIME. Only review dates are displayed, never local wall time.
fn utc_date(seconds: u64) -> String {
    let mut days = seconds / 86_400;
    let mut year = 1970_u64;
    loop {
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let months = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        if days < 365 + u64::from(leap) {
            for (month, n) in months.into_iter().enumerate() {
                if days < n {
                    return format!("{year}-{:02}-{:02}", month + 1, days + 1);
                }
                days -= n;
            }
        }
        days -= 365 + u64::from(leap);
        year += 1;
    }
}

/// The caller supplies the exact confirmed URL, raw-response SHA-256 and start time in Unix seconds.
pub fn assess(catalog: &str, url: &str, digest: &str, now: Option<u64>) -> Assessment {
    let Ok(catalog) = serde_json::from_str::<Catalog>(catalog) else {
        return Assessment::unknown("Invalid reference catalog");
    };
    if catalog.version != 1 || !valid_hash(digest) || !catalog.revoked.iter().all(|h| valid_hash(h))
    {
        return Assessment::unknown("Invalid catalog or digest");
    }
    let revoked = |hash: &str| catalog.revoked.iter().any(|h| h.eq_ignore_ascii_case(hash));
    if revoked(digest) {
        return Assessment {
            status: Status::Revoked,
            reason: "Revoked digest — do not run",
            identity: None,
            actions: None,
        };
    }
    let Some(now) = now.filter(|&t| t >= catalog.published_at && t <= MAX_TIME) else {
        return Assessment::unknown("Unavailable clock or future catalog");
    };
    let mut selected = None;
    for record in catalog.records.into_iter().filter(|r| r.url == url) {
        if !record.valid(catalog.published_at) {
            return Assessment::unknown("Invalid reference");
        }
        if now >= record.expires_at {
            continue;
        }
        if selected.replace(record).is_some() {
            return Assessment::unknown("Conflicting references");
        }
    }
    let mut pending = None;
    for observation in catalog.pending.into_iter().filter(|r| r.url == url) {
        if !observation.valid(catalog.published_at) {
            return Assessment::unknown("Invalid pending snapshot");
        }
        if now >= observation.expires_at {
            continue;
        }
        if selected.is_some() || pending.replace(observation).is_some() {
            return Assessment::unknown("Conflicting references");
        }
    }
    if let Some(snapshot) = pending {
        if revoked(&snapshot.sha256) {
            return Assessment::unknown("Snapshot withdrawn");
        }
        let (status, reason) = if snapshot.sha256.eq_ignore_ascii_case(digest) {
            (
                Status::Unverified,
                "Bytes match a snapshot awaiting approval",
            )
        } else {
            (
                Status::Changed,
                "Unverified · Bytes differ from the pending snapshot. Review changes",
            )
        };
        return Assessment {
            status,
            reason,
            identity: Some(format!(
                "{} · observed {} UTC · pending approval",
                snapshot.revision,
                utc_date(snapshot.observed_at)
            )),
            actions: None,
        };
    }
    let Some(record) = selected else {
        return Assessment::unknown("No current reference for this exact URL");
    };
    if revoked(&record.sha256) {
        return Assessment::unknown("Reference withdrawn");
    }
    let (status, reason) = if record.sha256.eq_ignore_ascii_case(digest) {
        (Status::Match, "Matches reviewed copy")
    } else {
        (Status::Changed, "Review changes")
    };
    let compatible = record.actions_version == 1
        && record.actions.len() <= crate::actions::MAX_ACTIONS
        && record.actions.iter().all(|key| !key.trim().is_empty());
    Assessment {
        status,
        reason,
        identity: Some(format!(
            "{} · reviewed {} UTC",
            record.revision,
            utc_date(record.reviewed_at)
        )),
        actions: compatible.then_some(record.actions),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const URL: &str = "https://example.invalid/v1/installer";
    // SHA-256 of the single bytes 'a' and 'b'.
    const A: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
    const B: &str = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d";

    fn fixture() -> Value {
        json!({"version":1,"published_at":100,"revoked":[],"records":[{
            "url":URL,"source":"https://example.invalid/revision","revision":"abc",
            "sha256":A,"reviewed_at":100,"expires_at":200,"reviewer":"alice",
            "approver":"bob","actions_version":1,"actions":["save","save","extract"]
        }]})
    }

    fn check(data: &Value, time: Option<u64>) -> Assessment {
        assess(&data.to_string(), URL, A, time)
    }

    #[test]
    fn exact_target_window_and_byte_change() {
        let data = fixture();
        let matched = check(&data, Some(100));
        assert_eq!(matched.status, Status::Match);
        assert_eq!(
            matched.identity.as_deref(),
            Some("abc · reviewed 1970-01-01 UTC")
        );
        assert_eq!(matched.actions.unwrap(), ["save", "save", "extract"]);
        assert_eq!(check(&data, Some(199)).status, Status::Match);
        for time in [None, Some(99), Some(200), Some(u64::MAX)] {
            assert_eq!(check(&data, time).status, Status::Unverified);
        }
        let text = data.to_string();
        assert_eq!(assess(&text, URL, B, Some(100)).status, Status::Changed);
        for other in [format!("{URL}/"), URL.replace("v1", "v2")] {
            for _ in 0..2 {
                assert_eq!(
                    assess(&text, &other, A, Some(100)).status,
                    Status::Unverified
                );
            }
        }
    }

    #[test]
    fn rejects_ambiguous_or_invalid_records() {
        let mut data = fixture();
        let duplicate = data["records"][0].clone();
        data["records"].as_array_mut().unwrap().push(duplicate);
        assert_eq!(check(&data, Some(100)).status, Status::Unverified);
        for (field, value) in [
            ("expires_at", json!(100)),
            ("expires_at", json!(101 + WINDOW)),
            ("reviewed_at", json!(101)),
            ("sha256", json!("invalid")),
            ("approver", json!("Alice")),
            ("revision", json!("bad\nrevision")),
        ] {
            let mut data = fixture();
            data["records"][0][field] = value;
            assert_eq!(check(&data, Some(100)).status, Status::Unverified);
        }
        let text = fixture().to_string();
        for bad in [
            "{".to_owned(),
            text.replace("\"revoked\":", "\"revoked\":[],\"revoked\":"),
            text.replace("\"sha256\":", "\"sha256\":\"bad\",\"sha256\":"),
        ] {
            assert_eq!(assess(&bad, URL, A, Some(100)).status, Status::Unverified);
        }
    }

    #[test]
    fn revocations_are_global_and_do_not_expire() {
        let mut data = fixture();
        data["revoked"] = json!([A.to_uppercase()]);
        assert_eq!(check(&data, Some(100)).status, Status::Revoked);
        assert_eq!(
            assess(&data.to_string(), "https://example.invalid/other", A, None).status,
            Status::Revoked
        );
        assert_eq!(
            assess(&data.to_string(), URL, B, Some(100)).status,
            Status::Unverified
        );
        for invalid in [json!(null), json!([false]), json!(["z".repeat(64)])] {
            data["revoked"] = invalid;
            assert_eq!(check(&data, Some(100)).status, Status::Unverified);
        }
    }

    #[test]
    fn incompatible_actions_do_not_erase_integrity() {
        let mut data = fixture();
        data["records"][0]["actions_version"] = json!(2);
        let result = check(&data, Some(110));
        assert_eq!(result.status, Status::Match);
        assert!(result.actions.is_none());
    }

    #[test]
    fn observations_cannot_grant_or_override_approval() {
        let url = "https://sh.rustup.rs";
        let mut data = fixture();
        data["records"][0]["url"] = json!(url);
        let snapshot = json!({"url":url,"source":"https://example.invalid/revision",
            "revision":"abc","sha256":A,"observed_at":100,"expires_at":200});
        data["pending"] = json!([snapshot]);
        let evaluate = |v: &Value, hash| assess(&v.to_string(), url, hash, Some(110));
        assert_eq!(evaluate(&data, A).reason, "Conflicting references");
        data["records"] = json!([]);
        assert_eq!(evaluate(&data, A).status, Status::Unverified);
        assert_eq!(evaluate(&data, B).status, Status::Changed);
        data["revoked"] = json!([A]);
        assert_eq!(evaluate(&data, A).status, Status::Revoked);
        assert_eq!(evaluate(&data, B).reason, "Snapshot withdrawn");
        data["revoked"] = json!([]);
        data["pending"] = json!([snapshot, snapshot]);
        assert_eq!(evaluate(&data, A).reason, "Conflicting references");
        data["pending"] = json!([snapshot]);
        for (key, value) in [
            ("observed_at", json!(101)),
            ("expires_at", json!(101 + WINDOW)),
            ("sha256", json!("bad")),
            ("approver", json!("someone")),
        ] {
            let mut invalid = data.clone();
            invalid["pending"][0][key] = value;
            assert_eq!(evaluate(&invalid, B).status, Status::Unverified);
            assert!(evaluate(&invalid, A).identity.is_none());
        }
    }

    #[test]
    fn bundled_catalog_is_well_formed() {
        let data: Catalog = serde_json::from_str(CATALOG).unwrap();
        assert_eq!(data.version, 1);
        assert!(data.published_at <= MAX_TIME);
        assert!(data.revoked.iter().all(|h| valid_hash(h)));
        let now = Some(data.published_at);
        for url in include_str!("../tests/fixtures/installers/commands.tsv")
            .lines()
            .map(|row| row.split_once('|').unwrap().0)
            .chain(["https://sh.rustup.rs/"])
        {
            assert_eq!(
                assess(CATALOG, url, A, now).status,
                Status::Changed,
                "{url}"
            );
        }
        assert!(
            assess(
                CATALOG,
                "https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh",
                A,
                now
            )
            .identity
            .is_none()
        );
        for snapshot in &data.pending {
            assert!(snapshot.valid(data.published_at));
            let result = assess(CATALOG, &snapshot.url, &snapshot.sha256, now);
            assert_eq!(result.status, Status::Unverified);
            assert!(result.identity.is_some() && result.actions.is_none());
            assert_eq!(
                assess(CATALOG, &snapshot.url, A, now).status,
                Status::Changed
            );
            assert!(
                assess(CATALOG, &snapshot.url, A, Some(snapshot.expires_at))
                    .identity
                    .is_none()
            );
        }
        for record in &data.records {
            assert!(crate::listed(&record.url));
            assert!(record.valid(data.published_at));
            let result = assess(
                CATALOG,
                &record.url,
                &record.sha256,
                Some(data.published_at),
            );
            assert_eq!(result.status, Status::Match);
            match record.actions_version {
                0 => assert!(record.actions.is_empty() && result.actions.is_none()),
                1 => assert!(result.actions.is_some()),
                _ => panic!("unsupported action inventory version"),
            }
        }
        assert_eq!(utc_date(1_709_164_800), "2024-02-29");
        assert_eq!(utc_date(MAX_TIME), "9999-12-31");
    }
}
