//! Reads the OpenASN OASN v1 artifacts and classifies addresses offline with
//! profile core-v1, as specified in FORMAT.md of github.com/openasn/openasn.
//! Mirrors `go/internal/openasn`. The special-range table of the lookup policy
//! is omitted because `parse_public` rejects every address it covers.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{cmp::Ordering, fs, io, net::IpAddr, path::Path};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const HEADER: usize = 32;
const MAX_ARTIFACT: u64 = 256 << 20;
const FILES: [(&str, u8); 2] = [("openasn-ipv4.bin", 4), ("openasn-ipv6.bin", 6)];
const CATEGORIES: [&str; 6] = [
    "",
    "isp",
    "hosting",
    "business",
    "education_research",
    "government_admin",
];
const ROLES: [&str; 7] = [
    "",
    "tier1_transit",
    "major_transit",
    "midsize_transit",
    "access_provider",
    "content_network",
    "stub",
];

struct Layer {
    data: Vec<u8>,
    size: usize,
    key: usize,
}

impl Layer {
    fn count(&self) -> usize {
        self.data.len() / self.size
    }

    fn record(&self, index: usize) -> &[u8] {
        &self.data[index * self.size..(index + 1) * self.size]
    }

    /// Returns the record whose inclusive range contains `key`.
    fn find(&self, key: &[u8]) -> Option<&[u8]> {
        let (mut low, mut high) = (0, self.count());
        while low < high {
            let middle = low + (high - low) / 2;
            if self.record(middle)[..self.key].cmp(key) == Ordering::Greater {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        let record = self.record(low.checked_sub(1)?);
        (&record[self.key..2 * self.key] >= key).then_some(record)
    }

    /// Binary search is only sound over sorted, non-overlapping ranges.
    fn validate(&self) -> Result<(), String> {
        let mut previous: Option<&[u8]> = None;
        for record in self.data.chunks_exact(self.size) {
            let (start, end) = (&record[..self.key], &record[self.key..2 * self.key]);
            if start > end {
                return Err("record start after end".into());
            }
            if previous.is_some_and(|previous| previous >= start) {
                return Err("records unsorted or overlapping".into());
            }
            previous = Some(end);
        }
        Ok(())
    }
}

struct Family {
    base: Layer,
    vpn: Layer,
    datacenter: Layer,
    built: i64,
}

fn parse(data: &[u8], family: u8) -> Result<Family, String> {
    if data.len() < HEADER || &data[..4] != b"OASN" {
        return Err("bad magic".into());
    }
    if data[4] != 1 {
        return Err(format!("unsupported format_version {}", data[4]));
    }
    if data[5] != family {
        return Err(format!("address_family {}, want {family}", data[5]));
    }
    let key = if family == 4 { 4 } else { 16 };
    let built = i64::from_be_bytes(data[8..16].try_into().expect("8 bytes"));
    let mut rest = &data[HEADER..];
    let mut layer = |index: usize, size: usize| {
        let offset = 16 + 4 * index;
        let count = u32::from_be_bytes(data[offset..offset + 4].try_into().expect("4 bytes"));
        let length = usize::try_from(u64::from(count) * size as u64)
            .ok()
            .filter(|length| *length <= rest.len())
            .ok_or("truncated layer")?;
        let (records, tail) = rest.split_at(length);
        rest = tail;
        let layer = Layer {
            data: records.to_vec(),
            size,
            key,
        };
        Ok::<_, String>(layer)
    };
    let base = layer(0, 2 * key + 6)?;
    let vpn = layer(1, 2 * key)?;
    let datacenter = layer(2, 2 * key)?;
    // The relay layer has no core-v1 verdict, so only its size is checked.
    layer(3, 2 * key)?;
    if !rest.is_empty() {
        return Err("trailing bytes".into());
    }
    for layer in [&base, &vpn, &datacenter] {
        layer.validate()?;
    }
    Ok(Family {
        base,
        vpn,
        datacenter,
        built,
    })
}

/// Immutable pair of loaded artifacts.
pub(crate) struct Db {
    v4: Family,
    v6: Family,
    built_at: String,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_ARTIFACT {
        return Err(format!("not a regular file up to {MAX_ARTIFACT} bytes"));
    }
    fs::read(path).map_err(|e| e.to_string())
}

fn expected_digest(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let digest = fields.next()?;
        (fields.next()?.trim_start_matches('*') == name).then(|| digest.to_ascii_lowercase())
    })
}

impl Db {
    /// Loads both artifacts. When `SHA256SUMS` exists, listed digests must match.
    pub(crate) fn open(dir: &Path) -> Result<Self, String> {
        let sums = match fs::read_to_string(dir.join("SHA256SUMS")) {
            Ok(sums) => sums,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("openasn: SHA256SUMS: {e}")),
        };
        let load = |(name, family): (&str, u8)| {
            let data = read(&dir.join(name)).map_err(|e| format!("openasn: {name}: {e}"))?;
            if let Some(expected) = expected_digest(&sums, name) {
                let actual: String = Sha256::digest(&data)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                if actual != expected {
                    return Err(format!("openasn: {name} does not match SHA256SUMS"));
                }
            }
            parse(&data, family).map_err(|e| format!("openasn: {name}: {e}"))
        };
        let v4 = load(FILES[0])?;
        let v6 = load(FILES[1])?;
        let built_at = OffsetDateTime::from_unix_timestamp(v4.built.min(v6.built))
            .ok()
            .and_then(|built| built.format(&Rfc3339).ok())
            .ok_or("openasn: invalid build timestamp")?;
        Ok(Self { v4, v6, built_at })
    }

    /// Classifies an address already normalized by `parse_public`.
    pub(crate) fn lookup(&self, ip: IpAddr) -> Value {
        match ip {
            IpAddr::V4(ip) => self.classify(&self.v4, &ip.octets()),
            IpAddr::V6(ip) => self.classify(&self.v6, &ip.octets()),
        }
    }

    fn classify(&self, family: &Family, key: &[u8]) -> Value {
        let vpn_range = family.vpn.find(key).is_some();
        let datacenter_range = family.datacenter.find(key).is_some();
        let base = family.base.find(key).map(|record| {
            let tail = &record[2 * family.base.key..];
            (
                u32::from_be_bytes(tail[..4].try_into().expect("4 bytes")),
                u16::from_be_bytes(tail[4..6].try_into().expect("2 bytes")),
            )
        });
        let flags = base.map_or(0, |(_, flags)| flags);
        let bit = |position: u16| flags & (1 << position) != 0;
        // Reserved enum values read as absent, like the reference clients.
        let category = CATEGORIES
            .get(usize::from(flags & 0xf))
            .copied()
            .unwrap_or("");
        let role = ROLES
            .get(usize::from(flags >> 4 & 0xf))
            .copied()
            .unwrap_or("");
        let hosting: Vec<&str> = [
            (bit(8), "asn_bad_asn"),
            (bit(13), "asn_hosting_extra"),
            (bit(12), "asn_cdn"),
            (category == "hosting", "asn_category"),
        ]
        .into_iter()
        .filter_map(|(active, source)| active.then_some(source))
        .collect();

        // Profile core-v1: the first matching rule wins.
        let (verdict, sources) = if vpn_range {
            ("vpn", vec!["x4b_vpn"])
        } else if bit(9) {
            ("vpn", vec!["asn_vpn_provider"])
        } else if bit(11) {
            ("enterprise_gateway", vec!["asn_enterprise_gw"])
        } else if datacenter_range {
            ("hosting", vec!["x4b_dc"])
        } else if !hosting.is_empty() {
            ("hosting", hosting)
        } else if bit(10) {
            ("mobile", vec!["asn_mobile_carrier"])
        } else {
            match category {
                "isp" if role == "tier1_transit" => ("unknown", vec!["isp_transit_ambiguous"]),
                "isp" => ("residential_isp", vec!["asn_category"]),
                "business" => ("business", vec!["asn_category"]),
                "education_research" => ("education", vec!["asn_category"]),
                "government_admin" => ("government", vec!["asn_category"]),
                _ if base.is_some() => ("unknown", vec!["asn_no_category"]),
                _ => ("unknown", vec!["unrouted"]),
            }
        };
        let matched = base.is_some() || vpn_range || datacenter_range;
        json!({
            "verdict": verdict,
            "sources": sources,
            "asn": base.map(|(asn, _)| format!("AS{asn}")).unwrap_or_default(),
            "category": category,
            "network_role": role,
            "signals": {
                "bad_asn": bit(8),
                "vpn_provider": bit(9),
                "mobile_carrier": bit(10),
                "enterprise_gw": bit(11),
                "cdn": bit(12),
                "hosting_extra": bit(13),
                "vpn_range": vpn_range,
                "datacenter_range": datacenter_range,
            },
            "lookup_status": if matched { "matched" } else { "unrouted" },
            "built_at": self.built_at,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ip::parse_public;
    use std::path::PathBuf;

    type Range = (&'static str, &'static str);
    type Damage = (&'static str, fn(&mut Vec<u8>));

    fn key(address: &str) -> Vec<u8> {
        match address.parse().unwrap() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        }
    }

    fn flags(category: u16, role: u16, bits: &[u16]) -> u16 {
        bits.iter()
            .fold(category | role << 4, |flags, bit| flags | 1 << bit)
    }

    fn artifact(
        family: u8,
        base: &[(Range, u32, u16)],
        vpn: &[Range],
        datacenter: &[Range],
    ) -> Vec<u8> {
        let mut out = b"OASN\x01".to_vec();
        out.extend([family, 0, 0]);
        out.extend(1_797_724_800_u64.to_be_bytes());
        for count in [base.len(), vpn.len(), datacenter.len(), 0] {
            out.extend((count as u32).to_be_bytes());
        }
        for ((start, end), asn, flags) in base {
            out.extend(key(start));
            out.extend(key(end));
            out.extend(asn.to_be_bytes());
            out.extend(flags.to_be_bytes());
        }
        for (start, end) in vpn.iter().chain(datacenter) {
            out.extend(key(start));
            out.extend(key(end));
        }
        out
    }

    fn fixture() -> [Vec<u8>; 2] {
        let v4 = artifact(
            4,
            &[
                (("1.0.0.0", "1.0.0.255"), 100, flags(1, 4, &[])),
                (("1.0.1.0", "1.0.1.255"), 101, flags(1, 1, &[])),
                (("1.0.2.0", "1.0.2.255"), 102, flags(2, 5, &[8, 12])),
                (("1.0.3.0", "1.0.3.255"), 103, flags(1, 4, &[10])),
                (("1.0.4.0", "1.0.4.255"), 104, flags(3, 6, &[11])),
                (("1.0.5.0", "1.0.5.255"), 105, flags(0, 0, &[])),
                (("1.0.6.0", "1.0.6.255"), 106, flags(4, 6, &[])),
                (("1.0.7.0", "1.0.7.255"), 107, flags(1, 4, &[])),
                (("1.0.8.0", "1.0.8.255"), 0, flags(5, 6, &[])),
                (("1.0.9.0", "1.0.9.255"), 109, flags(1, 4, &[9, 14])),
                (("1.0.11.0", "1.0.11.255"), 111, flags(3, 6, &[])),
                (("1.0.12.0", "1.0.12.255"), 112, flags(15, 15, &[])),
            ],
            &[("1.0.7.128", "1.0.7.255"), ("9.9.9.0", "9.9.9.255")],
            &[
                ("1.0.7.0", "1.0.7.255"),
                ("8.8.8.0", "8.8.8.255"),
                ("9.9.9.0", "9.9.9.255"),
            ],
        );
        let v6 = artifact(
            6,
            &[(("2a00::", "2a00::ffff"), 200, flags(1, 0, &[]))],
            &[],
            &[],
        );
        [v4, v6]
    }

    /// Temporary dataset directory, removed on drop.
    pub(crate) struct Dataset(pub PathBuf);

    impl Dataset {
        fn write(artifacts: &[Vec<u8>; 2]) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "ip-intelligence-openasn-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            for ((name, _), data) in FILES.iter().zip(artifacts) {
                fs::write(dir.join(name), data).unwrap();
            }
            Self(dir)
        }

        pub(crate) fn sample() -> Self {
            Self::write(&fixture())
        }
    }

    impl Drop for Dataset {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn classifies_with_core_v1() {
        let db = Db::open(&Dataset::sample().0).unwrap();
        for (ip, verdict, sources, asn) in [
            ("1.0.0.0", "residential_isp", "asn_category", "AS100"),
            ("1.0.0.255", "residential_isp", "asn_category", "AS100"),
            ("1.0.1.10", "unknown", "isp_transit_ambiguous", "AS101"),
            (
                "1.0.2.10",
                "hosting",
                "asn_bad_asn,asn_cdn,asn_category",
                "AS102",
            ),
            ("1.0.3.10", "mobile", "asn_mobile_carrier", "AS103"),
            (
                "1.0.4.10",
                "enterprise_gateway",
                "asn_enterprise_gw",
                "AS104",
            ),
            ("1.0.5.10", "unknown", "asn_no_category", "AS105"),
            ("1.0.6.10", "education", "asn_category", "AS106"),
            ("1.0.7.10", "hosting", "x4b_dc", "AS107"),
            ("1.0.7.200", "vpn", "x4b_vpn", "AS107"),
            ("1.0.8.10", "government", "asn_category", "AS0"),
            ("1.0.9.10", "vpn", "asn_vpn_provider", "AS109"),
            ("1.0.11.10", "business", "asn_category", "AS111"),
            ("1.0.12.10", "unknown", "asn_no_category", "AS112"),
            ("8.8.8.8", "hosting", "x4b_dc", ""),
            ("9.9.9.9", "vpn", "x4b_vpn", ""),
            (
                "::ffff:1.0.0.10",
                "residential_isp",
                "asn_category",
                "AS100",
            ),
            ("2a00::1", "residential_isp", "asn_category", "AS200"),
            ("1.0.10.1", "unknown", "unrouted", ""),
            ("2a00::1:0", "unknown", "unrouted", ""),
        ] {
            let result = db.lookup(parse_public(ip).unwrap());
            let status = if sources == "unrouted" {
                "unrouted"
            } else {
                "matched"
            };
            assert_eq!(result["verdict"], verdict, "{ip}");
            assert_eq!(
                result["sources"],
                json!(sources.split(',').collect::<Vec<_>>()),
                "{ip}"
            );
            assert_eq!(result["asn"], asn, "{ip}");
            assert_eq!(result["lookup_status"], status, "{ip}");
        }
        let result = db.lookup(parse_public("1.0.2.10").unwrap());
        assert_eq!(result["category"], "hosting");
        assert_eq!(result["network_role"], "content_network");
        assert_eq!(result["signals"]["bad_asn"], true);
        assert_eq!(result["signals"]["cdn"], true);
        assert_eq!(result["signals"]["hosting_extra"], false);
        assert_eq!(result["built_at"], "2026-12-20T00:00:00Z");
    }

    #[test]
    fn rejects_damaged_artifacts() {
        let dataset = Dataset::sample();
        let sums: String = FILES
            .iter()
            .zip(fixture())
            .map(|((name, _), data)| {
                let digest: String = Sha256::digest(&data)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                format!("{digest}  {name}\n")
            })
            .collect();
        fs::write(dataset.0.join("SHA256SUMS"), sums).unwrap();
        assert!(Db::open(&dataset.0).is_ok());
        let [mut v4, _] = fixture();
        *v4.last_mut().unwrap() ^= 1;
        fs::write(dataset.0.join(FILES[0].0), v4).unwrap();
        assert!(
            Db::open(&dataset.0)
                .err()
                .unwrap()
                .contains("does not match SHA256SUMS")
        );
        assert!(Db::open(&dataset.0.join("missing")).is_err());

        let damages: [Damage; 7] = [
            ("bad magic", |data| data[0] = b'X'),
            ("format_version", |data| data[4] = 2),
            ("address_family", |data| data[5] = 6),
            ("truncated layer", |data| {
                data.pop();
            }),
            ("trailing bytes", |data| data.push(0)),
            ("unsorted", |data| {
                let first = data[HEADER..HEADER + 14].to_vec();
                data.copy_within(HEADER + 14..HEADER + 28, HEADER);
                data[HEADER + 14..HEADER + 28].copy_from_slice(&first);
            }),
            ("start after end", |data| data[HEADER] = 2),
        ];
        for (message, damage) in damages {
            let [mut v4, v6] = fixture();
            damage(&mut v4);
            let error = Db::open(&Dataset::write(&[v4, v6]).0).err();
            assert!(
                error
                    .as_deref()
                    .is_some_and(|error| error.contains(message)),
                "{message}: {error:?}"
            );
        }
    }

    /// Compares real artifacts with the official panel. Addresses outside
    /// `parse_public` and rows that need Tier B sources do not apply here.
    #[test]
    #[ignore = "set OPENASN_DIR and OPENASN_SPOTCHECKS"]
    fn official_spotchecks() {
        let db = Db::open(Path::new(&std::env::var("OPENASN_DIR").unwrap())).unwrap();
        let panel = fs::read_to_string(std::env::var("OPENASN_SPOTCHECKS").unwrap()).unwrap();
        let mut rows: Vec<[String; 4]> = Vec::new();
        for line in panel.lines().map(str::trim) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim().trim_matches('"').to_owned();
            let column = match name {
                "- ip" => {
                    rows.push(Default::default());
                    0
                }
                "expect" => 1,
                "gem_sources" => 2,
                "context" => 3,
                _ => continue,
            };
            rows.last_mut().unwrap()[column] = value;
        }
        let mut checked = 0;
        for [ip, expected, sources, context] in rows {
            let Some(ip) = parse_public(&ip).filter(|_| context != "gem") else {
                continue;
            };
            let result = db.lookup(ip);
            assert_eq!(result["verdict"], expected, "{ip}");
            if !sources.is_empty() {
                let sources: Vec<_> = sources
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(str::trim)
                    .collect();
                assert_eq!(result["sources"], json!(sources), "{ip}");
            }
            checked += 1;
        }
        assert!(checked > 0);
        println!("{checked} rows checked against build {}", db.built_at);
    }
}
