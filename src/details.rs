use std::fmt;
use std::net::IpAddr;

use crate::{
    AsnInfo, Assessment, Error, IpInfo, IpKind, Location, OnlineAssessment, OnlineIpVerifier,
    Verdict, VpnDetector,
};

/// Everything known about one address, ready to print: `println!("{details}")`.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct IpDetails {
    pub info: IpInfo,
    pub kind: IpKind,
    pub verdict: Verdict,
    /// What the local databases say.
    pub local: Assessment,
    /// Reverse DNS name. Set by the owner of the address, so it proves nothing.
    pub hostname: Option<String>,
    pub asn: Option<AsnInfo>,
    pub online: Option<OnlineAssessment>,
    /// Why `online` is missing, if it was asked for.
    pub online_error: Option<String>,
}

/// A titled group of label and value pairs, for your own layout.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Section {
    pub title: &'static str,
    pub rows: Vec<(&'static str, String)>,
}

impl VpnDetector {
    /// Details from the local databases only.
    pub fn details_local(&self, ip: IpAddr) -> Result<IpDetails, Error> {
        let local = self.check(ip)?;
        Ok(IpDetails {
            info: IpInfo::new(ip),
            kind: local.kind,
            verdict: local.verdict,
            hostname: None,
            asn: local.asn.clone(),
            online: None,
            online_error: None,
            local,
        })
    }

    /// Details including owner and location. **Discloses the address** to the verifier.
    /// If that fails, the local part is still returned.
    pub async fn details(
        &self,
        ip: IpAddr,
        verifier: &dyn OnlineIpVerifier,
    ) -> Result<IpDetails, Error> {
        let result = self.check_online(ip, verifier).await?;
        let (online, online_error) = match result.online {
            Ok(online) => (Some(online), None),
            Err(error) => (None, Some(error.to_string())),
        };
        Ok(IpDetails {
            info: IpInfo::new(ip),
            kind: result.kind,
            verdict: result.verdict,
            hostname: online.as_ref().and_then(|o| o.hostname.clone()),
            asn: online
                .as_ref()
                .and_then(|o| o.asn.clone())
                .or_else(|| result.local.asn.clone()),
            online,
            online_error,
            local: result.local,
        })
    }
}

impl IpDetails {
    pub fn sections(&self) -> Vec<Section> {
        [
            ("Address", self.address()),
            ("Network", self.network()),
            ("Location", self.location()),
            ("Detection", self.detection()),
        ]
        .into_iter()
        .filter(|(_, rows)| !rows.is_empty())
        .map(|(title, rows)| Section { title, rows })
        .collect()
    }

    fn address(&self) -> Vec<(&'static str, String)> {
        let info = &self.info;
        let mut rows = vec![
            ("Decimal", info.decimal().to_string()),
            ("Format", info.format.to_string()),
            ("Scope", info.scope.to_string()),
        ];
        if info.canonical != info.ip {
            rows.push(("Checked as", info.canonical.to_string()));
        } else if let Some(v4) = info.embedded_ipv4 {
            rows.push(("Contains", v4.to_string()));
        }
        if info.ip.is_ipv6() {
            rows.push(("Expanded", info.expanded()));
        }
        rows
    }

    fn network(&self) -> Vec<(&'static str, String)> {
        let online = self.online.as_ref();
        let asn = self.asn.as_ref();
        let services = match (self.kind, online.and_then(|o| o.network_type.clone())) {
            (IpKind::Normal | IpKind::Unknown, network) => network,
            (kind, _) => Some(kind.to_string()),
        };
        present([
            ("Hostname", self.hostname.clone()),
            ("ASN", asn.map(|a| a.number.to_string())),
            (
                "ISP",
                online
                    .and_then(|o| o.provider.clone())
                    .or_else(|| asn?.organization.clone()),
            ),
            ("Services", services),
            ("Range", online.and_then(|o| o.range.clone())),
        ])
    }

    fn location(&self) -> Vec<(&'static str, String)> {
        let Some(place) = self.online.as_ref().map(|o| &o.location) else {
            return Vec::new();
        };
        let Location {
            country,
            region,
            city,
            timezone,
            latitude,
            longitude,
            ..
        } = place.clone();
        present([
            ("Country", country),
            ("State/Region", region),
            ("City", city),
            ("Timezone", timezone),
            ("Latitude", latitude.map(|v| coordinate(v, 'N', 'S'))),
            ("Longitude", longitude.map(|v| coordinate(v, 'E', 'W'))),
        ])
    }

    fn detection(&self) -> Vec<(&'static str, String)> {
        let mut rows = vec![
            ("Verdict", self.verdict.to_string()),
            ("Kind", self.kind.to_string()),
        ];
        for (i, evidence) in self.local.evidence.iter().enumerate() {
            let nearby = if evidence.nearby { ", nearby" } else { "" };
            rows.push((
                if i == 0 { "Found in" } else { "" },
                format!("{} ({}{nearby})", evidence.database, evidence.network),
            ));
        }
        if self.local.evidence.is_empty() {
            rows.push(("Found in", "no local list".to_owned()));
        }
        if self.local.stale {
            rows.push(("Warning", "the local lists are out of date".to_owned()));
        }
        if let Some(online) = &self.online {
            rows.push(("Online", online.summary()));
            rows.extend(online.last_seen.clone().map(|at| ("Last seen", at)));
        }
        rows.extend(self.online_error.clone().map(|e| ("Online", e)));
        rows
    }
}

fn present<const N: usize>(
    rows: [(&'static str, Option<String>); N],
) -> Vec<(&'static str, String)> {
    rows.into_iter()
        .filter_map(|(label, value)| Some((label, value?)))
        .collect()
}

/// `48.8591 (48° 51′ 32.76″ N)`
fn coordinate(value: f64, positive: char, negative: char) -> String {
    let side = if value < 0.0 { negative } else { positive };
    // Rounding the total first avoids results like 60.00″.
    let hundredths = (value.abs() * 360_000.0).round() as u64;
    let (degrees, minutes) = (hundredths / 360_000, hundredths / 6_000 % 60);
    let seconds = (hundredths % 6_000) as f64 / 100.0;
    format!("{value} ({degrees}° {minutes}′ {seconds:.2}″ {side})")
}

impl fmt::Display for IpDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IP details for: {}", self.info.ip)?;
        for section in self.sections() {
            write!(f, "\n\n{}", section.title)?;
            for (label, value) in section.rows {
                let colon = if label.is_empty() { "" } else { ":" };
                write!(f, "\n  {:<15}{value}", format!("{label}{colon}"))?;
            }
        }
        Ok(())
    }
}
