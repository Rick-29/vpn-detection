use std::net::IpAddr;

use super::{OnlineAssessment, OnlineError, OnlineIpVerifier};
use crate::assessment::combine_risk;
use crate::{
    Assessment, ConnectionSignals, Error, IpKind, IpScope, ProxyRisk, RiskReason, Verdict,
    VpnDetector,
};

/// A local assessment refined by an online one.
#[derive(Debug)]
pub struct VerifiedAssessment {
    pub local: Assessment,
    /// An `Err` here never counts as "not a VPN": `verdict` then stays local.
    pub online: Result<OnlineAssessment, OnlineError>,
    pub verdict: Verdict,
    pub kind: IpKind,
}

impl VerifiedAssessment {
    /// Like [`Assessment::proxy_risk`], with the online report. If you did not set
    /// `ip_utc_offset`, the service's location for the address is used.
    pub fn proxy_risk(&self, signals: &ConnectionSignals) -> ProxyRisk {
        let mut address: Vec<_> = self.local.listed().into_iter().collect();
        let mut signals = *signals;
        if let Ok(online) = &self.online {
            if self.kind != IpKind::PrivateRelay {
                address.extend(reported(online, self.kind));
            }
            signals.ip_utc_offset = signals.ip_utc_offset.or_else(|| online.utc_offset());
        }
        combine_risk(address, self.kind, &signals)
    }
}

/// Weights of an online report, scaled by how sure the service is.
fn reported(online: &OnlineAssessment, kind: IpKind) -> Vec<(RiskReason, u8)> {
    let confidence = online.confidence;
    let scaled = |weight: u32| (weight * u32::from(confidence.unwrap_or(85).min(100)) / 100) as u8;
    let mut found = Vec::new();
    if online.residential_proxy {
        found.push((RiskReason::ResidentialProxy { confidence }, scaled(95)));
    } else if online.vpn || online.proxy || online.tor {
        found.push((RiskReason::ReportedOnline { confidence }, scaled(95)));
    } else if online.hosting && kind != IpKind::Dns {
        found.push((RiskReason::ReportedOnline { confidence }, 65));
    }
    if online.compromised {
        found.push((RiskReason::Compromised, 40));
    }
    found
}

impl VpnDetector {
    /// Local check plus one third-party query. **Discloses the address** to the verifier.
    /// Non-public addresses are never sent.
    pub async fn check_online(
        &self,
        ip: IpAddr,
        verifier: &dyn OnlineIpVerifier,
    ) -> Result<VerifiedAssessment, Error> {
        let local = self.check(ip)?;
        let online = if IpScope::of(local.ip) != IpScope::Public {
            Err(OnlineError::NotPublic(local.ip))
        } else {
            verifier.verify(local.ip).await
        };
        let verdict = combine(local.verdict, local.kind, online.as_ref().ok());
        let kind = combine_kind(local.kind, online.as_ref().ok());
        Ok(VerifiedAssessment {
            kind,
            local,
            online,
            verdict,
        })
    }
}

/// Online evidence can raise a verdict, never lower a local match.
fn combine(local: Verdict, kind: IpKind, online: Option<&OnlineAssessment>) -> Verdict {
    let Some(online) = online else {
        return local;
    };
    // The operator's own list beats a service that calls relays VPNs or proxies.
    if kind == IpKind::PrivateRelay {
        return local;
    }
    // Every resolver is hosted, so "hosting" alone says nothing about one.
    let is_resolver = kind == IpKind::Dns;
    if local == Verdict::VeryLikelyVpn || online.vpn {
        Verdict::VeryLikelyVpn
    } else if local == Verdict::ProbablyVpn
        || online.proxy
        || online.tor
        || (online.hosting && !is_resolver)
    {
        Verdict::ProbablyVpn
    } else {
        Verdict::MostLikelyNotVpn
    }
}

/// Same priority as the local kind: VPN, Tor, proxy, DNS, datacenter.
fn combine_kind(local: IpKind, online: Option<&OnlineAssessment>) -> IpKind {
    let Some(online) = online else {
        return local;
    };
    if local == IpKind::PrivateRelay {
        IpKind::PrivateRelay
    } else if local == IpKind::Vpn || online.vpn {
        IpKind::Vpn
    } else if local == IpKind::Tor || online.tor {
        IpKind::Tor
    } else if online.residential_proxy {
        IpKind::ResidentialProxy
    } else if local == IpKind::Proxy || online.proxy {
        IpKind::Proxy
    } else if local == IpKind::Dns {
        IpKind::Dns
    } else if local == IpKind::Datacenter || online.hosting {
        IpKind::Datacenter
    } else {
        IpKind::Normal
    }
}
