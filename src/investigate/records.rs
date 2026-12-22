use serde_json::Value;

use super::clean;

/// Registry entry of the block an address is in (RDAP, the successor of whois).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Registration {
    /// Name of the block, e.g. `HOSTINGER-HOSTING`.
    pub name: Option<String>,
    /// First and last address.
    pub range: Option<String>,
    /// Country the holder registered, not where the address is used.
    pub country: Option<String>,
    pub organization: Option<String>,
    /// Where to report abuse.
    pub abuse_email: Option<String>,
    pub registered: Option<String>,
    pub changed: Option<String>,
    /// Whois server of the responsible registry.
    pub registry: Option<String>,
}

fn text(json: &Value, name: &str) -> Option<String> {
    json.get(name)?
        .as_str()
        .map(clean)
        .filter(|t| !t.is_empty())
}

fn list<'a>(json: &'a Value, name: &str) -> &'a [Value] {
    json.get(name)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A property of an entity's contact card: `["vcard", [[name, {}, type, value], ...]]`.
fn card(entity: &Value, property: &str) -> Option<String> {
    let card = entity.get("vcardArray")?.get(1)?.as_array()?;
    let found = card
        .iter()
        .find(|p| p.get(0).and_then(Value::as_str) == Some(property))?;
    found.get(3)?.as_str().map(clean).filter(|t| !t.is_empty())
}

/// First entity with the role, also inside other entities.
fn with_role<'a>(json: &'a Value, role: &str, depth: u8) -> Option<&'a Value> {
    let entities = list(json, "entities");
    entities
        .iter()
        .find(|e| list(e, "roles").iter().any(|r| r == role))
        .or_else(|| {
            let deeper = depth.checked_sub(1)?;
            entities.iter().find_map(|e| with_role(e, role, deeper))
        })
}

impl Registration {
    pub(super) fn parse(json: &Value) -> Option<Self> {
        let range = (text(json, "startAddress")?, text(json, "endAddress")?);
        let event = |action: &str| {
            let mut events = list(json, "events").iter();
            let action = Some(action);
            let found = events.rfind(|e| e.get("eventAction").and_then(Value::as_str) == action)?;
            text(found, "eventDate")
        };
        Some(Self {
            name: text(json, "name"),
            range: Some(format!("{} - {}", range.0, range.1)),
            country: text(json, "country"),
            organization: with_role(json, "registrant", 2)
                .and_then(|e| card(e, "org").or_else(|| card(e, "fn"))),
            abuse_email: with_role(json, "abuse", 2).and_then(|e| card(e, "email")),
            registered: event("registration"),
            changed: event("last changed"),
            registry: text(json, "port43"),
        })
    }
}

/// A server of the Tor network, as listed in its public directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct TorRelay {
    pub nickname: String,
    pub fingerprint: String,
    pub running: bool,
    /// Roles given by the network, e.g. `Exit`, `Guard`, `Fast`.
    pub flags: Vec<String>,
    /// Addresses with port.
    pub addresses: Vec<String>,
    pub country: Option<String>,
    pub network: Option<String>,
    pub contact: Option<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    /// Bytes per second.
    pub bandwidth: Option<u64>,
}

impl TorRelay {
    pub(super) fn parse(json: &Value) -> Option<Self> {
        let strings = |name| {
            let values = list(json, name).iter();
            values.filter_map(Value::as_str).map(clean).collect()
        };
        Some(Self {
            nickname: text(json, "nickname")?,
            fingerprint: text(json, "fingerprint")?,
            running: json.get("running") == Some(&Value::Bool(true)),
            flags: strings("flags"),
            addresses: strings("or_addresses"),
            country: text(json, "country_name"),
            network: text(json, "as_name"),
            contact: text(json, "contact"),
            first_seen: text(json, "first_seen"),
            last_seen: text(json, "last_seen"),
            bandwidth: json.get("advertised_bandwidth").and_then(Value::as_u64),
        })
    }

    pub fn is_exit(&self) -> bool {
        self.flags.iter().any(|f| f == "Exit")
    }
}
