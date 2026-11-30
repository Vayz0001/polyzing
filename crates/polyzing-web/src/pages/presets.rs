//! Rule presets: each declares its trigger kinds and is hidden while no source part for them is
//! registered; their JSON is handed to the editor (A §9). Milestone 1 lists "app warnings" and
//! "every event from a source"; the Polymarket presets are listed once their parts run.
//!
//! The editor (U21d) reads a preset with [`Preset::from_id`] and [`Preset::rule_json`]: the
//! rules page links to `/rules/new?preset=<id>` and, for a preset that needs a connector
//! source, `&source=<source id>`.

use polyzing_core::ids::SourceId;
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_core::seams::{PartState, SourceHealth, SourcePart};
use polyzing_store::auth::StoredSource;
use serde_json::{Value, json};

/// A rule preset. Variants are added as the units that run their sources land.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Preset {
    /// A connector source's warnings and worse, severity from the event.
    AppWarnings,
    /// Every event of one connector source, severity from the event.
    EverySourceEvent,
    /// Trades of $100,000 or more in any market.
    WhaleTrades,
}

/// Why a preset has no rule JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PresetError {
    /// The preset watches one connector source, and none was given.
    #[error("this preset needs a connector source")]
    SourceRequired,
}

impl Preset {
    /// Every preset, in the order the page lists them.
    pub const ALL: [Self; 3] = [Self::AppWarnings, Self::EverySourceEvent, Self::WhaleTrades];

    /// The id used in links and by the editor.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::AppWarnings => "app_warnings",
            Self::EverySourceEvent => "every_source_event",
            Self::WhaleTrades => "whale_trades",
        }
    }

    /// The preset with this id.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|preset| preset.id() == id)
    }

    /// The name shown on the page.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AppWarnings => "App warnings",
            Self::EverySourceEvent => "Every event from a source",
            Self::WhaleTrades => "Whale trades",
        }
    }

    /// One line about what it does.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::AppWarnings => {
                "Warnings and errors your app sends, at most one alert per kind every 10 minutes."
            }
            Self::EverySourceEvent => {
                "Every event one of your sources sends, severity from the event."
            }
            Self::WhaleTrades => {
                "Any market: a trade over $100,000, at most one per wallet every 5 minutes."
            }
        }
    }

    /// The trigger kinds the rule uses. The preset is listed only while each has a source.
    #[must_use]
    pub const fn trigger_kinds(self) -> &'static [TriggerKind] {
        match self {
            Self::AppWarnings | Self::EverySourceEvent => &[TriggerKind::Connector],
            Self::WhaleTrades => &[TriggerKind::Trade],
        }
    }

    /// Whether the rule watches one connector source, which the caller names.
    #[must_use]
    pub const fn needs_source(self) -> bool {
        matches!(self, Self::AppWarnings | Self::EverySourceEvent)
    }

    /// The rule as `polyzing.rule/v1` JSON, for the editor. `routes` is left out, so saving
    /// fills it from the `auto_route` destinations.
    ///
    /// # Errors
    ///
    /// [`PresetError::SourceRequired`] when the preset needs a source and none is given.
    pub fn rule_json(self, source: Option<SourceId>) -> Result<Value, PresetError> {
        let source = match (self.needs_source(), source) {
            (true, Some(source)) => Some(source),
            (true, None) => return Err(PresetError::SourceRequired),
            (false, _) => None,
        };
        Ok(match (self, source) {
            (Self::AppWarnings, Some(source)) => json!({
                "schema": "polyzing.rule/v1",
                "name": "App warnings",
                "trigger": {
                    "kind": "connector",
                    "sources": {"ids": [source.to_string()]},
                },
                "where": {"field": "event.severity", "op": "gte", "value": "warn"},
                "severity": "from_event",
                "frequency": {
                    "mode": "cooldown",
                    "window": "10m",
                    "group_by": ["event.kind"],
                },
            }),
            (Self::EverySourceEvent, Some(source)) => json!({
                "schema": "polyzing.rule/v1",
                "name": "Every event from a source",
                "trigger": {
                    "kind": "connector",
                    "sources": {"ids": [source.to_string()]},
                },
                "severity": "from_event",
            }),
            _ => json!({
                "schema": "polyzing.rule/v1",
                "name": "Whale trades",
                "trigger": {"kind": "trade", "markets": "any"},
                "where": {"field": "trade.notional_usd", "op": "gt", "value": "100000"},
                "severity": "warn",
                "frequency": {"mode": "cooldown", "window": "5m", "group_by": ["wallet"]},
            }),
        })
    }
}

/// The source parts that can serve `kind`; any one running is enough. Empty for kinds that need
/// no part: connector events arrive through the API and `system` events are PolyZing's own.
const fn parts_for(kind: TriggerKind) -> &'static [SourcePart] {
    match kind {
        TriggerKind::Connector | TriggerKind::System => &[],
        // Wallet fills cover followed wallets only; an any-market trade rule needs every taker trade.
        TriggerKind::Trade => &[SourcePart::ChainTrades],
        TriggerKind::PositionChanged => &[SourcePart::ChainWalletTransfers, SourcePart::Positions],
        TriggerKind::BookPriceMove | TriggerKind::BookDepthChange => &[SourcePart::ClobBooks],
        TriggerKind::MarketCreated => &[SourcePart::GammaCatalogue, SourcePart::ClobLifecycle],
        TriggerKind::MarketResolution => &[SourcePart::ChainResolutions, SourcePart::Resolutions],
    }
}

/// Whether a source part for `kind` is registered: any part of [`parts_for`] that is not
/// switched off. Without a sources component only the kinds that need no part are served.
#[must_use]
pub fn kind_is_served(kind: TriggerKind, health: &SourceHealth) -> bool {
    let needed = parts_for(kind);
    if needed.is_empty() {
        return true;
    }
    match health {
        SourceHealth::NotConfigured => false,
        SourceHealth::Running(parts) => parts
            .iter()
            .any(|part| part.state != PartState::Off && needed.contains(&part.part)),
    }
}

/// The presets whose every trigger kind has a source, in listing order.
#[must_use]
pub fn available(health: &SourceHealth) -> Vec<Preset> {
    Preset::ALL
        .into_iter()
        .filter(|preset| {
            preset
                .trigger_kinds()
                .iter()
                .all(|kind| kind_is_served(*kind, health))
        })
        .collect()
}

/// A preset as the rules page shows it.
#[derive(Debug, PartialEq, Eq)]
pub struct PresetEntry {
    /// The id in the editor link.
    pub id: &'static str,
    /// The name.
    pub name: &'static str,
    /// What it does.
    pub description: &'static str,
    /// Whether the editor link also names a source.
    pub needs_source: bool,
}

/// A connector source a preset can watch.
#[derive(Debug, PartialEq, Eq)]
pub struct SourceChoice {
    /// The source's id.
    pub id: String,
    /// Its name, which the owner chose: the template escapes it.
    pub name: String,
}

/// What `_presets.html` shows.
#[derive(Debug, PartialEq, Eq)]
pub struct PresetsView {
    /// The presets that are listed.
    pub entries: Vec<PresetEntry>,
    /// The tenant's connector sources, for the presets that watch one.
    pub sources: Vec<SourceChoice>,
}

/// The presets to list for `health` and the tenant's `sources`.
#[must_use]
pub fn view(health: &SourceHealth, sources: &[StoredSource]) -> PresetsView {
    PresetsView {
        entries: available(health)
            .into_iter()
            .map(|preset| PresetEntry {
                id: preset.id(),
                name: preset.name(),
                description: preset.description(),
                needs_source: preset.needs_source(),
            })
            .collect(),
        sources: sources
            .iter()
            .map(|source| SourceChoice {
                id: source.id.to_string(),
                name: source.name.to_string(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::clock::UtcMillis;
    use polyzing_core::seams::PartHealth;

    use super::*;

    fn source() -> SourceId {
        SourceId::new(UtcMillis::from_millis(1_764_000_000_000))
    }

    fn part(part: SourcePart, state: PartState) -> PartHealth {
        PartHealth {
            part,
            state,
            since: UtcMillis::from_millis(0),
            lag: None,
            last_error: None,
            measurements: Vec::new(),
        }
    }

    #[test]
    fn ids_round_trip_and_are_unique() {
        for preset in Preset::ALL {
            assert_eq!(Preset::from_id(preset.id()), Some(preset));
        }
        assert_eq!(Preset::from_id("nope"), None);
        assert_eq!(Preset::from_id(""), None);
    }

    #[test]
    fn without_sources_only_the_connector_presets_are_listed() {
        assert_eq!(
            available(&SourceHealth::NotConfigured),
            [Preset::AppWarnings, Preset::EverySourceEvent]
        );
        assert_eq!(
            available(&SourceHealth::Running(Vec::new())),
            [Preset::AppWarnings, Preset::EverySourceEvent]
        );
    }

    #[test]
    fn a_trade_preset_needs_a_part_that_is_not_off() {
        let off = SourceHealth::Running(vec![part(SourcePart::ChainTrades, PartState::Off)]);
        assert!(!available(&off).contains(&Preset::WhaleTrades));
        let unrelated =
            SourceHealth::Running(vec![part(SourcePart::ClobBooks, PartState::Healthy)]);
        assert!(!available(&unrelated).contains(&Preset::WhaleTrades));
        for state in [PartState::Idle, PartState::Starting, PartState::Down] {
            let health = SourceHealth::Running(vec![part(SourcePart::ChainTrades, state)]);
            assert!(
                available(&health).contains(&Preset::WhaleTrades),
                "{state:?}"
            );
        }
        let fills =
            SourceHealth::Running(vec![part(SourcePart::ChainWalletFills, PartState::Idle)]);
        assert!(
            !available(&fills).contains(&Preset::WhaleTrades),
            "any-market trades need the market-wide part"
        );
    }

    #[test]
    fn a_source_preset_needs_its_source() {
        for preset in [Preset::AppWarnings, Preset::EverySourceEvent] {
            assert_eq!(preset.rule_json(None), Err(PresetError::SourceRequired));
        }
        assert!(Preset::WhaleTrades.rule_json(None).is_ok());
    }

    #[test]
    fn every_preset_names_a_schema_and_a_trigger_of_its_declared_kind() {
        for preset in Preset::ALL {
            let json = preset.rule_json(Some(source())).unwrap();
            assert_eq!(json["schema"], "polyzing.rule/v1", "{preset:?}");
            let kind = json["trigger"]["kind"].as_str().unwrap();
            let declared: Vec<_> = preset
                .trigger_kinds()
                .iter()
                .map(|kind| serde_json::to_value(kind).unwrap())
                .collect();
            assert_eq!(declared, [json!(kind)], "{preset:?}");
            assert!(
                json.get("routes").is_none(),
                "{preset:?}: routes fill from auto_route"
            );
        }
    }
}
