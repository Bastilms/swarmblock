//! `DecisionBus` (4.1): Verteilung von Decision-Deltas an Stream-Abonnenten.
//! Small: `tokio::sync::broadcast`.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::store::{validate_id, Change, StoreError};

/// Delta-Ereignis einer Zone.
#[derive(Debug, Clone, PartialEq)]
pub struct DeltaEvent {
    /// Zone.
    pub zone_id: String,
    /// Aenderung (traegt ihre Version).
    pub change: Change,
}

/// Fehler des Busses.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BusError {
    /// Der Empfaenger war zu langsam und hat Ereignisse verpasst; der Aufrufer
    /// muss einen Snapshot holen und neu abonnieren/weiterlesen.
    #[error("subscriber lagged, {0} events missed")]
    Lagged(u64),
    /// Bus geschlossen.
    #[error("bus closed")]
    Closed,
    /// Ungueltige Eingabe (Zone-ID).
    #[error("invalid zone id")]
    InvalidZone,
}

impl From<StoreError> for BusError {
    fn from(_: StoreError) -> Self {
        Self::InvalidZone
    }
}

/// Abonnement eines Zonen-Streams.
#[async_trait]
pub trait DeltaStream: Send {
    /// Naechstes Ereignis. `Err(Lagged(n))`: Ereignisse verpasst (danach
    /// weiterlesbar, aber Snapshot noetig). `Err(Closed)`: Ende.
    async fn recv(&mut self) -> Result<DeltaEvent, BusError>;
}

/// Bus fuer Decision-Deltas.
#[async_trait]
pub trait DecisionBus: Send + Sync {
    /// Veroeffentlicht ein Ereignis an alle Abonnenten der Zone (kein
    /// Abonnent ist kein Fehler).
    async fn publish(&self, zone_id: &str, event: DeltaEvent) -> Result<(), BusError>;
    /// Abonniert die Ereignisse einer Zone ab jetzt. Zum luckenlosen Start
    /// zuerst abonnieren, dann `changes_since`/`snapshot` lesen.
    async fn subscribe(&self, zone_id: &str) -> Result<Box<dyn DeltaStream>, BusError>;
}

/// In-Prozess-Bus (Small-Modus).
#[derive(Debug)]
pub struct BroadcastBus {
    capacity: usize,
    channels: Mutex<HashMap<String, broadcast::Sender<DeltaEvent>>>,
}

impl BroadcastBus {
    /// Erzeugt den Bus; `capacity` = Puffergroesse je Zone (min. 1).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            channels: Mutex::new(HashMap::new()),
        }
    }

    fn sender(&self, zone_id: &str) -> Result<broadcast::Sender<DeltaEvent>, BusError> {
        validate_id(zone_id)?;
        let mut map = self
            .channels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(map
            .entry(zone_id.to_owned())
            .or_insert_with(|| broadcast::channel(self.capacity).0)
            .clone())
    }
}

struct BroadcastStream(broadcast::Receiver<DeltaEvent>);

#[async_trait]
impl DeltaStream for BroadcastStream {
    async fn recv(&mut self) -> Result<DeltaEvent, BusError> {
        self.0.recv().await.map_err(|e| match e {
            broadcast::error::RecvError::Lagged(n) => BusError::Lagged(n),
            broadcast::error::RecvError::Closed => BusError::Closed,
        })
    }
}

#[async_trait]
impl DecisionBus for BroadcastBus {
    async fn publish(&self, zone_id: &str, event: DeltaEvent) -> Result<(), BusError> {
        // `send` scheitert nur ohne Empfaenger; das ist kein Fehler.
        let _ = self.sender(zone_id)?.send(event);
        Ok(())
    }

    async fn subscribe(&self, zone_id: &str) -> Result<Box<dyn DeltaStream>, BusError> {
        Ok(Box::new(BroadcastStream(self.sender(zone_id)?.subscribe())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(zone: &str, version: u64) -> DeltaEvent {
        DeltaEvent {
            zone_id: zone.to_owned(),
            change: Change::Remove {
                decision_id: vec![0; 16],
                version,
            },
        }
    }

    #[tokio::test]
    async fn publish_subscribe_per_zone() {
        let bus = BroadcastBus::new(8);
        let mut a = bus.subscribe("zone-a").await.unwrap();
        let mut b = bus.subscribe("zone-b").await.unwrap();
        bus.publish("zone-a", ev("zone-a", 1)).await.unwrap();
        bus.publish("zone-b", ev("zone-b", 7)).await.unwrap();
        assert_eq!(a.recv().await.unwrap(), ev("zone-a", 1));
        assert_eq!(b.recv().await.unwrap(), ev("zone-b", 7));
    }

    #[tokio::test]
    async fn publish_without_subscribers_is_ok() {
        let bus = BroadcastBus::new(8);
        bus.publish("zone-a", ev("zone-a", 1)).await.unwrap();
    }

    #[tokio::test]
    async fn lag_is_detected() {
        let bus = BroadcastBus::new(2);
        let mut s = bus.subscribe("zone-a").await.unwrap();
        for v in 1..=5 {
            bus.publish("zone-a", ev("zone-a", v)).await.unwrap();
        }
        assert_eq!(s.recv().await.unwrap_err(), BusError::Lagged(3));
        // danach weiterlesbar mit den neuesten Ereignissen
        assert_eq!(s.recv().await.unwrap(), ev("zone-a", 4));
    }

    #[tokio::test]
    async fn invalid_zone_rejected() {
        let bus = BroadcastBus::new(2);
        assert_eq!(
            bus.publish("Bad Zone", ev("x", 1)).await.unwrap_err(),
            BusError::InvalidZone
        );
        assert!(bus.subscribe("").await.is_err());
    }
}
