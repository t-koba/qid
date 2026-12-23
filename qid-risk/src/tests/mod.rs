use super::*;

fn location(latitude: f64, longitude: f64) -> GeoPoint {
    GeoPoint {
        latitude,
        longitude,
    }
}

mod adapter;
mod events;
mod pep;
mod score;
mod signals;
mod travel;
