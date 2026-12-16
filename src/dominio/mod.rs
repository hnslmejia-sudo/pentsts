//! Datos compartidos y reglas de consistencia del proyecto.

use serde::{Deserialize, Serialize};
use std::fmt;

pub mod alcance;
pub use alcance::*;

pub mod identificadores;
pub use identificadores::*;

pub mod plan;
pub use plan::*;

pub mod ejecucion;
pub use ejecucion::*;

pub mod evidencia;
pub use evidencia::*;

pub mod hallazgo;
pub use hallazgo::*;

pub mod informe;
pub use informe::*;

pub mod herramienta;
pub use herramienta::*;
