//! Catálogo de integraciones del flujo autónomo. Solo incluye las herramientas
//! que se ejecutan realmente en `pentsts run` (CLI, API y comprobaciones
//! internas); las integraciones pendientes quedan fuera hasta que se
//! incorporen como mejora.

use crate::dominio::Capacidad;
use crate::infraestructura::herramientas::Formato;

#[derive(Debug, Clone, Copy)]
pub struct DefinicionHerramienta {
    pub clave: &'static str,
    pub capacidad: Capacidad,
    pub descripcion: &'static str,
    pub formato: Formato,
    /// Si es `false`, la herramienta queda fuera del plan por defecto y solo se
    /// incluye cuando el usuario la habilita explícitamente en `herramientas.toml`.
    pub habilitada_por_defecto: bool,
    /// Si es `false` y el alcance tiene exclusiones, la operación se omite
    /// porque la herramienta no ofrece controles suficientes en esta integración.
    pub respeta_exclusiones: bool,
    pub requiere_url: bool,
    pub agrupa_rutas: bool,
    pub usa_host: bool,
    pub usa_archivo_salida: bool,
    pub argumentos_por_defecto: &'static [&'static str],
}

pub const HERRAMIENTAS: &[DefinicionHerramienta] = &[
    super::http_head::DEFINICION,
    super::rdap::DEFINICION,
    super::webanalyze::DEFINICION,
    super::subfinder::DEFINICION,
    super::httpx::DEFINICION,
    super::naabu::DEFINICION,
    super::nmap::DEFINICION,
    super::katana::DEFINICION,
    super::nuclei::DEFINICION,
    super::ffuf::DEFINICION,
    super::gobuster::DEFINICION,
    super::zap::DEFINICION,
];

pub fn definicion(clave: &str) -> Option<&'static DefinicionHerramienta> {
    HERRAMIENTAS.iter().find(|d| d.clave == clave)
}

pub fn claves() -> Vec<&'static str> {
    HERRAMIENTAS.iter().map(|d| d.clave).collect()
}
