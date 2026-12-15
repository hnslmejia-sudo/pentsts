//! Punto de entrada del binario pentsts.

use std::process::ExitCode;

pub mod agentes;
pub mod alcance;
pub mod almacenamiento;
pub mod catalogo;
pub mod cli;
pub mod config;
pub mod config_herramientas;
pub mod cvss;
pub mod dominio;
pub mod ejecutor;
pub mod evaluacion;
pub mod herramientas;
pub mod opencode;
pub mod orquestador;
pub mod planificador;

fn main() -> ExitCode {
    cli::ejecutar()
}
