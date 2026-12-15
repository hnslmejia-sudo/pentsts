//! Punto de entrada del binario pentsts.

use std::process::ExitCode;

pub mod agentes;
pub mod almacenamiento;
pub mod cli;
pub mod config;
pub mod dominio;
pub mod evaluacion;
pub mod herramientas;
pub mod opencode;
pub mod orquestador;
pub mod planificador;

fn main() -> ExitCode {
    cli::ejecutar()
}
