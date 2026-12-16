use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "pentsts",
    version,
    about = "Revisión de seguridad web con herramientas configuradas e informes locales"
)]
pub(super) struct Cli {
    #[command(subcommand)]
    pub(super) comando: Comando,
}

#[derive(Subcommand)]
pub(super) enum Comando {
    /// Guarda la configuración del modelo o del objetivo.
    Config {
        #[command(subcommand)]
        comando: Configurar,
    },
    /// Ejecuta las herramientas configuradas contra la URL o importa informes con --manifest.
    Run {
        /// Archivo TOML que enumera los informes de entrada (modo importación).
        #[arg(long, value_name = "ARCHIVO")]
        manifest: Option<PathBuf>,
        /// Archivo TOML de configuración de herramientas.
        #[arg(long, value_name = "ARCHIVO")]
        tools: Option<PathBuf>,
        /// Observaciones que se incluyen como muestra por archivo.
        #[arg(long, default_value_t = 5)]
        max_muestra: usize,
    },
}

#[derive(Subcommand)]
pub(super) enum Configurar {
    /// Valida el modelo y la variante en OpenCode y guarda la clave en el sistema.
    Model {
        /// Modelo como proveedor/modelo, o como ID del catálogo principal.
        modelo: String,
        /// Variante publicada por el modelo. Usa default para su ajuste predeterminado.
        #[arg(long)]
        variant: String,
    },
    /// Define la URL HTTP o HTTPS y su alcance inicial.
    Target { url: String },
}
