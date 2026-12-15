//! Comandos de configuración y revisión local de pentsts.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::agentes::RevisionAnalista;
use crate::almacenamiento::{Almacenamiento, ErrorAlmacenamiento};
use crate::config::{self, ConfigModelo, ErrorConfig};
use crate::dominio::{Alcance, IdEjecucion, Informe};
use crate::evaluacion::{Atribucion, presentar_informe};
use crate::opencode::ClienteOpenCode;
use crate::orquestador::{ErrorOrquestacion, InformeLocal, SolicitudRevision, ejecutar_revision};
use crate::planificador::FuenteDisponible;

#[derive(Parser)]
#[command(
    name = "pentsts",
    version,
    about = "Revisión de seguridad web a partir de informes locales"
)]
struct Cli {
    #[command(subcommand)]
    comando: Comando,
}

#[derive(Subcommand)]
enum Comando {
    /// Guarda la configuración del modelo o del objetivo.
    Config {
        #[command(subcommand)]
        comando: Configurar,
    },
    /// Revisa los informes locales indicados y guarda el resultado.
    Run {
        /// Archivo TOML que enumera los informes de entrada.
        #[arg(long, default_value = "informes.toml", value_name = "ARCHIVO")]
        manifest: PathBuf,
        /// Observaciones que se incluyen como muestra por archivo.
        #[arg(long, default_value_t = 5)]
        max_muestra: usize,
    },
}

#[derive(Subcommand)]
enum Configurar {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifiesto {
    informes: Vec<FuenteManifiesto>,
    #[serde(default)]
    revisiones: Vec<RevisionAnalista>,
    #[serde(default)]
    atribuciones: Vec<Atribucion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FuenteManifiesto {
    herramienta: String,
    ruta: PathBuf,
    referencia: Option<String>,
    activo: Option<String>,
}

type ErrorCli = Box<dyn std::error::Error>;

/// Punto de entrada que podrá llamar main.rs.
pub fn ejecutar() -> ExitCode {
    let args = Cli::parse();
    match ejecutar_con_perfil(args.comando) {
        Ok(salida) => match writeln!(io::stdout().lock(), "{salida}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("pentsts: {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("pentsts: {error}");
            ExitCode::FAILURE
        }
    }
}

fn ejecutar_con_perfil(comando: Comando) -> Result<String, ErrorCli> {
    let ruta_config = config::ruta_configuracion()?;
    despachar(comando, &ruta_config, Almacenamiento::local)
}

fn despachar(
    comando: Comando,
    ruta_config: &Path,
    almacenamiento: impl FnOnce() -> Result<Almacenamiento, ErrorAlmacenamiento>,
) -> Result<String, ErrorCli> {
    match comando {
        Comando::Config {
            comando: Configurar::Model { modelo, variant },
        } => {
            let seleccion = ConfigModelo {
                modelo,
                variante: variant,
            };
            let clave = rpassword::prompt_password("API key de OpenCode: ")?;
            ClienteOpenCode::conectar(&seleccion, &clave)?;
            config::guardar_modelo_en(ruta_config, &seleccion.modelo, &seleccion.variante, &clave)?;
            Ok(format!(
                "Modelo guardado. {} · variante {}",
                seleccion.modelo.trim(),
                seleccion.variante.trim()
            ))
        }
        Comando::Config {
            comando: Configurar::Target { url },
        } => {
            let configuracion = config::guardar_objetivo_en(ruta_config, &url)?;
            let alcance = configuracion.alcance.ok_or(ErrorConfig::FaltaObjetivo)?;
            Ok(format!(
                "Objetivo guardado. {}\nDominio autorizado. {}",
                alcance.objetivo,
                alcance.dominios.join(", ")
            ))
        }
        Comando::Run {
            manifest,
            max_muestra,
        } => {
            let alcance = config::cargar_configuracion_desde(ruta_config)?
                .alcance
                .ok_or(ErrorConfig::FaltaObjetivo)?;
            let almacenamiento = almacenamiento()?;
            let informe = revisar_manifiesto(&manifest, alcance, max_muestra, &almacenamiento)?;
            Ok(presentar_informe(&informe))
        }
    }
}

fn revisar_manifiesto(
    ruta: &Path,
    alcance: Alcance,
    max_muestra: usize,
    almacenamiento: &Almacenamiento,
) -> Result<Informe, ErrorCli> {
    let contenido = fs::read_to_string(ruta)
        .map_err(|error| format!("No se pudo leer el manifiesto {}. {error}", ruta.display()))?;
    let manifiesto: Manifiesto = toml::from_str(&contenido)
        .map_err(|error| format!("Manifiesto inválido en {}. {error}", ruta.display()))?;
    let directorio = ruta.parent().unwrap_or(Path::new("."));

    let rutas: Vec<_> = manifiesto
        .informes
        .iter()
        .map(|f| directorio.join(&f.ruta))
        .collect();
    let referencias: Vec<_> = manifiesto
        .informes
        .iter()
        .map(|f| {
            f.referencia
                .clone()
                .unwrap_or_else(|| f.ruta.to_string_lossy().into_owned())
        })
        .collect();
    let informes: Vec<_> = manifiesto
        .informes
        .iter()
        .zip(&rutas)
        .zip(&referencias)
        .map(|((f, ruta), referencia)| InformeLocal {
            fuente: FuenteDisponible {
                herramienta: &f.herramienta,
                referencia,
                activo: f.activo.as_deref().unwrap_or(&alcance.objetivo),
            },
            ruta,
        })
        .collect();

    let ahora = OffsetDateTime::now_utc();
    let fecha = ahora.format(&Rfc3339)?;
    let id_inicial = u64::try_from(ahora.unix_timestamp_nanos())?;
    eprintln!(
        "Revisión iniciada con {} archivos del manifiesto {}.",
        informes.len(),
        ruta.display()
    );
    for desplazamiento in 0..8 {
        let id = id_inicial
            .checked_add(desplazamiento)
            .ok_or("No se pudo asignar un ID de ejecución")?;
        match ejecutar_revision(
            almacenamiento,
            SolicitudRevision {
                id_ejecucion: IdEjecucion::nuevo(id),
                alcance: alcance.clone(),
                informes: &informes,
                fecha: &fecha,
                max_muestra,
                revisiones: &manifiesto.revisiones,
                atribuciones: &manifiesto.atribuciones,
            },
        ) {
            Ok(informe) => return Ok(informe),
            Err(ErrorOrquestacion::Almacenamiento(ErrorAlmacenamiento::YaExiste(_))) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err("No se pudo asignar un ID libre para la ejecución".into())
}
