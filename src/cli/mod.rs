//! Comandos de configuración, revisión autónoma e importación de pentsts.

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;

use crate::infraestructura::almacenamiento::{Almacenamiento, ErrorAlmacenamiento};
use crate::infraestructura::config_herramientas::ConfigHerramientas;
use crate::infraestructura::configuracion::{self as config, ConfigModelo, ErrorConfig};

mod comandos;
mod salida;
use crate::aplicacion::revisar::revisar;
use crate::infraestructura::informes::{guardar_informe_markdown, presentar_informe};
use comandos::{Cli, Comando, Configurar};

type ErrorCli = Box<dyn std::error::Error>;

/// Entrada de la CLI utilizada por el binario.
pub fn ejecutar() -> ExitCode {
    crate::infraestructura::procesos::instalar_manejador_cancelacion();
    let args = Cli::parse();
    salida::mostrar(ejecutar_con_perfil(args.comando))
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
            crate::aplicacion::configurar::guardar_modelo(ruta_config, &seleccion, &clave)?;
            Ok(format!(
                "Modelo guardado. {} · variante {}",
                seleccion.modelo.trim(),
                seleccion.variante.trim()
            ))
        }
        Comando::Config {
            comando: Configurar::Target { url },
        } => {
            let configuracion = crate::aplicacion::configurar::guardar_objetivo(ruta_config, &url)?;
            let alcance = configuracion.alcance.ok_or(ErrorConfig::FaltaObjetivo)?;
            Ok(format!(
                "Objetivo guardado. {}\nDominio autorizado. {}",
                alcance.objetivo,
                alcance.dominios.join(", ")
            ))
        }
        Comando::Run {
            manifest,
            tools,
            max_muestra,
        } => {
            let config = config::cargar_configuracion_desde(ruta_config)?;
            let alcance = config.alcance.ok_or(ErrorConfig::FaltaObjetivo)?;
            let almacenamiento = almacenamiento()?;
            let config_herramientas = if manifest.is_none() {
                if let Some(ruta) = &tools {
                    Some(ConfigHerramientas::cargar(ruta)?)
                } else {
                    let directorio = ruta_config.parent();
                    let (config_tools, _origen) = ConfigHerramientas::descubrir(directorio)?;
                    Some(config_tools)
                }
            } else {
                None
            };
            let informe = revisar(
                manifest.as_deref(),
                config_herramientas.as_ref(),
                alcance,
                max_muestra,
                &almacenamiento,
                config.modelo.as_ref(),
            )?;
            let ruta_informe = guardar_informe_markdown(&informe)?;
            Ok(format!(
                "{}\n\nInforme Markdown guardado en: {}",
                presentar_informe(&informe),
                ruta_informe.display()
            ))
        }
    }
}
