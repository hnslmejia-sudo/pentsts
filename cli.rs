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
    /// Consulta la URL configurada o importa informes con --manifest y guarda el resultado.
    Run {
        /// Archivo TOML que enumera los informes de entrada.
        #[arg(long, value_name = "ARCHIVO")]
        manifest: Option<PathBuf>,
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
            let config = config::cargar_configuracion_desde(ruta_config)?;
            let alcance = config.alcance.ok_or(ErrorConfig::FaltaObjetivo)?;
            let almacenamiento = almacenamiento()?;
            let informe = revisar(
                manifest.as_deref(),
                alcance,
                max_muestra,
                &almacenamiento,
                config.modelo.as_ref(),
            )?;
            Ok(presentar_informe(&informe))
        }
    }
}

fn revisar(
    manifest: Option<&Path>,
    alcance: Alcance,
    max_muestra: usize,
    almacenamiento: &Almacenamiento,
    modelo: Option<&ConfigModelo>,
) -> Result<Informe, ErrorCli> {
    let (manifiesto, directorio) = if let Some(ruta) = manifest {
        let contenido = fs::read_to_string(ruta).map_err(|error| {
            format!("No se pudo leer el manifiesto {}. {error}", ruta.display())
        })?;
        let manifiesto: Manifiesto = toml::from_str(&contenido)
            .map_err(|error| format!("Manifiesto inválido en {}. {error}", ruta.display()))?;
        (manifiesto, ruta.parent().unwrap_or(Path::new(".")))
    } else {
        (
            Manifiesto {
                informes: vec![],
                revisiones: vec![],
                atribuciones: vec![],
            },
            Path::new("."),
        )
    };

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
    let mut informes: Vec<_> = manifiesto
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
            ruta: Some(ruta.as_path()),
        })
        .collect();

    if manifest.is_none() {
        informes.push(InformeLocal {
            fuente: FuenteDisponible {
                herramienta: "http-head",
                referencia: "HEAD",
                activo: &alcance.objetivo,
            },
            ruta: None,
        });
    }
    let ahora = OffsetDateTime::now_utc();
    let fecha = ahora.format(&Rfc3339)?;
    let id_inicial = u64::try_from(ahora.unix_timestamp_nanos())?;
    eprintln!("Revisión iniciada con {} fuente(s).", informes.len());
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
                modelo,
            },
        ) {
            Ok(informe) => return Ok(informe),
            Err(ErrorOrquestacion::Almacenamiento(ErrorAlmacenamiento::YaExiste(_))) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err("No se pudo asignar un ID libre para la ejecución".into())
}

#[cfg(test)]
mod pruebas_revision {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    fn alcance(objetivo: String) -> Alcance {
        Alcance {
            objetivo,
            dominios: vec!["127.0.0.1".into()],
            rutas: vec!["/".into()],
            exclusiones: vec![],
        }
    }

    #[test]
    fn run_consulta_solo_la_url_y_guarda_la_respuesta() {
        let servidor = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = servidor.local_addr().unwrap();
        let destino = TcpListener::bind("127.0.0.1:0").unwrap();
        let redireccion = destino.local_addr().unwrap();
        let hilo = std::thread::spawn(move || {
            let (mut conexion, _) = servidor.accept().unwrap();
            let mut peticion = String::new();
            BufReader::new(&conexion).read_line(&mut peticion).unwrap();
            assert_eq!(peticion, "HEAD /inicio HTTP/1.1\r\n");
            write!(conexion, "HTTP/1.1 302 Found\r\nLocation: http://{redireccion}/otra\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let almacen = Almacenamiento::en(dir.path());
        let objetivo = alcance(format!("http://{direccion}/inicio"));
        let informe = revisar(None, objetivo, 5, &almacen, None).unwrap();
        hilo.join().unwrap();
        let registro = almacen.cargar_ejecucion(informe.id_ejecucion).unwrap();
        assert!(informe.parcial.is_none());
        assert!(registro.evidencias[0].observacion.contains("HEAD HTTP 302"));
        destino.set_nonblocking(true).unwrap();
        assert_eq!(
            destino.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn rechaza_ruta_excluida_antes_de_conectar() {
        let servidor = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut objetivo = alcance(format!("http://{}/privado", servidor.local_addr().unwrap()));
        objetivo.exclusiones.push("/privado".into());
        let dir = tempfile::tempdir().unwrap();
        assert!(revisar(None, objetivo, 5, &Almacenamiento::en(dir.path()), None).is_err());
        servidor.set_nonblocking(true).unwrap();
        assert_eq!(
            servidor.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn manifiesto_explicito_importa_sin_conectar() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("informes.toml");
        fs::write(
            &manifest,
            "[[informes]]\nherramienta='httpx'\nruta='httpx.txt'\n",
        )
        .unwrap();
        fs::write(dir.path().join("httpx.txt"), "http://127.0.0.1/ [200]\n").unwrap();
        let informe = revisar(
            Some(&manifest),
            alcance("http://127.0.0.1/".into()),
            5,
            &Almacenamiento::en(dir.path()),
            None,
        )
        .unwrap();
        assert!(informe.parcial.is_none());
        assert!(presentar_informe(&informe).contains("200"));
    }

    #[test]
    fn conexion_fallida_deja_informe_parcial() {
        let servidor = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = servidor.local_addr().unwrap();
        drop(servidor);
        let dir = tempfile::tempdir().unwrap();
        let almacen = Almacenamiento::en(dir.path());
        let informe = revisar(
            None,
            alcance(format!("http://{direccion}/")),
            5,
            &almacen,
            None,
        )
        .unwrap();
        assert!(informe.parcial.is_some());
        assert!(
            almacen
                .cargar_ejecucion(informe.id_ejecucion)
                .unwrap()
                .evidencias
                .is_empty()
        );
    }
}
