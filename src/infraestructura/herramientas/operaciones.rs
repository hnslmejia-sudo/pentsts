use super::catalogo;
use crate::dominio::alcance::AlcanceValidado;
use crate::dominio::{EstadoOperacion, IdEjecucion, Tarea};
use crate::infraestructura::almacenamiento::Almacenamiento;
use crate::infraestructura::config_herramientas::{HerramientaResuelta, sustituir_argumentos};
use crate::infraestructura::procesos::{
    self as ejecutor, CANCELADO, ErrorLanzamiento, SalidaProceso,
};
use std::{fs, thread, time::Duration};
use time::OffsetDateTime;

pub(crate) struct Trabajo {
    pub(crate) tarea: Tarea,
    pub(crate) programa: String,
    pub(crate) argumentos: Vec<String>,
    pub(crate) argumentos_redactados: Vec<String>,
    pub(crate) timeout: Duration,
    pub(crate) limite_salida: usize,
    pub(crate) version_minima: Option<String>,
    pub(crate) usa_archivo: bool,
    pub(crate) ruta_salida: Option<std::path::PathBuf>,
}

pub(crate) struct ResultadoTrabajo {
    pub(crate) trabajo: Trabajo,
    pub(crate) version: Option<String>,
    pub(crate) estado: EstadoOperacion,
    pub(crate) motivo: Option<String>,
    pub(crate) salida: Option<SalidaProceso>,
}

pub(crate) fn preparar_trabajo_cli(
    almacenamiento: &Almacenamiento,
    id_ejecucion: IdEjecucion,
    tarea: &Tarea,
    activo: &str,
    resuelta: &HerramientaResuelta,
    alcance: &AlcanceValidado,
    _fecha: &str,
) -> Result<Trabajo, String> {
    let definicion = catalogo::definicion(&resuelta.clave)
        .ok_or_else(|| format!("Herramienta desconocida: {}", resuelta.clave))?;
    alcance
        .validar_activo(activo, definicion.requiere_url, definicion.agrupa_rutas)
        .map_err(|e| e.to_string())?;
    let url = alcance
        .url_objetivo()
        .ok_or_else(|| "Objetivo inválido".to_owned())?;
    let host = url.host_str().unwrap_or("").to_owned();
    let puerto = url
        .port_or_known_default()
        .map(|p| p.to_string())
        .unwrap_or_default();
    let usa_archivo =
        definicion.usa_archivo_salida || resuelta.argumentos.iter().any(|a| a.contains("{salida}"));
    let ruta_salida = if usa_archivo {
        let nombre = format!("tarea-{}.salida", tarea.id.valor());
        let ruta = almacenamiento
            .preparar_ruta_artefacto(id_ejecucion, &nombre)
            .map_err(|e| e.to_string())?;
        Some(ruta)
    } else {
        None
    };
    let plantilla: Vec<String> = resuelta.argumentos.clone();
    let recursos =
        crate::infraestructura::config_herramientas::directorio_herramientas_empaquetadas();
    let recursos_texto = recursos
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_owned());
    let url_fuzz = format!("{}/FUZZ", activo.trim_end_matches('/'));
    let valores = vec![
        ("url", activo.to_owned()),
        ("url_fuzz", url_fuzz),
        ("host", host.clone()),
        ("puerto", puerto.clone()),
        ("dominio", host),
        (
            "salida",
            ruta_salida
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
        ("recursos", recursos_texto),
    ];
    let mut argumentos = sustituir_argumentos(&plantilla, &valores)?;
    if resuelta.clave == "nuclei" && !argumentos.iter().any(|a| a == "-t" || a.starts_with("-t=")) {
        if let Some(dir) = &recursos {
            let plantillas = dir.join("nuclei-templates");
            if plantillas.is_dir() {
                argumentos.push("-t".into());
                argumentos.push(plantillas.to_string_lossy().into_owned());
            }
        }
    }
    if resuelta.clave == "gobuster"
        && !argumentos
            .iter()
            .any(|a| a == "--exclude-length" || a == "--xl" || a.starts_with("--exclude-length="))
    {
        if let Some(longitud) = longitud_respuesta_comodin(&url, alcance) {
            argumentos.push("--exclude-length".into());
            argumentos.push(longitud.to_string());
        }
    }
    let argumentos_redactados = ejecutor::redactar_argumentos(&argumentos);
    Ok(Trabajo {
        tarea: tarea.clone(),
        programa: resuelta.ruta.clone(),
        argumentos,
        argumentos_redactados,
        timeout: Duration::from_secs(resuelta.timeout_segundos),
        limite_salida: resuelta.limite_salida_bytes,
        version_minima: resuelta.version_minima.clone(),
        usa_archivo,
        ruta_salida,
    })
}

/// Detecta respuestas comodin (por ejemplo una SPA que devuelve 200 para
/// cualquier ruta) para que Gobuster pueda excluir esa longitud y no fallar.
fn longitud_respuesta_comodin(url: &url::Url, alcance: &AlcanceValidado) -> Option<usize> {
    let mut sonda = url.clone();
    let base = url.path().trim_end_matches('/');
    let token = format!(
        "pentsts-comodin-{:x}{:x}",
        OffsetDateTime::now_utc().unix_timestamp_nanos(),
        std::process::id()
    );
    sonda.set_path(&format!("{base}/{token}"));
    sonda.set_query(None);
    alcance.validar_url(sonda.as_str(), true).ok()?;
    let cliente = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent("pentsts/0.5 (+https://github.com/hnslmejia-sudo/pentsts)")
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    let respuesta = cliente.get(sonda).send().ok()?;
    if !respuesta.status().is_success() {
        return None;
    }
    let bytes = respuesta.bytes().ok()?;
    if bytes.is_empty() || bytes.len() > 5_000_000 {
        return None;
    }
    Some(bytes.len())
}

pub(crate) fn ejecutar_trabajo(trabajo: Trabajo, pausa: Duration) -> ResultadoTrabajo {
    if CANCELADO.load(std::sync::atomic::Ordering::SeqCst) {
        return ResultadoTrabajo {
            trabajo,
            version: None,
            estado: EstadoOperacion::Cancelada,
            motivo: Some("Cancelada por el usuario antes de iniciar".into()),
            salida: None,
        };
    }
    let clave_trabajo = trabajo
        .tarea
        .importacion
        .as_ref()
        .map(|i| i.herramienta.as_str())
        .unwrap_or("");
    let version = if clave_trabajo == "webanalyze" {
        // webanalyze no expone una opción --version; se comprueba que el
        // ejecutable exista sin inventar un número de versión.
        match ejecutor::ejecutar_proceso(
            &trabajo.programa,
            &["-h".to_string()],
            Duration::from_secs(5),
            16 * 1024,
            &CANCELADO,
        ) {
            Ok(_) => None,
            Err(ErrorLanzamiento::Ausente(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Ausente,
                    motivo: Some(format!("Herramienta ausente: {detalle}")),
                    salida: None,
                };
            }
            Err(ErrorLanzamiento::Otro(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Fallida,
                    motivo: Some(format!("No se pudo iniciar la herramienta: {detalle}")),
                    salida: None,
                };
            }
        }
    } else {
        match ejecutor::detectar_version(&trabajo.programa, &CANCELADO) {
            Ok(v) => v,
            Err(ErrorLanzamiento::Ausente(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Ausente,
                    motivo: Some(format!("Herramienta ausente: {detalle}")),
                    salida: None,
                };
            }
            Err(ErrorLanzamiento::Otro(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Fallida,
                    motivo: Some(format!("No se pudo iniciar la herramienta: {detalle}")),
                    salida: None,
                };
            }
        }
    };
    let minima = trabajo.version_minima.clone();
    if let Some(minima) = minima {
        let compatible = version
            .as_deref()
            .is_some_and(|v| ejecutor::version_compatible(v, &minima));
        if !compatible {
            return ResultadoTrabajo {
                trabajo,
                version,
                estado: EstadoOperacion::VersionIncompatible,
                motivo: Some(format!(
                    "Se requiere versión mínima {minima} y la versión detectada no coincide o no se pudo verificar."
                )),
                salida: None,
            };
        }
    }
    let mut salida = match ejecutor::ejecutar_proceso(
        &trabajo.programa,
        &trabajo.argumentos,
        trabajo.timeout,
        trabajo.limite_salida,
        &CANCELADO,
    ) {
        Ok(s) => s,
        Err(ErrorLanzamiento::Ausente(detalle)) => {
            return ResultadoTrabajo {
                trabajo,
                version,
                estado: EstadoOperacion::Ausente,
                motivo: Some(format!("Herramienta ausente: {detalle}")),
                salida: None,
            };
        }
        Err(ErrorLanzamiento::Otro(detalle)) => {
            return ResultadoTrabajo {
                trabajo,
                version,
                estado: EstadoOperacion::Fallida,
                motivo: Some(format!("No se pudo iniciar la herramienta: {detalle}")),
                salida: None,
            };
        }
    };
    let mut estado = salida.estado;
    let mut motivo = match estado {
        EstadoOperacion::TiempoAgotado => Some("Tiempo de espera agotado".to_owned()),
        EstadoOperacion::Cancelada => Some("Cancelada por el usuario".to_owned()),
        EstadoOperacion::Fallida => Some(format!(
            "Código de salida {}",
            salida
                .codigo_salida
                .map(|c| c.to_string())
                .unwrap_or_else(|| "desconocido".into())
        )),
        _ => None,
    };
    if estado == EstadoOperacion::Completada {
        let contenido_vacio = if trabajo.usa_archivo {
            trabajo
                .ruta_salida
                .as_ref()
                .and_then(|r| fs::metadata(r).ok())
                .is_none_or(|m| m.len() == 0)
        } else {
            salida.stdout.iter().all(|b| b.is_ascii_whitespace())
        };
        if contenido_vacio {
            estado = EstadoOperacion::SalidaVacia;
            motivo = Some("La herramienta terminó sin resultados".into());
        }
    }
    if !pausa.is_zero() {
        thread::sleep(pausa);
    }
    let _ = &mut salida;
    ResultadoTrabajo {
        trabajo,
        version,
        estado,
        motivo,
        salida: Some(salida),
    }
}
