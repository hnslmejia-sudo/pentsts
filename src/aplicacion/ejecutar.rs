//! Coordina las fases de revisión, tanto en modo de importación local como en
//! modo autónomo con ejecución de herramientas configuradas.

use crate::dominio::RegistroEjecucion;
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::aplicacion::agentes::{self, DecisionAnalista, RevisionAnalista};
use crate::aplicacion::evaluar::{self as evaluacion, Atribucion, ErrorEvaluacion};
use crate::aplicacion::planificar::{self as planificador, ErrorPlanificacion, FuenteDisponible};
use crate::dominio::alcance::AlcanceValidado;
use crate::dominio::{
    Alcance, Capacidad, DetalleOperacion, EstadoOperacion, EstadoTarea, IdEjecucion, IdEvidencia,
    IdTarea, Informe, Plan, Rol, Tarea, UsoTokensInforme,
};
use crate::infraestructura::almacenamiento::{Almacenamiento, ErrorAlmacenamiento};
use crate::infraestructura::config_herramientas::ConfigHerramientas;
use crate::infraestructura::herramientas::catalogo;
use crate::infraestructura::procesos::CANCELADO;

/// Asocia la referencia que entra al plan con el archivo elegido por el usuario.
pub struct InformeLocal<'a> {
    pub fuente: FuenteDisponible<'a>,
    pub ruta: Option<&'a Path>,
}

pub struct SolicitudRevision<'a> {
    pub id_ejecucion: IdEjecucion,
    pub alcance: Alcance,
    pub informes: &'a [InformeLocal<'a>],
    pub fecha: &'a str,
    pub max_muestra: usize,
    pub revisiones: &'a [RevisionAnalista],
    pub modelo: Option<&'a crate::infraestructura::configuracion::ConfigModelo>,
    pub atribuciones: &'a [Atribucion],
}

pub struct SolicitudAutonoma<'a> {
    pub id_ejecucion: IdEjecucion,
    pub alcance: Alcance,
    pub fecha: &'a str,
    pub max_muestra: usize,
    pub config: &'a ConfigHerramientas,
    pub modelo: Option<&'a crate::infraestructura::configuracion::ConfigModelo>,
}

#[derive(Debug)]
pub enum ErrorOrquestacion {
    ReferenciaAmbigua(String),
    PlanInvalido,
    Planificacion(ErrorPlanificacion),
    Almacenamiento(ErrorAlmacenamiento),
    Evaluacion(ErrorEvaluacion),
    Configuracion(String),
}

impl fmt::Display for ErrorOrquestacion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReferenciaAmbigua(referencia) => {
                write!(
                    f,
                    "La referencia {referencia} corresponde a más de un archivo"
                )
            }
            Self::PlanInvalido => {
                f.write_str("Las tareas o dependencias del plan son inconsistentes")
            }
            Self::Planificacion(causa) => write!(f, "No se pudo planificar la revisión: {causa}"),
            Self::Almacenamiento(causa) => write!(f, "No se pudo guardar la ejecución: {causa}"),
            Self::Evaluacion(causa) => write!(f, "No se pudo generar el informe: {causa}"),
            Self::Configuracion(causa) => write!(f, "Configuración inválida: {causa}"),
        }
    }
}

impl std::error::Error for ErrorOrquestacion {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Planificacion(causa) => Some(causa),
            Self::Almacenamiento(causa) => Some(causa),
            Self::Evaluacion(causa) => Some(causa),
            _ => None,
        }
    }
}

pub(super) fn aplicar_resumen_ia(
    informe: &mut Informe,
    modelo: Option<&crate::infraestructura::configuracion::ConfigModelo>,
    evidencias: &[crate::dominio::Evidencia],
) {
    let Some(modelo) = modelo.filter(|_| !evidencias.is_empty()) else {
        return;
    };
    // Cota explícita: como máximo 30 evidencias, con observaciones ya recortadas.
    let seleccion: Vec<_> = evidencias.iter().take(30).cloned().collect();
    let resultado = crate::infraestructura::configuracion::cargar_api_key()
        .map_err(|e| e.to_string())
        .and_then(|clave| {
            crate::infraestructura::opencode::ClienteOpenCode::conectar(modelo, &clave)
                .map_err(|e| e.to_string())
        })
        .and_then(|cliente| {
            cliente
                .resumir_evidencias(&seleccion)
                .map_err(|e| e.to_string())
        });
    aplicar_resultado_ia(informe, resultado);
}

fn aplicar_resultado_ia(
    informe: &mut Informe,
    resultado: Result<crate::infraestructura::opencode::ResumenOpenCode, String>,
) {
    match resultado {
        Ok(valor) => {
            informe.resumen_ia = Some(valor.texto);
            informe.uso_ia = valor.uso.map(|u| UsoTokensInforme {
                input_tokens: u.input_tokens,
                output_tokens: u.output_tokens,
            });
        }
        Err(error) => informe.limitaciones.push(format!(
            "Resumen de OpenCode no disponible; se conserva el análisis determinista. {error}"
        )),
    }
}

pub use super::importar::ejecutar_revision;
use crate::infraestructura::herramientas::operaciones::{
    ResultadoTrabajo, Trabajo, ejecutar_trabajo, preparar_trabajo_cli,
};
use crate::infraestructura::herramientas::rdap::consultar_rdap;

/// Flujo autónomo de `pentsts run`: planifica, ejecuta herramientas
/// configuradas, guarda trazas y evidencias, analiza y genera el informe.
pub fn ejecutar_revision_autonoma(
    almacenamiento: &Almacenamiento,
    solicitud: SolicitudAutonoma<'_>,
) -> Result<Informe, ErrorOrquestacion> {
    let fecha = solicitud.fecha.trim();
    if fecha.is_empty() {
        return Err(ErrorOrquestacion::Evaluacion(ErrorEvaluacion::FechaVacia));
    }
    let plan = planificador::planificar_autonoma(
        solicitud.id_ejecucion,
        solicitud.alcance,
        solicitud.config,
    )
    .map_err(ErrorOrquestacion::Planificacion)?;
    let etapas = validar_plan(&plan)?;
    let validado = AlcanceValidado::nuevo(plan.alcance.clone())
        .map_err(|e| ErrorOrquestacion::Planificacion(ErrorPlanificacion::from(e)))?;
    let mut registro = almacenamiento
        .crear_ejecucion(plan.clone())
        .map_err(ErrorOrquestacion::Almacenamiento)?;
    let id_ejecucion = plan.id_ejecucion;

    let mut fuentes_importadas = Vec::new();
    let mut advertencias = Vec::new();
    let mut cola_cli: Vec<Trabajo> = Vec::new();

    // 1. Clasificar tareas: omitidas por nota, internas/API o trabajos CLI.
    for tarea in etapas.recolecciones.to_vec() {
        let importacion = tarea
            .importacion
            .clone()
            .ok_or(ErrorOrquestacion::PlanInvalido)?;
        let clave = importacion.herramienta.clone();
        let definicion = catalogo::definicion(&clave).ok_or(ErrorOrquestacion::PlanInvalido)?;
        if let Some(nota) = &tarea.nota {
            let estado_op = match tarea.capacidad {
                Capacidad::Manual => EstadoOperacion::Manual,
                Capacidad::Exportacion => EstadoOperacion::Exportacion,
                _ => EstadoOperacion::Omitida,
            };
            let detalle = DetalleOperacion {
                herramienta: clave.clone(),
                estado: Some(estado_op),
                motivo: Some(nota.clone()),
                ..DetalleOperacion::default()
            };
            let estado = EstadoTarea::Omitida {
                motivo: nota.clone(),
            };
            guardar_resultado(
                almacenamiento,
                &mut registro,
                tarea.id,
                estado,
                Some(detalle),
                None,
            )?;
            continue;
        }
        // Validación de alcance inmediatamente antes de cada operación.
        if let Err(error) = validado.validar_activo(
            &importacion.activo,
            definicion.requiere_url,
            definicion.agrupa_rutas,
        ) {
            let motivo = format!("Operación omitida por alcance: {error}");
            let detalle = DetalleOperacion {
                herramienta: clave.clone(),
                estado: Some(EstadoOperacion::Omitida),
                motivo: Some(motivo.clone()),
                ..DetalleOperacion::default()
            };
            guardar_resultado(
                almacenamiento,
                &mut registro,
                tarea.id,
                EstadoTarea::Omitida { motivo },
                Some(detalle),
                None,
            )?;
            continue;
        }
        let resuelta = solicitud
            .config
            .resolver(&clave)
            .map_err(|e| ErrorOrquestacion::Configuracion(e.to_string()))?;
        match (tarea.capacidad, clave.as_str()) {
            (Capacidad::Interno, "http-head") => {
                let inicio = ahora();
                let reloj = Reloj(Instant::now());
                if CANCELADO.load(std::sync::atomic::Ordering::SeqCst) {
                    let motivo = "Cancelada por el usuario".to_owned();
                    let detalle = DetalleOperacion {
                        herramienta: clave.clone(),
                        inicio,
                        fin: ahora(),
                        duracion_ms: reloj.elapsed_ms(),
                        estado: Some(EstadoOperacion::Cancelada),
                        motivo: Some(motivo.clone()),
                        ..DetalleOperacion::default()
                    };
                    guardar_resultado(
                        almacenamiento,
                        &mut registro,
                        tarea.id,
                        EstadoTarea::Fallida {
                            motivo: motivo.clone(),
                        },
                        Some(detalle),
                        None,
                    )?;
                    continue;
                }
                match crate::infraestructura::herramientas::http_head::consultar_head(
                    &importacion.activo,
                    &validado,
                ) {
                    Ok(bytes) => {
                        match agentes::recolectar(
                            &tarea,
                            &tarea.fuentes_permitidas[0],
                            Cursor::new(bytes),
                            IdEvidencia::nuevo(tarea.id.valor()),
                            fecha,
                            solicitud.max_muestra,
                            Some(&validado),
                        ) {
                            Ok(resumen) => {
                                registro.evidencias.push(resumen.evidencia.clone());
                                fuentes_importadas.push(resumen);
                                let detalle = DetalleOperacion {
                                    herramienta: clave.clone(),
                                    inicio,
                                    fin: ahora(),
                                    duracion_ms: reloj.elapsed_ms(),
                                    estado: Some(EstadoOperacion::Completada),
                                    ..DetalleOperacion::default()
                                };
                                guardar_resultado(
                                    almacenamiento,
                                    &mut registro,
                                    tarea.id,
                                    EstadoTarea::Completada,
                                    Some(detalle),
                                    Some(IdEvidencia::nuevo(tarea.id.valor())),
                                )?;
                            }
                            Err(error) => {
                                let motivo = error.to_string();
                                let detalle = DetalleOperacion {
                                    herramienta: clave.clone(),
                                    inicio,
                                    fin: ahora(),
                                    duracion_ms: reloj.elapsed_ms(),
                                    estado: Some(EstadoOperacion::Fallida),
                                    motivo: Some(motivo.clone()),
                                    ..DetalleOperacion::default()
                                };
                                guardar_resultado(
                                    almacenamiento,
                                    &mut registro,
                                    tarea.id,
                                    EstadoTarea::Fallida { motivo },
                                    Some(detalle),
                                    None,
                                )?;
                            }
                        }
                    }
                    Err(error) => {
                        let motivo = format!("Falló la comprobación HEAD: {error}");
                        let detalle = DetalleOperacion {
                            herramienta: clave.clone(),
                            inicio,
                            fin: ahora(),
                            duracion_ms: reloj.elapsed_ms(),
                            estado: Some(EstadoOperacion::Fallida),
                            motivo: Some(motivo.clone()),
                            ..DetalleOperacion::default()
                        };
                        guardar_resultado(
                            almacenamiento,
                            &mut registro,
                            tarea.id,
                            EstadoTarea::Fallida { motivo },
                            Some(detalle),
                            None,
                        )?;
                    }
                }
            }
            (Capacidad::Api, "whois-rdap") => {
                let inicio = ahora();
                let reloj = Reloj(Instant::now());
                match consultar_rdap(&importacion.activo) {
                    Ok((bytes, url_consultada, dominio_consultado)) => {
                        let stdout_ref = almacenamiento
                            .guardar_artefacto(
                                id_ejecucion,
                                &format!("tarea-{}.stdout.txt", tarea.id.valor()),
                                &bytes,
                            )
                            .map_err(ErrorOrquestacion::Almacenamiento)?;
                        match agentes::recolectar(
                            &tarea,
                            &tarea.fuentes_permitidas[0],
                            Cursor::new(bytes.clone()),
                            IdEvidencia::nuevo(tarea.id.valor()),
                            fecha,
                            solicitud.max_muestra,
                            Some(&validado),
                        ) {
                            Ok(resumen) => {
                                let con_observaciones = resumen.observaciones_unicas > 0;
                                if con_observaciones {
                                    registro.evidencias.push(resumen.evidencia.clone());
                                }
                                fuentes_importadas.push(resumen);
                                let detalle = DetalleOperacion {
                                    herramienta: clave.clone(),
                                    version: None,
                                    argumentos: vec![format!(
                                        "GET {url_consultada} (dominio consultado: {dominio_consultado})"
                                    )],
                                    inicio,
                                    fin: ahora(),
                                    duracion_ms: reloj.elapsed_ms(),
                                    estado: Some(EstadoOperacion::Completada),
                                    stdout: Some(stdout_ref),
                                    stdout_bytes: bytes.len(),
                                    ..DetalleOperacion::default()
                                };
                                guardar_resultado(
                                    almacenamiento,
                                    &mut registro,
                                    tarea.id,
                                    EstadoTarea::Completada,
                                    Some(detalle),
                                    con_observaciones.then(|| IdEvidencia::nuevo(tarea.id.valor())),
                                )?;
                            }
                            Err(error) => {
                                let motivo = error.to_string();
                                let detalle = DetalleOperacion {
                                    herramienta: clave.clone(),
                                    inicio,
                                    fin: ahora(),
                                    duracion_ms: reloj.elapsed_ms(),
                                    estado: Some(EstadoOperacion::Fallida),
                                    motivo: Some(motivo.clone()),
                                    stdout: Some(stdout_ref),
                                    stdout_bytes: bytes.len(),
                                    ..DetalleOperacion::default()
                                };
                                guardar_resultado(
                                    almacenamiento,
                                    &mut registro,
                                    tarea.id,
                                    EstadoTarea::Fallida { motivo },
                                    Some(detalle),
                                    None,
                                )?;
                            }
                        }
                    }
                    Err(error) => {
                        let motivo = format!("Consulta RDAP fallida: {error}");
                        let detalle = DetalleOperacion {
                            herramienta: clave.clone(),
                            inicio,
                            fin: ahora(),
                            duracion_ms: reloj.elapsed_ms(),
                            estado: Some(EstadoOperacion::Fallida),
                            motivo: Some(motivo.clone()),
                            ..DetalleOperacion::default()
                        };
                        guardar_resultado(
                            almacenamiento,
                            &mut registro,
                            tarea.id,
                            EstadoTarea::Fallida { motivo },
                            Some(detalle),
                            None,
                        )?;
                    }
                }
            }
            (Capacidad::Cli, _) => {
                match preparar_trabajo_cli(
                    almacenamiento,
                    id_ejecucion,
                    &tarea,
                    &importacion.activo,
                    &resuelta,
                    &validado,
                    fecha,
                ) {
                    Ok(trabajo) => {
                        let idx = registro
                            .resultados
                            .iter()
                            .position(|r| r.tarea == tarea.id)
                            .ok_or(ErrorOrquestacion::PlanInvalido)?;
                        registro.resultados[idx].estado = EstadoTarea::EnCurso;
                        almacenamiento
                            .guardar_avance(&registro)
                            .map_err(ErrorOrquestacion::Almacenamiento)?;
                        cola_cli.push(trabajo);
                    }
                    Err(motivo) => {
                        let detalle = DetalleOperacion {
                            herramienta: clave.clone(),
                            estado: Some(EstadoOperacion::Omitida),
                            motivo: Some(motivo.clone()),
                            ..DetalleOperacion::default()
                        };
                        guardar_resultado(
                            almacenamiento,
                            &mut registro,
                            tarea.id,
                            EstadoTarea::Omitida { motivo },
                            Some(detalle),
                            None,
                        )?;
                    }
                }
            }
            _ => {
                let motivo = "Capacidad de operación no soportada en modo autónomo.".to_owned();
                let detalle = DetalleOperacion {
                    herramienta: clave.clone(),
                    estado: Some(EstadoOperacion::Omitida),
                    motivo: Some(motivo.clone()),
                    ..DetalleOperacion::default()
                };
                guardar_resultado(
                    almacenamiento,
                    &mut registro,
                    tarea.id,
                    EstadoTarea::Omitida { motivo },
                    Some(detalle),
                    None,
                )?;
            }
        }
    }

    // 2. Ejecutar trabajos CLI con la concurrencia y pausa configuradas.
    if !cola_cli.is_empty() {
        let concurrencia = solicitud.config.concurrencia();
        let pausa = Duration::from_millis(solicitud.config.ajustes.pausa_entre_operaciones_ms);
        let cola = Arc::new(Mutex::new(VecDeque::from(cola_cli)));
        let (tx, rx) = mpsc::channel::<ResultadoTrabajo>();
        let pool = thread::scope(|scope| -> Result<(), ErrorOrquestacion> {
            for _ in 0..concurrencia {
                let cola = Arc::clone(&cola);
                let tx = tx.clone();
                scope.spawn(move || {
                    loop {
                        let trabajo = { cola.lock().ok().and_then(|mut c| c.pop_front()) };
                        let Some(trabajo) = trabajo else { break };
                        let resultado = ejecutar_trabajo(trabajo, pausa);
                        if tx.send(resultado).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            while let Ok(resultado) = rx.recv() {
                aplicar_resultado_cli(
                    almacenamiento,
                    &mut registro,
                    &plan,
                    &validado,
                    &resultado,
                    fecha,
                    solicitud.max_muestra,
                    &mut fuentes_importadas,
                    &mut advertencias,
                )?;
            }
            Ok(())
        });
        pool?;
    }

    // 3. Análisis, validación y síntesis.
    let analisis = ejecutar_tarea(almacenamiento, &mut registro, etapas.analisis, |_| {
        agentes::analizar(etapas.analisis, &fuentes_importadas)
            .map(|analisis| (None, analisis))
            .map_err(|causa| causa.to_string())
    })?;
    let revision = cerrar_analisis(
        almacenamiento,
        &mut registro,
        etapas,
        analisis,
        Vec::new(),
        advertencias,
    )?;

    let mut informe = evaluacion::generar_informe(&registro, revision.as_ref(), &[], fecha)
        .map_err(ErrorOrquestacion::Evaluacion)?;

    // 4. Activos descubiertos: inventario separado de limitaciones. No se
    // programan comprobaciones automáticas adicionales sobre ellos.
    let mut vistos = HashSet::new();
    for fuente in &fuentes_importadas {
        for activo in &fuente.descubiertos {
            if !vistos.insert(activo.clone()) {
                continue;
            }
            let permitido = validado.activo_descubierto_permitido(activo);
            informe.activos_descubiertos.push(if permitido {
                format!("{activo} (dentro del alcance; sin comprobaciones adicionales)")
            } else {
                format!("{activo} (fuera del alcance; no se revisa)")
            });
            if !permitido {
                informe.limitaciones.push(format!(
                    "Activo descubierto fuera de alcance: {activo}. No se programan comprobaciones."
                ));
            }
        }
    }

    aplicar_resumen_ia(&mut informe, solicitud.modelo, &registro.evidencias);
    registro.informe = Some(informe.clone());
    almacenamiento
        .guardar_avance(&registro)
        .map_err(ErrorOrquestacion::Almacenamiento)?;
    Ok(informe)
}

pub(crate) fn ahora() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

trait RelojExt {
    fn elapsed_ms(&self) -> u64;
}
struct Reloj(Instant);
impl RelojExt for Reloj {
    fn elapsed_ms(&self) -> u64 {
        self.0.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}

fn aplicar_resultado_cli(
    almacenamiento: &Almacenamiento,
    registro: &mut RegistroEjecucion,
    plan: &Plan,
    validado: &AlcanceValidado,
    resultado: &ResultadoTrabajo,
    fecha: &str,
    max_muestra: usize,
    fuentes_importadas: &mut Vec<crate::infraestructura::herramientas::ResumenFuente>,
    advertencias: &mut Vec<String>,
) -> Result<(), ErrorOrquestacion> {
    let tarea = plan
        .tareas
        .iter()
        .find(|t| t.id == resultado.trabajo.tarea.id)
        .ok_or(ErrorOrquestacion::PlanInvalido)?;
    if resultado.estado == EstadoOperacion::Cancelada
        || resultado.estado == EstadoOperacion::Ausente
        || resultado.estado == EstadoOperacion::VersionIncompatible
        || resultado.estado == EstadoOperacion::Omitida
    {
        let motivo = resultado
            .motivo
            .clone()
            .unwrap_or_else(|| resultado.estado.to_string());
        let detalle = detalle_desde_resultado(almacenamiento, plan.id_ejecucion, resultado)?;
        let estado_tarea = if matches!(resultado.estado, EstadoOperacion::Cancelada) {
            EstadoTarea::Fallida { motivo }
        } else {
            EstadoTarea::Omitida { motivo }
        };
        return guardar_resultado(
            almacenamiento,
            registro,
            tarea.id,
            estado_tarea,
            Some(detalle),
            None,
        );
    }
    let id_evidencia = IdEvidencia::nuevo(tarea.id.valor());
    let mut detalle = detalle_desde_resultado(almacenamiento, plan.id_ejecucion, resultado)?;
    if matches!(
        resultado.estado,
        EstadoOperacion::Fallida | EstadoOperacion::TiempoAgotado
    ) {
        let motivo = resultado
            .motivo
            .clone()
            .unwrap_or_else(|| resultado.estado.to_string());
        return guardar_resultado(
            almacenamiento,
            registro,
            tarea.id,
            EstadoTarea::Fallida { motivo },
            Some(detalle),
            None,
        );
    }
    if resultado.estado == EstadoOperacion::SalidaVacia {
        return guardar_resultado(
            almacenamiento,
            registro,
            tarea.id,
            EstadoTarea::Completada,
            Some(detalle),
            None,
        );
    }
    let salida = resultado
        .salida
        .as_ref()
        .ok_or(ErrorOrquestacion::PlanInvalido)?;
    let bytes_archivo = resultado
        .trabajo
        .ruta_salida
        .as_ref()
        .and_then(|ruta| fs::read(ruta).ok());
    let contenido =
        if resultado.trabajo.usa_archivo && bytes_archivo.as_ref().is_some_and(|b| !b.is_empty()) {
            bytes_archivo.clone().unwrap()
        } else {
            salida.stdout.clone()
        };
    let importacion = tarea
        .importacion
        .as_ref()
        .ok_or(ErrorOrquestacion::PlanInvalido)?;
    let recolectado = if importacion.herramienta == "zap" {
        agentes::recolectar(
            tarea,
            &tarea.fuentes_permitidas[0],
            Cursor::new(contenido),
            id_evidencia,
            fecha,
            max_muestra,
            Some(validado),
        )
    } else {
        agentes::recolectar_salida(
            tarea,
            &tarea.fuentes_permitidas[0],
            Cursor::new(contenido),
            id_evidencia,
            fecha,
            max_muestra,
            Some(validado),
        )
    };
    match recolectado {
        Ok(resumen) => {
            let con_observaciones = resumen.observaciones_unicas > 0;
            if con_observaciones {
                registro.evidencias.push(resumen.evidencia.clone());
            }
            fuentes_importadas.push(resumen);
            detalle.estado = Some(EstadoOperacion::Completada);
            detalle.motivo = None;
            if resultado.estado == EstadoOperacion::ConAdvertencias {
                detalle.estado = Some(EstadoOperacion::ConAdvertencias);
                detalle.motivo = resultado.motivo.clone();
                advertencias.push(format!(
                    "La herramienta {} terminó con advertencias: {}",
                    detalle.herramienta,
                    resultado
                        .motivo
                        .as_deref()
                        .unwrap_or("código de salida con advertencias")
                ));
            }
            guardar_resultado(
                almacenamiento,
                registro,
                tarea.id,
                EstadoTarea::Completada,
                Some(detalle),
                con_observaciones.then_some(id_evidencia),
            )
        }
        Err(error) => {
            let motivo = format!("No se pudo interpretar la salida: {error}");
            guardar_resultado(
                almacenamiento,
                registro,
                tarea.id,
                EstadoTarea::Fallida { motivo },
                Some(detalle),
                None,
            )
        }
    }
}

fn detalle_desde_resultado(
    almacenamiento: &Almacenamiento,
    id_ejecucion: IdEjecucion,
    resultado: &ResultadoTrabajo,
) -> Result<DetalleOperacion, ErrorOrquestacion> {
    let mut detalle = DetalleOperacion {
        herramienta: resultado
            .trabajo
            .tarea
            .importacion
            .as_ref()
            .map(|i| i.herramienta.clone())
            .unwrap_or_else(|| "desconocida".into()),
        version: resultado.version.clone(),
        argumentos: resultado.trabajo.argumentos_redactados.clone(),
        artefactos_auxiliares: resultado.trabajo.auxiliares.clone(),
        estado: Some(resultado.estado),
        motivo: resultado.motivo.clone(),
        ..DetalleOperacion::default()
    };
    if let Some(salida) = &resultado.salida {
        detalle.inicio = salida.inicio.clone();
        detalle.fin = salida.fin.clone();
        detalle.duracion_ms = salida.duracion_ms;
        detalle.codigo_salida = salida.codigo_salida;
        detalle.stdout_bytes = salida.stdout_bytes;
        detalle.stderr_bytes = salida.stderr_bytes;
        detalle.salida_truncada = salida.truncada;
        let nombre_out = format!("tarea-{}.stdout.txt", resultado.trabajo.tarea.id.valor());
        let nombre_err = format!("tarea-{}.stderr.txt", resultado.trabajo.tarea.id.valor());
        detalle.stdout = Some(
            almacenamiento
                .guardar_artefacto(id_ejecucion, &nombre_out, &salida.stdout)
                .map_err(ErrorOrquestacion::Almacenamiento)?,
        );
        detalle.stderr = Some(
            almacenamiento
                .guardar_artefacto(id_ejecucion, &nombre_err, &salida.stderr)
                .map_err(ErrorOrquestacion::Almacenamiento)?,
        );
        if let Some(ruta) = &resultado.trabajo.ruta_salida {
            if ruta.is_file() {
                if let Ok(contenido) = fs::read(ruta) {
                    let nombre =
                        format!("tarea-{}.resultado.txt", resultado.trabajo.tarea.id.valor());
                    detalle.archivo_salida = Some(
                        almacenamiento
                            .guardar_artefacto(id_ejecucion, &nombre, &contenido)
                            .map_err(ErrorOrquestacion::Almacenamiento)?,
                    );
                }
            }
        }
    }
    Ok(detalle)
}

fn guardar_resultado(
    almacenamiento: &Almacenamiento,
    registro: &mut RegistroEjecucion,
    tarea: IdTarea,
    estado: EstadoTarea,
    operacion: Option<DetalleOperacion>,
    evidencia: Option<IdEvidencia>,
) -> Result<(), ErrorOrquestacion> {
    let resultado = registro
        .resultados
        .iter_mut()
        .find(|r| r.tarea == tarea)
        .ok_or(ErrorOrquestacion::PlanInvalido)?;
    resultado.estado = estado;
    if operacion.is_some() {
        resultado.operacion = operacion;
    }
    if let Some(id) = evidencia {
        if !resultado.evidencias.contains(&id) {
            resultado.evidencias.push(id);
        }
    }
    almacenamiento
        .guardar_avance(registro)
        .map_err(ErrorOrquestacion::Almacenamiento)
}

pub(super) fn cerrar_analisis(
    almacenamiento: &Almacenamiento,
    registro: &mut RegistroEjecucion,
    etapas: Etapas<'_>,
    analisis: Option<agentes::Analisis>,
    revisiones: Vec<RevisionAnalista>,
    pendientes: Vec<String>,
) -> Result<Option<agentes::Revision>, ErrorOrquestacion> {
    let revision = if let Some(mut analisis) = analisis {
        analisis.limitaciones.extend(pendientes);
        let validacion = ejecutar_tarea(almacenamiento, registro, etapas.validacion, |registro| {
            let revision = agentes::validar(
                etapas.validacion,
                &analisis,
                &registro.evidencias,
                &revisiones,
            )
            .map_err(|causa| causa.to_string())?;
            registro.hallazgos.clone_from(&revision.hallazgos);
            Ok((None, revision))
        })?;
        if let Some(validada) = validacion {
            let sintesis = ejecutar_tarea(almacenamiento, registro, etapas.sintesis, |registro| {
                let sintetizada = agentes::sintetizar(etapas.sintesis, &validada)
                    .map_err(|causa| causa.to_string())?;
                registro.hallazgos.clone_from(&sintetizada.hallazgos);
                Ok((None, sintetizada))
            })?;
            Some(sintesis.unwrap_or(validada))
        } else {
            omitir(
                almacenamiento,
                registro,
                etapas.sintesis,
                "La validación quedó incompleta",
            )?;
            let pendiente =
                agentes::validar(etapas.validacion, &analisis, &registro.evidencias, &[]).ok();
            if let Some(revision) = &pendiente {
                registro.hallazgos.clone_from(&revision.hallazgos);
            }
            pendiente
        }
    } else {
        omitir(
            almacenamiento,
            registro,
            etapas.validacion,
            "Falta el resultado del análisis",
        )?;
        omitir(
            almacenamiento,
            registro,
            etapas.sintesis,
            "Falta el resultado de validación",
        )?;
        None
    };
    Ok(revision)
}

pub(super) struct Etapas<'a> {
    pub(super) recolecciones: &'a [Tarea],
    pub(super) analisis: &'a Tarea,
    pub(super) validacion: &'a Tarea,
    pub(super) sintesis: &'a Tarea,
}

pub(super) fn validar_plan(plan: &Plan) -> Result<Etapas<'_>, ErrorOrquestacion> {
    let [recolecciones @ .., analisis, validacion, sintesis] = plan.tareas.as_slice() else {
        return Err(ErrorOrquestacion::PlanInvalido);
    };
    if recolecciones.is_empty()
        || recolecciones.iter().any(|tarea| {
            tarea.rol != Rol::Recoleccion
                || tarea.importacion.is_none()
                || tarea.fuentes_permitidas.len() != 1
                || !tarea.dependencias.is_empty()
        })
        || analisis.rol != Rol::Analisis
        || validacion.rol != Rol::Validacion
        || sintesis.rol != Rol::Sintesis
    {
        return Err(ErrorOrquestacion::PlanInvalido);
    }
    let ids: HashSet<_> = plan.tareas.iter().map(|tarea| tarea.id).collect();
    let ids_recoleccion: Vec<_> = recolecciones.iter().map(|tarea| tarea.id).collect();
    let entradas_validacion: Vec<_> = ids_recoleccion
        .iter()
        .copied()
        .chain([analisis.id])
        .collect();
    if ids.len() != plan.tareas.len()
        || analisis.dependencias != ids_recoleccion
        || validacion.dependencias != entradas_validacion
        || sintesis.dependencias != [validacion.id]
    {
        return Err(ErrorOrquestacion::PlanInvalido);
    }
    Ok(Etapas {
        recolecciones,
        analisis,
        validacion,
        sintesis,
    })
}

pub(super) fn revisiones_con_fuente(
    revisiones: &[RevisionAnalista],
    ids_fallidos: &HashSet<IdEvidencia>,
) -> (Vec<RevisionAnalista>, Vec<String>) {
    let mut disponibles = Vec::new();
    let mut pendientes = Vec::new();
    for revision in revisiones {
        let falta_respaldo = matches!(
            &revision.decision,
            DecisionAnalista::Confirmar { respaldo, .. } if ids_fallidos.contains(respaldo)
        );
        if ids_fallidos.contains(&revision.origen) || falta_respaldo {
            pendientes.push(format!(
                "La decisión para {} quedó sin aplicar por un fallo al importar su evidencia o su respaldo.",
                revision.origen
            ));
        } else {
            disponibles.push(revision.clone());
        }
    }
    (disponibles, pendientes)
}

pub(super) fn ejecutar_tarea<T>(
    almacenamiento: &Almacenamiento,
    registro: &mut RegistroEjecucion,
    tarea: &Tarea,
    operar: impl FnOnce(&mut RegistroEjecucion) -> Result<(Option<IdEvidencia>, T), String>,
) -> Result<Option<T>, ErrorOrquestacion> {
    guardar_estado(almacenamiento, registro, tarea, EstadoTarea::EnCurso, None)?;
    match operar(registro) {
        Ok((evidencia, salida)) => {
            guardar_estado(
                almacenamiento,
                registro,
                tarea,
                EstadoTarea::Completada,
                evidencia,
            )?;
            Ok(Some(salida))
        }
        Err(motivo) => {
            guardar_estado(
                almacenamiento,
                registro,
                tarea,
                EstadoTarea::Fallida { motivo },
                None,
            )?;
            Ok(None)
        }
    }
}

pub(super) fn omitir(
    almacenamiento: &Almacenamiento,
    registro: &mut RegistroEjecucion,
    tarea: &Tarea,
    motivo: &str,
) -> Result<(), ErrorOrquestacion> {
    guardar_estado(
        almacenamiento,
        registro,
        tarea,
        EstadoTarea::Omitida {
            motivo: motivo.to_owned(),
        },
        None,
    )
}

fn guardar_estado(
    almacenamiento: &Almacenamiento,
    registro: &mut RegistroEjecucion,
    tarea: &Tarea,
    estado: EstadoTarea,
    evidencia: Option<IdEvidencia>,
) -> Result<(), ErrorOrquestacion> {
    let resultado = registro
        .resultados
        .iter_mut()
        .find(|r| r.tarea == tarea.id)
        .ok_or(ErrorOrquestacion::PlanInvalido)?;
    resultado.estado = estado;
    resultado.evidencias.extend(evidencia);
    almacenamiento
        .guardar_avance(registro)
        .map_err(ErrorOrquestacion::Almacenamiento)
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use crate::dominio::{Alcance, Confianza, Hallazgo, Severidad, Validacion};

    fn informe_minimo() -> Informe {
        Informe {
            observaciones: vec!["evidencia-1 · httpx · Estado HTTP 200".into()],
            resumen_ia: None,
            uso_ia: None,
            alcance_real: "prueba".into(),
            activos_descubiertos: vec![],
            id_ejecucion: IdEjecucion::nuevo(1),
            fecha: "2026-01-01T00:00:00Z".into(),
            alcance: Alcance {
                objetivo: "http://127.0.0.1/".into(),
                dominios: vec!["127.0.0.1".into()],
                rutas: vec!["/".into()],
                exclusiones: vec![],
            },
            resultados: vec![],
            hallazgos: vec![Hallazgo {
                validacion: Validacion::Pendiente {
                    dato_faltante: "revisión".into(),
                },
                evidencias: vec![IdEvidencia::nuevo(1)],
                conclusion: "Hallazgo determinista".into(),
                activo: "http://127.0.0.1/".into(),
                confianza: Confianza::Baja,
                severidad: Severidad::Media,
                impacto: "Pendiente".into(),
            }],
            evaluacion_servidor: "sin datos".into(),
            limitaciones: vec![],
            correcciones: vec![],
            parcial: None,
        }
    }

    #[test]
    fn fallo_de_opencode_conserva_analisis_determinista() {
        let mut informe = informe_minimo();
        aplicar_resultado_ia(&mut informe, Err("proveedor no disponible".into()));
        assert!(informe.resumen_ia.is_none());
        assert_eq!(informe.hallazgos.len(), 1);
        assert_eq!(informe.hallazgos[0].conclusion, "Hallazgo determinista");
        assert!(
            informe
                .limitaciones
                .iter()
                .any(|l| l.contains("se conserva el análisis determinista"))
        );
    }

    #[test]
    fn resumen_de_opencode_registra_consumo() {
        let mut informe = informe_minimo();
        aplicar_resultado_ia(
            &mut informe,
            Ok(crate::infraestructura::opencode::ResumenOpenCode {
                texto: "resumen sujeto a validación".into(),
                uso: Some(crate::infraestructura::opencode::UsoTokens {
                    input_tokens: 10,
                    output_tokens: 5,
                }),
            }),
        );
        assert_eq!(
            informe.resumen_ia.as_deref(),
            Some("resumen sujeto a validación")
        );
        assert_eq!(
            informe.uso_ia,
            Some(UsoTokensInforme {
                input_tokens: 10,
                output_tokens: 5
            })
        );
        assert_eq!(informe.hallazgos.len(), 1);
    }
}
