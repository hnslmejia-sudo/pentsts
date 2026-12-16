//! Coordina las fases de revisión, tanto en modo de importación local como en
//! modo autónomo con ejecución de herramientas configuradas.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::agentes::{self, DecisionAnalista, RevisionAnalista};
use crate::alcance::AlcanceValidado;
use crate::almacenamiento::{Almacenamiento, ErrorAlmacenamiento, RegistroEjecucion};
use crate::catalogo;
use crate::config_herramientas::{ConfigHerramientas, HerramientaResuelta, sustituir_argumentos};
use crate::cvss;
use crate::dominio::{
    Alcance, Capacidad, DetalleOperacion, EstadoOperacion, EstadoTarea, IdEjecucion, IdEvidencia,
    IdTarea, Informe, Plan, Rol, Tarea, UsoTokensInforme,
};
use crate::ejecutor::{self, CANCELADO, ErrorLanzamiento, SalidaProceso};
use crate::evaluacion::{self, Atribucion, ErrorEvaluacion};
use crate::planificador::{self, ErrorPlanificacion, FuenteDisponible};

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
    pub modelo: Option<&'a crate::config::ConfigModelo>,
    pub atribuciones: &'a [Atribucion],
}

pub struct SolicitudAutonoma<'a> {
    pub id_ejecucion: IdEjecucion,
    pub alcance: Alcance,
    pub fecha: &'a str,
    pub max_muestra: usize,
    pub config: &'a ConfigHerramientas,
    pub modelo: Option<&'a crate::config::ConfigModelo>,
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

fn aplicar_resumen_ia(
    informe: &mut Informe,
    modelo: Option<&crate::config::ConfigModelo>,
    evidencias: &[crate::dominio::Evidencia],
) {
    let Some(modelo) = modelo.filter(|_| !evidencias.is_empty()) else {
        return;
    };
    // Cota explícita: como máximo 30 evidencias, con observaciones ya recortadas.
    let seleccion: Vec<_> = evidencias.iter().take(30).cloned().collect();
    let resultado = crate::config::cargar_api_key()
        .map_err(|e| e.to_string())
        .and_then(|clave| {
            crate::opencode::ClienteOpenCode::conectar(modelo, &clave).map_err(|e| e.to_string())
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
    resultado: Result<crate::opencode::ResumenOpenCode, String>,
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

/// Flujo del modo `--manifest`: importa informes locales.
pub fn ejecutar_revision(
    almacenamiento: &Almacenamiento,
    solicitud: SolicitudRevision<'_>,
) -> Result<Informe, ErrorOrquestacion> {
    let fecha = solicitud.fecha.trim();
    if fecha.is_empty() {
        return Err(ErrorOrquestacion::Evaluacion(ErrorEvaluacion::FechaVacia));
    }
    let fuentes: Vec<_> = solicitud
        .informes
        .iter()
        .map(|informe| informe.fuente)
        .collect();
    let plan = planificador::planificar(solicitud.id_ejecucion, solicitud.alcance, &fuentes)
        .map_err(ErrorOrquestacion::Planificacion)?;
    let etapas = validar_plan(&plan)?;
    let validado = AlcanceValidado::nuevo(plan.alcance.clone())
        .map_err(|e| ErrorOrquestacion::Planificacion(ErrorPlanificacion::from(e)))?;
    let mut archivos = HashMap::new();
    for informe in solicitud.informes {
        let referencia = informe.fuente.referencia;
        if informe.ruta.is_none()
            && (informe.fuente.herramienta != "http-head"
                || informe.fuente.activo != plan.alcance.objetivo)
        {
            return Err(ErrorOrquestacion::PlanInvalido);
        }
        if archivos
            .insert(referencia, informe.ruta)
            .is_some_and(|anterior| anterior != informe.ruta)
        {
            return Err(ErrorOrquestacion::ReferenciaAmbigua(referencia.to_owned()));
        }
    }
    let mut registro = almacenamiento
        .crear_ejecucion(plan.clone())
        .map_err(ErrorOrquestacion::Almacenamiento)?;

    let mut fuentes_importadas = Vec::new();
    let mut ids_fallidos = HashSet::new();
    for tarea in etapas.recolecciones {
        let referencia = &tarea.fuentes_permitidas[0];
        let ruta = archivos
            .get(referencia.as_str())
            .ok_or(ErrorOrquestacion::PlanInvalido)?;
        let importada = ejecutar_tarea(almacenamiento, &mut registro, tarea, |registro| {
            let contenido: Box<dyn std::io::Read> = if let Some(ruta) = ruta {
                let tipo = fs::metadata(ruta)
                    .map_err(|causa| causa.to_string())?
                    .file_type();
                if !tipo.is_file() {
                    return Err("La fuente debe ser un archivo regular".into());
                }
                Box::new(File::open(ruta).map_err(|causa| causa.to_string())?)
            } else {
                Box::new(Cursor::new(crate::herramientas::consultar_head(
                    &plan.alcance.objetivo,
                    &validado,
                )?))
            };
            let resumen = agentes::recolectar(
                tarea,
                referencia,
                contenido,
                IdEvidencia::nuevo(tarea.id.valor()),
                fecha,
                solicitud.max_muestra,
            )
            .map_err(|causa| causa.to_string())?;
            registro.evidencias.push(resumen.evidencia.clone());
            Ok((Some(resumen.evidencia.id), resumen))
        })?;
        if let Some(resumen) = importada {
            fuentes_importadas.push(resumen);
        } else {
            ids_fallidos.insert(IdEvidencia::nuevo(tarea.id.valor()));
        }
    }

    let (revisiones, revisiones_pendientes) =
        revisiones_con_fuente(solicitud.revisiones, &ids_fallidos);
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
        revisiones,
        revisiones_pendientes,
    )?;

    let ids_disponibles: HashSet<_> = registro
        .evidencias
        .iter()
        .map(|evidencia| evidencia.id)
        .collect();
    let (atribuciones, faltantes): (Vec<_>, Vec<_>) = solicitud
        .atribuciones
        .iter()
        .copied()
        .partition(|a| ids_disponibles.contains(&a.evidencia));
    let mut informe =
        evaluacion::generar_informe(&registro, revision.as_ref(), &atribuciones, fecha)
            .map_err(ErrorOrquestacion::Evaluacion)?;
    let sin_atribucion: BTreeSet<_> = faltantes.iter().map(|a| a.evidencia).collect();
    for id in sin_atribucion {
        informe.limitaciones.push(format!(
            "No se aplicó la atribución de {id} porque falta esa evidencia."
        ));
    }
    aplicar_resumen_ia(&mut informe, solicitud.modelo, &registro.evidencias);
    registro.informe = Some(informe.clone());
    almacenamiento
        .guardar_avance(&registro)
        .map_err(ErrorOrquestacion::Almacenamiento)?;
    Ok(informe)
}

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
                match crate::herramientas::consultar_head(&importacion.activo, &validado) {
                    Ok(bytes) => {
                        match agentes::recolectar(
                            &tarea,
                            &tarea.fuentes_permitidas[0],
                            Cursor::new(bytes),
                            IdEvidencia::nuevo(tarea.id.valor()),
                            fecha,
                            solicitud.max_muestra,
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
            (Capacidad::Interno, "cvss") => {
                let vector = resuelta.vector.clone().unwrap_or_default();
                match cvss::puntuacion_base(&vector) {
                    Ok(p) => {
                        let activo = importacion.activo.clone();
                        let resumen = format!(
                            "CVSS v3.1 base {} (severidad {}). Vector: {}",
                            p.puntuacion, p.severidad, vector
                        );
                        let bytes = serde_json::json!({
                            "herramienta": "cvss",
                            "observaciones": [{"activo": activo, "resumen": resumen}]
                        })
                        .to_string()
                        .into_bytes();
                        match agentes::recolectar(
                            &tarea,
                            &tarea.fuentes_permitidas[0],
                            Cursor::new(bytes),
                            IdEvidencia::nuevo(tarea.id.valor()),
                            fecha,
                            solicitud.max_muestra,
                        ) {
                            Ok(resumen) => {
                                registro.evidencias.push(resumen.evidencia.clone());
                                fuentes_importadas.push(resumen);
                                let detalle = DetalleOperacion {
                                    herramienta: clave.clone(),
                                    argumentos: vec![format!("vector={vector}")],
                                    inicio: ahora(),
                                    fin: ahora(),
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
                                guardar_resultado(
                                    almacenamiento,
                                    &mut registro,
                                    tarea.id,
                                    EstadoTarea::Fallida { motivo },
                                    None,
                                    None,
                                )?;
                            }
                        }
                    }
                    Err(error) => {
                        let motivo = format!("Vector CVSS inválido: {error}");
                        guardar_resultado(
                            almacenamiento,
                            &mut registro,
                            tarea.id,
                            EstadoTarea::Fallida { motivo },
                            None,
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
        Vec::new(),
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

fn ahora() -> String {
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

/// Consulta RDAP del dominio registrado correspondiente al host indicado.
/// Usa el bootstrap de IANA para localizar el servidor del TLD y prueba
/// primero el host completo y luego sus sufijos hasta dos etiquetas, ya que
/// los subdominios (por ejemplo `x.web.app`) no existen como dominios RDAP.
fn consultar_rdap(dominio: &str) -> Result<(Vec<u8>, String, String), String> {
    let cliente = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent("pentsts/0.5 (+https://github.com/hnslmejia-sudo/pentsts)")
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let host = dominio.trim().trim_end_matches('.').to_ascii_lowercase();
    let etiquetas: Vec<&str> = host.split('.').filter(|e| !e.is_empty()).collect();
    if etiquetas.len() < 2 {
        return Err("El activo no es un dominio consultable por RDAP".into());
    }
    let tld = etiquetas[etiquetas.len() - 1];
    let base = base_rdap(&cliente, tld);
    let mut candidatos = Vec::new();
    for inicio in 0..=(etiquetas.len() - 2) {
        let candidato = etiquetas[inicio..].join(".");
        if !candidatos.contains(&candidato) {
            candidatos.push(candidato);
        }
    }
    let mut ultimo_error = String::from("sin respuesta RDAP");
    for candidato in candidatos {
        let url = match &base {
            Some(base) => format!("{}/domain/{candidato}", base.trim_end_matches('/')),
            None => format!("https://rdap.org/domain/{candidato}"),
        };
        match cliente
            .get(&url)
            .header("Accept", "application/rdap+json")
            .send()
        {
            Ok(respuesta) if respuesta.status().is_success() => {
                let bytes = respuesta.bytes().map_err(|e| e.to_string())?;
                if bytes.len() > 1_048_576 {
                    return Err("Respuesta RDAP demasiado grande".into());
                }
                if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    ultimo_error = "respuesta RDAP vacía".into();
                    continue;
                }
                return Ok((bytes.to_vec(), url, candidato));
            }
            Ok(respuesta) => {
                ultimo_error = format!("HTTP {}", respuesta.status().as_u16());
                if matches!(respuesta.status().as_u16(), 400 | 404) {
                    continue;
                }
                break;
            }
            Err(error) => {
                ultimo_error = format!("{}", error.without_url());
                break;
            }
        }
    }
    Err(ultimo_error)
}

fn base_rdap(cliente: &reqwest::blocking::Client, tld: &str) -> Option<String> {
    let respuesta = cliente
        .get("https://data.iana.org/rdap/dns.json")
        .timeout(Duration::from_secs(5))
        .send()
        .ok()?;
    if !respuesta.status().is_success() {
        return None;
    }
    let bootstrap: serde_json::Value = respuesta.json().ok()?;
    for servicio in bootstrap.get("services")?.as_array()? {
        let tlds = servicio.get(0)?.as_array()?;
        if tlds
            .iter()
            .filter_map(|v| v.as_str())
            .any(|t| t.eq_ignore_ascii_case(tld))
        {
            return servicio
                .get(1)?
                .as_array()?
                .first()?
                .as_str()
                .map(str::to_owned);
        }
    }
    None
}

struct Trabajo {
    tarea: Tarea,
    programa: String,
    argumentos: Vec<String>,
    argumentos_redactados: Vec<String>,
    timeout: Duration,
    limite_salida: usize,
    version_minima: Option<String>,
    usa_archivo: bool,
    ruta_salida: Option<std::path::PathBuf>,
}

struct ResultadoTrabajo {
    trabajo: Trabajo,
    version: Option<String>,
    estado: EstadoOperacion,
    motivo: Option<String>,
    salida: Option<SalidaProceso>,
}

fn preparar_trabajo_cli(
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
    let usa_archivo = if resuelta.clave == "sqlmap" || resuelta.clave == "metasploit" {
        false
    } else {
        definicion.usa_archivo_salida || resuelta.argumentos.iter().any(|a| a.contains("{salida}"))
    };
    let ruta_salida = if definicion.usa_archivo_salida || usa_archivo {
        let nombre = format!("tarea-{}.salida", tarea.id.valor());
        let ruta = almacenamiento
            .preparar_ruta_artefacto(id_ejecucion, &nombre)
            .map_err(|e| e.to_string())?;
        Some(ruta)
    } else {
        None
    };
    let plantilla: Vec<String> = if resuelta.clave == "sqlmap" {
        // SQLMap usa una plantilla fija definida en el código (solo detección).
        catalogo::definicion("sqlmap")
            .map(|d| {
                d.argumentos_por_defecto
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            })
            .unwrap_or_default()
    } else if resuelta.clave == "metasploit" {
        let script = script_metasploit(&resuelta.modulos, activo, &puerto)?;
        vec!["-q".into(), "-x".into(), script]
    } else {
        resuelta.argumentos.clone()
    };
    let recursos = crate::config_herramientas::directorio_herramientas_empaquetadas();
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
    if resuelta.clave == "sqlmap" {
        validar_sqlmap_seguro(&argumentos)?;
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

fn script_metasploit(modulos: &[String], activo: &str, puerto: &str) -> Result<String, String> {
    if modulos.is_empty() {
        return Err("Sin módulos autorizados de Metasploit".into());
    }
    let mut comandos = Vec::new();
    let host = activo
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or(activo)
        .split(':')
        .next()
        .unwrap_or(activo);
    for modulo in modulos {
        if !catalogo::MODULOS_METASPLOIT_PERMITIDOS.contains(&modulo.as_str()) {
            return Err(format!("Módulo de Metasploit no permitido: {modulo}"));
        }
        comandos.push(format!("use {modulo}"));
        comandos.push(format!("set RHOSTS {host}"));
        if !puerto.is_empty() {
            comandos.push(format!("set RPORT {puerto}"));
        }
        comandos.push("run".into());
    }
    comandos.push("exit".into());
    Ok(comandos.join("; "))
}

fn validar_sqlmap_seguro(argumentos: &[String]) -> Result<(), String> {
    const PROHIBIDOS: &[&str] = &[
        "--os-pwn",
        "--os-shell",
        "--os-cmd",
        "--file-read",
        "--file-write",
        "--file-dest",
        "--sql-shell",
        "--dump",
        "--dump-all",
        "--sql-file",
        "--wizard",
        "--passwords",
        "--privileges",
        "--reg-read",
        "--reg-add",
    ];
    for arg in argumentos {
        let bajo = arg.to_ascii_lowercase();
        if PROHIBIDOS.iter().any(|p| bajo.starts_with(p)) {
            return Err(format!("Argumento de SQLMap no permitido: {arg}"));
        }
    }
    Ok(())
}

fn ejecutar_trabajo(trabajo: Trabajo, pausa: Duration) -> ResultadoTrabajo {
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

#[allow(clippy::too_many_arguments)]
fn aplicar_resultado_cli(
    almacenamiento: &Almacenamiento,
    registro: &mut RegistroEjecucion,
    plan: &Plan,
    validado: &AlcanceValidado,
    resultado: &ResultadoTrabajo,
    fecha: &str,
    max_muestra: usize,
    fuentes_importadas: &mut Vec<crate::herramientas::ResumenFuente>,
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
    let _ = validado; // el alcance ya se validó antes de lanzar el proceso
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
    match agentes::recolectar_salida(
        tarea,
        &tarea.fuentes_permitidas[0],
        Cursor::new(contenido),
        id_evidencia,
        fecha,
        max_muestra,
    ) {
        Ok(resumen) => {
            let con_observaciones = resumen.observaciones_unicas > 0;
            if con_observaciones {
                registro.evidencias.push(resumen.evidencia.clone());
            }
            fuentes_importadas.push(resumen);
            detalle.estado = Some(EstadoOperacion::Completada);
            detalle.motivo = None;
            let _ = importacion;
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

fn cerrar_analisis(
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

struct Etapas<'a> {
    recolecciones: &'a [Tarea],
    analisis: &'a Tarea,
    validacion: &'a Tarea,
    sintesis: &'a Tarea,
}

fn validar_plan(plan: &Plan) -> Result<Etapas<'_>, ErrorOrquestacion> {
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

fn revisiones_con_fuente(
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

fn ejecutar_tarea<T>(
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

fn omitir(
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
            Ok(crate::opencode::ResumenOpenCode {
                texto: "resumen sujeto a validación".into(),
                uso: Some(crate::opencode::UsoTokens {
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
