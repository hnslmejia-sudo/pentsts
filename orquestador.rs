//! Coordina las tres fases de una revisión de informes locales.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::path::Path;

use crate::agentes::{self, DecisionAnalista, RevisionAnalista};
use crate::almacenamiento::{Almacenamiento, ErrorAlmacenamiento, RegistroEjecucion};
use crate::dominio::{Alcance, EstadoTarea, IdEjecucion, IdEvidencia, Informe, Plan, Rol, Tarea};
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

#[derive(Debug)]
pub enum ErrorOrquestacion {
    ReferenciaAmbigua(String),
    PlanInvalido,
    Planificacion(ErrorPlanificacion),
    Almacenamiento(ErrorAlmacenamiento),
    Evaluacion(ErrorEvaluacion),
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

/// Una importación produce como máximo una evidencia. Su ID numérico coincide
/// con el de la tarea, de modo que no cambia si otra importación falla.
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
                Box::new(std::io::Cursor::new(crate::herramientas::consultar_head(
                    &plan.alcance.objetivo,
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
    // El análisis admite la cobertura disponible una vez terminadas las importaciones.
    let analisis = ejecutar_tarea(almacenamiento, &mut registro, etapas.analisis, |_| {
        agentes::analizar(etapas.analisis, &fuentes_importadas)
            .map(|analisis| (None, analisis))
            .map_err(|causa| causa.to_string())
    })?;
    let revision = if let Some(mut analisis) = analisis {
        analisis.limitaciones.extend(revisiones_pendientes);
        let validacion = ejecutar_tarea(
            almacenamiento,
            &mut registro,
            etapas.validacion,
            |registro| {
                let revision = agentes::validar(
                    etapas.validacion,
                    &analisis,
                    &registro.evidencias,
                    &revisiones,
                )
                .map_err(|causa| causa.to_string())?;
                registro.hallazgos.clone_from(&revision.hallazgos);
                Ok((None, revision))
            },
        )?;
        if let Some(validada) = validacion {
            let sintesis =
                ejecutar_tarea(almacenamiento, &mut registro, etapas.sintesis, |registro| {
                    let sintetizada = agentes::sintetizar(etapas.sintesis, &validada)
                        .map_err(|causa| causa.to_string())?;
                    registro.hallazgos.clone_from(&sintetizada.hallazgos);
                    Ok((None, sintetizada))
                })?;
            Some(sintesis.unwrap_or(validada))
        } else {
            omitir(
                almacenamiento,
                &mut registro,
                etapas.sintesis,
                "La validación quedó incompleta",
            )?;
            // Conserva las hipótesis pendientes cuando no se pudo aplicar la revisión.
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
            &mut registro,
            etapas.validacion,
            "Falta el resultado del análisis",
        )?;
        omitir(
            almacenamiento,
            &mut registro,
            etapas.sintesis,
            "Falta el resultado de validación",
        )?;
        None
    };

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
    if let Some(modelo) = solicitud.modelo.filter(|_| !registro.evidencias.is_empty()) {
        let resumen = crate::config::cargar_api_key()
            .map_err(|e| e.to_string())
            .and_then(|clave| {
                crate::opencode::ClienteOpenCode::conectar(modelo, &clave)
                    .map_err(|e| e.to_string())
            })
            .and_then(|cliente| {
                cliente
                    .resumir_evidencias(&registro.evidencias)
                    .map_err(|e| e.to_string())
            });
        match resumen {
            Ok(valor) => informe.resumen_ia = Some(valor.texto),
            Err(error) => informe
                .limitaciones
                .push(format!("Resumen de OpenCode no disponible. {error}")),
        }
    }
    registro.informe = Some(informe.clone());
    almacenamiento
        .guardar_avance(&registro)
        .map_err(ErrorOrquestacion::Almacenamiento)?;
    Ok(informe)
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
