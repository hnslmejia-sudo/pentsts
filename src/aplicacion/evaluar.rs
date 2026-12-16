//! Construye y presenta un informe defensivo a partir de una ejecución.

use crate::dominio::RegistroEjecucion;
use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::aplicacion::agentes::Revision;
use crate::dominio::{
    Capacidad, EstadoOperacion, EstadoTarea, Evidencia, Hallazgo, IdEvidencia, IdTarea, Informe,
    ResultadoTarea, Rol, Validacion,
};

pub use crate::dominio::{Atribucion, Componente};

#[derive(Debug, PartialEq, Eq)]
pub enum ErrorEvaluacion {
    FechaVacia,
    TareaDuplicada(IdTarea),
    ResultadoDuplicado(IdTarea),
    TareaDesconocida(IdTarea),
    RevisionInvalida(IdTarea),
    EvidenciaDuplicada(IdEvidencia),
    EvidenciaAusente(IdEvidencia),
    EvidenciaDeOtraTarea {
        evidencia: IdEvidencia,
        tarea: IdTarea,
    },
    EvidenciaDeOtroActivo {
        evidencia: IdEvidencia,
        activo: String,
    },
}

impl fmt::Display for ErrorEvaluacion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FechaVacia => f.write_str("Falta la fecha de generación del informe"),
            Self::TareaDuplicada(id) => write!(f, "El plan contiene dos entradas para {id}"),
            Self::ResultadoDuplicado(id) => write!(f, "Hay más de un resultado para {id}"),
            Self::TareaDesconocida(id) => write!(f, "La {id} no figura en el plan"),
            Self::RevisionInvalida(id) => {
                write!(f, "La {id} no corresponde a validación o síntesis")
            }
            Self::EvidenciaDuplicada(id) => write!(f, "Hay más de un registro para {id}"),
            Self::EvidenciaAusente(id) => write!(f, "Falta la {id} referenciada en el informe"),
            Self::EvidenciaDeOtraTarea { evidencia, tarea } => {
                write!(f, "La {evidencia} no fue producida por {tarea}")
            }
            Self::EvidenciaDeOtroActivo { evidencia, activo } => {
                write!(
                    f,
                    "La {evidencia} corresponde a un activo distinto de {activo}"
                )
            }
        }
    }
}

impl std::error::Error for ErrorEvaluacion {}

/// Si existe una revisión de síntesis, usa sus conclusiones y correcciones. Una
/// revisión de validación o los hallazgos persistidos permiten un informe parcial.
pub fn generar_informe(
    registro: &RegistroEjecucion,
    revision: Option<&Revision>,
    atribuciones: &[Atribucion],
    fecha: &str,
) -> Result<Informe, ErrorEvaluacion> {
    let fecha = fecha.trim();
    if fecha.is_empty() {
        return Err(ErrorEvaluacion::FechaVacia);
    }

    let mut tareas = HashMap::new();
    for tarea in &registro.plan.tareas {
        if tareas.insert(tarea.id, tarea.rol).is_some() {
            return Err(ErrorEvaluacion::TareaDuplicada(tarea.id));
        }
    }
    let rol_revision = if let Some(revision) = revision {
        match tareas.get(&revision.tarea) {
            Some(rol @ (Rol::Validacion | Rol::Sintesis)) => Some(*rol),
            Some(_) => return Err(ErrorEvaluacion::RevisionInvalida(revision.tarea)),
            None => return Err(ErrorEvaluacion::TareaDesconocida(revision.tarea)),
        }
    } else {
        None
    };

    let mut evidencias = HashMap::new();
    for evidencia in &registro.evidencias {
        if !tareas.contains_key(&evidencia.tarea_origen) {
            return Err(ErrorEvaluacion::TareaDesconocida(evidencia.tarea_origen));
        }
        if evidencias.insert(evidencia.id, evidencia).is_some() {
            return Err(ErrorEvaluacion::EvidenciaDuplicada(evidencia.id));
        }
    }
    let mut resultados_registrados = HashMap::new();
    for resultado in &registro.resultados {
        if !tareas.contains_key(&resultado.tarea) {
            return Err(ErrorEvaluacion::TareaDesconocida(resultado.tarea));
        }
        if resultados_registrados
            .insert(resultado.tarea, resultado)
            .is_some()
        {
            return Err(ErrorEvaluacion::ResultadoDuplicado(resultado.tarea));
        }
        for &id in &resultado.evidencias {
            if buscar_evidencia(&evidencias, id)?.tarea_origen != resultado.tarea {
                return Err(ErrorEvaluacion::EvidenciaDeOtraTarea {
                    evidencia: id,
                    tarea: resultado.tarea,
                });
            }
        }
    }

    let mut limitaciones = revision.map_or_else(Vec::new, |r| r.limitaciones.clone());
    let mut resultados = Vec::with_capacity(tareas.len());
    let mut completadas = 0;
    let mut total_automaticas = 0;
    for tarea in &registro.plan.tareas {
        let automatica = tarea.rol == Rol::Recoleccion
            && !(registro.plan.autonomo
                && matches!(tarea.capacidad, Capacidad::Manual | Capacidad::Exportacion));
        if automatica {
            total_automaticas += 1;
        }
        let resultado = resultados_registrados
            .get(&tarea.id)
            .map(|&r| r.clone())
            .unwrap_or_else(|| {
                if automatica {
                    limitaciones.push(format!(
                        "La {} carece de un resultado registrado.",
                        tarea.id
                    ));
                }
                let mut evidencias_de_tarea: Vec<_> = registro
                    .evidencias
                    .iter()
                    .filter(|evidencia| evidencia.tarea_origen == tarea.id)
                    .map(|evidencia| evidencia.id)
                    .collect();
                evidencias_de_tarea.sort_unstable();
                ResultadoTarea {
                    tarea: tarea.id,
                    estado: EstadoTarea::Pendiente,
                    evidencias: evidencias_de_tarea,
                    capacidad: tarea.capacidad,
                    operacion: None,
                }
            });
        match &resultado.estado {
            EstadoTarea::Completada => {
                if automatica {
                    completadas += 1;
                }
            }
            _ => {}
        }
        resultados.push(resultado);
    }

    let mut hallazgos =
        revision.map_or_else(|| registro.hallazgos.clone(), |r| r.hallazgos.clone());
    let mut correcciones = revision.map_or_else(Vec::new, |r| r.correcciones.clone());
    correcciones.sort_by(|a, b| {
        b.prioridad
            .cmp(&a.prioridad)
            .then(a.descripcion.cmp(&b.descripcion))
    });
    correcciones.dedup();
    for hallazgo in &mut hallazgos {
        if let Validacion::Confirmada { id_evidencia } = hallazgo.validacion {
            hallazgo.evidencias.push(id_evidencia);
        }
        hallazgo.evidencias.sort_unstable();
        hallazgo.evidencias.dedup();
        for &id in &hallazgo.evidencias {
            if buscar_evidencia(&evidencias, id)?.activo != hallazgo.activo {
                return Err(ErrorEvaluacion::EvidenciaDeOtroActivo {
                    evidencia: id,
                    activo: hallazgo.activo.clone(),
                });
            }
        }
    }

    let mut componentes = HashMap::<_, HashSet<_>>::new();
    for atribucion in atribuciones {
        buscar_evidencia(&evidencias, atribucion.evidencia)?;
        componentes
            .entry(atribucion.evidencia)
            .or_default()
            .insert(atribucion.componente);
    }
    let evaluacion_servidor = evaluar_servidor(&hallazgos, &componentes, &mut limitaciones);

    let mut motivos = Vec::new();
    if completadas != total_automaticas {
        motivos.push(format!(
            "Se completaron {completadas} de {total_automaticas} comprobaciones automatizables"
        ));
    }
    if rol_revision != Some(Rol::Sintesis) {
        motivos.push("Falta la síntesis final".to_owned());
        limitaciones
            .push("La evaluación conserva los hallazgos disponibles al momento del cierre.".into());
    }
    let parcial = (!motivos.is_empty()).then(|| motivos.join(". "));
    let mut limitaciones_vistas = HashSet::new();
    limitaciones.retain(|item| limitaciones_vistas.insert(item.clone()));
    let alcance_real = describir_alcance_real(&registro.plan.alcance, &resultados, &hallazgos);
    Ok(Informe {
        observaciones: registro
            .evidencias
            .iter()
            .map(|e| format!("{} · {} · {}", e.id, e.fuente, e.observacion))
            .collect(),
        resumen_ia: None,
        uso_ia: None,
        alcance_real,
        activos_descubiertos: Vec::new(),
        id_ejecucion: registro.plan.id_ejecucion,
        fecha: fecha.to_owned(),
        alcance: registro.plan.alcance.clone(),
        resultados,
        hallazgos,
        evaluacion_servidor,
        limitaciones,
        correcciones,
        parcial,
    })
}

use crate::dominio::es_comprobacion;

fn describir_alcance_real(
    alcance: &crate::dominio::Alcance,
    resultados: &[ResultadoTarea],
    hallazgos: &[Hallazgo],
) -> String {
    let checks: Vec<&ResultadoTarea> = resultados.iter().filter(|r| es_comprobacion(r)).collect();
    let total = checks.len();
    let con_resultados = checks
        .iter()
        .filter(|r| r.estado == EstadoTarea::Completada && !r.evidencias.is_empty())
        .count();
    let sin_resultados = checks
        .iter()
        .filter(|r| r.estado == EstadoTarea::Completada && r.evidencias.is_empty())
        .count();
    let fallidas = checks
        .iter()
        .filter(|r| matches!(r.estado, EstadoTarea::Fallida { .. }))
        .count();
    let mut omitidas_total = 0usize;
    let mut ausentes = 0usize;
    let mut deshabilitadas = 0usize;
    for r in checks
        .iter()
        .filter(|r| matches!(r.estado, EstadoTarea::Omitida { .. }))
    {
        omitidas_total += 1;
        let op = r.operacion.as_ref();
        let motivo = op.and_then(|o| o.motivo.as_deref()).unwrap_or("");
        if op.and_then(|o| o.estado) == Some(EstadoOperacion::Ausente)
            || motivo.contains("Herramienta ausente")
        {
            ausentes += 1;
        } else if motivo.to_lowercase().contains("deshabilitada") {
            deshabilitadas += 1;
        }
    }
    let otras_omitidas = omitidas_total
        .saturating_sub(ausentes)
        .saturating_sub(deshabilitadas);
    let pendientes = checks
        .iter()
        .filter(|r| matches!(r.estado, EstadoTarea::Pendiente | EstadoTarea::EnCurso))
        .count();
    let confirmados = hallazgos
        .iter()
        .filter(|h| matches!(h.validacion, Validacion::Confirmada { .. }))
        .count();
    let pendientes_hallazgo = hallazgos
        .iter()
        .filter(|h| matches!(h.validacion, Validacion::Pendiente { .. }))
        .count();
    format!(
        "Objetivo {}: dominios autorizados [{}], rutas [{}], exclusiones [{}]. \
         Comprobaciones planificadas: {} — {} con resultados, {} ejecutadas sin hallazgos, \
         {} fallidas, {} omitidas ({} herramientas ausentes, {} deshabilitadas, \
         {} por alcance/configuración), {} pendientes. \
         Hallazgos: {} confirmados y {} pendientes de validación. \
         Las comprobaciones solo cubren las operaciones ejecutadas; las herramientas ausentes \
         o no ejecutadas no forman parte de la cobertura efectiva.",
        alcance.objetivo,
        alcance.dominios.join(", "),
        alcance.rutas.join(", "),
        if alcance.exclusiones.is_empty() {
            "ninguna".to_owned()
        } else {
            alcance.exclusiones.join(", ")
        },
        total,
        con_resultados,
        sin_resultados,
        fallidas,
        omitidas_total,
        ausentes,
        deshabilitadas,
        otras_omitidas,
        pendientes,
        confirmados,
        pendientes_hallazgo
    )
}

fn buscar_evidencia<'a>(
    indice: &HashMap<IdEvidencia, &'a Evidencia>,
    id: IdEvidencia,
) -> Result<&'a Evidencia, ErrorEvaluacion> {
    indice
        .get(&id)
        .copied()
        .ok_or(ErrorEvaluacion::EvidenciaAusente(id))
}

fn evaluar_servidor(
    hallazgos: &[Hallazgo],
    atribuciones: &HashMap<IdEvidencia, HashSet<Componente>>,
    limitaciones: &mut Vec<String>,
) -> String {
    let mut conclusiones = Vec::new();
    let mut origen_documentado = false;
    for hallazgo in hallazgos {
        let Validacion::Confirmada { id_evidencia } = hallazgo.validacion else {
            continue;
        };
        let componentes: HashSet<_> = hallazgo
            .evidencias
            .iter()
            .filter_map(|id| atribuciones.get(id))
            .flatten()
            .copied()
            .collect();
        let componente = if componentes.len() == 1 {
            componentes.into_iter().next()
        } else {
            None
        };
        if componente == Some(Componente::ServidorDeOrigen) {
            origen_documentado = true;
        }
        if componente.is_none() {
            limitaciones.push(format!(
                "La atribución a un componente para la {} quedó sin determinar.",
                id_evidencia
            ));
        }
        let componente =
            componente.map_or_else(|| "componente sin atribuir".to_owned(), |c| c.to_string());
        conclusiones.push(format!(
            "{} | {} | {} Impacto documentado: {}. Evidencia: {}.",
            linea(&hallazgo.activo),
            componente,
            linea(&hallazgo.conclusion),
            linea(&hallazgo.impacto),
            referencias(&hallazgo.evidencias)
        ));
    }
    if conclusiones.is_empty() {
        conclusiones.push(
            "La revisión no produjo hallazgos confirmados con la evidencia disponible.".into(),
        );
    }
    if !origen_documentado {
        conclusiones.push("La evidencia disponible es insuficiente para determinar la exposición del servidor de origen.".into());
    }
    conclusiones.join("\n")
}

use crate::dominio::informe::{linea, referencias};
