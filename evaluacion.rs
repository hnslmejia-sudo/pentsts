//! Construye y presenta un informe defensivo a partir de una ejecución.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::agentes::Revision;
use crate::almacenamiento::RegistroEjecucion;
use crate::dominio::{
    Capacidad, EstadoTarea, Evidencia, Hallazgo, IdEvidencia, IdTarea, Informe, ResultadoTarea,
    Rol, Validacion,
};

/// Componente identificado por el analista a partir del contexto de despliegue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Componente {
    AplicacionPublica,
    ProxyOCdn,
    ServidorDeOrigen,
}

impl fmt::Display for Componente {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AplicacionPublica => "aplicación pública",
            Self::ProxyOCdn => "proxy o CDN",
            Self::ServidorDeOrigen => "servidor de origen",
        })
    }
}

/// Atribución documentada. Se aplica cuando un hallazgo confirmado cita esa evidencia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Atribucion {
    pub evidencia: IdEvidencia,
    pub componente: Componente,
}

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
        let automatica = !(registro.plan.autonomo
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
            estado if automatica => {
                limitaciones.push(format!("{} quedó {}.", tarea.id, estado_en_texto(estado)));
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
            "Se completaron {completadas} de {total_automaticas} tareas automatizables"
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
    let activos_descubiertos = limitaciones
        .iter()
        .filter_map(|l| l.strip_prefix("Activo descubierto: "))
        .map(str::to_owned)
        .collect();
    Ok(Informe {
        observaciones: registro
            .evidencias
            .iter()
            .map(|e| format!("{} · {} · {}", e.id, e.fuente, e.observacion))
            .collect(),
        resumen_ia: None,
        uso_ia: None,
        alcance_real,
        activos_descubiertos,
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

fn describir_alcance_real(
    alcance: &crate::dominio::Alcance,
    resultados: &[ResultadoTarea],
    hallazgos: &[Hallazgo],
) -> String {
    let total = resultados.len();
    let completadas = resultados
        .iter()
        .filter(|r| r.estado == EstadoTarea::Completada)
        .count();
    let omitidas = resultados
        .iter()
        .filter(|r| matches!(r.estado, EstadoTarea::Omitida { .. }))
        .count();
    let fallidas = resultados
        .iter()
        .filter(|r| matches!(r.estado, EstadoTarea::Fallida { .. }))
        .count();
    let pendientes = resultados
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
         Se planificaron {} tareas: {} completadas, {} fallidas, {} omitidas y {} pendientes. \
         Hallazgos: {} confirmados y {} pendientes de validación. \
         Las comprobaciones solo cubren las operaciones ejecutadas; las herramientas manuales, \
         ausentes o omitidas no forman parte de la cobertura efectiva.",
        alcance.objetivo,
        alcance.dominios.join(", "),
        alcance.rutas.join(", "),
        if alcance.exclusiones.is_empty() {
            "ninguna".to_owned()
        } else {
            alcance.exclusiones.join(", ")
        },
        total,
        completadas,
        fallidas,
        omitidas,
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

/// Representación legible del mismo informe que se puede guardar en el registro.
pub fn presentar_informe(informe: &Informe) -> String {
    let mut lineas = vec![
        format!("Informe de {}", informe.id_ejecucion),
        format!("Fecha: {}", linea(&informe.fecha)),
        format!("Objetivo: {}", linea(&informe.alcance.objetivo)),
        format!(
            "Dominios autorizados: {}",
            linea(&informe.alcance.dominios.join(", "))
        ),
        format!(
            "Rutas autorizadas: {}",
            linea(&informe.alcance.rutas.join(", "))
        ),
        format!(
            "Exclusiones: {}",
            linea(&informe.alcance.exclusiones.join(", "))
        ),
        informe.parcial.as_ref().map_or_else(
            || "Estado: completo".into(),
            |motivo| format!("Estado: parcial. {}", linea(motivo)),
        ),
        format!("Alcance real: {}", linea(&informe.alcance_real)),
        "\nCobertura".into(),
    ];
    for resultado in &informe.resultados {
        let mut detalle = format!(
            "- {} [{}]: {}. Evidencia: {}.",
            resultado.tarea,
            resultado.capacidad,
            estado_en_texto(&resultado.estado),
            referencias(&resultado.evidencias)
        );
        if let Some(op) = &resultado.operacion {
            detalle.push_str(&format!(
                " Operación {}: {} (herramienta {}, versión {}, duración {} ms, código de salida {}).",
                op.herramienta,
                op.estado.map(|e| e.to_string()).unwrap_or_else(|| "sin estado".into()),
                op.herramienta,
                op.version.as_deref().unwrap_or("desconocida"),
                op.duracion_ms,
                op.codigo_salida.map(|c| c.to_string()).unwrap_or_else(|| "ninguno".into())
            ));
            if !op.argumentos.is_empty() {
                detalle.push_str(&format!(
                    " Argumentos: {}.",
                    linea(&op.argumentos.join(" "))
                ));
            }
            if let Some(motivo) = &op.motivo {
                detalle.push_str(&format!(" Motivo: {}.", linea(motivo)));
            }
            if let Some(stdout) = &op.stdout {
                detalle.push_str(&format!(" stdout: {stdout} ({} bytes).", op.stdout_bytes));
            }
            if let Some(stderr) = &op.stderr {
                detalle.push_str(&format!(" stderr: {stderr} ({} bytes).", op.stderr_bytes));
            }
        }
        lineas.push(detalle);
    }
    if !informe.observaciones.is_empty() {
        lineas.push("\nEvidencias".into());
        lineas.extend(informe.observaciones.iter().map(|texto| linea(texto)));
    }
    lineas.push("\nHallazgos".into());
    if informe.hallazgos.is_empty() {
        lineas.push("- No hay hallazgos registrados.".into());
    }
    for hallazgo in &informe.hallazgos {
        let validacion = match &hallazgo.validacion {
            Validacion::Pendiente { dato_faltante } => {
                format!("pendiente. {}", linea(dato_faltante))
            }
            Validacion::Descartada { motivo } => format!("descartado. {}", linea(motivo)),
            Validacion::Confirmada { id_evidencia } => format!("confirmado por {id_evidencia}"),
        };
        lineas.push(format!(
            "- {} | {} | {}. Severidad {}. Confianza {:?}. Impacto: {}. Evidencia: {}.",
            linea(&hallazgo.activo),
            linea(&hallazgo.conclusion),
            validacion,
            hallazgo.severidad,
            hallazgo.confianza,
            linea(&hallazgo.impacto),
            referencias(&hallazgo.evidencias)
        ));
    }
    lineas.push("\nEvaluación del servidor".into());
    lineas.extend(informe.evaluacion_servidor.lines().map(linea));
    lineas.push("\nLimitaciones".into());
    if informe.limitaciones.is_empty() {
        lineas.push("- Ninguna registrada.".into());
    }
    lineas.extend(
        informe
            .limitaciones
            .iter()
            .map(|item| format!("- {}", linea(item))),
    );
    lineas.push("\nCorrecciones priorizadas".into());
    if informe.correcciones.is_empty() {
        lineas.push("- No hay correcciones registradas.".into());
    }
    lineas.extend(informe.correcciones.iter().map(|item| {
        format!(
            "- Prioridad {:?}. {}",
            item.prioridad,
            linea(&item.descripcion)
        )
    }));
    if !informe.activos_descubiertos.is_empty() {
        lineas.push("\nActivos descubiertos".into());
        lineas.extend(
            informe
                .activos_descubiertos
                .iter()
                .map(|a| format!("- {}", linea(a))),
        );
    }
    if let Some(texto) = &informe.resumen_ia {
        lineas.push(format!(
            "\nResumen de OpenCode (análisis complementario sujeto a validación)\n{}",
            linea(texto)
        ));
    }
    if let Some(uso) = informe.uso_ia {
        lineas.push(format!(
            "Consumo OpenCode: {} tokens de entrada, {} de salida.",
            uso.input_tokens, uso.output_tokens
        ));
    }
    lineas.join("\n")
}

fn referencias(ids: &[IdEvidencia]) -> String {
    if ids.is_empty() {
        return "ninguna registrada".into();
    }
    ids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn estado_en_texto(estado: &EstadoTarea) -> String {
    match estado {
        EstadoTarea::Pendiente => "pendiente".into(),
        EstadoTarea::EnCurso => "en curso".into(),
        EstadoTarea::Completada => "completada".into(),
        EstadoTarea::Fallida { motivo } => format!("fallida. {}", linea(motivo)),
        EstadoTarea::Omitida { motivo } => format!("omitida. {}", linea(motivo)),
    }
}

fn linea(texto: &str) -> String {
    texto
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
