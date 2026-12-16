//! Construye y presenta un informe defensivo a partir de una ejecución.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::agentes::Revision;
use crate::almacenamiento::RegistroEjecucion;
use crate::dominio::{
    Capacidad, EstadoOperacion, EstadoTarea, Evidencia, Hallazgo, IdEvidencia, IdTarea, Informe,
    ResultadoTarea, Rol, Validacion,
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

fn es_comprobacion(resultado: &ResultadoTarea) -> bool {
    resultado.capacidad != Capacidad::Interno || resultado.operacion.is_some()
}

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

    let mut con_resultados = Vec::new();
    let mut sin_hallazgos = Vec::new();
    let mut fallidas = Vec::new();
    let mut ausentes = Vec::new();
    let mut deshabilitadas = Vec::new();
    let mut omitidas_otras = Vec::new();
    let mut manuales = Vec::new();
    let mut exportacion = Vec::new();
    let mut pendientes = Vec::new();
    let mut agentes_total = 0usize;
    let mut agentes_completadas = 0usize;
    let mut agentes_fallidas = Vec::new();

    for resultado in &informe.resultados {
        if !es_comprobacion(resultado) {
            agentes_total += 1;
            if resultado.estado == EstadoTarea::Completada {
                agentes_completadas += 1;
            } else if let EstadoTarea::Fallida { motivo } = &resultado.estado {
                agentes_fallidas.push(format!(
                    "- {}: fallida — {}",
                    resultado.tarea,
                    motivo_limpio(motivo)
                ));
            }
            continue;
        }
        let op = resultado.operacion.as_ref();
        let herramienta = op
            .map(|o| o.herramienta.clone())
            .unwrap_or_else(|| resultado.tarea.to_string());
        let version = op
            .and_then(|o| o.version.as_deref())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| {
                let corta: String = v.chars().take(70).collect();
                format!(" · versión {corta}")
            })
            .unwrap_or_default();
        let duracion = op
            .map(|o| duracion_texto(o.duracion_ms))
            .unwrap_or_default();
        let sufijo = if duracion.is_empty() {
            format!("{version}")
        } else {
            format!("{version} · {duracion}")
        };
        match &resultado.estado {
            EstadoTarea::Completada if !resultado.evidencias.is_empty() => {
                con_resultados.push(format!(
                    "- {herramienta}: ejecutada con resultados{sufijo} · evidencia: {}",
                    referencias(&resultado.evidencias)
                ));
            }
            EstadoTarea::Completada => {
                sin_hallazgos.push(format!("- {herramienta}: ejecutada sin hallazgos{sufijo}"));
            }
            EstadoTarea::Fallida { motivo } => {
                fallidas.push(format!(
                    "- {herramienta}: FALLIDA — {}{sufijo}",
                    motivo_limpio(motivo)
                ));
            }
            EstadoTarea::Omitida { motivo } => {
                let razon = op
                    .and_then(|o| o.motivo.clone())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| motivo.clone());
                let estado_op = op.and_then(|o| o.estado);
                if resultado.capacidad == Capacidad::Manual
                    || estado_op == Some(EstadoOperacion::Manual)
                {
                    manuales.push(format!(
                        "- {herramienta}: intervención manual — {}",
                        motivo_limpio(&razon)
                    ));
                } else if resultado.capacidad == Capacidad::Exportacion
                    || estado_op == Some(EstadoOperacion::Exportacion)
                {
                    exportacion.push(format!(
                        "- {herramienta}: destino de exportación (no es una comprobación)"
                    ));
                } else if estado_op == Some(EstadoOperacion::Ausente)
                    || razon.to_lowercase().contains("herramienta ausente")
                    || razon.contains("program not found")
                {
                    ausentes.push(format!(
                        "- {herramienta}: herramienta ausente (no incluida en el paquete ni en PATH)"
                    ));
                } else if razon.to_lowercase().contains("deshabilitada") {
                    deshabilitadas
                        .push(format!("- {herramienta}: deshabilitada por configuración"));
                } else {
                    omitidas_otras.push(format!(
                        "- {herramienta}: omitida — {}",
                        motivo_limpio(&razon)
                    ));
                }
            }
            EstadoTarea::Pendiente | EstadoTarea::EnCurso => {
                pendientes.push(format!("- {herramienta}: pendiente"));
            }
        }
    }

    agregar_grupo(&mut lineas, "Ejecutadas con resultados", &con_resultados);
    agregar_grupo(&mut lineas, "Ejecutadas sin hallazgos", &sin_hallazgos);
    agregar_grupo(&mut lineas, "Fallidas", &fallidas);
    agregar_grupo(&mut lineas, "Omitidas: herramienta ausente", &ausentes);
    agregar_grupo(
        &mut lineas,
        "Omitidas: deshabilitadas por configuración",
        &deshabilitadas,
    );
    agregar_grupo(
        &mut lineas,
        "Omitidas por alcance/configuración",
        &omitidas_otras,
    );
    agregar_grupo(&mut lineas, "Intervención manual", &manuales);
    agregar_grupo(&mut lineas, "Destinos de exportación", &exportacion);
    agregar_grupo(&mut lineas, "Pendientes", &pendientes);
    if agentes_total > 0 {
        lineas.push("\nAgentes internos".into());
        lineas.push(format!(
            "- Análisis, validación y síntesis: {agentes_completadas}/{agentes_total} completadas."
        ));
        lineas.extend(agentes_fallidas);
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
                format!("pendiente de validación ({})", motivo_limpio(dato_faltante))
            }
            Validacion::Descartada { motivo } => {
                format!("descartado ({})", motivo_limpio(motivo))
            }
            Validacion::Confirmada { id_evidencia } => format!("confirmado por {id_evidencia}"),
        };
        lineas.push(format!(
            "- {} | {} | {}. Severidad {}. Confianza {:?}. Impacto: {}. Evidencia: {}.",
            linea(&hallazgo.activo),
            linea(&hallazgo.conclusion),
            validacion,
            hallazgo.severidad,
            hallazgo.confianza,
            motivo_limpio(&hallazgo.impacto),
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
        lineas.push("\nActivos descubiertos (inventario, no vulnerabilidades)".into());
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

/// Representación en Markdown determinista del informe, pensada para guardarse
/// en disco. No incluye el resumen ni el consumo de OpenCode.
pub fn presentar_informe_markdown(informe: &Informe) -> String {
    let estado = informe.parcial.as_ref().map_or_else(
        || "completo".to_owned(),
        |motivo| format!("parcial. {}", linea(motivo)),
    );
    let mut md = vec![
        "# Informe de pentsts".into(),
        String::new(),
        format!("- **Ejecución:** `{}`", informe.id_ejecucion),
        format!("- **Fecha:** {}", linea(&informe.fecha)),
        format!("- **Objetivo:** {}", linea(&informe.alcance.objetivo)),
        format!("- **Estado:** {estado}"),
        String::new(),
        "## Alcance autorizado".into(),
        String::new(),
        format!(
            "- **Dominios autorizados:** {}",
            linea(&informe.alcance.dominios.join(", "))
        ),
        format!(
            "- **Rutas autorizadas:** {}",
            linea(&informe.alcance.rutas.join(", "))
        ),
        format!(
            "- **Exclusiones:** {}",
            if informe.alcance.exclusiones.is_empty() {
                "ninguna".to_owned()
            } else {
                linea(&informe.alcance.exclusiones.join(", "))
            }
        ),
        String::new(),
        "## Alcance real".into(),
        String::new(),
        linea(&informe.alcance_real),
        String::new(),
    ];
    if let Some(texto) = &informe.resumen_ia {
        md.push("## Resumen de OpenCode (análisis complementario sujeto a validación)".into());
        md.push(String::new());
        md.push("_Resumen generado por OpenCode a partir de las evidencias. No sustituye al informe determinista ni confirma hallazgos por sí solo._".into());
        md.push(String::new());
        for linea_resumen in texto.lines() {
            md.push(linea(linea_resumen));
        }
        if let Some(uso) = informe.uso_ia {
            md.push(String::new());
            md.push(format!(
                "_Consumo OpenCode: {} tokens de entrada, {} de salida._",
                uso.input_tokens, uso.output_tokens
            ));
        }
        md.push(String::new());
    }
    md.push("## Cobertura".into());

    let mut con_resultados = Vec::new();
    let mut sin_hallazgos = Vec::new();
    let mut fallidas = Vec::new();
    let mut ausentes = Vec::new();
    let mut deshabilitadas = Vec::new();
    let mut omitidas_otras = Vec::new();
    let mut manuales = Vec::new();
    let mut exportacion = Vec::new();
    let mut pendientes = Vec::new();
    let mut agentes_total = 0usize;
    let mut agentes_completadas = 0usize;
    let mut agentes_fallidas = Vec::new();

    for resultado in &informe.resultados {
        if !es_comprobacion(resultado) {
            agentes_total += 1;
            if resultado.estado == EstadoTarea::Completada {
                agentes_completadas += 1;
            } else if let EstadoTarea::Fallida { motivo } = &resultado.estado {
                agentes_fallidas.push(format!(
                    "- {}: fallida — {}",
                    resultado.tarea,
                    motivo_limpio(motivo)
                ));
            }
            continue;
        }
        let op = resultado.operacion.as_ref();
        let herramienta = op
            .map(|o| o.herramienta.clone())
            .unwrap_or_else(|| resultado.tarea.to_string());
        let version = op
            .and_then(|o| o.version.as_deref())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| {
                let corta: String = v.chars().take(70).collect();
                format!(" · versión {corta}")
            })
            .unwrap_or_default();
        let duracion = op
            .map(|o| duracion_texto(o.duracion_ms))
            .unwrap_or_default();
        let sufijo = if duracion.is_empty() {
            format!("{version}")
        } else {
            format!("{version} · {duracion}")
        };
        match &resultado.estado {
            EstadoTarea::Completada if !resultado.evidencias.is_empty() => {
                con_resultados.push(format!(
                    "- {herramienta}: ejecutada con resultados{sufijo} · evidencia: {}",
                    referencias(&resultado.evidencias)
                ));
            }
            EstadoTarea::Completada => {
                sin_hallazgos.push(format!("- {herramienta}: ejecutada sin hallazgos{sufijo}"));
            }
            EstadoTarea::Fallida { motivo } => {
                fallidas.push(format!(
                    "- {herramienta}: FALLIDA — {}{sufijo}",
                    motivo_limpio(motivo)
                ));
            }
            EstadoTarea::Omitida { motivo } => {
                let razon = op
                    .and_then(|o| o.motivo.clone())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| motivo.clone());
                let estado_op = op.and_then(|o| o.estado);
                if resultado.capacidad == Capacidad::Manual
                    || estado_op == Some(EstadoOperacion::Manual)
                {
                    manuales.push(format!(
                        "- {herramienta}: intervención manual — {}",
                        motivo_limpio(&razon)
                    ));
                } else if resultado.capacidad == Capacidad::Exportacion
                    || estado_op == Some(EstadoOperacion::Exportacion)
                {
                    exportacion.push(format!(
                        "- {herramienta}: destino de exportación (no es una comprobación)"
                    ));
                } else if estado_op == Some(EstadoOperacion::Ausente)
                    || razon.to_lowercase().contains("herramienta ausente")
                    || razon.contains("program not found")
                {
                    ausentes.push(format!(
                        "- {herramienta}: herramienta ausente (no incluida en el paquete ni en PATH)"
                    ));
                } else if razon.to_lowercase().contains("deshabilitada") {
                    deshabilitadas
                        .push(format!("- {herramienta}: deshabilitada por configuración"));
                } else {
                    omitidas_otras.push(format!(
                        "- {herramienta}: omitida — {}",
                        motivo_limpio(&razon)
                    ));
                }
            }
            EstadoTarea::Pendiente | EstadoTarea::EnCurso => {
                pendientes.push(format!("- {herramienta}: pendiente"));
            }
        }
    }

    agregar_grupo_md(&mut md, "### Ejecutadas con resultados", &con_resultados);
    agregar_grupo_md(&mut md, "### Ejecutadas sin hallazgos", &sin_hallazgos);
    agregar_grupo_md(&mut md, "### Fallidas", &fallidas);
    agregar_grupo_md(&mut md, "### Omitidas: herramienta ausente", &ausentes);
    agregar_grupo_md(
        &mut md,
        "### Omitidas: deshabilitadas por configuración",
        &deshabilitadas,
    );
    agregar_grupo_md(
        &mut md,
        "### Omitidas por alcance/configuración",
        &omitidas_otras,
    );
    agregar_grupo_md(&mut md, "### Intervención manual", &manuales);
    agregar_grupo_md(&mut md, "### Destinos de exportación", &exportacion);
    agregar_grupo_md(&mut md, "### Pendientes", &pendientes);
    if agentes_total > 0 {
        md.push(String::new());
        md.push("### Agentes internos".into());
        md.push(String::new());
        md.push(format!(
            "- Análisis, validación y síntesis: {agentes_completadas}/{agentes_total} completadas."
        ));
        md.extend(agentes_fallidas);
    }

    if !informe.observaciones.is_empty() {
        md.push(String::new());
        md.push("## Evidencias".into());
        md.push(String::new());
        md.extend(
            informe
                .observaciones
                .iter()
                .map(|texto| format!("- {}", linea(texto))),
        );
    }

    md.push(String::new());
    md.push("## Hallazgos".into());
    md.push(String::new());
    if informe.hallazgos.is_empty() {
        md.push("- No hay hallazgos registrados.".into());
    }
    for hallazgo in &informe.hallazgos {
        let validacion = match &hallazgo.validacion {
            Validacion::Pendiente { dato_faltante } => {
                format!("pendiente de validación ({})", motivo_limpio(dato_faltante))
            }
            Validacion::Descartada { motivo } => {
                format!("descartado ({})", motivo_limpio(motivo))
            }
            Validacion::Confirmada { id_evidencia } => {
                format!("confirmado por {id_evidencia}")
            }
        };
        md.push(format!("- **Activo:** {}", linea(&hallazgo.activo)));
        md.push(format!(
            "  - **Conclusión:** {}",
            linea(&hallazgo.conclusion)
        ));
        md.push(format!("  - **Validación:** {validacion}"));
        md.push(format!(
            "  - **Severidad:** {} · **Confianza:** {:?}",
            hallazgo.severidad, hallazgo.confianza
        ));
        md.push(format!(
            "  - **Impacto:** {}",
            motivo_limpio(&hallazgo.impacto)
        ));
        md.push(format!(
            "  - **Evidencias:** {}",
            referencias(&hallazgo.evidencias)
        ));
    }

    md.push(String::new());
    md.push("## Evaluación del servidor".into());
    md.push(String::new());
    let lineas_evaluacion: Vec<String> = informe.evaluacion_servidor.lines().map(linea).collect();
    md.push(lineas_evaluacion.join("\n\n"));

    md.push(String::new());
    md.push("## Limitaciones".into());
    md.push(String::new());
    if informe.limitaciones.is_empty() {
        md.push("- Ninguna registrada.".into());
    } else {
        md.extend(
            informe
                .limitaciones
                .iter()
                .map(|item| format!("- {}", linea(item))),
        );
    }

    md.push(String::new());
    md.push("## Correcciones priorizadas".into());
    md.push(String::new());
    if informe.correcciones.is_empty() {
        md.push("- No hay correcciones registradas.".into());
    } else {
        md.extend(informe.correcciones.iter().map(|item| {
            format!(
                "- **Prioridad {:?}:** {}",
                item.prioridad,
                linea(&item.descripcion)
            )
        }));
    }

    if !informe.activos_descubiertos.is_empty() {
        md.push(String::new());
        md.push("## Activos descubiertos (inventario, no vulnerabilidades)".into());
        md.push(String::new());
        md.extend(
            informe
                .activos_descubiertos
                .iter()
                .map(|activo| format!("- {}", linea(activo))),
        );
    }

    md.push(String::new());
    md.push("---".into());
    md.push(String::new());
    md.push("_Informe generado por pentsts. Los hallazgos de escáneres quedan pendientes de validación y no constituyen vulnerabilidades confirmadas._".into());
    md.push(String::new());
    md.join("\n")
}

fn agregar_grupo_md(lineas: &mut Vec<String>, titulo: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    lineas.push(String::new());
    lineas.push(titulo.to_owned());
    lineas.push(String::new());
    lineas.extend(items.iter().cloned());
}

fn agregar_grupo(lineas: &mut Vec<String>, titulo: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    lineas.push(format!("\n{titulo}"));
    lineas.extend(items.iter().cloned());
}

fn duracion_texto(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

fn motivo_limpio(texto: &str) -> String {
    linea(texto).trim().trim_end_matches('.').trim().to_owned()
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

fn linea(texto: &str) -> String {
    texto
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
