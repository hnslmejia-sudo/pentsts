//! Ejecuta los roles de revisión sobre informes locales y sus evidencias.

use std::collections::{BTreeSet, HashMap};
use std::{fmt, io};

use crate::dominio::{
    Confianza, Correccion, Evidencia, Hallazgo, IdEvidencia, IdTarea, Rol, Severidad, Tarea,
    Validacion,
};
use crate::herramientas::{self, FuenteLocal, ResumenFuente};

#[derive(Debug)]
pub enum ErrorAgente {
    RolIncorrecto { esperado: Rol, recibido: Rol },
    ImportacionAusente,
    Fuente(io::Error),
    TareaAjena(IdTarea),
    EvidenciaAusente(IdEvidencia),
    EvidenciaDuplicada(IdEvidencia),
    EvidenciaDeOtroActivo(IdEvidencia),
    RevisionSinHipotesis(IdEvidencia),
    RevisionDuplicada(IdEvidencia),
    RevisionIncompleta(IdEvidencia),
}

impl fmt::Display for ErrorAgente {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RolIncorrecto { esperado, recibido } => {
                write!(
                    f,
                    "La operación requiere el rol {esperado:?}, se recibió {recibido:?}"
                )
            }
            Self::ImportacionAusente => f.write_str("La tarea carece de datos de importación"),
            Self::Fuente(causa) => write!(f, "No se pudo importar la fuente: {causa}"),
            Self::TareaAjena(id) => write!(f, "{id} está fuera de las dependencias de la tarea"),
            Self::EvidenciaAusente(id) => write!(f, "Falta la {id}"),
            Self::EvidenciaDuplicada(id) => write!(f, "Se recibió más de una entrada con ID {id}"),
            Self::EvidenciaDeOtroActivo(id) => write!(f, "La {id} corresponde a otro activo"),
            Self::RevisionSinHipotesis(id) => write!(f, "La revisión de {id} carece de hipótesis"),
            Self::RevisionDuplicada(id) => write!(f, "Se recibieron dos revisiones para {id}"),
            Self::RevisionIncompleta(id) => write!(f, "La revisión de {id} tiene campos vacíos"),
        }
    }
}

impl std::error::Error for ErrorAgente {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fuente(causa) => Some(causa),
            _ => None,
        }
    }
}

/// Lee una fuente ya abierta por el llamador. Usa la herramienta y el activo del plan.
pub fn recolectar<R: io::Read>(
    tarea: &Tarea,
    referencia: &str,
    contenido: R,
    id: IdEvidencia,
    fecha: &str,
    max_muestra: usize,
) -> Result<ResumenFuente, ErrorAgente> {
    comprobar_rol(tarea, Rol::Recoleccion)?;
    let importacion = tarea
        .importacion
        .as_ref()
        .ok_or(ErrorAgente::ImportacionAusente)?;
    herramientas::importar(
        tarea,
        FuenteLocal {
            herramienta: &importacion.herramienta,
            referencia,
            contenido,
        },
        &importacion.activo,
        id,
        fecha,
        max_muestra,
    )
    .map_err(ErrorAgente::Fuente)
}

/// Igual que [`recolectar`], pero permite resumir salidas textuales de una
/// herramienta CLI cuando su formato estructurado no se reconoce.
pub fn recolectar_salida<R: io::Read>(
    tarea: &Tarea,
    referencia: &str,
    contenido: R,
    id: IdEvidencia,
    fecha: &str,
    max_muestra: usize,
) -> Result<ResumenFuente, ErrorAgente> {
    comprobar_rol(tarea, Rol::Recoleccion)?;
    let importacion = tarea
        .importacion
        .as_ref()
        .ok_or(ErrorAgente::ImportacionAusente)?;
    herramientas::importar_con_fallback(
        tarea,
        FuenteLocal {
            herramienta: &importacion.herramienta,
            referencia,
            contenido,
        },
        &importacion.activo,
        id,
        fecha,
        max_muestra,
        true,
    )
    .map_err(ErrorAgente::Fuente)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Hipotesis {
    pub origen: IdEvidencia,
    pub activo: String,
    pub planteamiento: String,
    pub severidad: Severidad,
}

fn severidad_observacion(fuente: &str, texto: &str) -> Severidad {
    let t = texto.to_ascii_lowercase();
    if t.contains("severidad declarada: critical") || t.contains("severidad declarada: high") {
        return Severidad::Alta;
    }
    if t.contains("severidad declarada: medium") {
        return Severidad::Media;
    }
    if t.contains("severidad declarada: low") || t.contains("severidad declarada: info") {
        return Severidad::Baja;
    }
    if t.contains("riesgo 3") {
        return Severidad::Alta;
    }
    if t.contains("riesgo 2") {
        return Severidad::Media;
    }
    if t.contains("riesgo 1") || t.contains("riesgo 0") {
        return Severidad::Baja;
    }
    if fuente == "http-head" || fuente == "testssl.sh" {
        return Severidad::Media;
    }
    Severidad::Media
}

#[derive(Debug, PartialEq, Eq)]
pub struct Analisis {
    pub tarea: IdTarea,
    pub hipotesis: Vec<Hipotesis>,
    pub limitaciones: Vec<String>,
}

/// Los inventarios quedan como evidencia de contexto. Una fuente que reporta
/// problemas puede originar una hipótesis de revisión por informe.
pub fn analizar(tarea: &Tarea, fuentes: &[ResumenFuente]) -> Result<Analisis, ErrorAgente> {
    comprobar_rol(tarea, Rol::Analisis)?;
    let mut registrados = BTreeSet::new();
    let mut hipotesis = Vec::new();
    let mut limitaciones = Vec::new();

    for fuente in fuentes {
        let evidencia = &fuente.evidencia;
        comprobar_dependencia(tarea, evidencia.tarea_origen)?;
        if !registrados.insert(evidencia.id) {
            return Err(ErrorAgente::EvidenciaDuplicada(evidencia.id));
        }
        if fuente.observaciones_unicas == 0 {
            continue;
        }
        if fuente.incluidas == 0 {
            limitaciones.push(format!(
                "La {} tiene observaciones, pero el resumen carece de extracto.",
                evidencia.id
            ));
            continue;
        }
        if evidencia.fuente == "http-head" && evidencia.observacion.contains("HSTS ausente") {
            hipotesis.push(Hipotesis {
                origen: evidencia.id,
                activo: evidencia.activo.clone(),
                planteamiento: "La respuesta HTTPS consultada carece de Strict-Transport-Security. Revisar la política HSTS del sitio.".into(),
                severidad: Severidad::Media,
            });
        }
        if matches!(
            evidencia.fuente.as_str(),
            "testssl.sh"
                | "zap-pasivo"
                | "zap-activo"
                | "nikto"
                | "nuclei"
                | "burp-community"
                | "burp-repeater"
                | "sqlmap"
                | "metasploit"
        ) {
            let planteamiento = if evidencia.fuente == "nuclei" {
                let observacion: String = evidencia.observacion.chars().take(400).collect();
                format!(
                    "Posible hallazgo detectado por nuclei: {observacion}. Requiere validación manual."
                )
            } else {
                format!(
                    "Revisar las observaciones declaradas por {} en {}.",
                    evidencia.fuente, evidencia.id
                )
            };
            hipotesis.push(Hipotesis {
                origen: evidencia.id,
                activo: evidencia.activo.clone(),
                planteamiento,
                severidad: severidad_observacion(&evidencia.fuente, &evidencia.observacion),
            });
        }
    }
    Ok(Analisis {
        tarea: tarea.id,
        hipotesis,
        limitaciones,
    })
}

/// Decisión proporcionada por quien revisó las observaciones y su respaldo.
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionAnalista {
    pub origen: IdEvidencia,
    pub decision: DecisionAnalista,
}

#[derive(Clone, serde::Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case", deny_unknown_fields)]
pub enum DecisionAnalista {
    Confirmar {
        respaldo: IdEvidencia,
        conclusion: String,
        impacto: String,
        confianza: Confianza,
        #[serde(default)]
        severidad: Option<Severidad>,
        correccion: Option<Correccion>,
    },
    Descartar {
        motivo: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Revision {
    pub tarea: IdTarea,
    pub hallazgos: Vec<Hallazgo>,
    pub correcciones: Vec<Correccion>,
    pub limitaciones: Vec<String>,
}

/// Contrasta referencias con las evidencias de las dependencias. La valoración
/// de respaldo la aporta el analista. Una hipótesis sin decisión queda pendiente.
pub fn validar(
    tarea: &Tarea,
    analisis: &Analisis,
    evidencias: &[Evidencia],
    revisiones: &[RevisionAnalista],
) -> Result<Revision, ErrorAgente> {
    comprobar_rol(tarea, Rol::Validacion)?;
    comprobar_dependencia(tarea, analisis.tarea)?;
    let mut indice = HashMap::new();
    for evidencia in evidencias {
        comprobar_dependencia(tarea, evidencia.tarea_origen)?;
        if indice.insert(evidencia.id, evidencia).is_some() {
            return Err(ErrorAgente::EvidenciaDuplicada(evidencia.id));
        }
    }
    let mut decisiones = HashMap::new();
    for revision in revisiones {
        if decisiones
            .insert(revision.origen, &revision.decision)
            .is_some()
        {
            return Err(ErrorAgente::RevisionDuplicada(revision.origen));
        }
    }
    let mut origenes = BTreeSet::new();
    let mut salida = Revision {
        tarea: tarea.id,
        hallazgos: Vec::new(),
        correcciones: Vec::new(),
        limitaciones: analisis.limitaciones.clone(),
    };
    for hipotesis in &analisis.hipotesis {
        if !origenes.insert(hipotesis.origen) {
            return Err(ErrorAgente::EvidenciaDuplicada(hipotesis.origen));
        }
        comprobar_evidencia(&indice, hipotesis.origen, &hipotesis.activo)?;
        let mut hallazgo = Hallazgo {
            activo: hipotesis.activo.clone(),
            conclusion: hipotesis.planteamiento.clone(),
            validacion: Validacion::Pendiente {
                dato_faltante:
                    "Revisión del analista y referencia a la evidencia que sustenta su decisión."
                        .into(),
            },
            confianza: Confianza::Baja,
            severidad: hipotesis.severidad,
            impacto: "Impacto pendiente de evaluación.".into(),
            evidencias: vec![hipotesis.origen],
        };
        match decisiones.remove(&hipotesis.origen) {
            Some(DecisionAnalista::Confirmar {
                respaldo,
                conclusion,
                impacto,
                confianza,
                severidad,
                correccion,
            }) => {
                if conclusion.trim().is_empty()
                    || impacto.trim().is_empty()
                    || correccion
                        .as_ref()
                        .is_some_and(|c| c.descripcion.trim().is_empty())
                {
                    return Err(ErrorAgente::RevisionIncompleta(hipotesis.origen));
                }
                comprobar_evidencia(&indice, *respaldo, &hipotesis.activo)?;
                hallazgo.conclusion = conclusion.trim().to_owned();
                hallazgo.impacto = impacto.trim().to_owned();
                hallazgo.confianza = *confianza;
                hallazgo.severidad = severidad.unwrap_or(hipotesis.severidad);
                hallazgo.validacion = Validacion::Confirmada {
                    id_evidencia: *respaldo,
                };
                if *respaldo != hipotesis.origen {
                    hallazgo.evidencias.push(*respaldo);
                }
                if let Some(correccion) = correccion {
                    salida.correcciones.push(correccion.clone());
                }
            }
            Some(DecisionAnalista::Descartar { motivo }) => {
                if motivo.trim().is_empty() {
                    return Err(ErrorAgente::RevisionIncompleta(hipotesis.origen));
                }
                hallazgo.validacion = Validacion::Descartada {
                    motivo: motivo.trim().to_owned(),
                };
                hallazgo.impacto = "El impacto planteado quedó descartado por el analista.".into();
            }
            None => {}
        }
        salida.hallazgos.push(hallazgo);
    }
    if let Some(id) = decisiones.keys().min() {
        return Err(ErrorAgente::RevisionSinHipotesis(*id));
    }
    Ok(salida)
}

/// Agrupa hallazgos equivalentes preservando los identificadores que los sustentan.
pub fn sintetizar(tarea: &Tarea, revision: &Revision) -> Result<Revision, ErrorAgente> {
    comprobar_rol(tarea, Rol::Sintesis)?;
    comprobar_dependencia(tarea, revision.tarea)?;
    let mut hallazgos: Vec<Hallazgo> = Vec::new();
    for hallazgo in &revision.hallazgos {
        let equivalente = hallazgos.iter_mut().find(|otro| {
            otro.activo == hallazgo.activo
                && otro.conclusion == hallazgo.conclusion
                && otro.impacto == hallazgo.impacto
                && otro.confianza == hallazgo.confianza
                && otro.severidad == hallazgo.severidad
                && (otro.validacion == hallazgo.validacion
                    || matches!(
                        (&otro.validacion, &hallazgo.validacion),
                        (Validacion::Confirmada { .. }, Validacion::Confirmada { .. })
                    ))
        });
        let agrupado = if let Some(otro) = equivalente {
            otro.evidencias.extend_from_slice(&hallazgo.evidencias);
            otro
        } else {
            let indice = hallazgos.len();
            hallazgos.push(hallazgo.clone());
            &mut hallazgos[indice]
        };
        if let Validacion::Confirmada { id_evidencia } = hallazgo.validacion {
            agrupado.evidencias.push(id_evidencia);
        }
    }
    for hallazgo in &mut hallazgos {
        hallazgo.evidencias.sort_unstable();
        hallazgo.evidencias.dedup();
    }
    let mut correcciones = revision.correcciones.clone();
    correcciones.sort_by(|a, b| {
        b.prioridad
            .cmp(&a.prioridad)
            .then(a.descripcion.cmp(&b.descripcion))
    });
    correcciones.dedup();
    let mut limitaciones = revision.limitaciones.clone();
    limitaciones.sort();
    limitaciones.dedup();
    Ok(Revision {
        tarea: tarea.id,
        hallazgos,
        correcciones,
        limitaciones,
    })
}

fn comprobar_rol(tarea: &Tarea, esperado: Rol) -> Result<(), ErrorAgente> {
    if tarea.rol == esperado {
        Ok(())
    } else {
        Err(ErrorAgente::RolIncorrecto {
            esperado,
            recibido: tarea.rol,
        })
    }
}

fn comprobar_dependencia(tarea: &Tarea, id: IdTarea) -> Result<(), ErrorAgente> {
    if tarea.dependencias.contains(&id) {
        Ok(())
    } else {
        Err(ErrorAgente::TareaAjena(id))
    }
}

fn comprobar_evidencia(
    indice: &HashMap<IdEvidencia, &Evidencia>,
    id: IdEvidencia,
    activo: &str,
) -> Result<(), ErrorAgente> {
    let evidencia = indice.get(&id).ok_or(ErrorAgente::EvidenciaAusente(id))?;
    if evidencia.activo != activo {
        return Err(ErrorAgente::EvidenciaDeOtroActivo(id));
    }
    Ok(())
}
