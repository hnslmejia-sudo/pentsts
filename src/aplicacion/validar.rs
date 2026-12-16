use super::agentes::{ErrorAgente, comprobar_dependencia, comprobar_evidencia, comprobar_rol};
use super::analizar::Analisis;
use crate::dominio::{
    Confianza, Correccion, Evidencia, Hallazgo, IdEvidencia, IdTarea, Rol, Severidad, Tarea,
    Validacion,
};
use std::collections::{BTreeSet, HashMap};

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
