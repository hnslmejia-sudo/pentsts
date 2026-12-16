use super::agentes::{ErrorAgente, comprobar_dependencia, comprobar_rol};
use super::validar::Revision;
use crate::dominio::{Hallazgo, Rol, Tarea, Validacion};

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
