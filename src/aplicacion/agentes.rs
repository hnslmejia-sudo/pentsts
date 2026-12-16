//! Ejecuta los roles de revisión sobre informes locales y sus evidencias.

use std::collections::HashMap;
use std::{fmt, io};

use crate::dominio::{Evidencia, IdEvidencia, IdTarea, Rol, Tarea};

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

pub(super) fn comprobar_rol(tarea: &Tarea, esperado: Rol) -> Result<(), ErrorAgente> {
    if tarea.rol == esperado {
        Ok(())
    } else {
        Err(ErrorAgente::RolIncorrecto {
            esperado,
            recibido: tarea.rol,
        })
    }
}

pub(super) fn comprobar_dependencia(tarea: &Tarea, id: IdTarea) -> Result<(), ErrorAgente> {
    if tarea.dependencias.contains(&id) {
        Ok(())
    } else {
        Err(ErrorAgente::TareaAjena(id))
    }
}

pub(super) fn comprobar_evidencia(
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

pub use super::analizar::{Analisis, Hipotesis, analizar};
pub use super::recolectar::{recolectar, recolectar_salida};
pub use super::sintetizar::sintetizar;
pub use super::validar::{DecisionAnalista, Revision, RevisionAnalista, validar};
