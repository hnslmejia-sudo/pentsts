use super::*;

/// Severidad declarada o estimada de un hallazgo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Severidad {
    Critica,
    Alta,
    Media,
    Baja,
    #[default]
    Informativa,
}

impl fmt::Display for Severidad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Critica => "Crítica",
            Self::Alta => "Alta",
            Self::Media => "Media",
            Self::Baja => "Baja",
            Self::Informativa => "Informativa",
        })
    }
}

/// Estado de validación de una hipótesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Validacion {
    /// Falta información para concluir.
    Pendiente {
        /// Dato necesario para completar la validación.
        dato_faltante: String,
    },
    /// La evidencia no respalda la hipótesis.
    Descartada {
        /// Motivo por el que se descarta.
        motivo: String,
    },
    /// La evidencia confirma la hipótesis.
    Confirmada {
        /// Evidencia que sustenta la confirmación.
        id_evidencia: IdEvidencia,
    },
}

/// Grado de confianza en un hallazgo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Confianza {
    Baja,
    Media,
    Alta,
}

/// Conclusión de seguridad sustentada en la validación de una hipótesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hallazgo {
    /// Resultado de validar la hipótesis.
    pub validacion: Validacion,
    /// Observaciones relacionadas y, cuando corresponde, evidencia de respaldo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidencias: Vec<IdEvidencia>,
    /// Conclusión de seguridad formulada.
    pub conclusion: String,
    /// Activo afectado por el hallazgo.
    pub activo: String,
    /// Nivel de confianza en la conclusión.
    pub confianza: Confianza,
    /// Severidad estimada o declarada por la fuente.
    #[serde(default)]
    pub severidad: Severidad,
    /// Impacto justificado del hallazgo.
    pub impacto: String,
}

/// Prioridad de una corrección propuesta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Prioridad {
    Baja,
    Media,
    Alta,
}

/// Corrección priorizada incluida en el informe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correccion {
    /// Prioridad de la corrección.
    pub prioridad: Prioridad,
    /// Acción correctiva propuesta.
    pub descripcion: String,
}
