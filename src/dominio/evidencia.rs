use super::*;

/// Observación registrada por un agente sobre el objetivo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidencia {
    /// Identificador único de la evidencia.
    pub id: IdEvidencia,
    /// Tarea que originó la evidencia.
    pub tarea_origen: IdTarea,
    /// Activo afectado o consultado.
    pub activo: String,
    /// Origen de la observación.
    pub fuente: String,
    /// Momento de obtención en formato ISO 8601.
    pub fecha: String,
    /// Resumen legible de lo observado.
    pub observacion: String,
    /// Referencia al registro original que conserva el detalle.
    pub referencia: String,
}
