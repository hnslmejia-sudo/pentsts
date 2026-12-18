use super::*;

/// Estado de una operación ejecutada o descartada durante la recolección.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoOperacion {
    Completada,
    ConAdvertencias,
    Fallida,
    TiempoAgotado,
    Cancelada,
    Ausente,
    VersionIncompatible,
    SalidaVacia,
    Omitida,
    Manual,
    Exportacion,
}

impl fmt::Display for EstadoOperacion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Completada => "completada",
            Self::ConAdvertencias => "completada con advertencias",
            Self::Fallida => "fallida",
            Self::TiempoAgotado => "tiempo agotado",
            Self::Cancelada => "cancelada",
            Self::Ausente => "herramienta ausente",
            Self::VersionIncompatible => "versión incompatible",
            Self::SalidaVacia => "sin resultados",
            Self::Omitida => "omitida",
            Self::Manual => "intervención manual",
            Self::Exportacion => "destino de exportación",
        })
    }
}

/// Trazabilidad de una operación del catálogo, incluyendo su ejecución externa.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DetalleOperacion {
    pub herramienta: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub argumentos: Vec<String>,
    #[serde(default)]
    pub inicio: String,
    #[serde(default)]
    pub fin: String,
    #[serde(default)]
    pub duracion_ms: u64,
    pub estado: Option<EstadoOperacion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codigo_salida: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archivo_salida: Option<String>,
    /// Artefactos auxiliares generados para la operación (por ejemplo, el plan YAML de ZAP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artefactos_auxiliares: Vec<String>,
    #[serde(default)]
    pub stdout_bytes: usize,
    #[serde(default)]
    pub stderr_bytes: usize,
    #[serde(default)]
    pub salida_truncada: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
}

/// Estado de una tarea durante la ejecución.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EstadoTarea {
    /// Aún no ha empezado.
    Pendiente,
    /// Se está ejecutando.
    EnCurso,
    /// Terminó satisfactoriamente.
    Completada,
    /// No pudo completarse.
    Fallida {
        /// Motivo del fallo.
        motivo: String,
    },
    /// No se ejecutó por decisión del orquestador.
    Omitida {
        /// Motivo de la omisión.
        motivo: String,
    },
}

/// Resultado de ejecutar una tarea, con la evidencia obtenida aunque haya fallado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoTarea {
    /// Tarea a la que corresponde el resultado.
    pub tarea: IdTarea,
    /// Estado final de la tarea.
    pub estado: EstadoTarea,
    /// Evidencias producidas antes de terminar, fallar o ser omitida.
    pub evidencias: Vec<IdEvidencia>,
    /// Capacidad de la tarea (se conserva también para tareas omitidas).
    #[serde(default)]
    pub capacidad: Capacidad,
    /// Detalle de ejecución de la operación, si corresponde.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operacion: Option<DetalleOperacion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroEjecucion {
    pub plan: Plan,
    pub resultados: Vec<ResultadoTarea>,
    pub evidencias: Vec<Evidencia>,
    pub hallazgos: Vec<Hallazgo>,
    pub informe: Option<Informe>,
}

pub fn es_comprobacion(resultado: &ResultadoTarea) -> bool {
    resultado.capacidad != Capacidad::Interno || resultado.operacion.is_some()
}
