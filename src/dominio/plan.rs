use super::*;

/// Responsabilidad de un agente dentro de la cadena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Rol {
    /// Obtiene observaciones del objetivo y de las fuentes autorizadas.
    Recoleccion,
    /// Interpreta observaciones y formula posibles problemas de seguridad.
    Analisis,
    /// Comprueba si la evidencia respalda cada hipótesis.
    Validacion,
    /// Agrupa resultados relacionados y explica su impacto.
    Sintesis,
}

/// Forma en la que una herramienta del catálogo puede ejecutarse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capacidad {
    /// Se ejecuta como proceso externo con programa y argumentos separados.
    Cli,
    /// Se ejecuta mediante una API HTTP.
    Api,
    /// Requiere intervención manual del analista.
    #[default]
    Manual,
    /// Destino de exportación del informe; no es una comprobación.
    Exportacion,
    /// Comprobación incluida en el propio binario.
    Interno,
}

impl fmt::Display for Capacidad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cli => "CLI",
            Self::Api => "API",
            Self::Manual => "manual",
            Self::Exportacion => "exportación",
            Self::Interno => "interno",
        })
    }
}

/// Identifica el informe que se va a interpretar y el activo al que se atribuye.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Importacion {
    pub herramienta: String,
    pub activo: String,
}

/// Unidad de trabajo concreta del plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tarea {
    /// Identificador de la tarea dentro del plan.
    pub id: IdTarea,
    /// Qué se espera conseguir con la tarea.
    pub proposito: String,
    /// Agente responsable de ejecutarla.
    pub rol: Rol,
    /// Fuentes autorizadas para esta tarea.
    pub fuentes_permitidas: Vec<String>,
    /// En una tarea de recolección, describe el contenido de la fuente autorizada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importacion: Option<Importacion>,
    /// Forma de ejecución prevista de la operación.
    #[serde(default)]
    pub capacidad: Capacidad,
    /// Nota sobre limitaciones o decisiones de la operación.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nota: Option<String>,
    /// Tareas de las que depende esta tarea.
    pub dependencias: Vec<IdTarea>,
    /// Condición que permite dar la tarea por terminada.
    pub criterio_cierre: String,
}

/// Plan trazable producido por la fase 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Ejecución a la que pertenece el plan.
    pub id_ejecucion: IdEjecucion,
    /// Alcance autorizado que delimita el plan.
    pub alcance: Alcance,
    /// Tareas que componen el plan.
    pub tareas: Vec<Tarea>,
    /// `true` si el plan se generó en modo autónomo con el catálogo completo.
    #[serde(default)]
    pub autonomo: bool,
}
