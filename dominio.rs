//! Tipos compartidos por las tres fases de `pentsts`.
//!
//! El planificador produce un [`Plan`], los agentes producen [`Evidencia`] y
//! [`Hallazgo`], y la evaluación final reúne los resultados en un [`Informe`].

use std::fmt;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// 1. Identificadores
// ---------------------------------------------------------------------------

/// Identificador único de una ejecución de `pentsts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IdEjecucion(u64);

impl IdEjecucion {
    /// Crea un identificador de ejecución a partir de su valor numérico.
    pub const fn nuevo(valor: u64) -> Self {
        Self(valor)
    }

    /// Devuelve el valor numérico del identificador.
    pub const fn valor(self) -> u64 {
        self.0
    }
}

impl fmt::Display for IdEjecucion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ejecucion-{}", self.0)
    }
}

impl From<u64> for IdEjecucion {
    fn from(valor: u64) -> Self {
        Self::nuevo(valor)
    }
}

/// Identificador único de una tarea del plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IdTarea(u64);

impl IdTarea {
    /// Crea un identificador de tarea a partir de su valor numérico.
    pub const fn nuevo(valor: u64) -> Self {
        Self(valor)
    }

    /// Devuelve el valor numérico del identificador.
    pub const fn valor(self) -> u64 {
        self.0
    }
}

impl fmt::Display for IdTarea {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tarea-{}", self.0)
    }
}

impl From<u64> for IdTarea {
    fn from(valor: u64) -> Self {
        Self::nuevo(valor)
    }
}

/// Identificador único de una evidencia del registro común.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IdEvidencia(u64);

impl IdEvidencia {
    /// Crea un identificador de evidencia a partir de su valor numérico.
    pub const fn nuevo(valor: u64) -> Self {
        Self(valor)
    }

    /// Devuelve el valor numérico del identificador.
    pub const fn valor(self) -> u64 {
        self.0
    }
}

impl fmt::Display for IdEvidencia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "evidencia-{}", self.0)
    }
}

impl From<u64> for IdEvidencia {
    fn from(valor: u64) -> Self {
        Self::nuevo(valor)
    }
}

// ---------------------------------------------------------------------------
// 2. Alcance, rol, tarea y plan
// ---------------------------------------------------------------------------

/// Objetivo autorizado y delimitación de la evaluación.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alcance {
    /// URL del objetivo configurado.
    pub objetivo: String,
    /// Dominios autorizados para la evaluación.
    pub dominios: Vec<String>,
    /// Rutas autorizadas dentro de los dominios.
    pub rutas: Vec<String>,
    /// Activos o rutas excluidos explícitamente.
    pub exclusiones: Vec<String>,
}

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

/// Estado de una operación ejecutada o descartada durante la recolección.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoOperacion {
    Completada,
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
    #[serde(default)]
    pub stdout_bytes: usize,
    #[serde(default)]
    pub stderr_bytes: usize,
    #[serde(default)]
    pub salida_truncada: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
}

/// Consumo de tokens informado por el proveedor de OpenCode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsoTokensInforme {
    pub input_tokens: u64,
    pub output_tokens: u64,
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

// ---------------------------------------------------------------------------
// 3. Estado y resultado de una tarea
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 4. Evidencia
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 5. Validación y hallazgo
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// 6. Informe
// ---------------------------------------------------------------------------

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

/// Resultado final de una ejecución.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Informe {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observaciones: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumen_ia: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uso_ia: Option<UsoTokensInforme>,
    /// Descripción explícita de lo que realmente se pudo comprobar.
    #[serde(default)]
    pub alcance_real: String,
    /// Activos descubiertos por las herramientas y su decisión de alcance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activos_descubiertos: Vec<String>,
    /// Ejecución que originó el informe.
    pub id_ejecucion: IdEjecucion,
    /// Fecha de generación en formato ISO 8601.
    pub fecha: String,
    /// Alcance autorizado de la ejecución.
    pub alcance: Alcance,
    /// Estado y evidencias de cada tarea.
    pub resultados: Vec<ResultadoTarea>,
    /// Hallazgos validados y pendientes.
    pub hallazgos: Vec<Hallazgo>,
    /// Explicación de la posible exposición del servidor.
    pub evaluacion_servidor: String,
    /// Limitaciones y fallos que afectaron las conclusiones.
    pub limitaciones: Vec<String>,
    /// Correcciones propuestas, ordenadas por prioridad.
    pub correcciones: Vec<Correccion>,
    /// Motivo por el que el informe es parcial; `None` si la ejecución terminó completa.
    pub parcial: Option<String>,
}
