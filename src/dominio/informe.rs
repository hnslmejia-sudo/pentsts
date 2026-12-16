use super::*;

/// Consumo de tokens informado por el proveedor de OpenCode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsoTokensInforme {
    pub input_tokens: u64,
    pub output_tokens: u64,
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

pub(crate) fn referencias(ids: &[IdEvidencia]) -> String {
    if ids.is_empty() {
        return "ninguna registrada".into();
    }
    ids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn linea(texto: &str) -> String {
    texto
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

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
