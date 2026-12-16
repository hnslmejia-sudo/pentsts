use super::*;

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
