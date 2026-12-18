use super::Evidencia;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Formato {
    WhoisRdap,
    Wappalyzer,
    WebanalyzeJson,
    DominiosPorLinea,
    Httpx,
    Naabu,
    NmapXml,
    Katana,
    Nuclei,
    FfufJson,
    Gobuster,
    ZapJson,
    RevisionJson,
    EntregaDeInforme,
}

/// La referencia identifica el archivo autorizado en Tarea::fuentes_permitidas.
pub struct FuenteLocal<'a, R> {
    pub herramienta: &'a str,
    pub referencia: &'a str,
    pub contenido: R,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ResumenFuente {
    pub evidencia: Evidencia,
    pub observaciones_unicas: usize,
    pub incluidas: usize,
    /// Activos descubiertos por la fuente, pendientes de revisión de alcance.
    pub descubiertos: Vec<String>,
}
