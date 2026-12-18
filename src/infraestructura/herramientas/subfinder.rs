use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "subfinder",
    capacidad: Capacidad::Cli,
    descripcion: "Subfinder (ProjectDiscovery) para enumeración pasiva de subdominios del dominio objetivo.",
    formato: Formato::DominiosPorLinea,
    habilitada_por_defecto: true,
    respeta_exclusiones: true,
    requiere_url: false,
    agrupa_rutas: false,
    usa_host: true,
    usa_archivo_salida: false,
    argumentos_por_defecto: &["-d", "{host}", "-silent"],
};

pub(super) fn leer(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    for nombre in contenido.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if !es_dominio(nombre) {
            return Err(invalido("Se esperaba un nombre de dominio por línea"));
        }
        if mismo_dominio(nombre, activo) {
            salida.insert(format!(
                "Nombre observado: {}",
                nombre.trim_end_matches('.').to_ascii_lowercase()
            ));
        }
    }
    Ok(salida)
}
