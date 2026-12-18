use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "katana",
    capacidad: Capacidad::Cli,
    descripcion: "Katana (ProjectDiscovery) para descubrimiento de rutas; se omite si hay exclusiones.",
    formato: Formato::Katana,
    habilitada_por_defecto: true,
    respeta_exclusiones: false,
    requiere_url: true,
    agrupa_rutas: true,
    usa_host: false,
    usa_archivo_salida: false,
    argumentos_por_defecto: &["-u", "{url}", "-silent"],
};

pub(super) fn leer(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    let mut rutas = BTreeSet::new();
    for linea in contenido
        .lines()
        .map(str::trim)
        .filter(|linea| !linea.is_empty())
    {
        let url = Url::parse(linea).map_err(|_| invalido("Katana requiere una URL por línea"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(invalido("Katana requiere URLs HTTP o HTTPS"));
        }
        if pertenece_al_activo(linea, activo) {
            rutas.insert(url.path().to_owned());
        }
    }
    if !rutas.is_empty() {
        salida.insert(format!(
            "Rutas HTTP únicas registradas por Katana: {}",
            rutas.len()
        ));
    }
    Ok(salida)
}
