use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "ffuf",
    capacidad: Capacidad::Cli,
    descripcion: "ffuf con lista de palabras configurada por el usuario; se omite si hay exclusiones.",
    formato: Formato::FfufJson,
    habilitada_por_defecto: true,
    respeta_exclusiones: false,
    requiere_url: true,
    agrupa_rutas: true,
    usa_host: false,
    usa_archivo_salida: true,
    argumentos_por_defecto: &[
        "-u",
        "{url_fuzz}",
        "-w",
        "{recursos}/wordlists/common.txt",
        "-of",
        "json",
        "-o",
        "{salida}",
        "-s",
        "-t",
        "2",
        "-rate",
        "20",
        "-timeout",
        "5",
        "-fc",
        "404",
        "-ac",
    ],
};

pub(super) fn leer(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    for resultado in json::<InformeFfuf>(contenido)?.results {
        if pertenece_al_activo(&resultado.url, activo) {
            salida.insert(format!(
                "Ruta descubierta por ffuf: {} (HTTP {}, longitud {})",
                resultado.url, resultado.status, resultado.length
            ));
        }
    }
    Ok(salida)
}

#[derive(Deserialize)]
struct InformeFfuf {
    results: Vec<ResultadoFfuf>,
}

#[derive(Deserialize)]
struct ResultadoFfuf {
    url: String,
    status: u16,
    length: u64,
}
