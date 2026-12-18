use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "gobuster",
    capacidad: Capacidad::Cli,
    descripcion: "Gobuster en modo directorios con lista de palabras configurada; se omite si hay exclusiones.",
    formato: Formato::Gobuster,
    habilitada_por_defecto: true,
    respeta_exclusiones: false,
    requiere_url: true,
    agrupa_rutas: true,
    usa_host: false,
    usa_archivo_salida: true,
    argumentos_por_defecto: &[
        "dir",
        "-u",
        "{url}",
        "-w",
        "{recursos}/wordlists/common.txt",
        "-q",
        "-o",
        "{salida}",
        "--no-error",
        "-t",
        "5",
    ],
};

pub(super) fn leer(contenido: &str, _activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    for (numero, linea) in contenido.lines().map(str::trim).enumerate() {
        if linea.is_empty() {
            continue;
        }
        let Some((ruta, resto)) = linea.split_once("(Status: ") else {
            return Err(invalido(format!(
                "Gobuster, línea {}: formato no reconocido",
                numero + 1
            )));
        };
        let ruta = ruta.trim();
        let Some((estado, resto)) = resto.split_once(')') else {
            return Err(invalido(format!(
                "Gobuster, línea {}: estado HTTP incompleto",
                numero + 1
            )));
        };
        if ruta.is_empty() || estado.parse::<u16>().is_err() {
            return Err(invalido(format!(
                "Gobuster, línea {}: ruta o estado inválido",
                numero + 1
            )));
        }
        let tamano = resto
            .trim()
            .strip_prefix("[Size: ")
            .and_then(|s| s.split(']').next())
            .map(str::trim)
            .unwrap_or("");
        let sufijo = if tamano.is_empty() {
            String::new()
        } else {
            format!(", tamaño {tamano}")
        };
        salida.insert(format!(
            "Ruta descubierta por Gobuster: /{} (HTTP {estado}{sufijo})",
            ruta.trim_start_matches('/')
        ));
    }
    Ok(salida)
}
