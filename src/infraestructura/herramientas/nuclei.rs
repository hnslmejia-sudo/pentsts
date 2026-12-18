use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "nuclei",
    capacidad: Capacidad::Cli,
    descripcion: "Nuclei (ProjectDiscovery) con plantillas de exposición/misconfiguración; se omite si hay exclusiones.",
    formato: Formato::Nuclei,
    habilitada_por_defecto: true,
    respeta_exclusiones: false,
    requiere_url: true,
    agrupa_rutas: true,
    usa_host: false,
    usa_archivo_salida: false,
    argumentos_por_defecto: &[
        "-u",
        "{url}",
        "-jsonl",
        "-silent",
        "-no-color",
        "-duc",
        "-no-interactsh",
        "-timeout",
        "5",
        "-retries",
        "0",
    ],
};

pub(super) fn leer(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    for (numero, linea) in contenido.lines().map(str::trim).enumerate() {
        if linea.is_empty() {
            continue;
        }
        let resultado = if linea.starts_with('{') {
            json(linea)
        } else {
            (|| {
                let (plantilla, resto) = campo_entre_corchetes(linea)?;
                let (_, resto) = campo_entre_corchetes(resto)?;
                let (severity, resto) = campo_entre_corchetes(resto)?;
                let url = resto.split_whitespace().next()?;
                Some(CoincidenciaNuclei {
                    plantilla: plantilla.to_owned(),
                    activo: url.to_owned(),
                    matcher: None,
                    info: InfoPlantilla {
                        name: None,
                        severity: severity.to_owned(),
                    },
                })
            })()
            .ok_or_else(|| invalido("Formato de línea de Nuclei no reconocido"))
        }
        .map_err(|e| invalido(format!("Nuclei, línea {}: {e}", numero + 1)))?;
        if pertenece_al_activo(&resultado.activo, activo) {
            let nombre = resultado
                .info
                .name
                .as_deref()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(|n| format!(" — {n}"))
                .unwrap_or_default();
            let detalle = resultado
                .matcher
                .as_deref()
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(|m| format!(" [{m}]"))
                .unwrap_or_default();
            salida.insert(format!(
                "Plantilla {}{nombre}{detalle} (severidad declarada: {})",
                resultado.plantilla, resultado.info.severity
            ));
        }
    }
    Ok(salida)
}

#[derive(Deserialize)]
struct CoincidenciaNuclei {
    #[serde(rename = "template-id")]
    plantilla: String,
    #[serde(rename = "matched-at")]
    activo: String,
    #[serde(rename = "matcher-name", default)]
    matcher: Option<String>,
    info: InfoPlantilla,
}

#[derive(Deserialize)]
struct InfoPlantilla {
    #[serde(default)]
    name: Option<String>,
    severity: String,
}
