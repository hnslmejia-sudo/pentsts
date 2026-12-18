use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "webanalyze",
    capacidad: Capacidad::Cli,
    descripcion: "Webanalyze (tecnologías web compatibles con Wappalyzer) con salida JSON.",
    formato: Formato::WebanalyzeJson,
    habilitada_por_defecto: true,
    respeta_exclusiones: true,
    requiere_url: true,
    agrupa_rutas: false,
    usa_host: false,
    usa_archivo_salida: false,
    argumentos_por_defecto: &[
        "-host",
        "{url}",
        "-output",
        "json",
        "-silent",
        "-crawl",
        "0",
        "-apps",
        "{recursos}/technologies.json",
    ],
};

pub(super) fn leer(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    let mut lineas: Vec<&str> = contenido
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let objetos: Vec<HostWebanalyze> = if contenido.trim_start().starts_with('[') {
        json(contenido)?
    } else {
        lineas.retain(|l| l.starts_with('{'));
        let mut hosts = Vec::new();
        for linea in lineas {
            hosts.push(json(linea)?);
        }
        hosts
    };
    for host in objetos {
        if host.hostname == activo || pertenece_al_activo(&host.hostname, activo) {
            for coincidencia in host.matches {
                let version = coincidencia
                    .version
                    .map(|v| format!(" {v}"))
                    .unwrap_or_default();
                salida.insert(format!(
                    "Tecnología detectada por Webanalyze: {}{version}",
                    coincidencia.app_name
                ));
            }
        }
    }
    Ok(salida)
}

#[derive(Deserialize)]
struct HostWebanalyze {
    hostname: String,
    #[serde(default)]
    matches: Vec<CoincidenciaWebanalyze>,
}

#[derive(Deserialize)]
struct CoincidenciaWebanalyze {
    app_name: String,
    #[serde(default)]
    version: Option<String>,
}
