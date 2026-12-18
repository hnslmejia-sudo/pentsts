use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "naabu",
    capacidad: Capacidad::Cli,
    descripcion: "Naabu (ProjectDiscovery) sobre el host del objetivo con escaneo TCP connect y salida JSONL.",
    formato: Formato::Naabu,
    habilitada_por_defecto: true,
    respeta_exclusiones: true,
    requiere_url: false,
    agrupa_rutas: false,
    usa_host: true,
    usa_archivo_salida: false,
    argumentos_por_defecto: &[
        "-host",
        "{host}",
        "-json",
        "-silent",
        "-no-color",
        "-duc",
        "-scan-type",
        "c",
        "-top-ports",
        "100",
        "-rate",
        "50",
        "-c",
        "5",
    ],
};

pub(super) fn leer(contenido: &str, _activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    for (numero, linea) in contenido.lines().map(str::trim).enumerate() {
        if linea.is_empty() {
            continue;
        }
        let registro: RegistroNaabu =
            json(linea).map_err(|e| invalido(format!("Naabu, línea {}: {e}", numero + 1)))?;
        let protocolo = registro.protocol.as_deref().unwrap_or("tcp");
        let ubicacion = registro
            .ip
            .as_deref()
            .filter(|ip| !ip.is_empty())
            .map(|ip| format!(" en {ip}"))
            .unwrap_or_default();
        salida.insert(format!(
            "Puerto abierto registrado por Naabu: {}/{protocolo}{ubicacion}",
            registro.port
        ));
    }
    Ok(salida)
}

#[derive(Deserialize)]
struct RegistroNaabu {
    #[serde(default)]
    ip: Option<String>,
    port: u16,
    #[serde(default)]
    protocol: Option<String>,
}
