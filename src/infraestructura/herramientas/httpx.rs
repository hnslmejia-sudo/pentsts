use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "httpx",
    capacidad: Capacidad::Cli,
    descripcion: "httpx de ProjectDiscovery sobre la URL autorizada; salida JSONL.",
    formato: Formato::Httpx,
    habilitada_por_defecto: true,
    respeta_exclusiones: true,
    requiere_url: true,
    agrupa_rutas: false,
    usa_host: false,
    usa_archivo_salida: false,
    argumentos_por_defecto: &["-u", "{url}", "-json", "-silent", "-no-color"],
};

pub(super) fn leer(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    for (numero, linea) in contenido.lines().map(str::trim).enumerate() {
        if linea.is_empty() {
            continue;
        }
        let servicio = if linea.starts_with('{') {
            json(linea)
        } else {
            linea
                .split_once(char::is_whitespace)
                .and_then(|(url, resto)| {
                    let (estado, _) = campo_entre_corchetes(resto)?;
                    Some(ServicioHttp {
                        url: url.to_owned(),
                        status_code: estado.parse().ok()?,
                    })
                })
                .ok_or_else(|| invalido("Se esperaba una URL seguida de su código HTTP"))
        }
        .map_err(|e| invalido(format!("httpx, línea {}: {e}", numero + 1)))?;
        if !(100..=599).contains(&servicio.status_code) {
            return Err(invalido(format!(
                "httpx, línea {}: código HTTP inválido",
                numero + 1
            )));
        }
        if servicio.url == activo
            || Url::parse(&servicio.url)
                .ok()
                .zip(Url::parse(activo).ok())
                .is_some_and(|(a, b)| a == b)
        {
            salida.insert(format!("Estado HTTP: {}", servicio.status_code));
        }
    }
    Ok(salida)
}

#[derive(Deserialize)]
struct ServicioHttp {
    url: String,
    status_code: u16,
}
