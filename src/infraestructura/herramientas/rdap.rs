use super::*;
use std::time::Duration;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "whois-rdap",
    capacidad: Capacidad::Api,
    descripcion: "Consulta RDAP (HTTP) del dominio del objetivo. No aplica a direcciones IP.",
    formato: Formato::WhoisRdap,
    habilitada_por_defecto: true,
    respeta_exclusiones: true,
    requiere_url: false,
    agrupa_rutas: false,
    usa_host: true,
    usa_archivo_salida: false,
    argumentos_por_defecto: &[],
};

pub(super) fn leer(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    let dominio: DominioRdap = json(contenido)?;
    if !es_dominio(&dominio.dominio) {
        return Err(invalido("Nombre de dominio RDAP inválido"));
    }
    if es_subdominio_de(activo, &dominio.dominio) {
        salida.insert(format!("Dominio registrado: {}", dominio.dominio));
        salida.extend(
            dominio
                .status
                .into_iter()
                .map(|s| format!("Estado RDAP: {s}")),
        );
    }
    Ok(salida)
}

/// Consulta RDAP del dominio registrado correspondiente al host indicado.
/// Usa el bootstrap de IANA para localizar el servidor del TLD y prueba
/// primero el host completo y luego sus sufijos hasta dos etiquetas, ya que
/// los subdominios (por ejemplo `x.web.app`) no existen como dominios RDAP.
pub(crate) fn consultar_rdap(dominio: &str) -> Result<(Vec<u8>, String, String), String> {
    let cliente = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent("pentsts/0.5 (+https://github.com/hnslmejia-sudo/pentsts)")
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let host = dominio.trim().trim_end_matches('.').to_ascii_lowercase();
    let etiquetas: Vec<&str> = host.split('.').filter(|e| !e.is_empty()).collect();
    if etiquetas.len() < 2 {
        return Err("El activo no es un dominio consultable por RDAP".into());
    }
    let tld = etiquetas[etiquetas.len() - 1];
    let base = base_rdap(&cliente, tld);
    let mut candidatos = Vec::new();
    for inicio in 0..=(etiquetas.len() - 2) {
        let candidato = etiquetas[inicio..].join(".");
        if !candidatos.contains(&candidato) {
            candidatos.push(candidato);
        }
    }
    let mut ultimo_error = String::from("sin respuesta RDAP");
    for candidato in candidatos {
        let url = match &base {
            Some(base) => format!("{}/domain/{candidato}", base.trim_end_matches('/')),
            None => format!("https://rdap.org/domain/{candidato}"),
        };
        match cliente
            .get(&url)
            .header("Accept", "application/rdap+json")
            .send()
        {
            Ok(respuesta) if respuesta.status().is_success() => {
                let bytes = respuesta.bytes().map_err(|e| e.to_string())?;
                if bytes.len() > 1_048_576 {
                    return Err("Respuesta RDAP demasiado grande".into());
                }
                if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    ultimo_error = "respuesta RDAP vacía".into();
                    continue;
                }
                return Ok((bytes.to_vec(), url, candidato));
            }
            Ok(respuesta) => {
                ultimo_error = format!("HTTP {}", respuesta.status().as_u16());
                if matches!(respuesta.status().as_u16(), 400 | 404) {
                    continue;
                }
                break;
            }
            Err(error) => {
                ultimo_error = format!("{}", error.without_url());
                break;
            }
        }
    }
    Err(ultimo_error)
}

fn base_rdap(cliente: &reqwest::blocking::Client, tld: &str) -> Option<String> {
    let respuesta = cliente
        .get("https://data.iana.org/rdap/dns.json")
        .timeout(Duration::from_secs(5))
        .send()
        .ok()?;
    if !respuesta.status().is_success() {
        return None;
    }
    let bootstrap: serde_json::Value = respuesta.json().ok()?;
    for servicio in bootstrap.get("services")?.as_array()? {
        let tlds = servicio.get(0)?.as_array()?;
        if tlds
            .iter()
            .filter_map(|v| v.as_str())
            .any(|t| t.eq_ignore_ascii_case(tld))
        {
            return servicio
                .get(1)?
                .as_array()?
                .first()?
                .as_str()
                .map(str::to_owned);
        }
    }
    None
}

#[derive(Deserialize)]
struct DominioRdap {
    #[serde(rename = "ldhName")]
    dominio: String,
    #[serde(default)]
    status: Vec<String>,
}
