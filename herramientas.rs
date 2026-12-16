//! Catálogo de formatos y parsers de evidencia, tanto para salidas de
//! herramientas CLI como para informes locales importados con `--manifest`.

use crate::dominio::{Evidencia, IdEvidencia, Tarea};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::{self, Read};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Formato {
    WhoisRdap,
    Wappalyzer,
    WebanalyzeJson,
    DominiosPorLinea,
    Httpx,
    Naabu,
    Katana,
    Nuclei,
    FfufJson,
    Gobuster,
    ZapJson,
    RevisionJson,
    EntregaDeInforme,
}

/// Herramientas en el orden de revisión acordado, incluidos los destinos de informes.
pub const CATALOGO: &[(&str, Formato)] = &[
    ("http-head", Formato::RevisionJson),
    ("whois-rdap", Formato::WhoisRdap),
    ("wappalyzer", Formato::Wappalyzer),
    ("webanalyze", Formato::WebanalyzeJson),
    ("subfinder", Formato::DominiosPorLinea),
    ("httpx", Formato::Httpx),
    ("naabu", Formato::Naabu),
    ("testssl.sh", Formato::RevisionJson),
    ("katana", Formato::Katana),
    ("burp-community", Formato::RevisionJson),
    ("zap-pasivo", Formato::ZapJson),
    ("nikto", Formato::RevisionJson),
    ("nuclei", Formato::Nuclei),
    ("ffuf", Formato::FfufJson),
    ("gobuster", Formato::Gobuster),
    ("zap-activo", Formato::ZapJson),
    ("burp-repeater", Formato::RevisionJson),
    ("sqlmap", Formato::RevisionJson),
    ("metasploit", Formato::RevisionJson),
    ("cvss", Formato::RevisionJson),
    ("dradis", Formato::EntregaDeInforme),
    ("pwndoc", Formato::EntregaDeInforme),
];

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

/// El llamador asigna el ID, la fecha y el activo autorizado. El límite solo
/// afecta a la muestra. El conteo se calcula sobre todo el archivo.
pub fn importar<R: Read>(
    tarea: &Tarea,
    fuente: FuenteLocal<'_, R>,
    activo: &str,
    id: IdEvidencia,
    fecha: &str,
    max_muestra: usize,
) -> io::Result<ResumenFuente> {
    importar_con_fallback(tarea, fuente, activo, id, fecha, max_muestra, false)
}

/// Igual que [`importar`], pero para salidas de herramientas CLI permite un
/// resumen textual si el formato estructurado no se reconoce.
pub fn importar_con_fallback<R: Read>(
    tarea: &Tarea,
    fuente: FuenteLocal<'_, R>,
    activo: &str,
    id: IdEvidencia,
    fecha: &str,
    max_muestra: usize,
    permitir_fallback: bool,
) -> io::Result<ResumenFuente> {
    if !tarea
        .fuentes_permitidas
        .iter()
        .any(|f| f == fuente.referencia)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Fuente fuera de la tarea",
        ));
    }
    let formato = CATALOGO
        .iter()
        .find(|(clave, _)| *clave == fuente.herramienta)
        .map(|(_, formato)| *formato)
        .ok_or_else(|| invalido("Herramienta desconocida"))?;
    if formato == Formato::EntregaDeInforme {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Destino de informes",
        ));
    }
    if [activo, fecha, fuente.referencia]
        .iter()
        .any(|s| s.trim().is_empty())
    {
        return Err(invalido("Falta el activo, la fecha o la referencia"));
    }
    let mut contenido = String::new();
    let mut lector = fuente.contenido;
    lector.read_to_string(&mut contenido)?;
    let contenido = contenido.trim_start_matches('\u{feff}').trim();
    if contenido.is_empty() {
        return Err(invalido("Archivo vacío"));
    }
    let descubiertos = extraer_descubiertos(formato, contenido, activo);
    let observaciones = match leer_observaciones(formato, contenido, activo, fuente.herramienta) {
        Ok(valor) => valor,
        Err(error) if permitir_fallback => observaciones_texto_libre(contenido, &error),
        Err(error) => return Err(error),
    };
    let muestra: Vec<_> = observaciones
        .iter()
        .take(max_muestra)
        .map(|texto| {
            // Mantener una sola línea por observación y acotar el texto enviado al modelo.
            let mut caracteres = texto.chars().map(|c| if c.is_control() { ' ' } else { c });
            let mut extracto: String = caracteres.by_ref().take(200).collect();
            if caracteres.next().is_some() {
                extracto.push('…');
            }
            extracto
        })
        .collect();
    let observacion = if muestra.is_empty() {
        format!(
            "Observaciones en el archivo para el activo indicado: {}.",
            observaciones.len()
        )
    } else {
        format!(
            "Observaciones únicas: {}. Muestra: {}",
            observaciones.len(),
            muestra.join(" | ")
        )
    };
    Ok(ResumenFuente {
        observaciones_unicas: observaciones.len(),
        incluidas: muestra.len(),
        evidencia: Evidencia {
            id,
            tarea_origen: tarea.id,
            activo: activo.to_owned(),
            fuente: fuente.herramienta.to_owned(),
            fecha: fecha.to_owned(),
            observacion,
            referencia: fuente.referencia.to_owned(),
        },
        descubiertos,
    })
}

fn observaciones_texto_libre(contenido: &str, error: &io::Error) -> BTreeSet<String> {
    let mut salida = BTreeSet::new();
    salida.insert(format!(
        "Salida textual de la herramienta (el formato estructurado no se reconoció: {error})."
    ));
    for linea in contenido
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(200)
    {
        let limpia: String = linea
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(400)
            .collect();
        salida.insert(format!("Línea informada por la herramienta: {limpia}"));
    }
    salida
}

fn extraer_descubiertos(formato: Formato, contenido: &str, activo: &str) -> Vec<String> {
    let mut salida = Vec::new();
    let mut agregar = |valor: &str| {
        let valor = valor.trim();
        if !valor.is_empty() && salida.len() < 200 && !salida.iter().any(|v: &String| v == valor) {
            salida.push(valor.to_owned());
        }
    };
    match formato {
        Formato::DominiosPorLinea => {
            for linea in contenido.lines().map(str::trim).filter(|l| !l.is_empty()) {
                agregar(linea);
            }
        }
        Formato::Katana => {
            for linea in contenido.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if linea.starts_with("http://") || linea.starts_with("https://") {
                    agregar(linea.split_whitespace().next().unwrap_or(linea));
                }
            }
        }
        Formato::Httpx => {
            for linea in contenido.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if linea.starts_with('{') {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(linea) {
                        if let Some(url) = v.get("url").and_then(|u| u.as_str()) {
                            agregar(url);
                        }
                    }
                } else if let Some(url) = linea.split_whitespace().next() {
                    agregar(url);
                }
            }
        }
        Formato::Nuclei => {
            for linea in contenido.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if linea.starts_with('{') {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(linea) {
                        if let Some(url) = v.get("matched-at").and_then(|u| u.as_str()) {
                            agregar(url);
                        }
                    }
                } else {
                    for campo in linea.split(']') {
                        let campo = campo.trim().trim_start_matches('[');
                        if campo.starts_with("http://") || campo.starts_with("https://") {
                            agregar(campo.split_whitespace().next().unwrap_or(campo));
                        }
                    }
                }
            }
        }
        Formato::FfufJson => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(contenido) {
                if let Some(resultados) = v.get("results").and_then(|r| r.as_array()) {
                    for r in resultados {
                        if let Some(url) = r.get("url").and_then(|u| u.as_str()) {
                            agregar(url);
                        }
                    }
                }
            }
        }
        Formato::WebanalyzeJson => {
            for linea in contenido.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(linea) {
                    if let Some(host) = v.get("hostname").and_then(|h| h.as_str()) {
                        if host.starts_with("http://") || host.starts_with("https://") {
                            agregar(host);
                        }
                    }
                }
            }
        }
        Formato::Gobuster => {
            let base = Url::parse(activo)
                .ok()
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_default();
            for linea in contenido.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let Some((ruta, _)) = linea.split_once("(Status: ") else {
                    continue;
                };
                let ruta = ruta.trim();
                if ruta.is_empty() {
                    continue;
                }
                if base.is_empty() {
                    agregar(ruta);
                } else {
                    agregar(&format!("{base}/{}", ruta.trim_start_matches('/')));
                }
            }
        }
        Formato::ZapJson => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(contenido) {
                if let Some(sitios) = v.get("site").and_then(|s| s.as_array()) {
                    for s in sitios {
                        if let Some(nombre) = s.get("@name").and_then(|n| n.as_str()) {
                            agregar(nombre);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    salida
}

fn invalido(mensaje: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, mensaje.into())
}

#[derive(Deserialize)]
struct DominioRdap {
    #[serde(rename = "ldhName")]
    dominio: String,
    #[serde(default)]
    status: Vec<String>,
}

#[derive(Deserialize)]
struct SitioWappalyzer {
    url: String,
    technologies: Vec<Tecnologia>,
}

#[derive(Deserialize)]
struct Tecnologia {
    name: String,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct ServicioHttp {
    url: String,
    status_code: u16,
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

#[derive(Deserialize)]
struct RegistroNaabu {
    #[serde(default)]
    ip: Option<String>,
    port: u16,
    #[serde(default)]
    protocol: Option<String>,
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

#[derive(Deserialize)]
struct InformeZap {
    site: Vec<SitioZap>,
}

#[derive(Deserialize)]
struct SitioZap {
    #[serde(rename = "@name")]
    nombre: String,
    alerts: Vec<AlertaZap>,
}

#[derive(Deserialize)]
struct AlertaZap {
    pluginid: String,
    alert: String,
    riskcode: String,
}

/// Formato propio para revisiones aportadas por el analista:
/// {"herramienta":"nmap","observaciones":[{"activo":"example.org","resumen":"..."}]}
#[derive(Deserialize)]
struct Revision {
    herramienta: String,
    observaciones: Vec<Observacion>,
}

#[derive(Deserialize)]
struct Observacion {
    activo: String,
    resumen: String,
}

fn json<'a, T: Deserialize<'a>>(contenido: &'a str) -> io::Result<T> {
    serde_json::from_str(contenido)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn es_dominio(nombre: &str) -> bool {
    let nombre = nombre.strip_suffix('.').unwrap_or(nombre);
    !nombre.is_empty()
        && nombre.len() <= 253
        && nombre.split('.').all(|etiqueta| {
            !etiqueta.is_empty()
                && etiqueta.len() <= 63
                && !etiqueta.starts_with('-')
                && !etiqueta.ends_with('-')
                && etiqueta
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn mismo_dominio(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// Para informes con rutas, limita el resumen al mismo origen y subárbol HTTP.
fn pertenece_al_activo(url: &str, activo: &str) -> bool {
    if url == activo {
        return true;
    }
    let (Ok(url), Ok(activo)) = (Url::parse(url), Url::parse(activo)) else {
        return false;
    };
    let base = activo.path().trim_end_matches('/');
    matches!(activo.scheme(), "http" | "https")
        && url.origin() == activo.origin()
        && (url.path() == base
            || url
                .path()
                .strip_prefix(base)
                .is_some_and(|path| path.starts_with('/')))
        && activo
            .query()
            .is_none_or(|query| url.query() == Some(query))
}

fn campo_entre_corchetes(linea: &str) -> Option<(&str, &str)> {
    let (campo, resto) = linea.trim_start().strip_prefix('[')?.split_once(']')?;
    Some((campo, resto.trim_start()))
}

fn leer_whois(contenido: &str, activo: &str) -> io::Result<BTreeSet<String>> {
    let mut contiene_dominio = false;
    let mut coincide = false;
    let mut salida = BTreeSet::new();
    for (clave, valor) in contenido.lines().filter_map(|linea| linea.split_once(':')) {
        let valor = valor.trim();
        if clave.trim().eq_ignore_ascii_case("domain name") {
            contiene_dominio = true;
            coincide = mismo_dominio(valor, activo);
            if coincide {
                salida.insert(format!(
                    "Dominio registrado: {}",
                    valor.to_ascii_lowercase()
                ));
            }
        } else if coincide && clave.trim().eq_ignore_ascii_case("domain status") {
            if let Some(estado) = valor.split_whitespace().next() {
                salida.insert(format!("Estado WHOIS: {estado}"));
            }
        }
    }
    if !contiene_dominio {
        return Err(invalido(
            "WHOIS sin campo Domain Name. Usa el resultado RDAP o revisa el formato",
        ));
    }
    Ok(salida)
}

fn es_subdominio_de(dominio: &str, base: &str) -> bool {
    let dominio = dominio.trim_end_matches('.').to_ascii_lowercase();
    let base = base.trim_end_matches('.').to_ascii_lowercase();
    dominio == base || dominio.ends_with(&format!(".{base}"))
}

fn leer_observaciones(
    formato: Formato,
    contenido: &str,
    activo: &str,
    herramienta: &str,
) -> io::Result<BTreeSet<String>> {
    let mut salida = BTreeSet::new();
    match formato {
        Formato::WhoisRdap if !contenido.starts_with('{') => return leer_whois(contenido, activo),
        Formato::WhoisRdap => {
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
        }
        Formato::Wappalyzer => {
            for sitio in json::<Vec<SitioWappalyzer>>(contenido)? {
                if sitio.url == activo {
                    for tecnologia in sitio.technologies {
                        let detalle =
                            format!("{} {}", tecnologia.name, tecnologia.versions.join(", "));
                        salida.insert(detalle.trim_end().to_owned());
                    }
                }
            }
        }
        Formato::DominiosPorLinea => {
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
        }
        Formato::Httpx => {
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
        }
        Formato::WebanalyzeJson => {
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
        }
        Formato::Naabu => {
            for (numero, linea) in contenido.lines().map(str::trim).enumerate() {
                if linea.is_empty() {
                    continue;
                }
                let registro: RegistroNaabu = json(linea)
                    .map_err(|e| invalido(format!("Naabu, línea {}: {e}", numero + 1)))?;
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
        }
        Formato::Gobuster => {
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
        }
        Formato::Katana if !contenido.starts_with('{') => {
            let mut rutas = BTreeSet::new();
            for linea in contenido
                .lines()
                .map(str::trim)
                .filter(|linea| !linea.is_empty())
            {
                let url =
                    Url::parse(linea).map_err(|_| invalido("Katana requiere una URL por línea"))?;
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
        }
        Formato::ZapJson => {
            for sitio in json::<InformeZap>(contenido)?.site {
                if pertenece_al_activo(&sitio.nombre, activo) {
                    for alerta in sitio.alerts {
                        salida.insert(format!(
                            "Regla {}: {} (riesgo {})",
                            alerta.pluginid, alerta.alert, alerta.riskcode
                        ));
                    }
                }
            }
        }
        Formato::Nuclei => {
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
        }
        Formato::FfufJson => {
            for resultado in json::<InformeFfuf>(contenido)?.results {
                if pertenece_al_activo(&resultado.url, activo) {
                    salida.insert(format!(
                        "Ruta descubierta por ffuf: {} (HTTP {}, longitud {})",
                        resultado.url, resultado.status, resultado.length
                    ));
                }
            }
        }
        Formato::Katana | Formato::RevisionJson => {
            let revision: Revision = json(contenido)?;
            if revision.herramienta != herramienta {
                return Err(invalido(
                    "La herramienta indicada por la revisión no coincide",
                ));
            }
            for item in revision.observaciones {
                if item.activo.trim().is_empty() || item.resumen.trim().is_empty() {
                    return Err(invalido("Observación sin activo o resumen"));
                }
                if item.activo == activo {
                    salida.insert(item.resumen.trim().to_owned());
                }
            }
        }
        Formato::EntregaDeInforme => return Err(invalido("Se esperaba una fuente de evidencia")),
    }
    Ok(salida)
}

pub(crate) fn consultar_head(
    objetivo: &str,
    alcance: &crate::alcance::AlcanceValidado,
) -> Result<Vec<u8>, String> {
    let url = Url::parse(objetivo).map_err(|e| e.to_string())?;
    if url.path().contains('%') || url.path().contains("//") || url.path().contains(';') {
        return Err("Ruta ambigua para comprobar las exclusiones HTTP".into());
    }
    alcance
        .validar_url(objetivo, false)
        .map_err(|e| e.to_string())?;
    let cliente = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let respuesta = cliente.head(url.clone()).send().map_err(|e| {
        if e.is_timeout() {
            "Tiempo agotado en HEAD".to_owned()
        } else {
            format!("Falló la petición HEAD: {}", e.without_url())
        }
    })?;
    let mut resumen = format!("HEAD HTTP {}", respuesta.status().as_u16());
    if url.scheme() == "https" {
        resumen.push_str(
            if respuesta
                .headers()
                .contains_key("strict-transport-security")
            {
                ". HSTS presente"
            } else {
                ". HSTS ausente"
            },
        );
    }
    let mut observaciones = vec![serde_json::json!({"activo": objetivo, "resumen": resumen})];
    if let Some(location) = respuesta
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
    {
        let destino = url.join(location).ok();
        let resumen_redireccion = match destino.as_ref() {
            Some(destino) if matches!(destino.scheme(), "http" | "https") => {
                if alcance
                    .validar_activo(destino.as_str(), true, false)
                    .is_ok()
                {
                    format!("Redirección dentro del alcance no seguida: {destino}")
                } else {
                    format!("Redirección fuera del alcance no seguida: {destino}")
                }
            }
            _ => format!("Redirección no seguida hacia destino no HTTP: {location}"),
        };
        observaciones.push(serde_json::json!({
            "activo": objetivo,
            "resumen": resumen_redireccion
        }));
    }
    Ok(
        serde_json::json!({"herramienta":"http-head","observaciones":observaciones})
            .to_string()
            .into_bytes(),
    )
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use crate::dominio::{Capacidad, IdTarea, Importacion, Rol};

    fn tarea(herramienta: &str, activo: &str) -> Tarea {
        Tarea {
            id: IdTarea::nuevo(1),
            proposito: "prueba".into(),
            rol: Rol::Recoleccion,
            fuentes_permitidas: vec!["fixture".into()],
            importacion: Some(Importacion {
                herramienta: herramienta.into(),
                activo: activo.into(),
            }),
            capacidad: Capacidad::Cli,
            nota: None,
            dependencias: vec![],
            criterio_cierre: "prueba".into(),
        }
    }

    fn importar_fixture(herramienta: &str, activo: &str, contenido: &[u8]) -> ResumenFuente {
        let t = tarea(herramienta, activo);
        importar(
            &t,
            FuenteLocal {
                herramienta,
                referencia: "fixture",
                contenido,
            },
            activo,
            IdEvidencia::nuevo(1),
            "2026-01-01T00:00:00Z",
            5,
        )
        .unwrap()
    }

    #[test]
    fn fixtures_httpx_nuclei_zap_y_nuevas_herramientas() {
        let activo = "http://127.0.0.1:3000/inicio";
        let httpx = importar_fixture("httpx", activo, include_bytes!("fixtures/httpx.jsonl"));
        assert!(httpx.evidencia.observacion.contains("Estado HTTP: 200"));
        assert!(
            httpx
                .descubiertos
                .iter()
                .any(|u| u == "https://otro.invalid/fuera")
        );

        let nuclei = importar_fixture("nuclei", activo, include_bytes!("fixtures/nuclei.jsonl"));
        assert!(nuclei.evidencia.observacion.contains("exposed-panel"));
        assert!(
            nuclei
                .evidencia
                .observacion
                .contains("severidad declarada: high")
        );

        let webanalyze = importar_fixture(
            "webanalyze",
            activo,
            br#"{"hostname":"http://127.0.0.1:3000/inicio","matches":[{"app_name":"nginx","version":"1.25.0"}]}"#,
        );
        assert!(
            webanalyze
                .evidencia
                .observacion
                .contains("Tecnología detectada por Webanalyze: nginx 1.25.0")
        );

        let naabu = importar_fixture(
            "naabu",
            "127.0.0.1",
            br#"{"ip":"127.0.0.1","port":8080,"protocol":"tcp"}"#,
        );
        assert!(
            naabu
                .evidencia
                .observacion
                .contains("Puerto abierto registrado por Naabu: 8080/tcp en 127.0.0.1")
        );

        let gobuster = importar_fixture("gobuster", activo, b"admin (Status: 301) [Size: 0]\n");
        assert!(
            gobuster
                .evidencia
                .observacion
                .contains("Ruta descubierta por Gobuster: /admin (HTTP 301")
        );

        let zap = importar_fixture(
            "zap-pasivo",
            "http://127.0.0.1:3000",
            include_bytes!("fixtures/zap.json"),
        );
        assert!(
            zap.evidencia
                .observacion
                .contains("X-Content-Type-Options Header Missing")
        );
    }
}
