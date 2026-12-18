use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::alcance::AlcanceValidado;
use crate::dominio::{Alcance, Capacidad};
use std::io;
use std::path::Path;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "zap",
    capacidad: Capacidad::Cli,
    descripcion: "OWASP ZAP mediante Automation Framework (modo pasivo por defecto o activo explícito).",
    formato: Formato::ZapJson,
    habilitada_por_defecto: false,
    respeta_exclusiones: true,
    requiere_url: true,
    // ZAP sí respeta exclusiones mediante includePaths/excludePaths y filtrado
    // del informe; validar el activo con agrupa_rutas=false permite excluir
    // subrutas autorizadas sin rechazar todo el objetivo.
    agrupa_rutas: false,
    usa_host: false,
    usa_archivo_salida: true,
    argumentos_por_defecto: &[
        "-cmd",
        "-silent",
        "-dir",
        "{zap_home}",
        "-autorun",
        "{zap_plan}",
    ],
};

/// URL normalizada del objetivo configurado, conservando su ruta. Se usa como
/// activo de la tarea ZAP y como URL semilla del contexto.
pub(crate) fn url_contexto(alcance: &Alcance) -> Option<String> {
    let mut base = crate::dominio::url_http(&alcance.objetivo)?;
    let ruta = base.path().to_owned();
    let ruta = if ruta.is_empty() { "/" } else { ruta.as_str() };
    base.set_path(ruta);
    base.set_query(None);
    base.set_fragment(None);
    normalizar_puerto(&mut base);
    Some(base.to_string())
}

fn normalizar_puerto(url: &mut url::Url) {
    if (url.scheme() == "http" && url.port() == Some(80))
        || (url.scheme() == "https" && url.port() == Some(443))
    {
        let _ = url.set_port(None);
    }
}

/// URL semilla del contexto de ZAP: el objetivo normalizado con su ruta, para
/// que el spider empiece en el activo real y no en la raíz del dominio.
pub(crate) fn url_plan_contexto(alcance: &Alcance) -> Option<String> {
    url_contexto(alcance)
}

fn escapar_regex(texto: &str) -> String {
    let mut salida = String::with_capacity(texto.len());
    for caracter in texto.chars() {
        if matches!(
            caracter,
            '\\' | '.' | '^' | '$' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}'
        ) {
            salida.push('\\');
        }
        salida.push(caracter);
    }
    salida
}

fn host_regex(host: &str) -> String {
    escapar_regex(host)
}

fn ruta_regex(ruta: &str) -> String {
    if ruta == "/" {
        String::new()
    } else {
        escapar_regex(ruta.trim_end_matches('/'))
    }
}

fn patron_ruta(esquema: &str, host: &str, ruta: &str) -> String {
    let prefijo = if esquema == "any" {
        "^https?://".to_owned()
    } else {
        format!("^{}://", escapar_regex(esquema))
    };
    let ruta = ruta_regex(ruta);
    format!("{prefijo}{}(?::\\d+)?{ruta}(?:[/?#].*)?$", host_regex(host))
}

/// Rutas autorizadas del alcance traducidas a regex de includePaths de ZAP.
pub(crate) fn include_paths(alcance: &Alcance) -> Vec<String> {
    let Some(url) = crate::dominio::url_http(&alcance.objetivo) else {
        return Vec::new();
    };
    let Some(host) = url.host_str() else {
        return Vec::new();
    };
    let rutas: Vec<&str> = alcance
        .rutas
        .iter()
        .map(String::as_str)
        .filter(|ruta| crate::dominio::es_ruta(ruta))
        .collect();
    let mut salida: Vec<String> = rutas
        .into_iter()
        .map(|ruta| patron_ruta("any", host, ruta))
        .collect();
    salida.sort();
    salida.dedup();
    salida
}

/// Exclusiones del alcance traducidas a regex de excludePaths de ZAP.
pub(crate) fn exclude_paths(alcance: &Alcance) -> Vec<String> {
    let Some(objetivo) = crate::dominio::url_http(&alcance.objetivo) else {
        return Vec::new();
    };
    let Some(host_objetivo) = objetivo.host_str() else {
        return Vec::new();
    };
    let mut salida = Vec::new();
    for exclusion in &alcance.exclusiones {
        let exclusion = exclusion.trim();
        if exclusion.is_empty() {
            continue;
        }
        if exclusion.starts_with('/') {
            if crate::dominio::es_ruta(exclusion) {
                salida.push(patron_ruta("any", host_objetivo, exclusion));
            }
        } else if let Some(url) = crate::dominio::url_http(exclusion) {
            if let Some(host) = url.host_str() {
                let ruta = if url.path().is_empty() {
                    "/"
                } else {
                    url.path()
                };
                salida.push(patron_ruta(url.scheme(), host, ruta));
            }
        } else {
            salida.push(patron_ruta("any", exclusion, "/"));
        }
    }
    salida.sort();
    salida.dedup();
    salida
}

#[derive(Debug)]
pub(crate) struct AutenticacionZapPlan {
    pub(crate) tipo: String,
    pub(crate) login_page_url: Option<String>,
    pub(crate) login_request_url: Option<String>,
    pub(crate) cuerpo_login: String,
    pub(crate) hostname: Option<String>,
    pub(crate) port: Option<u16>,
    pub(crate) realm: Option<String>,
    pub(crate) usuario_env: String,
    pub(crate) password_env: String,
    pub(crate) regex_conectado: Option<String>,
    pub(crate) regex_desconectado: Option<String>,
}

pub(crate) struct OpenApiZapPlan {
    pub(crate) archivo: String,
    pub(crate) target_url: String,
    pub(crate) max_mensajes: u32,
}

pub(crate) struct GraphqlZapPlan {
    pub(crate) endpoint: String,
    pub(crate) schema_archivo: Option<String>,
    pub(crate) max_mensajes: u32,
    pub(crate) max_query_depth: u32,
    pub(crate) max_args_depth: u32,
}

pub(crate) struct OpcionesPlanZap<'a> {
    pub(crate) alcance: &'a Alcance,
    pub(crate) activo: &'a str,
    pub(crate) modo: &'a str,
    pub(crate) report_dir: &'a Path,
    pub(crate) report_file: &'a str,
    pub(crate) timeout_segundos: u64,
    pub(crate) autenticacion: Option<&'a AutenticacionZapPlan>,
    pub(crate) openapi: Option<&'a OpenApiZapPlan>,
    pub(crate) graphql: Option<&'a GraphqlZapPlan>,
    pub(crate) semillas: &'a [String],
}

const USUARIO_ZAP: &str = "pentsts-user";

/// Segundos máximos que el propio plan de ZAP puede durar. Se reserva margen
/// para el arranque de la JVM, la generación del informe y el cierre del
/// proceso antes de que venza el timeout de pentsts.
fn presupuesto_plan_segundos(timeout_segundos: u64) -> u64 {
    let reserva = (timeout_segundos / 6).clamp(15, 90);
    timeout_segundos.saturating_sub(reserva).max(5)
}

/// Genera un plan de Automation Framework para ZAP. El plan no contiene
/// credenciales: referencia variables de entorno y escapa todas las cadenas
/// mediante comillas JSON, válidas en YAML.
pub(crate) fn generar_plan_yaml(opciones: &OpcionesPlanZap<'_>) -> Result<String, String> {
    let modo = opciones.modo.trim().to_ascii_lowercase();
    let activo = match modo.as_str() {
        "pasivo" => false,
        "activo" => true,
        otro => return Err(format!("Modo de ZAP inválido: {otro}")),
    };
    let max_duration = presupuesto_plan_segundos(opciones.timeout_segundos);
    // Deja al menos un minuto para spider, passive scan y el informe antes de
    // que el barrido activo consuma el presupuesto restante.
    let minutos_activo = (max_duration.saturating_sub(120) / 60).max(1);
    let max_rule_duration = minutos_activo.min(2);
    let report_dir = opciones.report_dir.to_string_lossy();
    let contexto =
        url_plan_contexto(opciones.alcance).unwrap_or_else(|| opciones.activo.to_owned());
    let auth = opciones.autenticacion;

    let mut yaml = String::new();
    yaml.push_str("env:\n  contexts:\n    - name: \"pentsts\"\n      urls:\n");
    let mut urls_contexto = vec![contexto.clone()];
    for semilla in opciones.semillas {
        let semilla = semilla.trim();
        if !semilla.is_empty() && !urls_contexto.iter().any(|url| url == semilla) {
            urls_contexto.push(semilla.to_owned());
        }
    }
    for url in &urls_contexto {
        yaml.push_str("        - ");
        yaml.push_str(&yaml_cadena(url));
        yaml.push('\n');
    }
    let include = include_paths(opciones.alcance);
    if !include.is_empty() {
        yaml.push_str("      includePaths:\n");
        for patron in include {
            yaml.push_str("        - ");
            yaml.push_str(&yaml_cadena(&patron));
            yaml.push('\n');
        }
    }
    let exclude = exclude_paths(opciones.alcance);
    if !exclude.is_empty() {
        yaml.push_str("      excludePaths:\n");
        for patron in exclude {
            yaml.push_str("        - ");
            yaml.push_str(&yaml_cadena(&patron));
            yaml.push('\n');
        }
    }
    if let Some(auth) = auth {
        yaml.push_str("      authentication:\n");
        yaml.push_str(&format!("        method: {}\n", yaml_cadena(&auth.tipo)));
        yaml.push_str("        parameters:\n");
        if auth.tipo == "form" || auth.tipo == "json" {
            if let Some(valor) = auth
                .login_page_url
                .as_deref()
                .or(auth.login_request_url.as_deref())
            {
                yaml.push_str(&format!("          loginPageUrl: {}\n", yaml_cadena(valor)));
            }
            if let Some(valor) = auth.login_request_url.as_deref() {
                yaml.push_str(&format!(
                    "          loginRequestUrl: {}\n",
                    yaml_cadena(valor)
                ));
            }
            yaml.push_str(&format!(
                "          loginRequestBody: {}\n",
                yaml_cadena(&auth.cuerpo_login)
            ));
        } else {
            if let Some(valor) = auth.hostname.as_deref() {
                yaml.push_str(&format!("          hostname: {}\n", yaml_cadena(valor)));
            }
            if let Some(puerto) = auth.port {
                yaml.push_str(&format!("          port: {puerto}\n"));
            }
            if let Some(valor) = auth.realm.as_deref() {
                yaml.push_str(&format!("          realm: {}\n", yaml_cadena(valor)));
            }
        }
        if auth.regex_conectado.is_some() || auth.regex_desconectado.is_some() {
            yaml.push_str("        verification:\n          method: \"response\"\n");
            if let Some(valor) = auth.regex_conectado.as_deref() {
                yaml.push_str(&format!(
                    "          loggedInRegex: {}\n",
                    yaml_cadena(valor)
                ));
            }
            if let Some(valor) = auth.regex_desconectado.as_deref() {
                yaml.push_str(&format!(
                    "          loggedOutRegex: {}\n",
                    yaml_cadena(valor)
                ));
            }
        }
        yaml.push_str("      sessionManagement:\n        method: \"cookie\"\n");
        yaml.push_str("      users:\n        - name: \"");
        yaml.push_str(USUARIO_ZAP);
        yaml.push_str("\"\n          credentials:\n            username: \"${");
        yaml.push_str(&auth.usuario_env);
        yaml.push_str("}\"\n            password: \"${");
        yaml.push_str(&auth.password_env);
        yaml.push_str("}\"\n");
    }
    yaml.push_str("  parameters:\n    failOnError: true\n    failOnWarning: false\n    progressToStdout: true\n");
    yaml.push_str(&format!("    maxDuration: {max_duration}\n"));
    if let Some(auth) = auth {
        // Documentar las variables usadas sin incluir sus valores.
        yaml.push_str("  vars:\n");
        yaml.push_str(&format!(
            "    zapUser: \"${{{}}}\"\n    zapPass: \"${{{}}}\"\n",
            auth.usuario_env, auth.password_env
        ));
    }

    yaml.push_str("jobs:\n");
    yaml.push_str("  - type: spider\n    parameters:\n      context: \"pentsts\"\n");
    yaml.push_str(&format!("      url: {}\n", yaml_cadena(&contexto)));
    if auth.is_some() {
        yaml.push_str(&format!("      user: \"{USUARIO_ZAP}\"\n"));
    }
    yaml.push_str(&format!(
        "      maxDuration: 1\n      maxDepth: 5\n      maxChildren: 10\n      threadCount: 1\n      postForm: false\n      processForm: false\n      logoutAvoidance: true\n"
    ));
    if let Some(openapi) = opciones.openapi {
        yaml.push_str("  - type: openapi\n    parameters:\n");
        yaml.push_str(&format!(
            "      apiFile: {}\n      context: \"pentsts\"\n",
            yaml_cadena(&openapi.archivo)
        ));
        if auth.is_some() {
            yaml.push_str(&format!("      user: \"{USUARIO_ZAP}\"\n"));
        }
        yaml.push_str(&format!(
            "      targetUrl: {}\n      maxMessages: {}\n",
            yaml_cadena(&openapi.target_url),
            openapi.max_mensajes
        ));
    }
    if let Some(graphql) = opciones.graphql {
        yaml.push_str("  - type: graphql\n    parameters:\n");
        yaml.push_str(&format!(
            "      endpoint: {}\n",
            yaml_cadena(&graphql.endpoint)
        ));
        if let Some(archivo) = graphql.schema_archivo.as_deref() {
            yaml.push_str(&format!("      schemaFile: {}\n", yaml_cadena(archivo)));
        }
        yaml.push_str(&format!(
            "      queryGenEnabled: true\n      maxQueryDepth: {}\n      maxArgsDepth: {}\n      requestMethod: \"post_json\"\n      maxMessages: {}\n",
            graphql.max_query_depth, graphql.max_args_depth, graphql.max_mensajes
        ));
    }
    yaml.push_str("  - type: passiveScan-config\n    parameters:\n      scanOnlyInScope: true\n      maxAlertsPerRule: 10\n");
    yaml.push_str("  - type: passiveScan-wait\n    parameters:\n      maxDuration: 1\n");
    if activo {
        yaml.push_str("  - type: activeScan\n    parameters:\n      context: \"pentsts\"\n");
        if auth.is_some() {
            yaml.push_str(&format!("      user: \"{USUARIO_ZAP}\"\n"));
        }
        yaml.push_str(&format!(
            "      maxRuleDurationInMins: {max_rule_duration}\n      maxScanDurationInMins: {minutos_activo}\n      defaultStrength: \"Low\"\n      defaultThreshold: \"Low\"\n      delayInMs: 250\n      threadPerHost: 1\n      maxAlertsPerRule: 10\n"
        ));
    }
    yaml.push_str("  - type: report\n    parameters:\n      template: \"traditional-json\"\n");
    yaml.push_str(&format!(
        "      reportDir: {}\n      reportFile: {}\n      displayReport: false\n",
        yaml_cadena(&report_dir),
        yaml_cadena(opciones.report_file)
    ));
    Ok(yaml)
}

fn yaml_cadena(valor: &str) -> String {
    serde_json::to_string(valor).unwrap_or_else(|_| "\"\"".to_owned())
}

pub(super) fn leer(
    contenido: &str,
    activo: &str,
    alcance: Option<&AlcanceValidado>,
) -> io::Result<BTreeSet<String>> {
    let informe: InformeZap = json(contenido)?;
    let permitida = |uri: &str| -> bool {
        if let Some(alcance) = alcance {
            alcance.validar_activo(uri, true, false).is_ok()
        } else {
            pertenece_al_activo(uri, activo)
        }
    };
    let mut salida = BTreeSet::new();
    for sitio in informe.site {
        for alerta in sitio.alerts {
            let total_instancias = alerta.instances.len();
            let dentro = if alerta.instances.is_empty() {
                let sitio_permitido = pertenece_al_activo(&sitio.nombre, activo)
                    || alcance
                        .is_some_and(|a| a.validar_activo(&sitio.nombre, true, false).is_ok());
                usize::from(sitio_permitido)
            } else {
                alerta
                    .instances
                    .iter()
                    .filter(|instancia| permitida(&instancia.uri))
                    .count()
            };
            if dentro == 0 {
                continue;
            }
            let plugin = texto_campo(&alerta.pluginid).unwrap_or_else(|| "desconocida".into());
            let nombre = alerta.alert.trim();
            let riesgo = texto_campo(&alerta.riskcode).unwrap_or_default();
            let severidad = match riesgo.as_str() {
                "3" => "high",
                "2" => "medium",
                "1" => "low",
                _ => "info",
            };
            let mut detalle = format!("Regla {plugin}: {nombre} (severidad declarada: {severidad}");
            if let Some(confianza) = texto_campo(&alerta.confidence) {
                detalle.push_str(&format!(
                    "; confianza declarada: {}",
                    confianza_texto(&confianza)
                ));
            }
            if let Some(cwe) = texto_campo(&alerta.cweid) {
                if cwe != "0" && cwe != "-1" {
                    detalle.push_str(&format!("; CWE {cwe}"));
                }
            }
            detalle.push_str(&format!("; instancias dentro del alcance: {dentro}"));
            if total_instancias > dentro {
                detalle.push_str(&format!(" de {total_instancias}"));
            }
            detalle.push(')');
            salida.insert(detalle);
            if salida.len() >= 500 {
                return Ok(salida);
            }
        }
    }
    Ok(salida)
}

pub(super) fn descubiertos(contenido: &str) -> Vec<String> {
    let Ok(valor) = serde_json::from_str::<serde_json::Value>(contenido) else {
        return Vec::new();
    };
    let mut salida = Vec::new();
    let mut agregar = |texto: &str| {
        let texto = texto.trim();
        if !texto.is_empty() && salida.len() < 200 && !salida.iter().any(|v: &String| v == texto) {
            salida.push(texto.to_owned());
        }
    };
    if let Some(sitios) = valor.get("site").and_then(|v| v.as_array()) {
        for sitio in sitios {
            if let Some(nombre) = sitio.get("@name").and_then(|v| v.as_str()) {
                agregar(nombre);
            }
            if let Some(alertas) = sitio.get("alerts").and_then(|v| v.as_array()) {
                for alerta in alertas {
                    if let Some(instancias) = alerta.get("instances").and_then(|v| v.as_array()) {
                        for instancia in instancias {
                            if let Some(uri) = instancia.get("uri").and_then(|v| v.as_str()) {
                                agregar(uri);
                            }
                        }
                    }
                }
            }
        }
    }
    salida
}

fn texto_campo(valor: &Option<serde_json::Value>) -> Option<String> {
    match valor {
        Some(serde_json::Value::String(texto)) => {
            let texto = texto.trim();
            (!texto.is_empty()).then(|| texto.to_owned())
        }
        Some(serde_json::Value::Number(numero)) => Some(numero.to_string()),
        Some(serde_json::Value::Bool(valor)) => Some(valor.to_string()),
        _ => None,
    }
}

fn confianza_texto(valor: &str) -> &str {
    match valor {
        "0" => "user",
        "1" => "low",
        "2" => "medium",
        "3" => "high",
        "4" => "confirmed",
        otra => otra,
    }
}

#[derive(Deserialize)]
struct InformeZap {
    #[serde(default)]
    site: Vec<SitioZap>,
}

#[derive(Deserialize)]
struct SitioZap {
    #[serde(rename = "@name", default)]
    nombre: String,
    #[serde(default)]
    alerts: Vec<AlertaZap>,
}

#[derive(Deserialize)]
struct AlertaZap {
    #[serde(default)]
    pluginid: Option<serde_json::Value>,
    #[serde(default)]
    alert: String,
    #[serde(default)]
    riskcode: Option<serde_json::Value>,
    #[serde(default)]
    confidence: Option<serde_json::Value>,
    #[serde(default)]
    cweid: Option<serde_json::Value>,
    #[serde(default)]
    instances: Vec<InstanciaZap>,
}

#[derive(Deserialize)]
struct InstanciaZap {
    #[serde(default)]
    uri: String,
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn alcance() -> Alcance {
        Alcance {
            objetivo: "https://ejemplo.test/app/inicio".into(),
            dominios: vec!["ejemplo.test".into()],
            rutas: vec!["/app".into()],
            exclusiones: vec![],
        }
    }

    fn opciones<'a>(
        alcance: &'a Alcance,
        modo: &'a str,
        report_dir: &'a Path,
        report_file: &'a str,
    ) -> OpcionesPlanZap<'a> {
        OpcionesPlanZap {
            alcance,
            activo: "https://ejemplo.test/app",
            modo,
            report_dir,
            report_file,
            timeout_segundos: 600,
            autenticacion: None,
            openapi: None,
            graphql: None,
            semillas: &[],
        }
    }

    #[test]
    fn url_contexto_conserva_la_ruta_del_objetivo() {
        assert_eq!(
            url_contexto(&alcance()).as_deref(),
            Some("https://ejemplo.test/app/inicio")
        );
        assert_eq!(
            url_plan_contexto(&alcance()).as_deref(),
            Some("https://ejemplo.test/app/inicio")
        );
        let mut con_puerto = alcance();
        con_puerto.objetivo = "http://ejemplo.test:80/".into();
        con_puerto.rutas = vec!["/".into()];
        assert_eq!(
            url_contexto(&con_puerto).as_deref(),
            Some("http://ejemplo.test/")
        );
    }

    #[test]
    fn url_contexto_conserva_la_barra_final_del_objetivo() {
        let mut con_barra = alcance();
        con_barra.objetivo = "https://ejemplo.test/app/inicio/".into();
        assert_eq!(
            url_contexto(&con_barra).as_deref(),
            Some("https://ejemplo.test/app/inicio/")
        );
        assert_eq!(
            url_plan_contexto(&con_barra).as_deref(),
            Some("https://ejemplo.test/app/inicio/")
        );
    }

    #[test]
    fn plan_siembra_conserva_barra_final_en_api() {
        let alcance = Alcance {
            objetivo: "https://api.ejemplo.test/api/v2/".into(),
            dominios: vec!["api.ejemplo.test".into()],
            rutas: vec!["/".into()],
            exclusiones: vec![],
        };
        let yaml = generar_plan_yaml(&opciones(
            &alcance,
            "pasivo",
            Path::new("/tmp/salida"),
            "tarea-1.salida",
        ))
        .unwrap();
        assert!(yaml.contains("      urls:\n        - \"https://api.ejemplo.test/api/v2/\"\n"));
        assert!(yaml.contains("      url: \"https://api.ejemplo.test/api/v2/\"\n"));
    }

    #[test]
    fn plan_incluye_semillas_extra_sin_duplicados() {
        let alcance = Alcance {
            objetivo: "https://api.ejemplo.test/api/v2/".into(),
            dominios: vec!["api.ejemplo.test".into()],
            rutas: vec!["/api/v2".into()],
            exclusiones: vec![],
        };
        let semillas = vec![
            "https://api.ejemplo.test/api/v2/items".to_owned(),
            "https://api.ejemplo.test/api/v2/".to_owned(),
            "https://api.ejemplo.test/api/v2/items".to_owned(),
        ];
        let mut opciones = opciones(
            &alcance,
            "pasivo",
            Path::new("/tmp/salida"),
            "tarea-1.salida",
        );
        opciones.semillas = &semillas;
        let yaml = generar_plan_yaml(&opciones).unwrap();
        assert_eq!(
            yaml.matches("https://api.ejemplo.test/api/v2/items")
                .count(),
            1
        );
        assert_eq!(
            yaml.matches("        - \"https://api.ejemplo.test/api/v2/\"\n")
                .count(),
            1
        );
        assert!(yaml.contains("        - \"https://api.ejemplo.test/api/v2/items\"\n"));
    }

    #[test]
    fn plan_siembra_la_ruta_del_objetivo_y_conserva_el_alcance_raiz() {
        let alcance = Alcance {
            objetivo: "https://api.ejemplo.test/api/v2".into(),
            dominios: vec!["api.ejemplo.test".into()],
            rutas: vec!["/".into()],
            exclusiones: vec![],
        };
        let yaml = generar_plan_yaml(&opciones(
            &alcance,
            "pasivo",
            Path::new("/tmp/salida"),
            "tarea-1.salida",
        ))
        .unwrap();
        assert!(yaml.contains("      urls:\n        - \"https://api.ejemplo.test/api/v2\"\n"));
        assert!(yaml.contains("      url: \"https://api.ejemplo.test/api/v2\"\n"));
        assert!(!yaml.contains("        - \"https://api.ejemplo.test/\"\n"));
        assert!(yaml.contains("includePaths:"));
        assert!(yaml.contains("^https?://api\\\\.ejemplo\\\\.test"));
    }

    #[test]
    fn plan_incluye_rutas_autorizadas_y_exclusiones() {
        let mut alcance = alcance();
        alcance.exclusiones = vec!["/app/privado".into(), "otro.test".into()];
        let yaml = generar_plan_yaml(&opciones(
            &alcance,
            "pasivo",
            Path::new("/tmp/salida"),
            "tarea-1.salida",
        ))
        .unwrap();
        assert!(yaml.contains("includePaths:"));
        assert!(yaml.contains("/app"));
        assert!(yaml.contains("excludePaths:"));
        assert!(yaml.contains("privado"));
        assert!(yaml.contains("otro\\\\.test"));
    }

    #[test]
    fn plan_pasivo_no_incluye_active_scan() {
        let alcance = alcance();
        let yaml = generar_plan_yaml(&opciones(
            &alcance,
            "pasivo",
            Path::new(r"C:\tmp\salida"),
            "tarea-1.salida",
        ))
        .unwrap();
        assert!(yaml.contains("type: spider"));
        assert!(yaml.contains("type: passiveScan-wait"));
        assert!(yaml.contains("template: \"traditional-json\""));
        assert!(!yaml.contains("type: activeScan"));
    }

    #[test]
    fn plan_activo_incluye_controles_conservadores() {
        let alcance = alcance();
        let yaml = generar_plan_yaml(&opciones(
            &alcance,
            "activo",
            Path::new("/tmp/salida"),
            "tarea-1.salida",
        ))
        .unwrap();
        assert!(yaml.contains("type: activeScan"));
        assert!(yaml.contains("defaultStrength: \"Low\""));
        assert!(yaml.contains("defaultThreshold: \"Low\""));
        assert!(yaml.contains("threadPerHost: 1"));
        assert!(yaml.contains("delayInMs: 250"));
    }

    #[test]
    fn plan_reserva_tiempo_para_spider_y_reporte() {
        let alcance = alcance();
        let yaml = generar_plan_yaml(&opciones(
            &alcance,
            "activo",
            Path::new("/tmp/salida"),
            "tarea-1.salida",
        ))
        .unwrap();
        assert!(yaml.contains("    maxDuration: 510\n"));
        assert!(yaml.contains("      maxScanDurationInMins: 6\n"));
        assert!(yaml.contains("      maxRuleDurationInMins: 2\n"));
        assert!(yaml.contains("      maxDuration: 1\n"));
    }

    #[test]
    fn plan_rechaza_modo_desconocido() {
        let alcance = alcance();
        assert!(
            generar_plan_yaml(&opciones(&alcance, "insane", Path::new("/tmp"), "salida")).is_err()
        );
    }

    #[test]
    fn plan_incluye_autenticacion_sin_secretos_openapi_y_graphql() {
        let alcance = alcance();
        let auth = AutenticacionZapPlan {
            tipo: "form".into(),
            login_page_url: Some("https://ejemplo.test/app/login".into()),
            login_request_url: Some("https://ejemplo.test/app/login".into()),
            cuerpo_login: "username=${ZAP_USER}&password=${ZAP_PASS}".into(),
            hostname: None,
            port: None,
            realm: None,
            usuario_env: "ZAP_USER".into(),
            password_env: "ZAP_PASS".into(),
            regex_conectado: Some("dashboard".into()),
            regex_desconectado: None,
        };
        let openapi = OpenApiZapPlan {
            archivo: "/tmp/openapi.json".into(),
            target_url: "https://ejemplo.test/app".into(),
            max_mensajes: 50,
        };
        let graphql = GraphqlZapPlan {
            endpoint: "https://ejemplo.test/app/graphql".into(),
            schema_archivo: None,
            max_mensajes: 25,
            max_query_depth: 3,
            max_args_depth: 2,
        };
        let mut opciones = opciones(&alcance, "pasivo", Path::new("/tmp"), "salida");
        opciones.autenticacion = Some(&auth);
        opciones.openapi = Some(&openapi);
        opciones.graphql = Some(&graphql);
        let yaml = generar_plan_yaml(&opciones).unwrap();
        assert!(yaml.contains("method: \"form\""));
        assert!(yaml.contains("username: \"${ZAP_USER}\""));
        assert!(yaml.contains("password: \"${ZAP_PASS}\""));
        assert!(yaml.contains("type: openapi"));
        assert!(yaml.contains("targetUrl: \"https://ejemplo.test/app\""));
        assert!(yaml.contains("type: graphql"));
        assert!(yaml.contains("endpoint: \"https://ejemplo.test/app/graphql\""));
        assert!(yaml.contains("user: \"pentsts-user\""));
    }

    #[test]
    fn parser_filtra_instancias_fuera_de_alcance_y_lee_campos() {
        let informe = r#"{
          "site": [{
            "@name": "http://127.0.0.1:3000",
            "alerts": [{
              "pluginid": "40012",
              "alert": "Cross Site Scripting (Reflected)",
              "riskcode": "3",
              "confidence": "2",
              "cweid": "79",
              "instances": [
                {"uri": "http://127.0.0.1:3000/inicio?q=1"},
                {"uri": "http://fuera.invalid/otra"}
              ]
            }]
          }]
        }"#;
        let observaciones = leer(informe, "http://127.0.0.1:3000/inicio", None).unwrap();
        let texto = observaciones.iter().next().unwrap();
        assert!(texto.contains("severidad declarada: high"));
        assert!(texto.contains("confianza declarada: medium"));
        assert!(texto.contains("CWE 79"));
        assert!(texto.contains("instancias dentro del alcance: 1 de 2"));
        assert_eq!(observaciones.len(), 1);
    }

    #[test]
    fn parser_aplica_alcance_y_exclusiones() {
        let alcance = AlcanceValidado::nuevo(Alcance {
            objetivo: "http://127.0.0.1:3000/inicio".into(),
            dominios: vec!["127.0.0.1".into()],
            rutas: vec!["/".into()],
            exclusiones: vec!["/privado".into()],
        })
        .unwrap();
        let informe = r#"{
          "site": [{
            "@name": "http://127.0.0.1:3000",
            "alerts": [{
              "pluginid": "1",
              "alert": "Alerta",
              "riskcode": "1",
              "instances": [
                {"uri": "http://127.0.0.1:3000/inicio"},
                {"uri": "http://127.0.0.1:3000/privado/x"},
                {"uri": "http://127.0.0.1:3000/otra"}
              ]
            }]
          }]
        }"#;
        let observaciones = leer(informe, "http://127.0.0.1:3000/inicio", Some(&alcance)).unwrap();
        let texto = observaciones.iter().next().unwrap();
        assert!(texto.contains("instancias dentro del alcance: 2 de 3"));
    }
}
