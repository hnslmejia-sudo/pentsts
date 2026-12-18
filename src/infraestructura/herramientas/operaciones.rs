use super::catalogo;
use crate::dominio::alcance::AlcanceValidado;
use crate::dominio::{EstadoOperacion, IdEjecucion, Tarea};
use crate::infraestructura::almacenamiento::Almacenamiento;
use crate::infraestructura::config_herramientas::{
    ConfigAutenticacionZap, ConfigGraphqlZap, ConfigOpenApiZap, HerramientaResuelta,
    sustituir_argumentos,
};
use crate::infraestructura::procesos::{
    self as ejecutor, CANCELADO, ErrorLanzamiento, SalidaProceso,
};
use std::{fs, thread, time::Duration};
use time::OffsetDateTime;

pub(crate) struct Trabajo {
    pub(crate) tarea: Tarea,
    pub(crate) programa: String,
    pub(crate) argumentos: Vec<String>,
    pub(crate) argumentos_redactados: Vec<String>,
    pub(crate) argumentos_version: Vec<String>,
    pub(crate) entorno: Vec<(String, String)>,
    pub(crate) timeout: Duration,
    pub(crate) limite_salida: usize,
    pub(crate) version_minima: Option<String>,
    pub(crate) usa_archivo: bool,
    pub(crate) ruta_salida: Option<std::path::PathBuf>,
    pub(crate) codigo_advertencia: Option<i32>,
    pub(crate) requiere_archivo: bool,
    pub(crate) auxiliares: Vec<String>,
    pub(crate) _directorio_temporal: Option<tempfile::TempDir>,
}

pub(crate) struct ResultadoTrabajo {
    pub(crate) trabajo: Trabajo,
    pub(crate) version: Option<String>,
    pub(crate) estado: EstadoOperacion,
    pub(crate) motivo: Option<String>,
    pub(crate) salida: Option<SalidaProceso>,
}

pub(crate) fn preparar_trabajo_cli(
    almacenamiento: &Almacenamiento,
    id_ejecucion: IdEjecucion,
    tarea: &Tarea,
    activo: &str,
    resuelta: &HerramientaResuelta,
    alcance: &AlcanceValidado,
    _fecha: &str,
) -> Result<Trabajo, String> {
    let definicion = catalogo::definicion(&resuelta.clave)
        .ok_or_else(|| format!("Herramienta desconocida: {}", resuelta.clave))?;
    alcance
        .validar_activo(activo, definicion.requiere_url, definicion.agrupa_rutas)
        .map_err(|e| e.to_string())?;
    let url = alcance
        .url_objetivo()
        .ok_or_else(|| "Objetivo inválido".to_owned())?;
    let host = url.host_str().unwrap_or("").to_owned();
    let puerto = url
        .port_or_known_default()
        .map(|p| p.to_string())
        .unwrap_or_default();
    let usa_archivo =
        definicion.usa_archivo_salida || resuelta.argumentos.iter().any(|a| a.contains("{salida}"));
    let ruta_salida = if usa_archivo {
        let nombre = if resuelta.clave == "zap" {
            // El template traditional-json añade la extensión .json al nombre base.
            format!("tarea-{}.salida.json", tarea.id.valor())
        } else {
            format!("tarea-{}.salida", tarea.id.valor())
        };
        let ruta = almacenamiento
            .preparar_ruta_artefacto(id_ejecucion, &nombre)
            .map_err(|e| e.to_string())?;
        Some(ruta)
    } else {
        None
    };
    let plantilla: Vec<String> = resuelta.argumentos.clone();
    let recursos =
        crate::infraestructura::config_herramientas::directorio_herramientas_empaquetadas();
    let recursos_texto = recursos
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_owned());
    let url_fuzz = format!("{}/FUZZ", activo.trim_end_matches('/'));
    let mut valores = vec![
        ("url", activo.to_owned()),
        ("url_fuzz", url_fuzz),
        ("host", host.clone()),
        ("puerto", puerto.clone()),
        ("dominio", host),
        (
            "salida",
            ruta_salida
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
        ("recursos", recursos_texto),
    ];
    let mut auxiliares = Vec::new();
    let mut directorio_temporal = None;
    let mut entorno = Vec::new();
    if resuelta.clave == "zap" {
        let temporal = tempfile::Builder::new()
            .prefix("pentsts-zap-")
            .tempdir()
            .map_err(|error| format!("No se pudo crear el directorio temporal de ZAP: {error}"))?;
        let salida = ruta_salida
            .as_ref()
            .ok_or_else(|| "ZAP requiere una ruta de salida para el informe".to_owned())?;
        let report_dir = salida
            .parent()
            .ok_or_else(|| "La ruta de salida de ZAP no tiene directorio".to_owned())?;
        let report_file = salida
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "El nombre de salida de ZAP no es válido".to_owned())?;
        let report_file = report_file
            .strip_suffix(".json")
            .ok_or_else(|| "El nombre de salida de ZAP debe terminar en .json".to_owned())?;
        let modo = resuelta.modo.as_deref().unwrap_or("pasivo");
        let autenticacion = match &resuelta.autenticacion {
            Some(auth) => preparar_autenticacion_zap(auth, alcance, &mut entorno)?,
            None => None,
        };
        let semillas = preparar_semillas_zap(&resuelta.semillas, alcance)?;
        let directorio_definiciones = temporal.path().join("pentsts-definiciones");
        let openapi = match &resuelta.openapi {
            Some(openapi) => Some(preparar_openapi_zap(
                openapi,
                alcance,
                &directorio_definiciones,
            )?),
            None => None,
        };
        let graphql = match &resuelta.graphql {
            Some(graphql) => Some(preparar_graphql_zap(
                graphql,
                alcance,
                &directorio_definiciones,
            )?),
            None => None,
        };
        let opciones_plan = super::zap::OpcionesPlanZap {
            alcance: alcance.alcance(),
            activo,
            modo,
            report_dir,
            report_file,
            timeout_segundos: resuelta.timeout_segundos,
            autenticacion: autenticacion.as_ref(),
            openapi: openapi.as_ref(),
            graphql: graphql.as_ref(),
            semillas: &semillas,
        };
        let plan = super::zap::generar_plan_yaml(&opciones_plan)?;
        let plan_nombre = format!("tarea-{}.zap-plan.yaml", tarea.id.valor());
        let plan_ref = almacenamiento
            .guardar_artefacto(id_ejecucion, &plan_nombre, plan.as_bytes())
            .map_err(|error| error.to_string())?;
        let plan_ruta = almacenamiento
            .ruta_artefacto(&plan_ref)
            .map_err(|error| error.to_string())?;
        auxiliares.push(plan_ref);
        valores.push(("zap_home", temporal.path().to_string_lossy().into_owned()));
        valores.push(("zap_plan", plan_ruta.to_string_lossy().into_owned()));
        directorio_temporal = Some(temporal);
    }
    let mut argumentos = sustituir_argumentos(&plantilla, &valores)?;
    let argumentos_version = sustituir_argumentos(&resuelta.argumentos_version, &valores)?;
    if resuelta.clave == "nuclei" && !argumentos.iter().any(|a| a == "-t" || a.starts_with("-t=")) {
        if let Some(dir) = &recursos {
            let plantillas = dir.join("nuclei-templates");
            if plantillas.is_dir() {
                argumentos.push("-t".into());
                argumentos.push(plantillas.to_string_lossy().into_owned());
            }
        }
    }
    if resuelta.clave == "gobuster"
        && !argumentos
            .iter()
            .any(|a| a == "--exclude-length" || a == "--xl" || a.starts_with("--exclude-length="))
    {
        if let Some(longitud) = longitud_respuesta_comodin(&url, alcance) {
            argumentos.push("--exclude-length".into());
            argumentos.push(longitud.to_string());
        }
    }
    let argumentos_redactados = ejecutor::redactar_argumentos(&argumentos);
    let es_zap = resuelta.clave == "zap";
    Ok(Trabajo {
        tarea: tarea.clone(),
        programa: resuelta.ruta.clone(),
        argumentos,
        argumentos_redactados,
        argumentos_version,
        entorno,
        timeout: Duration::from_secs(resuelta.timeout_segundos),
        limite_salida: resuelta.limite_salida_bytes,
        version_minima: resuelta.version_minima.clone(),
        usa_archivo,
        ruta_salida,
        codigo_advertencia: es_zap.then_some(2),
        requiere_archivo: es_zap,
        auxiliares,
        _directorio_temporal: directorio_temporal,
    })
}

fn leer_variable_entorno(nombre: &str) -> Result<String, String> {
    let valor = std::env::var(nombre)
        .map_err(|_| format!("Falta la variable de entorno {nombre} requerida por ZAP"))?;
    let valor = valor.trim().to_owned();
    if valor.is_empty() {
        return Err(format!("La variable de entorno {nombre} está vacía"));
    }
    Ok(valor)
}

fn valor_cabecera_bearer(token: &str) -> String {
    let token = token.trim();
    if token
        .get(..7)
        .is_some_and(|prefijo| prefijo.eq_ignore_ascii_case("bearer "))
    {
        token.to_owned()
    } else {
        format!("Bearer {token}")
    }
}

fn preparar_autenticacion_bearer_zap(
    auth: &ConfigAutenticacionZap,
    alcance: &AlcanceValidado,
    entorno: &mut Vec<(String, String)>,
) -> Result<(), String> {
    let token_env = auth.token_env.trim().to_owned();
    let token = leer_variable_entorno(&token_env)?;
    if token.chars().any(char::is_control) {
        return Err(format!(
            "La variable de entorno {token_env} contiene caracteres de control no válidos para una cabecera HTTP"
        ));
    }
    let url = alcance
        .url_objetivo()
        .ok_or_else(|| "Objetivo inválido para la autenticación Bearer de ZAP".to_owned())?;
    let host = url
        .host_str()
        .map(str::to_owned)
        .ok_or_else(|| "El objetivo no tiene host para ZAP_AUTH_HEADER_SITE".to_owned())?;
    entorno.push((
        "ZAP_AUTH_HEADER_VALUE".to_owned(),
        valor_cabecera_bearer(&token),
    ));
    entorno.push(("ZAP_AUTH_HEADER".to_owned(), "Authorization".to_owned()));
    entorno.push(("ZAP_AUTH_HEADER_SITE".to_owned(), host));
    Ok(())
}

fn preparar_autenticacion_zap(
    auth: &ConfigAutenticacionZap,
    alcance: &AlcanceValidado,
    entorno: &mut Vec<(String, String)>,
) -> Result<Option<super::zap::AutenticacionZapPlan>, String> {
    let tipo = auth.tipo.trim().to_ascii_lowercase();
    if matches!(tipo.as_str(), "bearer" | "jwt") {
        preparar_autenticacion_bearer_zap(auth, alcance, entorno)?;
        return Ok(None);
    }
    let usuario_env = auth.usuario_env.trim().to_owned();
    let password_env = auth.password_env.trim().to_owned();
    let usuario = leer_variable_entorno(&usuario_env)?;
    let password = leer_variable_entorno(&password_env)?;
    entorno.push((usuario_env.clone(), usuario));
    entorno.push((password_env.clone(), password));
    let tipo = auth.tipo.trim().to_ascii_lowercase();
    if let Some(url) = auth.login_request_url.as_deref() {
        let url = url.trim();
        if !url.is_empty() && !matches!(tipo.as_str(), "http") {
            alcance
                .validar_url(url, true)
                .map_err(|e| format!("login_request_url de ZAP fuera de alcance: {e}"))?;
        }
    }
    if let Some(url) = auth.login_page_url.as_deref() {
        let url = url.trim();
        if !url.is_empty() {
            alcance
                .validar_url(url, true)
                .map_err(|e| format!("login_page_url de ZAP fuera de alcance: {e}"))?;
        }
    }
    let cuerpo_login = auth
        .cuerpo_login
        .clone()
        .unwrap_or_else(|| match tipo.as_str() {
            "json" => r#"{"username":"{usuario}","password":"{password}"}"#.to_owned(),
            _ => "username={usuario}&password={password}".to_owned(),
        });
    let cuerpo_login = cuerpo_login
        .replace("{usuario}", &format!("${{{usuario_env}}}"))
        .replace("{password}", &format!("${{{password_env}}}"));
    Ok(Some(super::zap::AutenticacionZapPlan {
        tipo,
        login_page_url: auth
            .login_page_url
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        login_request_url: auth
            .login_request_url
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        cuerpo_login,
        hostname: auth.hostname.clone(),
        port: auth.port,
        realm: auth.realm.clone(),
        usuario_env,
        password_env,
        regex_conectado: auth.regex_conectado.clone(),
        regex_desconectado: auth.regex_desconectado.clone(),
    }))
}

fn preparar_semillas_zap(
    semillas: &[String],
    alcance: &AlcanceValidado,
) -> Result<Vec<String>, String> {
    let mut salida = Vec::new();
    for semilla in semillas {
        let valor = semilla.trim();
        if valor.is_empty() {
            continue;
        }
        let validada = alcance
            .validar_url(valor, true)
            .map_err(|e| format!("URL semilla de ZAP fuera de alcance ({valor}): {e}"))?;
        let texto = validada.to_string();
        if !salida.contains(&texto) {
            salida.push(texto);
        }
    }
    Ok(salida)
}

fn descargar_recurso_zap(url: &url::Url) -> Result<Vec<u8>, String> {
    let cliente = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(format!(
            "pentsts/{} (+https://github.com/hnslmejia-sudo/pentsts)",
            env!("CARGO_PKG_VERSION")
        ))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| format!("No se pudo preparar la descarga de la definición ZAP: {e}"))?;
    let respuesta = cliente
        .get(url.as_str())
        .send()
        .map_err(|e| format!("No se pudo descargar la definición ZAP {url}: {e}"))?;
    if !respuesta.status().is_success() {
        return Err(format!(
            "La descarga de la definición ZAP {url} devolvió HTTP {}",
            respuesta.status()
        ));
    }
    if respuesta
        .content_length()
        .is_some_and(|longitud| longitud > 5_000_000)
    {
        return Err("La definición ZAP supera el límite de 5 MB".into());
    }
    let bytes = respuesta
        .bytes()
        .map_err(|e| format!("No se pudo leer la definición ZAP {url}: {e}"))?;
    if bytes.len() > 5_000_000 {
        return Err("La definición ZAP supera el límite de 5 MB".into());
    }
    Ok(bytes.to_vec())
}

fn escribir_definicion_temporal(
    directorio: &std::path::Path,
    nombre: &str,
    bytes: &[u8],
) -> Result<String, String> {
    fs::create_dir_all(directorio).map_err(|e| {
        format!(
            "No se pudo crear el directorio temporal de definiciones ZAP {}: {e}",
            directorio.display()
        )
    })?;
    let ruta = directorio.join(nombre);
    fs::write(&ruta, bytes)
        .map_err(|e| format!("No se pudo guardar la definición ZAP temporal: {e}"))?;
    Ok(ruta.to_string_lossy().into_owned())
}

fn nombre_recurso_url(url: &url::Url, defecto: &str) -> String {
    url.path()
        .rsplit('/')
        .next()
        .filter(|nombre| {
            !nombre.is_empty()
                && nombre
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
        })
        .map(str::to_owned)
        .unwrap_or_else(|| defecto.to_owned())
}

fn preparar_openapi_zap(
    openapi: &ConfigOpenApiZap,
    alcance: &AlcanceValidado,
    directorio: &std::path::Path,
) -> Result<super::zap::OpenApiZapPlan, String> {
    let target_url = match openapi
        .target_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(valor) => alcance
            .validar_url(valor, true)
            .map_err(|e| format!("target_url de OpenAPI fuera de alcance: {e}"))?
            .to_string(),
        None => alcance.alcance().objetivo.clone(),
    };
    let archivo = if let Some(archivo) = openapi
        .archivo
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let ruta = std::path::PathBuf::from(archivo);
        if !ruta.is_file() {
            return Err(format!(
                "No se encontró el archivo de definición OpenAPI: {}",
                ruta.display()
            ));
        }
        ruta.to_string_lossy().into_owned()
    } else {
        let url = openapi
            .url
            .as_deref()
            .map(str::trim)
            .ok_or_else(|| "OpenAPI sin archivo ni url".to_owned())?;
        let validada = alcance
            .validar_url(url, false)
            .map_err(|e| format!("URL de OpenAPI fuera de alcance: {e}"))?;
        let bytes = descargar_recurso_zap(&validada)?;
        let nombre = nombre_recurso_url(&validada, "openapi.json");
        escribir_definicion_temporal(directorio, &nombre, &bytes)?
    };
    Ok(super::zap::OpenApiZapPlan {
        archivo,
        target_url,
        max_mensajes: openapi.max_mensajes.unwrap_or(100),
    })
}

fn preparar_graphql_zap(
    graphql: &ConfigGraphqlZap,
    alcance: &AlcanceValidado,
    directorio: &std::path::Path,
) -> Result<super::zap::GraphqlZapPlan, String> {
    let endpoint = alcance
        .validar_url(graphql.endpoint.trim(), false)
        .map_err(|e| format!("Endpoint GraphQL fuera de alcance: {e}"))?
        .to_string();
    let schema_archivo = if let Some(url) = graphql
        .schema_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let validada = alcance
            .validar_url(url, false)
            .map_err(|e| format!("schema_url GraphQL fuera de alcance: {e}"))?;
        let bytes = descargar_recurso_zap(&validada)?;
        let nombre = nombre_recurso_url(&validada, "schema.graphql");
        Some(escribir_definicion_temporal(directorio, &nombre, &bytes)?)
    } else if let Some(archivo) = graphql
        .schema_archivo
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let ruta = std::path::PathBuf::from(archivo);
        if !ruta.is_file() {
            return Err(format!(
                "No se encontró el archivo de esquema GraphQL: {}",
                ruta.display()
            ));
        }
        Some(ruta.to_string_lossy().into_owned())
    } else {
        None
    };
    Ok(super::zap::GraphqlZapPlan {
        endpoint,
        schema_archivo,
        max_mensajes: graphql.max_mensajes.unwrap_or(100),
        max_query_depth: graphql.max_query_depth.unwrap_or(3),
        max_args_depth: graphql.max_args_depth.unwrap_or(2),
    })
}

/// Detecta respuestas comodin (por ejemplo una SPA que devuelve 200 para
/// cualquier ruta o una API que devuelve 401/403 con un cuerpo constante para
/// rutas inexistentes) para que Gobuster pueda excluir esa longitud y no fallar.
fn longitud_respuesta_comodin(url: &url::Url, alcance: &AlcanceValidado) -> Option<usize> {
    let mut sonda = url.clone();
    let base = url.path().trim_end_matches('/');
    let token = format!(
        "pentsts-comodin-{:x}{:x}",
        OffsetDateTime::now_utc().unix_timestamp_nanos(),
        std::process::id()
    );
    sonda.set_path(&format!("{base}/{token}"));
    sonda.set_query(None);
    alcance.validar_url(sonda.as_str(), true).ok()?;
    let cliente = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(format!(
            "pentsts/{} (+https://github.com/hnslmejia-sudo/pentsts)",
            env!("CARGO_PKG_VERSION")
        ))
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;
    let respuesta = cliente.get(sonda).send().ok()?;
    // Un 404 es el comportamiento normal de Gobuster para rutas inexistentes.
    // Cualquier otro estado (200, 401, 403, redirecciones...) se trata como
    // comodín si su longitud es estable y se excluye antes de lanzar Gobuster.
    if respuesta.status() == reqwest::StatusCode::NOT_FOUND {
        return None;
    }
    let bytes = respuesta.bytes().ok()?;
    if bytes.len() > 5_000_000 {
        return None;
    }
    Some(bytes.len())
}

pub(crate) fn ejecutar_trabajo(mut trabajo: Trabajo, pausa: Duration) -> ResultadoTrabajo {
    if CANCELADO.load(std::sync::atomic::Ordering::SeqCst) {
        return ResultadoTrabajo {
            trabajo,
            version: None,
            estado: EstadoOperacion::Cancelada,
            motivo: Some("Cancelada por el usuario antes de iniciar".into()),
            salida: None,
        };
    }
    let clave_trabajo = trabajo
        .tarea
        .importacion
        .as_ref()
        .map(|i| i.herramienta.as_str())
        .unwrap_or("");
    let version = if clave_trabajo == "webanalyze" {
        // webanalyze no expone una opción --version; se comprueba que el
        // ejecutable exista sin inventar un número de versión.
        match ejecutor::ejecutar_proceso(
            &trabajo.programa,
            &["-h".to_string()],
            Duration::from_secs(5),
            16 * 1024,
            &CANCELADO,
        ) {
            Ok(_) => None,
            Err(ErrorLanzamiento::Ausente(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Ausente,
                    motivo: Some(format!("Herramienta ausente: {detalle}")),
                    salida: None,
                };
            }
            Err(ErrorLanzamiento::Otro(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Fallida,
                    motivo: Some(format!("No se pudo iniciar la herramienta: {detalle}")),
                    salida: None,
                };
            }
        }
    } else {
        let mut args_version = trabajo.argumentos_version.clone();
        if args_version.is_empty() {
            args_version = vec!["--version".to_owned()];
        }
        let timeout_version = if clave_trabajo == "zap" {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(5)
        };
        match ejecutor::detectar_version_con_argumentos_timeout(
            &trabajo.programa,
            &args_version,
            timeout_version,
            &CANCELADO,
        ) {
            Ok(v) => v,
            Err(ErrorLanzamiento::Ausente(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Ausente,
                    motivo: Some(format!("Herramienta ausente: {detalle}")),
                    salida: None,
                };
            }
            Err(ErrorLanzamiento::Otro(detalle)) => {
                return ResultadoTrabajo {
                    trabajo,
                    version: None,
                    estado: EstadoOperacion::Fallida,
                    motivo: Some(format!("No se pudo iniciar la herramienta: {detalle}")),
                    salida: None,
                };
            }
        }
    };
    let minima = trabajo.version_minima.clone();
    if let Some(minima) = minima {
        let compatible = version
            .as_deref()
            .is_some_and(|v| ejecutor::version_compatible(v, &minima));
        if !compatible {
            return ResultadoTrabajo {
                trabajo,
                version,
                estado: EstadoOperacion::VersionIncompatible,
                motivo: Some(format!(
                    "Se requiere versión mínima {minima} y la versión detectada no coincide o no se pudo verificar."
                )),
                salida: None,
            };
        }
    }
    let mut salida = match ejecutor::ejecutar_proceso_con_entorno(
        &trabajo.programa,
        &trabajo.argumentos,
        trabajo.timeout,
        trabajo.limite_salida,
        &CANCELADO,
        &trabajo.entorno,
    ) {
        Ok(s) => s,
        Err(ErrorLanzamiento::Ausente(detalle)) => {
            return ResultadoTrabajo {
                trabajo,
                version,
                estado: EstadoOperacion::Ausente,
                motivo: Some(format!("Herramienta ausente: {detalle}")),
                salida: None,
            };
        }
        Err(ErrorLanzamiento::Otro(detalle)) => {
            return ResultadoTrabajo {
                trabajo,
                version,
                estado: EstadoOperacion::Fallida,
                motivo: Some(format!("No se pudo iniciar la herramienta: {detalle}")),
                salida: None,
            };
        }
    };
    if salida.estado == EstadoOperacion::Fallida
        && trabajo.codigo_advertencia.is_some()
        && trabajo.codigo_advertencia == salida.codigo_salida
    {
        salida.estado = EstadoOperacion::ConAdvertencias;
    }
    let mut estado = salida.estado;
    let mut motivo = match estado {
        EstadoOperacion::TiempoAgotado => Some("Tiempo de espera agotado".to_owned()),
        EstadoOperacion::Cancelada => Some("Cancelada por el usuario".to_owned()),
        EstadoOperacion::ConAdvertencias => Some(format!(
            "La herramienta terminó con advertencias (código de salida {})",
            salida
                .codigo_salida
                .map(|c| c.to_string())
                .unwrap_or_else(|| "desconocido".into())
        )),
        EstadoOperacion::Fallida => Some(format!(
            "Código de salida {}",
            salida
                .codigo_salida
                .map(|c| c.to_string())
                .unwrap_or_else(|| "desconocido".into())
        )),
        _ => None,
    };
    // Algunas versiones de ZAP escriben el informe con la extensión indicada
    // en el plan y otras añaden .json. Aceptamos ambas rutas para el mismo plan.
    if trabajo.requiere_archivo {
        if let Some(ruta) = trabajo.ruta_salida.as_ref() {
            if !ruta.is_file() {
                if let Some(texto) = ruta.to_str() {
                    if let Some(sin_extension) = texto.strip_suffix(".json") {
                        let alternativa = std::path::PathBuf::from(sin_extension);
                        if alternativa.is_file() {
                            trabajo.ruta_salida = Some(alternativa);
                        }
                    }
                }
            }
        }
    }
    if matches!(
        estado,
        EstadoOperacion::Completada | EstadoOperacion::ConAdvertencias
    ) {
        let contenido_vacio = if trabajo.usa_archivo {
            trabajo
                .ruta_salida
                .as_ref()
                .and_then(|r| fs::metadata(r).ok())
                .is_none_or(|m| m.len() == 0)
        } else {
            salida.stdout.iter().all(|b| b.is_ascii_whitespace())
        };
        if contenido_vacio {
            if trabajo.requiere_archivo {
                estado = EstadoOperacion::Fallida;
                motivo = Some(
                    "La herramienta terminó sin generar el archivo de salida requerido".into(),
                );
            } else if estado == EstadoOperacion::Completada {
                estado = EstadoOperacion::SalidaVacia;
                motivo = Some("La herramienta terminó sin resultados".into());
            } else {
                estado = EstadoOperacion::Fallida;
                motivo = Some(
                    "La herramienta terminó con advertencias sin generar el archivo de salida requerido"
                        .into(),
                );
            }
        }
    }
    if !pausa.is_zero() {
        thread::sleep(pausa);
    }
    let _ = &mut salida;
    ResultadoTrabajo {
        trabajo,
        version,
        estado,
        motivo,
        salida: Some(salida),
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use crate::dominio::Alcance;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn alcance_para(objetivo: String) -> AlcanceValidado {
        AlcanceValidado::nuevo(Alcance {
            objetivo,
            dominios: vec!["127.0.0.1".into()],
            rutas: vec!["/".into()],
            exclusiones: vec![],
        })
        .unwrap()
    }

    fn servir_una_respuesta(
        estado: &'static str,
        cuerpo: impl Into<String>,
    ) -> (String, std::thread::JoinHandle<()>) {
        let cuerpo = cuerpo.into();
        let servidor = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = servidor.local_addr().unwrap();
        let hilo = std::thread::spawn(move || {
            let (mut conexion, _) = servidor.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let _ = conexion.read(&mut buffer);
            let respuesta = format!(
                "HTTP/1.1 {estado}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cuerpo}",
                cuerpo.len()
            );
            let _ = conexion.write_all(respuesta.as_bytes());
        });
        (format!("http://{direccion}/api/v2"), hilo)
    }

    #[test]
    fn detecta_comodin_con_401_y_longitud_constante() {
        let (objetivo, hilo) = servir_una_respuesta("401 Unauthorized", "x".repeat(71));
        let url = url::Url::parse(&objetivo).unwrap();
        let alcance = alcance_para(objetivo);
        assert_eq!(longitud_respuesta_comodin(&url, &alcance), Some(71));
        hilo.join().unwrap();
    }

    #[test]
    fn no_trata_el_404_como_comodin() {
        let (objetivo, hilo) = servir_una_respuesta("404 Not Found", "no existe".to_owned());
        let url = url::Url::parse(&objetivo).unwrap();
        let alcance = alcance_para(objetivo);
        assert_eq!(longitud_respuesta_comodin(&url, &alcance), None);
        hilo.join().unwrap();
    }

    #[test]
    fn bearer_inyecta_cabecera_en_entorno_sin_plan_de_contexto() {
        let nombre = format!(
            "PENTSTS_TEST_TOKEN_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        // SAFETY: el nombre es único para esta prueba y se elimina al terminar;
        // no se comparte con otras pruebas del proceso.
        unsafe { std::env::set_var(&nombre, "jwt-de-prueba") };
        let auth = ConfigAutenticacionZap {
            tipo: "bearer".into(),
            token_env: nombre.clone(),
            ..Default::default()
        };
        let alcance = alcance_para("https://api.ejemplo.test/api/v2/".into());
        let mut entorno = Vec::new();
        let plan = preparar_autenticacion_zap(&auth, &alcance, &mut entorno).unwrap();
        unsafe { std::env::remove_var(&nombre) };
        assert!(plan.is_none());
        assert_eq!(
            entorno,
            vec![
                (
                    "ZAP_AUTH_HEADER_VALUE".to_owned(),
                    "Bearer jwt-de-prueba".to_owned()
                ),
                ("ZAP_AUTH_HEADER".to_owned(), "Authorization".to_owned()),
                (
                    "ZAP_AUTH_HEADER_SITE".to_owned(),
                    "api.ejemplo.test".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn semillas_se_validan_en_alcance_y_sin_duplicados() {
        let alcance = alcance_para("http://127.0.0.1:18080/api/v2/".into());
        let semillas = vec![
            "http://127.0.0.1:18080/api/v2/items".to_owned(),
            "http://127.0.0.1:18080/api/v2/items".to_owned(),
        ];
        assert_eq!(
            preparar_semillas_zap(&semillas, &alcance).unwrap(),
            vec!["http://127.0.0.1:18080/api/v2/items"]
        );
        let fuera = vec!["https://otro.test/api/v2/items".to_owned()];
        assert!(preparar_semillas_zap(&fuera, &alcance).is_err());
    }

    #[test]
    fn bearer_conserva_prefijo_y_falla_si_falta_la_variable() {
        assert_eq!(valor_cabecera_bearer("jwt"), "Bearer jwt");
        assert_eq!(valor_cabecera_bearer("Bearer jwt"), "Bearer jwt");
        assert_eq!(valor_cabecera_bearer("bearer jwt"), "bearer jwt");
        let nombre = format!(
            "PENTSTS_TEST_TOKEN_FALTA_{}_{}",
            std::process::id(),
            time::OffsetDateTime::now_utc().unix_timestamp_nanos()
        );
        let auth = ConfigAutenticacionZap {
            tipo: "bearer".into(),
            token_env: nombre.clone(),
            ..Default::default()
        };
        let alcance = alcance_para("https://api.ejemplo.test/api/v2/".into());
        let mut entorno = Vec::new();
        let error = preparar_autenticacion_zap(&auth, &alcance, &mut entorno).unwrap_err();
        assert!(error.contains(&nombre));
        assert!(entorno.is_empty());
    }
}
