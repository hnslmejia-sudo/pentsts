//! Configuración TOML de herramientas: activación, ejecutable, argumentos,
//! timeout, límites de salida y opciones específicas de integraciones.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::infraestructura::herramientas::catalogo;

pub const NOMBRE_ARCHIVO: &str = "herramientas.toml";
pub const LIMITE_SALIDA_DEFECTO: usize = 1_048_576;
pub const TIMEOUT_DEFECTO_SEGUNDOS: u64 = 60;
pub const CONCURRENCIA_MAXIMA: usize = 4;

/// Tiempo máximo por defecto según la herramienta. Las herramientas de
/// enumeración y fuzzing reciben más margen que las comprobaciones puntuales.
pub fn timeout_por_defecto(clave: &str) -> u64 {
    match clave {
        "nuclei" | "ffuf" | "gobuster" | "nmap" => 300,
        "subfinder" | "naabu" => 120,
        "zap" => 600,
        _ => TIMEOUT_DEFECTO_SEGUNDOS,
    }
}

/// Argumentos usados para consultar la versión de la herramienta.
pub fn argumentos_version_por_defecto(clave: &str) -> &'static [&'static str] {
    match clave {
        "zap" => &["-version"],
        _ => &["--version"],
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AjustesGenerales {
    /// Operaciones simultáneas (se limita a 1..=4).
    pub concurrencia: usize,
    /// Pausa entre operaciones del mismo trabajador.
    pub pausa_entre_operaciones_ms: u64,
}

impl Default for AjustesGenerales {
    fn default() -> Self {
        Self {
            concurrencia: 1,
            pausa_entre_operaciones_ms: 250,
        }
    }
}

/// Autenticación opcional para ZAP. Los valores sensibles nunca se escriben en
/// el TOML ni en el plan guardado: solo se indican los nombres de las variables
/// de entorno. Para `bearer`/`jwt` se usa `token_env`; para `form`, `json` o
/// `http` se usan `usuario_env` y `password_env`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigAutenticacionZap {
    /// `form`, `json`, `http` o `bearer` (`jwt` como alias de `bearer`).
    pub tipo: String,
    pub login_page_url: Option<String>,
    pub login_request_url: Option<String>,
    /// Cuerpo de login. Puede usar `{usuario}` y `{password}` como marcadores.
    pub cuerpo_login: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub realm: Option<String>,
    /// Nombre de la variable de entorno que contiene el usuario.
    pub usuario_env: String,
    /// Nombre de la variable de entorno que contiene la contraseña.
    pub password_env: String,
    /// Nombre de la variable de entorno que contiene el token JWT/Bearer.
    pub token_env: String,
    pub regex_conectado: Option<String>,
    pub regex_desconectado: Option<String>,
}

/// Importación de una definición OpenAPI mediante el job `openapi` de ZAP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigOpenApiZap {
    /// Archivo local con la definición. Alternativo a `url`.
    pub archivo: Option<String>,
    /// URL de la definición; Rust la descarga y ZAP usa `apiFile`.
    pub url: Option<String>,
    pub target_url: Option<String>,
    pub max_mensajes: Option<u32>,
}

/// Importación de esquema GraphQL mediante el job `graphql` de ZAP.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigGraphqlZap {
    pub endpoint: String,
    /// Alternativo a `schema_archivo`; Rust descarga y ZAP usa `schemaFile`.
    pub schema_url: Option<String>,
    pub schema_archivo: Option<String>,
    pub max_mensajes: Option<u32>,
    pub max_query_depth: Option<u32>,
    pub max_args_depth: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigHerramienta {
    /// `None` usa el valor por defecto del catálogo (habilitada para CLI/API/interno).
    pub habilitada: Option<bool>,
    /// Ruta o nombre del ejecutable. Si se omite se usa la clave de la herramienta.
    pub ruta: Option<String>,
    /// Argumentos separados. Si se omite se usan los predeterminados del catálogo.
    pub argumentos: Option<Vec<String>>,
    /// Argumentos para consultar la versión. Por defecto `--version` (ZAP usa `-version`).
    pub argumentos_version: Option<Vec<String>>,
    /// Modo específico de integraciones que lo admiten (ZAP: `pasivo` o `activo`).
    pub modo: Option<String>,
    /// Solo para `zap`.
    pub autenticacion: Option<ConfigAutenticacionZap>,
    /// Solo para `zap`.
    pub openapi: Option<ConfigOpenApiZap>,
    /// Solo para `zap`.
    pub graphql: Option<ConfigGraphqlZap>,
    /// Solo para `zap`: URLs semilla adicionales que se añaden al contexto.
    pub semillas: Option<Vec<String>>,
    pub timeout_segundos: Option<u64>,
    pub limite_salida_bytes: Option<usize>,
    /// Versión mínima esperada (por ejemplo "1.6.0"). Si se indica, se verifica con --version.
    pub version_minima: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigHerramientas {
    pub ajustes: AjustesGenerales,
    pub herramientas: BTreeMap<String, ConfigHerramienta>,
}

/// Configuración ya resuelta para una herramienta concreta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HerramientaResuelta {
    pub clave: String,
    pub habilitada: bool,
    pub ruta: String,
    pub argumentos: Vec<String>,
    pub argumentos_version: Vec<String>,
    pub modo: Option<String>,
    pub autenticacion: Option<ConfigAutenticacionZap>,
    pub openapi: Option<ConfigOpenApiZap>,
    pub graphql: Option<ConfigGraphqlZap>,
    pub semillas: Vec<String>,
    pub timeout_segundos: u64,
    pub limite_salida_bytes: usize,
    pub version_minima: Option<String>,
}

#[derive(Debug)]
pub enum ErrorConfigHerramientas {
    Leer(PathBuf, std::io::Error),
    Toml(PathBuf, toml::de::Error),
    Desconocida(String),
    ConfiguracionInvalida(String),
}

impl std::fmt::Display for ErrorConfigHerramientas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Leer(ruta, causa) => {
                write!(f, "No se pudo leer {}: {causa}", ruta.display())
            }
            Self::Toml(ruta, causa) => {
                write!(
                    f,
                    "Configuración de herramientas inválida en {}: {causa}",
                    ruta.display()
                )
            }
            Self::Desconocida(clave) => {
                write!(f, "Herramienta desconocida en configuración: {clave}")
            }
            Self::ConfiguracionInvalida(motivo) => {
                write!(f, "Configuración de herramientas inválida: {motivo}")
            }
        }
    }
}

impl std::error::Error for ErrorConfigHerramientas {}

impl ConfigHerramientas {
    /// Configuración por defecto: todas las herramientas ejecutables habilitadas
    /// con los argumentos del catálogo. Las ausentes se registran como tales.
    pub fn por_defecto() -> Self {
        let mut config = Self::default();
        for clave in catalogo::claves() {
            config
                .herramientas
                .insert(clave.to_owned(), ConfigHerramienta::default());
        }
        config
    }

    pub fn cargar(ruta: &Path) -> Result<Self, ErrorConfigHerramientas> {
        let contenido = fs::read_to_string(ruta)
            .map_err(|causa| ErrorConfigHerramientas::Leer(ruta.to_path_buf(), causa))?;
        let config: Self = toml::from_str(&contenido)
            .map_err(|causa| ErrorConfigHerramientas::Toml(ruta.to_path_buf(), causa))?;
        for clave in config.herramientas.keys() {
            if catalogo::definicion(clave).is_none() {
                return Err(ErrorConfigHerramientas::Desconocida(clave.clone()));
            }
        }
        Ok(config)
    }

    /// Busca `herramientas.toml` en el directorio actual y en el directorio de
    /// configuración del usuario. Si no existe ninguno, usa la configuración
    /// predeterminada integrada.
    pub fn descubrir(
        directorio_config: Option<&Path>,
    ) -> Result<(Self, Option<PathBuf>), ErrorConfigHerramientas> {
        let mut candidatos = vec![PathBuf::from(NOMBRE_ARCHIVO)];
        if let Some(dir) = directorio_config {
            candidatos.push(dir.join(NOMBRE_ARCHIVO));
        }
        for ruta in candidatos {
            if ruta.is_file() {
                let config = Self::cargar(&ruta)?;
                return Ok((config, Some(ruta)));
            }
        }
        Ok((Self::por_defecto(), None))
    }

    pub fn concurrencia(&self) -> usize {
        self.ajustes.concurrencia.clamp(1, CONCURRENCIA_MAXIMA)
    }

    pub fn resolver(&self, clave: &str) -> Result<HerramientaResuelta, ErrorConfigHerramientas> {
        let definicion = catalogo::definicion(clave)
            .ok_or_else(|| ErrorConfigHerramientas::Desconocida(clave.to_owned()))?;
        let parcial = self.herramientas.get(clave).cloned().unwrap_or_default();
        let habilitada = parcial
            .habilitada
            .unwrap_or(definicion.habilitada_por_defecto);
        if parcial.timeout_segundos == Some(0) {
            return Err(ErrorConfigHerramientas::ConfiguracionInvalida(format!(
                "{clave}: timeout_segundos debe ser mayor que cero"
            )));
        }
        if parcial.limite_salida_bytes == Some(0) {
            return Err(ErrorConfigHerramientas::ConfiguracionInvalida(format!(
                "{clave}: limite_salida_bytes debe ser mayor que cero"
            )));
        }
        if parcial.modo.is_some() && clave != "zap" {
            return Err(ErrorConfigHerramientas::ConfiguracionInvalida(format!(
                "{clave}: el campo modo solo está soportado por zap"
            )));
        }
        if clave != "zap"
            && (parcial.autenticacion.is_some()
                || parcial.openapi.is_some()
                || parcial.graphql.is_some()
                || parcial.semillas.is_some())
        {
            return Err(ErrorConfigHerramientas::ConfiguracionInvalida(format!(
                "{clave}: autenticacion/openapi/graphql/semillas solo están soportados por zap"
            )));
        }
        let autenticacion = match parcial.autenticacion {
            Some(mut auth) => {
                auth.tipo = auth.tipo.trim().to_ascii_lowercase();
                if auth.tipo == "jwt" {
                    auth.tipo = "bearer".into();
                }
                validar_autenticacion_zap(clave, &auth)?;
                Some(auth)
            }
            None => None,
        };
        let openapi = match parcial.openapi {
            Some(openapi) => {
                validar_openapi_zap(clave, &openapi)?;
                Some(openapi)
            }
            None => None,
        };
        let graphql = match parcial.graphql {
            Some(graphql) => {
                validar_graphql_zap(clave, &graphql)?;
                Some(graphql)
            }
            None => None,
        };
        let semillas = match parcial.semillas {
            Some(semillas) => {
                validar_semillas_zap(clave, &semillas)?;
                semillas
                    .into_iter()
                    .map(|semilla| semilla.trim().to_owned())
                    .collect()
            }
            None => Vec::new(),
        };
        let modo = if clave == "zap" {
            let valor = parcial
                .modo
                .as_deref()
                .unwrap_or("pasivo")
                .trim()
                .to_ascii_lowercase();
            if valor != "pasivo" && valor != "activo" {
                return Err(ErrorConfigHerramientas::ConfiguracionInvalida(format!(
                    "{clave}: modo inválido '{valor}'; usa pasivo o activo"
                )));
            }
            Some(valor)
        } else {
            None
        };
        if parcial
            .argumentos_version
            .as_ref()
            .is_some_and(Vec::is_empty)
        {
            return Err(ErrorConfigHerramientas::ConfiguracionInvalida(format!(
                "{clave}: argumentos_version no puede estar vacío"
            )));
        }
        let configurada = parcial.ruta.filter(|r| !r.trim().is_empty());
        let recursos = directorio_herramientas_empaquetadas();
        let ruta = elegir_ruta_herramienta(clave, configurada.as_deref(), recursos.as_deref());
        let argumentos = parcial.argumentos.unwrap_or_else(|| {
            definicion
                .argumentos_por_defecto
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        });
        let argumentos_version = parcial.argumentos_version.unwrap_or_else(|| {
            argumentos_version_por_defecto(clave)
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        });
        Ok(HerramientaResuelta {
            clave: clave.to_owned(),
            habilitada,
            ruta,
            argumentos,
            argumentos_version,
            modo,
            autenticacion,
            openapi,
            graphql,
            semillas,
            timeout_segundos: parcial
                .timeout_segundos
                .unwrap_or_else(|| timeout_por_defecto(clave)),
            limite_salida_bytes: parcial.limite_salida_bytes.unwrap_or(LIMITE_SALIDA_DEFECTO),
            version_minima: parcial.version_minima,
        })
    }
}

fn nombre_variable_entorno_valido(nombre: &str) -> bool {
    let mut caracteres = nombre.chars();
    let Some(primero) = caracteres.next() else {
        return false;
    };
    (primero.is_ascii_alphabetic() || primero == '_')
        && caracteres.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn url_http_valida(valor: &str) -> bool {
    url::Url::parse(valor)
        .ok()
        .is_some_and(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
}

fn validar_autenticacion_zap(
    clave: &str,
    auth: &ConfigAutenticacionZap,
) -> Result<(), ErrorConfigHerramientas> {
    let error = |motivo: String| {
        ErrorConfigHerramientas::ConfiguracionInvalida(format!("{clave}.autenticacion: {motivo}"))
    };
    if !matches!(auth.tipo.as_str(), "form" | "json" | "http" | "bearer") {
        return Err(error(format!(
            "tipo inválido '{}'; usa form, json, http o bearer",
            auth.tipo
        )));
    }
    if auth.tipo == "bearer" {
        if !nombre_variable_entorno_valido(auth.token_env.trim()) {
            return Err(error(
                "token_env debe ser un nombre de variable de entorno válido".into(),
            ));
        }
        return Ok(());
    }
    if !nombre_variable_entorno_valido(auth.usuario_env.trim()) {
        return Err(error(
            "usuario_env debe ser un nombre de variable de entorno válido".into(),
        ));
    }
    if !nombre_variable_entorno_valido(auth.password_env.trim()) {
        return Err(error(
            "password_env debe ser un nombre de variable de entorno válido".into(),
        ));
    }
    if auth.usuario_env.trim() == auth.password_env.trim() {
        return Err(error(
            "usuario_env y password_env deben ser variables distintas".into(),
        ));
    }
    if matches!(auth.tipo.as_str(), "form" | "json") {
        let login = auth
            .login_request_url
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| error("login_request_url es obligatoria para form/json".into()))?;
        if !url_http_valida(login) {
            return Err(error(
                "login_request_url debe ser una URL HTTP/HTTPS".into(),
            ));
        }
        if auth
            .login_page_url
            .as_deref()
            .is_some_and(|valor| !url_http_valida(valor.trim()))
        {
            return Err(error("login_page_url debe ser una URL HTTP/HTTPS".into()));
        }
    } else {
        let hostname = auth
            .hostname
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| error("hostname es obligatorio para tipo http".into()))?;
        if hostname.chars().any(char::is_whitespace) {
            return Err(error("hostname no puede contener espacios".into()));
        }
    }
    Ok(())
}

fn validar_openapi_zap(
    clave: &str,
    openapi: &ConfigOpenApiZap,
) -> Result<(), ErrorConfigHerramientas> {
    let error = |motivo: String| {
        ErrorConfigHerramientas::ConfiguracionInvalida(format!("{clave}.openapi: {motivo}"))
    };
    let archivo = openapi
        .archivo
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let url = openapi
        .url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if archivo.is_some() == url.is_some() {
        return Err(error("indica exactamente uno de archivo o url".into()));
    }
    if url.is_some_and(|valor| !url_http_valida(valor)) {
        return Err(error("url debe ser una URL HTTP/HTTPS".into()));
    }
    if openapi
        .target_url
        .as_deref()
        .is_some_and(|valor| !url_http_valida(valor.trim()))
    {
        return Err(error("target_url debe ser una URL HTTP/HTTPS".into()));
    }
    if openapi.max_mensajes == Some(0) {
        return Err(error("max_mensajes debe ser mayor que cero".into()));
    }
    Ok(())
}

fn validar_graphql_zap(
    clave: &str,
    graphql: &ConfigGraphqlZap,
) -> Result<(), ErrorConfigHerramientas> {
    let error = |motivo: String| {
        ErrorConfigHerramientas::ConfiguracionInvalida(format!("{clave}.graphql: {motivo}"))
    };
    let endpoint = graphql.endpoint.trim();
    if !url_http_valida(endpoint) {
        return Err(error("endpoint debe ser una URL HTTP/HTTPS".into()));
    }
    let schema_url = graphql
        .schema_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let schema_archivo = graphql
        .schema_archivo
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    if schema_url.is_some() && schema_archivo.is_some() {
        return Err(error(
            "indica como máximo uno de schema_url o schema_archivo".into(),
        ));
    }
    if schema_url.is_some_and(|valor| !url_http_valida(valor)) {
        return Err(error("schema_url debe ser una URL HTTP/HTTPS".into()));
    }
    if graphql.max_mensajes == Some(0)
        || graphql.max_query_depth == Some(0)
        || graphql.max_args_depth == Some(0)
    {
        return Err(error(
            "max_mensajes, max_query_depth y max_args_depth deben ser mayores que cero".into(),
        ));
    }
    Ok(())
}

fn validar_semillas_zap(clave: &str, semillas: &[String]) -> Result<(), ErrorConfigHerramientas> {
    let error = |motivo: String| {
        ErrorConfigHerramientas::ConfiguracionInvalida(format!("{clave}.semillas: {motivo}"))
    };
    if semillas.len() > 100 {
        return Err(error("no puede declarar más de 100 URLs semilla".into()));
    }
    for (indice, semilla) in semillas.iter().enumerate() {
        let valor = semilla.trim();
        if valor.is_empty() {
            return Err(error(format!("la URL semilla {} está vacía", indice + 1)));
        }
        if !url_http_valida(valor) {
            return Err(error(format!(
                "la URL semilla {} debe ser una URL HTTP/HTTPS",
                indice + 1
            )));
        }
    }
    Ok(())
}

/// Sustituye marcadores `{url}`, `{host}`, `{puerto}`, `{dominio}`, `{salida}` y `{recursos}`
/// dentro de cada argumento, sin pasar por un shell.
pub fn sustituir_argumentos(
    plantilla: &[String],
    valores: &[(&str, String)],
) -> Result<Vec<String>, String> {
    let mut salida = Vec::with_capacity(plantilla.len());
    for arg in plantilla {
        let mut resultado = String::new();
        let mut resto = arg.as_str();
        while let Some(inicio) = resto.find('{') {
            resultado.push_str(&resto[..inicio]);
            let tras = &resto[inicio + 1..];
            let Some(fin) = tras.find('}') else {
                return Err(format!("Marcador sin cerrar en argumento: {arg}"));
            };
            let clave = &tras[..fin];
            let Some((_, valor)) = valores.iter().find(|(k, _)| *k == clave) else {
                return Err(format!("Marcador desconocido en argumentos: {{{clave}}}"));
            };
            resultado.push_str(valor);
            resto = &tras[fin + 1..];
        }
        resultado.push_str(resto);
        salida.push(resultado);
    }
    Ok(salida)
}

/// Localiza el directorio `herramientas` empaquetado junto al ejecutable.
/// Se acepta `PENTSTS_HERRAMIENTAS` como override para pruebas o instalaciones
/// personalizadas.
pub fn directorio_herramientas_empaquetadas() -> Option<PathBuf> {
    if let Ok(valor) = std::env::var("PENTSTS_HERRAMIENTAS") {
        let ruta = PathBuf::from(valor);
        if ruta.join("bin").is_dir() {
            return Some(ruta);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    directorio_herramientas_en(dir).or_else(|| {
        let padre = dir.parent()?;
        directorio_herramientas_en(padre)
    })
}

fn directorio_herramientas_en(base: &Path) -> Option<PathBuf> {
    let candidato = base.join("herramientas");
    candidato.join("bin").is_dir().then_some(candidato)
}

/// Decide la ruta del ejecutable: si el usuario no fijó una ruta distinta de la
/// clave y hay una herramienta empaquetada, se usa la empaquetada.
pub fn elegir_ruta_herramienta(
    clave: &str,
    configurada: Option<&str>,
    recursos: Option<&Path>,
) -> String {
    let nombre = if cfg!(windows) {
        format!("{clave}.exe")
    } else {
        clave.to_owned()
    };
    let empaquetada = recursos
        .map(|dir| dir.join("bin").join(&nombre))
        .filter(|ruta| ruta.is_file());
    match configurada {
        None => empaquetada
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|| clave.to_owned()),
        Some(valor) if valor == clave => empaquetada
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|| valor.to_owned()),
        Some(valor) => valor.to_owned(),
    }
}

pub fn ejemplo_toml() -> String {
    let mut salida = String::from(
        "# Configuración de herramientas de pentsts. Copia este archivo como\n# herramientas.toml en el directorio actual o en el directorio de configuración.\n\n[ajustes]\nconcurrencia = 1\npausa_entre_operaciones_ms = 250\n\n",
    );
    for definicion in catalogo::HERRAMIENTAS {
        salida.push_str(&format!("[herramientas.\"{}\"]\n", definicion.clave));
        if definicion.clave == "zap" {
            salida.push_str("# Opcional (opt-in). Requiere una instalación externa de ZAP con Java y los add-ons de Automation Framework.\n");
            salida.push_str("habilitada = false\n");
            salida.push_str("ruta = \"zap.sh\" # En Windows zap.bat; o java con argumentos [\"-jar\", \"<ruta>/zap.jar\", ...]\n");
            salida.push_str("modo = \"pasivo\" # pasivo | activo (el modo activo requiere autorización expresa)\n");
            salida.push_str("argumentos = [\"-cmd\", \"-silent\", \"-dir\", \"{zap_home}\", \"-autorun\", \"{zap_plan}\"]\n");
            salida.push_str("argumentos_version = [\"-version\"]\n");
            salida.push_str(&format!(
                "timeout_segundos = {}\n",
                timeout_por_defecto(definicion.clave)
            ));
            salida.push_str(&format!(
                "limite_salida_bytes = {LIMITE_SALIDA_DEFECTO}\n\n"
            ));
            salida.push_str(
                "# Autenticación opcional (los secretos se leen de variables de entorno):\n",
            );
            salida.push_str("# [herramientas.\"zap\".autenticacion]\n");
            salida.push_str("# tipo = \"bearer\" # bearer (alias jwt) | form | json | http\n");
            salida.push_str("# token_env = \"PENTSTS_ZAP_TOKEN\"\n");
            salida.push_str("#\n");
            salida.push_str("# [herramientas.\"zap\".autenticacion]\n");
            salida.push_str("# tipo = \"form\" # form | json | http\n");
            salida.push_str("# login_page_url = \"{url}\"\n");
            salida.push_str("# login_request_url = \"{url}/login\"\n");
            salida.push_str("# cuerpo_login = \"username={usuario}&password={password}\"\n");
            salida.push_str("# usuario_env = \"PENTSTS_ZAP_USER\"\n");
            salida.push_str("# password_env = \"PENTSTS_ZAP_PASS\"\n\n");
            salida.push_str(
                "# URLs semilla adicionales opcionales dentro del alcance (APIs sin enlaces):\n",
            );
            salida.push_str("# semillas = [\"{url}/items\", \"{url}/ordenes\"]\n\n");
            salida.push_str(
                "# Importación opcional de OpenAPI (archivo local o url descargada por pentsts):\n",
            );
            salida.push_str("# [herramientas.\"zap\".openapi]\n");
            salida.push_str("# archivo = \"openapi.json\"\n");
            salida.push_str("# max_mensajes = 100\n\n");
            salida.push_str("# Importación opcional de GraphQL:\n");
            salida.push_str("# [herramientas.\"zap\".graphql]\n");
            salida.push_str("# endpoint = \"{url}/graphql\"\n");
            salida.push_str("# max_mensajes = 100\n");
            salida.push_str("# max_query_depth = 3\n");
            salida.push_str("# max_args_depth = 2\n\n");
            continue;
        }
        if definicion.clave == "nmap" {
            salida.push_str("# Opcional (opt-in). Requiere una instalación externa de Nmap; no se empaqueta en las releases.\n");
            salida.push_str("habilitada = false\n");
            salida.push_str("ruta = \"nmap\"\n");
            let args = definicion
                .argumentos_por_defecto
                .iter()
                .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
                .collect::<Vec<_>>()
                .join(", ");
            salida.push_str(&format!("argumentos = [{args}]\n"));
            salida.push_str(&format!(
                "timeout_segundos = {}\n",
                timeout_por_defecto(definicion.clave)
            ));
            salida.push_str(&format!(
                "limite_salida_bytes = {LIMITE_SALIDA_DEFECTO}\n\n"
            ));
            continue;
        }
        salida.push_str("habilitada = true\n");
        if definicion.clave == "http-head" {
            salida.push_str("# Comprobación interna; no necesita ejecutable.\n\n");
            continue;
        }
        if definicion.clave == "whois-rdap" {
            salida.push_str("# Consulta interna por API; no necesita ejecutable.\n\n");
            continue;
        }
        salida.push_str(&format!("ruta = \"{}\"\n", definicion.clave));
        let args = definicion
            .argumentos_por_defecto
            .iter()
            .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(", ");
        salida.push_str(&format!("argumentos = [{args}]\n"));
        salida.push_str(&format!(
            "timeout_segundos = {}\n",
            timeout_por_defecto(definicion.clave)
        ));
        salida.push_str(&format!(
            "limite_salida_bytes = {LIMITE_SALIDA_DEFECTO}\n\n"
        ));
    }
    salida
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn por_defecto_resuelve_todo_el_catalogo_habilitado() {
        let config = ConfigHerramientas::por_defecto();
        assert_eq!(catalogo::claves().len(), 12);
        for clave in catalogo::claves() {
            let resuelta = config.resolver(clave).unwrap();
            let esperada = !matches!(clave, "zap" | "nmap");
            assert_eq!(
                resuelta.habilitada, esperada,
                "{clave}: habilitación por defecto inesperada"
            );
        }
        assert_eq!(config.resolver("httpx").unwrap().timeout_segundos, 60);
        assert_eq!(config.resolver("nmap").unwrap().timeout_segundos, 300);
        assert_eq!(config.resolver("nuclei").unwrap().timeout_segundos, 300);
        assert_eq!(config.resolver("subfinder").unwrap().timeout_segundos, 120);
        assert_eq!(config.resolver("zap").unwrap().timeout_segundos, 600);
        assert_eq!(
            config.resolver("zap").unwrap().modo.as_deref(),
            Some("pasivo")
        );
        assert_eq!(
            config.resolver("zap").unwrap().argumentos_version,
            vec!["-version".to_string()]
        );
        assert!(config.resolver("sqlmap").is_err());
        assert!(config.resolver("testssl.sh").is_err());
    }

    #[test]
    fn zap_valida_modo_y_solo_lo_admite_esa_herramienta() {
        let mut config = ConfigHerramientas::por_defecto();
        {
            let zap = config.herramientas.get_mut("zap").unwrap();
            zap.habilitada = Some(true);
            zap.modo = Some("ACTIVO".into());
        }
        assert_eq!(
            config.resolver("zap").unwrap().modo.as_deref(),
            Some("activo")
        );
        config.herramientas.get_mut("zap").unwrap().modo = Some("otro".into());
        assert!(config.resolver("zap").is_err());
        let mut config = ConfigHerramientas::por_defecto();
        config.herramientas.get_mut("httpx").unwrap().modo = Some("activo".into());
        assert!(config.resolver("httpx").is_err());
    }

    #[test]
    fn zap_valida_autenticacion_bearer_y_aliases() {
        let mut config = ConfigHerramientas::por_defecto();
        config.herramientas.get_mut("zap").unwrap().autenticacion = Some(ConfigAutenticacionZap {
            tipo: " BEARER ".into(),
            token_env: "PENTSTS_ZAP_TOKEN".into(),
            ..Default::default()
        });
        let resuelta = config.resolver("zap").unwrap();
        let auth = resuelta.autenticacion.unwrap();
        assert_eq!(auth.tipo, "bearer");
        assert_eq!(auth.token_env, "PENTSTS_ZAP_TOKEN");

        config.herramientas.get_mut("zap").unwrap().autenticacion = Some(ConfigAutenticacionZap {
            tipo: "JWT".into(),
            token_env: "PENTSTS_JWT".into(),
            ..Default::default()
        });
        assert_eq!(
            config.resolver("zap").unwrap().autenticacion.unwrap().tipo,
            "bearer"
        );

        config.herramientas.get_mut("zap").unwrap().autenticacion = Some(ConfigAutenticacionZap {
            tipo: "bearer".into(),
            ..Default::default()
        });
        assert!(config.resolver("zap").is_err());

        config.herramientas.get_mut("zap").unwrap().autenticacion = Some(ConfigAutenticacionZap {
            tipo: "bearer".into(),
            token_env: "MAL NOMBRE".into(),
            ..Default::default()
        });
        assert!(config.resolver("zap").is_err());
    }

    #[test]
    fn zap_valida_semillas_adicionales() {
        let mut config = ConfigHerramientas::por_defecto();
        config.herramientas.get_mut("zap").unwrap().semillas = Some(vec![
            " https://ejemplo.test/api/v2/items ".into(),
            "https://ejemplo.test/api/v2/ordenes".into(),
        ]);
        let resuelta = config.resolver("zap").unwrap();
        assert_eq!(
            resuelta.semillas,
            vec![
                "https://ejemplo.test/api/v2/items",
                "https://ejemplo.test/api/v2/ordenes"
            ]
        );

        config.herramientas.get_mut("zap").unwrap().semillas = Some(vec!["no-es-una-url".into()]);
        assert!(config.resolver("zap").is_err());

        config.herramientas.get_mut("zap").unwrap().semillas = Some(vec!["".into()]);
        assert!(config.resolver("zap").is_err());

        let mut config = ConfigHerramientas::por_defecto();
        config.herramientas.get_mut("httpx").unwrap().semillas =
            Some(vec!["https://ejemplo.test/api".into()]);
        assert!(config.resolver("httpx").is_err());
    }

    #[test]
    fn zap_valida_autenticacion_openapi_y_graphql() {
        let mut config = ConfigHerramientas::por_defecto();
        {
            let zap = config.herramientas.get_mut("zap").unwrap();
            zap.autenticacion = Some(ConfigAutenticacionZap {
                tipo: "form".into(),
                login_request_url: Some("https://ejemplo.test/login".into()),
                usuario_env: "ZAP_USER".into(),
                password_env: "ZAP_PASS".into(),
                ..Default::default()
            });
            zap.openapi = Some(ConfigOpenApiZap {
                archivo: Some("openapi.json".into()),
                max_mensajes: Some(10),
                ..Default::default()
            });
            zap.graphql = Some(ConfigGraphqlZap {
                endpoint: "https://ejemplo.test/graphql".into(),
                max_query_depth: Some(3),
                ..Default::default()
            });
        }
        let resuelta = config.resolver("zap").unwrap();
        assert!(resuelta.autenticacion.is_some());
        assert!(resuelta.openapi.is_some());
        assert!(resuelta.graphql.is_some());

        config
            .herramientas
            .get_mut("zap")
            .unwrap()
            .autenticacion
            .as_mut()
            .unwrap()
            .usuario_env = "MAL NOMBRE".into();
        assert!(config.resolver("zap").is_err());

        let mut config = ConfigHerramientas::por_defecto();
        config.herramientas.get_mut("zap").unwrap().openapi = Some(ConfigOpenApiZap {
            archivo: Some("openapi.json".into()),
            url: Some("https://ejemplo.test/openapi.json".into()),
            ..Default::default()
        });
        assert!(config.resolver("zap").is_err());

        let mut config = ConfigHerramientas::por_defecto();
        config.herramientas.get_mut("zap").unwrap().graphql = Some(ConfigGraphqlZap {
            endpoint: "https://ejemplo.test/graphql".into(),
            schema_url: Some("https://ejemplo.test/schema.graphql".into()),
            schema_archivo: Some("schema.graphql".into()),
            ..Default::default()
        });
        assert!(config.resolver("zap").is_err());

        let mut config = ConfigHerramientas::por_defecto();
        config.herramientas.get_mut("httpx").unwrap().openapi = Some(ConfigOpenApiZap {
            archivo: Some("openapi.json".into()),
            ..Default::default()
        });
        assert!(config.resolver("httpx").is_err());
    }

    #[test]
    fn sustituye_marcadores_sin_shell() {
        let plantilla = vec!["-u".into(), "{url}".into(), "--host={host}".into()];
        let r = sustituir_argumentos(
            &plantilla,
            &[
                ("url", "https://a.test/x?a=1&b=2".into()),
                ("host", "a.test".into()),
            ],
        )
        .unwrap();
        assert_eq!(r, vec!["-u", "https://a.test/x?a=1&b=2", "--host=a.test"]);
        assert!(sustituir_argumentos(&["{desconocido}".into()], &[]).is_err());
    }

    #[test]
    fn archivo_ejemplo_es_cargable_y_resuelve_todo_el_catalogo() {
        let ruta = Path::new(env!("CARGO_MANIFEST_DIR")).join("ejemplos/herramientas.toml");
        let config = ConfigHerramientas::cargar(&ruta).unwrap();
        assert_eq!(config.herramientas.len(), catalogo::claves().len());
        for clave in catalogo::claves() {
            let resuelta = config.resolver(clave).unwrap();
            if matches!(clave, "zap" | "nmap") {
                assert!(
                    !resuelta.habilitada,
                    "{clave} debe quedar deshabilitada en el ejemplo"
                );
            } else {
                assert!(resuelta.habilitada, "{clave}");
            }
        }
        assert!(config.resolver("ffuf").unwrap().habilitada);
        assert!(config.resolver("gobuster").unwrap().habilitada);
    }

    #[test]
    fn prefiere_binario_empaquetado_salvo_ruta_explicita() {
        let dir = tempfile::tempdir().unwrap();
        let recursos = dir.path().join("bundle");
        std::fs::create_dir_all(recursos.join("bin")).unwrap();
        let nombre = if cfg!(windows) { "httpx.exe" } else { "httpx" };
        let bin = recursos.join("bin").join(nombre);
        std::fs::write(&bin, b"x").unwrap();
        let empaquetada = bin.to_string_lossy().into_owned();
        assert_eq!(
            elegir_ruta_herramienta("httpx", None, Some(&recursos)),
            empaquetada
        );
        assert_eq!(
            elegir_ruta_herramienta("httpx", Some("httpx"), Some(&recursos)),
            empaquetada
        );
        assert_eq!(
            elegir_ruta_herramienta("httpx", Some("/ruta/propia/httpx"), Some(&recursos)),
            "/ruta/propia/httpx"
        );
        assert_eq!(
            elegir_ruta_herramienta("naabu", None, Some(&recursos)),
            "naabu"
        );
        assert!(directorio_herramientas_en(dir.path()).is_none());
        std::fs::create_dir_all(dir.path().join("herramientas/bin")).unwrap();
        assert!(directorio_herramientas_en(dir.path()).is_some());
    }

    #[test]
    fn ejemplo_es_toml_valido() {
        let texto = ejemplo_toml();
        let config: ConfigHerramientas = toml::from_str(&texto).unwrap();
        assert!(config.herramientas.contains_key("httpx"));
        assert!(config.herramientas.contains_key("http-head"));
        assert!(!config.herramientas.contains_key("sqlmap"));
        assert!(!config.herramientas.contains_key("burp-community"));
        assert_eq!(config.herramientas.len(), catalogo::claves().len());
        assert!(config.herramientas["ffuf"].habilitada.unwrap_or(false));
        assert!(config.herramientas["gobuster"].habilitada.unwrap_or(false));
        assert_eq!(config.herramientas["zap"].habilitada, Some(false));
        assert_eq!(config.herramientas["zap"].modo.as_deref(), Some("pasivo"));
        assert_eq!(config.herramientas["nmap"].habilitada, Some(false));
        assert!(
            config.herramientas["nmap"]
                .argumentos
                .as_ref()
                .is_some_and(
                    |args| args.contains(&"-oX".to_owned()) && args.contains(&"-sV".to_owned())
                )
        );
    }
}
