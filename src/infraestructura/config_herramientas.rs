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
        "nuclei" | "ffuf" | "gobuster" => 300,
        "subfinder" | "naabu" => 120,
        _ => TIMEOUT_DEFECTO_SEGUNDOS,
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigHerramienta {
    /// `None` usa el valor por defecto del catálogo (habilitada para CLI/API/interno).
    pub habilitada: Option<bool>,
    /// Ruta o nombre del ejecutable. Si se omite se usa la clave de la herramienta.
    pub ruta: Option<String>,
    /// Argumentos separados. Si se omite se usan los predeterminados del catálogo.
    pub argumentos: Option<Vec<String>>,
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
        let habilitada = parcial.habilitada.unwrap_or(true);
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
        Ok(HerramientaResuelta {
            clave: clave.to_owned(),
            habilitada,
            ruta,
            argumentos,
            timeout_segundos: parcial
                .timeout_segundos
                .unwrap_or_else(|| timeout_por_defecto(clave)),
            limite_salida_bytes: parcial.limite_salida_bytes.unwrap_or(LIMITE_SALIDA_DEFECTO),
            version_minima: parcial.version_minima,
        })
    }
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
        assert_eq!(catalogo::claves().len(), 10);
        for clave in catalogo::claves() {
            let resuelta = config.resolver(clave).unwrap();
            assert!(
                resuelta.habilitada,
                "{clave} debe estar habilitada por defecto"
            );
        }
        assert_eq!(config.resolver("httpx").unwrap().timeout_segundos, 60);
        assert_eq!(config.resolver("nuclei").unwrap().timeout_segundos, 300);
        assert_eq!(config.resolver("subfinder").unwrap().timeout_segundos, 120);
        assert!(config.resolver("sqlmap").is_err());
        assert!(config.resolver("testssl.sh").is_err());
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
            assert!(config.resolver(clave).unwrap().habilitada, "{clave}");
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
    }
}
