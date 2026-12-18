//! Configuración persistente de `pentsts`.
//!
//! Guarda el modelo, la variante, el objetivo y su alcance autorizado en un
//! archivo TOML del directorio de configuración del usuario. La API key nunca
//! se escribe en ese archivo: se conserva en el almacén de credenciales del
//! sistema.

use std::fmt;
use std::fs;
use std::io;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::credenciales::entrada_credenciales;
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use url::Url;

use crate::dominio::Alcance;

const NOMBRE_APP: &str = "pentsts";
const ARCHIVO_CONFIG: &str = "config.toml";

/// Modelo de OpenCode seleccionado por el usuario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigModelo {
    /// Identificador del modelo.
    pub modelo: String,
    /// Variante del modelo.
    pub variante: String,
}

/// Configuración persistente del usuario.
///
/// Ambos campos son opcionales para permitir configurar primero el objetivo o
/// primero el modelo. Antes de ejecutar `pentsts run` deben estar presentes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Configuracion {
    /// Modelo y variante configurados, si existen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modelo: Option<ConfigModelo>,
    /// Objetivo y alcance autorizado, si existen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alcance: Option<Alcance>,
}

/// Datos completos necesarios para iniciar una ejecución.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfiguracionEjecucion {
    /// Modelo y variante que usarán los agentes.
    pub modelo: ConfigModelo,
    /// Objetivo y alcance autorizado de la evaluación.
    pub alcance: Alcance,
    /// API key de OpenCode recuperada del almacén del sistema.
    pub api_key: String,
}

impl fmt::Debug for ConfiguracionEjecucion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfiguracionEjecucion")
            .field("modelo", &self.modelo)
            .field("alcance", &self.alcance)
            .field("api_key", &"<oculta>")
            .finish()
    }
}

/// Errores que puede devolver la configuración.
#[derive(Debug)]
pub enum ErrorConfig {
    /// La URL no pudo interpretarse.
    UrlInvalida(String),
    /// El esquema de la URL no es `http` ni `https`.
    EsquemaNoPermitido(String),
    /// La URL no incluye un host.
    HostAusente(String),
    /// La URL contiene credenciales que no deben guardarse en el TOML.
    CredencialesEnUrl,
    /// Un campo obligatorio llegó vacío.
    CampoVacio(&'static str),
    /// No se pudo determinar el directorio de configuración del usuario.
    DirectorioConfigNoDisponible,
    /// No se pudo leer el archivo de configuración.
    LeerConfig(io::Error),
    /// No se pudo escribir el archivo de configuración.
    EscribirConfig(io::Error),
    /// El archivo de configuración existente no es TOML válido o no respeta el formato esperado.
    ConfigInvalida(toml::de::Error),
    /// No se pudo serializar la configuración a TOML.
    SerializarConfig(toml::ser::Error),
    /// El almacén de credenciales del sistema devolvió un error.
    AlmacenCredenciales(keyring::Error),
    /// No hay objetivo configurado.
    FaltaObjetivo,
    /// No hay modelo configurado.
    FaltaModelo,
    /// No hay API key guardada en el almacén de credenciales.
    FaltaCredencial,
}

impl fmt::Display for ErrorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorConfig::UrlInvalida(url) => {
                write!(f, "La URL no es válida. Recibido: `{url}`.")
            }
            ErrorConfig::EsquemaNoPermitido(esquema) => write!(
                f,
                "La URL debe usar http o https; se recibió el esquema `{esquema}`."
            ),
            ErrorConfig::HostAusente(url) => {
                write!(f, "La URL `{url}` no incluye un host.")
            }
            ErrorConfig::CredencialesEnUrl => {
                f.write_str("La URL del objetivo debe excluir credenciales.")
            }
            ErrorConfig::CampoVacio(campo) => {
                write!(f, "El campo `{campo}` no puede estar vacío.")
            }
            ErrorConfig::DirectorioConfigNoDisponible => write!(
                f,
                "No se pudo determinar el directorio de configuración del usuario."
            ),
            ErrorConfig::LeerConfig(error) => {
                write!(f, "No se pudo leer la configuración: {error}.")
            }
            ErrorConfig::EscribirConfig(error) => {
                write!(f, "No se pudo guardar la configuración: {error}.")
            }
            ErrorConfig::ConfigInvalida(error) => write!(
                f,
                "La configuración guardada no es válida y no se ha modificado: {error}."
            ),
            ErrorConfig::SerializarConfig(error) => {
                write!(f, "No se pudo serializar la configuración: {error}.")
            }
            ErrorConfig::AlmacenCredenciales(error) => {
                write!(
                    f,
                    "No se pudo acceder al almacén de credenciales del sistema: {error}."
                )
            }
            ErrorConfig::FaltaObjetivo => {
                write!(
                    f,
                    "Falta el objetivo. Ejecuta `pentsts config target <url>`."
                )
            }
            ErrorConfig::FaltaModelo => write!(
                f,
                "Falta el modelo. Ejecuta `pentsts config model <modelo> --variant <variante>`."
            ),
            ErrorConfig::FaltaCredencial => write!(
                f,
                "Falta la API key de OpenCode. Ejecuta `pentsts config model <modelo> --variant <variante>` para guardarla."
            ),
        }
    }
}

impl std::error::Error for ErrorConfig {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ErrorConfig::LeerConfig(error) | ErrorConfig::EscribirConfig(error) => Some(error),
            ErrorConfig::ConfigInvalida(error) => Some(error),
            ErrorConfig::SerializarConfig(error) => Some(error),
            ErrorConfig::AlmacenCredenciales(error) => Some(error),
            _ => None,
        }
    }
}

/// Devuelve la ruta del archivo de configuración del usuario.
pub fn ruta_configuracion() -> Result<PathBuf, ErrorConfig> {
    let bases = BaseDirs::new().ok_or(ErrorConfig::DirectorioConfigNoDisponible)?;
    Ok(bases.config_dir().join(NOMBRE_APP).join(ARCHIVO_CONFIG))
}

/// Carga la configuración persistida.
///
/// Si el archivo todavía no existe, devuelve una configuración vacía.
pub fn cargar_configuracion() -> Result<Configuracion, ErrorConfig> {
    let ruta = ruta_configuracion()?;
    cargar_configuracion_desde(&ruta)
}

/// Guarda la configuración persistida.
pub fn guardar_configuracion(configuracion: &Configuracion) -> Result<(), ErrorConfig> {
    let ruta = ruta_configuracion()?;
    let _bloqueo = bloquear_configuracion(&ruta)?;
    guardar_configuracion_en(&ruta, configuracion)
}

/// Guarda el objetivo y su alcance inicial a partir de una URL.
///
/// Solo se aceptan URLs `http` o `https` con host. Como alcance inicial se
/// autoriza únicamente ese host, la ruta raíz y ninguna exclusión. Lee la
/// configuración existente y conserva el modelo que ya estuviera guardado. Si
/// el archivo existente está dañado, devuelve el error sin modificarlo.
pub fn guardar_objetivo(url: &str) -> Result<Configuracion, ErrorConfig> {
    guardar_objetivo_en(&ruta_configuracion()?, url)
}

pub(crate) fn guardar_objetivo_en(ruta: &Path, url: &str) -> Result<Configuracion, ErrorConfig> {
    let alcance = alcance_desde_url(url)?;
    let _bloqueo = bloquear_configuracion(ruta)?;
    let mut configuracion = cargar_configuracion_desde(ruta)?;
    configuracion.alcance = Some(alcance);
    guardar_configuracion_en(ruta, &configuracion)?;
    Ok(configuracion)
}

/// Guarda el modelo, la variante y la API key en el almacén del sistema.
///
/// Lee la configuración existente y conserva el alcance que ya estuviera
/// guardado. Si el archivo existente está dañado, devuelve el error sin
/// modificarlo.
pub fn guardar_modelo(
    modelo: &str,
    variante: &str,
    api_key: &str,
) -> Result<Configuracion, ErrorConfig> {
    guardar_modelo_en(&ruta_configuracion()?, modelo, variante, api_key)
}

pub(crate) fn guardar_modelo_en(
    ruta: &Path,
    modelo: &str,
    variante: &str,
    api_key: &str,
) -> Result<Configuracion, ErrorConfig> {
    let modelo = modelo.trim();
    let variante = variante.trim();
    let api_key = api_key.trim();

    if modelo.is_empty() {
        return Err(ErrorConfig::CampoVacio("modelo"));
    }
    if variante.is_empty() {
        return Err(ErrorConfig::CampoVacio("variante"));
    }
    if api_key.is_empty() {
        return Err(ErrorConfig::CampoVacio("api key"));
    }

    let _bloqueo = bloquear_configuracion(ruta)?;
    let mut configuracion = cargar_configuracion_desde(ruta)?;
    configuracion.modelo = Some(ConfigModelo {
        modelo: modelo.to_string(),
        variante: variante.to_string(),
    });
    let temporal = preparar_configuracion(ruta, &configuracion)?;
    let entrada = entrada_credenciales()?;
    let anterior = match entrada.get_password() {
        Ok(clave) => Some(clave),
        Err(keyring::Error::NoEntry) => None,
        Err(error) => return Err(ErrorConfig::AlmacenCredenciales(error)),
    };
    entrada
        .set_password(api_key)
        .map_err(ErrorConfig::AlmacenCredenciales)?;
    if let Err(error) = persistir_configuracion(temporal, ruta) {
        match anterior {
            Some(clave) => entrada.set_password(&clave),
            None => entrada.delete_credential(),
        }
        .map_err(ErrorConfig::AlmacenCredenciales)?;
        return Err(error);
    }
    Ok(configuracion)
}

pub use super::credenciales::cargar_api_key;
/// Carga la configuración y comprueba que existe todo lo necesario para
/// ejecutar `pentsts run`.
///
/// Devuelve un error concreto que indica al usuario cómo completar la
/// configuración cuando falta el objetivo, el modelo o la credencial.
pub fn cargar_para_ejecucion() -> Result<ConfiguracionEjecucion, ErrorConfig> {
    let configuracion = cargar_configuracion()?;

    let alcance = configuracion.alcance.ok_or(ErrorConfig::FaltaObjetivo)?;
    let modelo = configuracion.modelo.ok_or(ErrorConfig::FaltaModelo)?;
    if modelo.modelo.trim().is_empty() || modelo.variante.trim().is_empty() {
        return Err(ErrorConfig::FaltaModelo);
    }
    let api_key = cargar_api_key()?;

    Ok(ConfiguracionEjecucion {
        modelo,
        alcance,
        api_key,
    })
}

/// Valida la URL y construye el alcance autorizado inicial.
fn alcance_desde_url(url: &str) -> Result<Alcance, ErrorConfig> {
    let analizada =
        Url::parse(url.trim()).map_err(|_| ErrorConfig::UrlInvalida(url.to_string()))?;

    if !analizada.username().is_empty() || analizada.password().is_some() {
        return Err(ErrorConfig::CredencialesEnUrl);
    }
    match analizada.scheme() {
        "http" | "https" => {}
        esquema => return Err(ErrorConfig::EsquemaNoPermitido(esquema.to_string())),
    }

    let host = analizada
        .host_str()
        .ok_or_else(|| ErrorConfig::HostAusente(url.to_string()))?;

    Ok(Alcance {
        objetivo: analizada.to_string(),
        dominios: vec![host.to_string()],
        rutas: vec!["/".to_string()],
        exclusiones: Vec::new(),
    })
}

pub(crate) fn cargar_configuracion_desde(ruta: &Path) -> Result<Configuracion, ErrorConfig> {
    match fs::read_to_string(ruta) {
        Ok(contenido) => toml::from_str(&contenido).map_err(ErrorConfig::ConfigInvalida),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Configuracion::default()),
        Err(error) => Err(ErrorConfig::LeerConfig(error)),
    }
}

fn guardar_configuracion_en(ruta: &Path, configuracion: &Configuracion) -> Result<(), ErrorConfig> {
    persistir_configuracion(preparar_configuracion(ruta, configuracion)?, ruta)
}

fn preparar_configuracion(
    ruta: &Path,
    configuracion: &Configuracion,
) -> Result<NamedTempFile, ErrorConfig> {
    let contenido = toml::to_string_pretty(configuracion).map_err(ErrorConfig::SerializarConfig)?;
    let mut temporal = NamedTempFile::new_in(directorio_configuracion(ruta))
        .map_err(ErrorConfig::EscribirConfig)?;
    temporal
        .write_all(contenido.as_bytes())
        .map_err(ErrorConfig::EscribirConfig)?;
    temporal
        .as_file()
        .sync_all()
        .map_err(ErrorConfig::EscribirConfig)?;
    Ok(temporal)
}

fn bloquear_configuracion(ruta: &Path) -> Result<fs::File, ErrorConfig> {
    fs::create_dir_all(directorio_configuracion(ruta)).map_err(ErrorConfig::EscribirConfig)?;
    let archivo = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(ruta.with_extension("toml.lock"))
        .map_err(ErrorConfig::EscribirConfig)?;
    archivo.lock().map_err(ErrorConfig::EscribirConfig)?;
    Ok(archivo)
}

fn directorio_configuracion(ruta: &Path) -> &Path {
    ruta.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn persistir_configuracion(temporal: NamedTempFile, ruta: &Path) -> Result<(), ErrorConfig> {
    temporal
        .persist(ruta)
        .map_err(|error| ErrorConfig::EscribirConfig(error.error))?;
    Ok(())
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn guardar_objetivo_conserva_la_url_exacta_incluida_la_barra_final() {
        let directorio = tempfile::tempdir().unwrap();
        let ruta = directorio.path().join("config.toml");
        let configuracion = guardar_objetivo_en(&ruta, "https://api.ejemplo.test/api/v2/").unwrap();
        let alcance = configuracion.alcance.as_ref().unwrap();
        assert_eq!(alcance.objetivo, "https://api.ejemplo.test/api/v2/");
        assert_eq!(alcance.dominios, vec!["api.ejemplo.test".to_owned()]);
        assert_eq!(alcance.rutas, vec!["/".to_owned()]);
        let recargada = cargar_configuracion_desde(&ruta).unwrap();
        assert_eq!(
            recargada.alcance.unwrap().objetivo,
            "https://api.ejemplo.test/api/v2/"
        );
    }

    #[test]
    fn guardar_objetivo_rechaza_esquema_no_http_y_credenciales_en_url() {
        let directorio = tempfile::tempdir().unwrap();
        let ruta = directorio.path().join("config.toml");
        assert!(guardar_objetivo_en(&ruta, "ftp://api.ejemplo.test/").is_err());
        assert!(guardar_objetivo_en(&ruta, "http://usuario:clave@api.ejemplo.test/").is_err());
        assert!(!ruta.exists());
    }
}
