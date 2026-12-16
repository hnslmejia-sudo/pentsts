//! Acceso al almacen de credenciales del sistema.
use super::configuracion::ErrorConfig;
use keyring::Entry;
const SERVICIO_CREDENCIALES: &str = "pentsts";
const CUENTA_API_KEY: &str = "opencode-api-key";

/// Recupera la API key de OpenCode desde el almacén de credenciales del sistema.
pub fn cargar_api_key() -> Result<String, ErrorConfig> {
    let entrada = entrada_credenciales()?;
    match entrada.get_password() {
        Ok(api_key) => Ok(api_key),
        Err(keyring::Error::NoEntry) => Err(ErrorConfig::FaltaCredencial),
        Err(error) => Err(ErrorConfig::AlmacenCredenciales(error)),
    }
}

pub(super) fn entrada_credenciales() -> Result<Entry, ErrorConfig> {
    Entry::new(SERVICIO_CREDENCIALES, CUENTA_API_KEY).map_err(ErrorConfig::AlmacenCredenciales)
}
