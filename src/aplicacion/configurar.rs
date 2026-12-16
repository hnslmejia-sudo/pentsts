//! Casos de uso de configuracion del usuario.
use crate::infraestructura::{configuracion, opencode::ClienteOpenCode};
use configuracion::{ConfigModelo, Configuracion, ErrorConfig};
use std::path::Path;

pub fn guardar_objetivo(ruta: &Path, url: &str) -> Result<Configuracion, ErrorConfig> {
    configuracion::guardar_objetivo_en(ruta, url)
}

pub fn guardar_modelo(
    ruta: &Path,
    seleccion: &ConfigModelo,
    clave: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    ClienteOpenCode::conectar(seleccion, clave)?;
    configuracion::guardar_modelo_en(ruta, &seleccion.modelo, &seleccion.variante, clave)?;
    Ok(())
}
