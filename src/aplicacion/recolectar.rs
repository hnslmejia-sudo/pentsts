use super::agentes::{ErrorAgente, comprobar_rol};
use crate::dominio::alcance::AlcanceValidado;
use crate::dominio::{FuenteLocal, IdEvidencia, ResumenFuente, Rol, Tarea};
use crate::infraestructura::herramientas;
use std::io;

/// Lee una fuente ya abierta por el llamador. Usa la herramienta y el activo del plan.
pub fn recolectar<R: io::Read>(
    tarea: &Tarea,
    referencia: &str,
    contenido: R,
    id: IdEvidencia,
    fecha: &str,
    max_muestra: usize,
    alcance: Option<&AlcanceValidado>,
) -> Result<ResumenFuente, ErrorAgente> {
    comprobar_rol(tarea, Rol::Recoleccion)?;
    let importacion = tarea
        .importacion
        .as_ref()
        .ok_or(ErrorAgente::ImportacionAusente)?;
    herramientas::importar(
        tarea,
        FuenteLocal {
            herramienta: &importacion.herramienta,
            referencia,
            contenido,
        },
        &importacion.activo,
        id,
        fecha,
        max_muestra,
        alcance,
    )
    .map_err(ErrorAgente::Fuente)
}

/// Igual que [`recolectar`], pero permite resumir salidas textuales de una
/// herramienta CLI cuando su formato estructurado no se reconoce.
pub fn recolectar_salida<R: io::Read>(
    tarea: &Tarea,
    referencia: &str,
    contenido: R,
    id: IdEvidencia,
    fecha: &str,
    max_muestra: usize,
    alcance: Option<&AlcanceValidado>,
) -> Result<ResumenFuente, ErrorAgente> {
    comprobar_rol(tarea, Rol::Recoleccion)?;
    let importacion = tarea
        .importacion
        .as_ref()
        .ok_or(ErrorAgente::ImportacionAusente)?;
    herramientas::importar_con_fallback(
        tarea,
        FuenteLocal {
            herramienta: &importacion.herramienta,
            referencia,
            contenido,
        },
        &importacion.activo,
        id,
        fecha,
        max_muestra,
        true,
        alcance,
    )
    .map_err(ErrorAgente::Fuente)
}
