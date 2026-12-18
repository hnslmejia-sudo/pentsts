use url::Url;

pub(crate) fn consultar_head(
    objetivo: &str,
    alcance: &crate::dominio::alcance::AlcanceValidado,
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

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;
use crate::dominio::Formato;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "http-head",
    capacidad: Capacidad::Interno,
    descripcion: "Comprobación HEAD interna sin seguir redirecciones; registra estado HTTP y HSTS.",
    formato: Formato::RevisionJson,
    habilitada_por_defecto: true,
    respeta_exclusiones: true,
    requiere_url: true,
    agrupa_rutas: false,
    usa_host: false,
    usa_archivo_salida: false,
    argumentos_por_defecto: &[],
};
