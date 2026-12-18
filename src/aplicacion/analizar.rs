use super::agentes::{ErrorAgente, comprobar_dependencia, comprobar_rol};
use crate::dominio::{IdEvidencia, IdTarea, ResumenFuente, Rol, Severidad, Tarea};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub struct Hipotesis {
    pub origen: IdEvidencia,
    pub activo: String,
    pub planteamiento: String,
    pub severidad: Severidad,
}

fn severidad_observacion(fuente: &str, texto: &str) -> Severidad {
    let t = texto.to_ascii_lowercase();
    if t.contains("severidad declarada: critical") || t.contains("severidad declarada: high") {
        return Severidad::Alta;
    }
    if t.contains("severidad declarada: medium") {
        return Severidad::Media;
    }
    if t.contains("severidad declarada: low") || t.contains("severidad declarada: info") {
        return Severidad::Baja;
    }
    if t.contains("riesgo 3") {
        return Severidad::Alta;
    }
    if t.contains("riesgo 2") {
        return Severidad::Media;
    }
    if t.contains("riesgo 1") || t.contains("riesgo 0") {
        return Severidad::Baja;
    }
    if fuente == "http-head" || fuente == "testssl.sh" {
        return Severidad::Media;
    }
    Severidad::Media
}

#[derive(Debug, PartialEq, Eq)]
pub struct Analisis {
    pub tarea: IdTarea,
    pub hipotesis: Vec<Hipotesis>,
    pub limitaciones: Vec<String>,
}

/// Los inventarios quedan como evidencia de contexto. Una fuente que reporta
/// problemas puede originar una hipótesis de revisión por informe.
pub fn analizar(tarea: &Tarea, fuentes: &[ResumenFuente]) -> Result<Analisis, ErrorAgente> {
    comprobar_rol(tarea, Rol::Analisis)?;
    let mut registrados = BTreeSet::new();
    let mut hipotesis = Vec::new();
    let mut limitaciones = Vec::new();

    for fuente in fuentes {
        let evidencia = &fuente.evidencia;
        comprobar_dependencia(tarea, evidencia.tarea_origen)?;
        if !registrados.insert(evidencia.id) {
            return Err(ErrorAgente::EvidenciaDuplicada(evidencia.id));
        }
        if fuente.observaciones_unicas == 0 {
            continue;
        }
        if fuente.incluidas == 0 {
            limitaciones.push(format!(
                "La {} tiene observaciones, pero el resumen carece de extracto.",
                evidencia.id
            ));
            continue;
        }
        if evidencia.fuente == "http-head" && evidencia.observacion.contains("HSTS ausente") {
            hipotesis.push(Hipotesis {
                origen: evidencia.id,
                activo: evidencia.activo.clone(),
                planteamiento: "La respuesta HTTPS consultada carece de Strict-Transport-Security. Revisar la política HSTS del sitio.".into(),
                severidad: Severidad::Media,
            });
        }
        if matches!(
            evidencia.fuente.as_str(),
            "testssl.sh"
                | "zap-pasivo"
                | "zap-activo"
                | "nikto"
                | "nuclei"
                | "zap"
                | "burp-community"
                | "burp-repeater"
                | "sqlmap"
                | "metasploit"
        ) {
            let planteamiento = if evidencia.fuente == "nuclei" {
                let observacion: String = evidencia.observacion.chars().take(400).collect();
                format!(
                    "Posible hallazgo detectado por nuclei: {observacion}. Requiere validación manual."
                )
            } else {
                format!(
                    "Revisar las observaciones declaradas por {} en {}.",
                    evidencia.fuente, evidencia.id
                )
            };
            hipotesis.push(Hipotesis {
                origen: evidencia.id,
                activo: evidencia.activo.clone(),
                planteamiento,
                severidad: severidad_observacion(&evidencia.fuente, &evidencia.observacion),
            });
        }
    }
    Ok(Analisis {
        tarea: tarea.id,
        hipotesis,
        limitaciones,
    })
}
