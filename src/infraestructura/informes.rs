//! Presentacion y exportacion del informe.
use crate::dominio::*;
use std::path::{Path, PathBuf};
use std::{fs, io};

/// Representación legible del mismo informe que se puede guardar en el registro.
pub fn presentar_informe(informe: &Informe) -> String {
    let mut lineas = vec![
        format!("Informe de {}", informe.id_ejecucion),
        format!("Fecha: {}", linea(&informe.fecha)),
        format!("Objetivo: {}", linea(&informe.alcance.objetivo)),
        format!(
            "Dominios autorizados: {}",
            linea(&informe.alcance.dominios.join(", "))
        ),
        format!(
            "Rutas autorizadas: {}",
            linea(&informe.alcance.rutas.join(", "))
        ),
        format!(
            "Exclusiones: {}",
            linea(&informe.alcance.exclusiones.join(", "))
        ),
        informe.parcial.as_ref().map_or_else(
            || "Estado: completo".into(),
            |motivo| format!("Estado: parcial. {}", linea(motivo)),
        ),
        format!("Alcance real: {}", linea(&informe.alcance_real)),
        "\nCobertura".into(),
    ];

    let mut con_resultados = Vec::new();
    let mut sin_hallazgos = Vec::new();
    let mut fallidas = Vec::new();
    let mut ausentes = Vec::new();
    let mut deshabilitadas = Vec::new();
    let mut omitidas_otras = Vec::new();
    let mut manuales = Vec::new();
    let mut exportacion = Vec::new();
    let mut pendientes = Vec::new();
    let mut agentes_total = 0usize;
    let mut agentes_completadas = 0usize;
    let mut agentes_fallidas = Vec::new();

    for resultado in &informe.resultados {
        if !es_comprobacion(resultado) {
            agentes_total += 1;
            if resultado.estado == EstadoTarea::Completada {
                agentes_completadas += 1;
            } else if let EstadoTarea::Fallida { motivo } = &resultado.estado {
                agentes_fallidas.push(format!(
                    "- {}: fallida — {}",
                    resultado.tarea,
                    motivo_limpio(motivo)
                ));
            }
            continue;
        }
        let op = resultado.operacion.as_ref();
        let herramienta = op
            .map(|o| o.herramienta.clone())
            .unwrap_or_else(|| resultado.tarea.to_string());
        let version = op
            .and_then(|o| o.version.as_deref())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| {
                let corta: String = v.chars().take(70).collect();
                format!(" · versión {corta}")
            })
            .unwrap_or_default();
        let duracion = op
            .map(|o| duracion_texto(o.duracion_ms))
            .unwrap_or_default();
        let sufijo = if duracion.is_empty() {
            format!("{version}")
        } else {
            format!("{version} · {duracion}")
        };
        match &resultado.estado {
            EstadoTarea::Completada if !resultado.evidencias.is_empty() => {
                con_resultados.push(format!(
                    "- {herramienta}: ejecutada con resultados{sufijo} · evidencia: {}",
                    referencias(&resultado.evidencias)
                ));
            }
            EstadoTarea::Completada => {
                sin_hallazgos.push(format!("- {herramienta}: ejecutada sin hallazgos{sufijo}"));
            }
            EstadoTarea::Fallida { motivo } => {
                fallidas.push(format!(
                    "- {herramienta}: FALLIDA — {}{sufijo}",
                    motivo_limpio(motivo)
                ));
            }
            EstadoTarea::Omitida { motivo } => {
                let razon = op
                    .and_then(|o| o.motivo.clone())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| motivo.clone());
                let estado_op = op.and_then(|o| o.estado);
                if resultado.capacidad == Capacidad::Manual
                    || estado_op == Some(EstadoOperacion::Manual)
                {
                    manuales.push(format!(
                        "- {herramienta}: intervención manual — {}",
                        motivo_limpio(&razon)
                    ));
                } else if resultado.capacidad == Capacidad::Exportacion
                    || estado_op == Some(EstadoOperacion::Exportacion)
                {
                    exportacion.push(format!(
                        "- {herramienta}: destino de exportación (no es una comprobación)"
                    ));
                } else if estado_op == Some(EstadoOperacion::Ausente)
                    || razon.to_lowercase().contains("herramienta ausente")
                    || razon.contains("program not found")
                {
                    ausentes.push(format!(
                        "- {herramienta}: herramienta ausente (no incluida en el paquete ni en PATH)"
                    ));
                } else if razon.to_lowercase().contains("deshabilitada") {
                    deshabilitadas
                        .push(format!("- {herramienta}: deshabilitada por configuración"));
                } else {
                    omitidas_otras.push(format!(
                        "- {herramienta}: omitida — {}",
                        motivo_limpio(&razon)
                    ));
                }
            }
            EstadoTarea::Pendiente | EstadoTarea::EnCurso => {
                pendientes.push(format!("- {herramienta}: pendiente"));
            }
        }
    }

    agregar_grupo(&mut lineas, "Ejecutadas con resultados", &con_resultados);
    agregar_grupo(&mut lineas, "Ejecutadas sin hallazgos", &sin_hallazgos);
    agregar_grupo(&mut lineas, "Fallidas", &fallidas);
    agregar_grupo(&mut lineas, "Omitidas: herramienta ausente", &ausentes);
    agregar_grupo(
        &mut lineas,
        "Omitidas: deshabilitadas por configuración",
        &deshabilitadas,
    );
    agregar_grupo(
        &mut lineas,
        "Omitidas por alcance/configuración",
        &omitidas_otras,
    );
    agregar_grupo(&mut lineas, "Intervención manual", &manuales);
    agregar_grupo(&mut lineas, "Destinos de exportación", &exportacion);
    agregar_grupo(&mut lineas, "Pendientes", &pendientes);
    if agentes_total > 0 {
        lineas.push("\nAgentes internos".into());
        lineas.push(format!(
            "- Análisis, validación y síntesis: {agentes_completadas}/{agentes_total} completadas."
        ));
        lineas.extend(agentes_fallidas);
    }

    if !informe.observaciones.is_empty() {
        lineas.push("\nEvidencias".into());
        lineas.extend(informe.observaciones.iter().map(|texto| linea(texto)));
    }
    lineas.push("\nHallazgos".into());
    if informe.hallazgos.is_empty() {
        lineas.push("- No hay hallazgos registrados.".into());
    }
    for hallazgo in &informe.hallazgos {
        let validacion = match &hallazgo.validacion {
            Validacion::Pendiente { dato_faltante } => {
                format!("pendiente de validación ({})", motivo_limpio(dato_faltante))
            }
            Validacion::Descartada { motivo } => {
                format!("descartado ({})", motivo_limpio(motivo))
            }
            Validacion::Confirmada { id_evidencia } => format!("confirmado por {id_evidencia}"),
        };
        lineas.push(format!(
            "- {} | {} | {}. Severidad {}. Confianza {:?}. Impacto: {}. Evidencia: {}.",
            linea(&hallazgo.activo),
            linea(&hallazgo.conclusion),
            validacion,
            hallazgo.severidad,
            hallazgo.confianza,
            motivo_limpio(&hallazgo.impacto),
            referencias(&hallazgo.evidencias)
        ));
    }
    lineas.push("\nEvaluación del servidor".into());
    lineas.extend(informe.evaluacion_servidor.lines().map(linea));
    lineas.push("\nLimitaciones".into());
    if informe.limitaciones.is_empty() {
        lineas.push("- Ninguna registrada.".into());
    }
    lineas.extend(
        informe
            .limitaciones
            .iter()
            .map(|item| format!("- {}", linea(item))),
    );
    lineas.push("\nCorrecciones priorizadas".into());
    if informe.correcciones.is_empty() {
        lineas.push("- No hay correcciones registradas.".into());
    }
    lineas.extend(informe.correcciones.iter().map(|item| {
        format!(
            "- Prioridad {:?}. {}",
            item.prioridad,
            linea(&item.descripcion)
        )
    }));
    if !informe.activos_descubiertos.is_empty() {
        lineas.push("\nActivos descubiertos (inventario, no vulnerabilidades)".into());
        lineas.extend(
            informe
                .activos_descubiertos
                .iter()
                .map(|a| format!("- {}", linea(a))),
        );
    }
    if let Some(texto) = &informe.resumen_ia {
        lineas.push(format!(
            "\nResumen de OpenCode (análisis complementario sujeto a validación)\n{}",
            linea(texto)
        ));
    }
    if let Some(uso) = informe.uso_ia {
        lineas.push(format!(
            "Consumo OpenCode: {} tokens de entrada, {} de salida.",
            uso.input_tokens, uso.output_tokens
        ));
    }
    lineas.join("\n")
}

/// Representación en Markdown determinista del informe, pensada para guardarse
/// en disco. No incluye el resumen ni el consumo de OpenCode.
pub fn presentar_informe_markdown(informe: &Informe) -> String {
    let estado = informe.parcial.as_ref().map_or_else(
        || "completo".to_owned(),
        |motivo| format!("parcial. {}", linea(motivo)),
    );
    let mut md = vec![
        "# Informe de pentsts".into(),
        String::new(),
        format!("- **Ejecución:** `{}`", informe.id_ejecucion),
        format!("- **Fecha:** {}", linea(&informe.fecha)),
        format!("- **Objetivo:** {}", linea(&informe.alcance.objetivo)),
        format!("- **Estado:** {estado}"),
        String::new(),
        "## Alcance autorizado".into(),
        String::new(),
        format!(
            "- **Dominios autorizados:** {}",
            linea(&informe.alcance.dominios.join(", "))
        ),
        format!(
            "- **Rutas autorizadas:** {}",
            linea(&informe.alcance.rutas.join(", "))
        ),
        format!(
            "- **Exclusiones:** {}",
            if informe.alcance.exclusiones.is_empty() {
                "ninguna".to_owned()
            } else {
                linea(&informe.alcance.exclusiones.join(", "))
            }
        ),
        String::new(),
        "## Alcance real".into(),
        String::new(),
        linea(&informe.alcance_real),
        String::new(),
    ];
    if let Some(texto) = &informe.resumen_ia {
        md.push("## Resumen de OpenCode (análisis complementario sujeto a validación)".into());
        md.push(String::new());
        md.push("_Resumen generado por OpenCode a partir de las evidencias. No sustituye al informe determinista ni confirma hallazgos por sí solo._".into());
        md.push(String::new());
        for linea_resumen in texto.lines() {
            md.push(linea(linea_resumen));
        }
        if let Some(uso) = informe.uso_ia {
            md.push(String::new());
            md.push(format!(
                "_Consumo OpenCode: {} tokens de entrada, {} de salida._",
                uso.input_tokens, uso.output_tokens
            ));
        }
        md.push(String::new());
    }
    md.push("## Cobertura".into());

    let mut con_resultados = Vec::new();
    let mut sin_hallazgos = Vec::new();
    let mut fallidas = Vec::new();
    let mut ausentes = Vec::new();
    let mut deshabilitadas = Vec::new();
    let mut omitidas_otras = Vec::new();
    let mut manuales = Vec::new();
    let mut exportacion = Vec::new();
    let mut pendientes = Vec::new();
    let mut agentes_total = 0usize;
    let mut agentes_completadas = 0usize;
    let mut agentes_fallidas = Vec::new();

    for resultado in &informe.resultados {
        if !es_comprobacion(resultado) {
            agentes_total += 1;
            if resultado.estado == EstadoTarea::Completada {
                agentes_completadas += 1;
            } else if let EstadoTarea::Fallida { motivo } = &resultado.estado {
                agentes_fallidas.push(format!(
                    "- {}: fallida — {}",
                    resultado.tarea,
                    motivo_limpio(motivo)
                ));
            }
            continue;
        }
        let op = resultado.operacion.as_ref();
        let herramienta = op
            .map(|o| o.herramienta.clone())
            .unwrap_or_else(|| resultado.tarea.to_string());
        let version = op
            .and_then(|o| o.version.as_deref())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| {
                let corta: String = v.chars().take(70).collect();
                format!(" · versión {corta}")
            })
            .unwrap_or_default();
        let duracion = op
            .map(|o| duracion_texto(o.duracion_ms))
            .unwrap_or_default();
        let sufijo = if duracion.is_empty() {
            format!("{version}")
        } else {
            format!("{version} · {duracion}")
        };
        match &resultado.estado {
            EstadoTarea::Completada if !resultado.evidencias.is_empty() => {
                con_resultados.push(format!(
                    "- {herramienta}: ejecutada con resultados{sufijo} · evidencia: {}",
                    referencias(&resultado.evidencias)
                ));
            }
            EstadoTarea::Completada => {
                sin_hallazgos.push(format!("- {herramienta}: ejecutada sin hallazgos{sufijo}"));
            }
            EstadoTarea::Fallida { motivo } => {
                fallidas.push(format!(
                    "- {herramienta}: FALLIDA — {}{sufijo}",
                    motivo_limpio(motivo)
                ));
            }
            EstadoTarea::Omitida { motivo } => {
                let razon = op
                    .and_then(|o| o.motivo.clone())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| motivo.clone());
                let estado_op = op.and_then(|o| o.estado);
                if resultado.capacidad == Capacidad::Manual
                    || estado_op == Some(EstadoOperacion::Manual)
                {
                    manuales.push(format!(
                        "- {herramienta}: intervención manual — {}",
                        motivo_limpio(&razon)
                    ));
                } else if resultado.capacidad == Capacidad::Exportacion
                    || estado_op == Some(EstadoOperacion::Exportacion)
                {
                    exportacion.push(format!(
                        "- {herramienta}: destino de exportación (no es una comprobación)"
                    ));
                } else if estado_op == Some(EstadoOperacion::Ausente)
                    || razon.to_lowercase().contains("herramienta ausente")
                    || razon.contains("program not found")
                {
                    ausentes.push(format!(
                        "- {herramienta}: herramienta ausente (no incluida en el paquete ni en PATH)"
                    ));
                } else if razon.to_lowercase().contains("deshabilitada") {
                    deshabilitadas
                        .push(format!("- {herramienta}: deshabilitada por configuración"));
                } else {
                    omitidas_otras.push(format!(
                        "- {herramienta}: omitida — {}",
                        motivo_limpio(&razon)
                    ));
                }
            }
            EstadoTarea::Pendiente | EstadoTarea::EnCurso => {
                pendientes.push(format!("- {herramienta}: pendiente"));
            }
        }
    }

    agregar_grupo_md(&mut md, "### Ejecutadas con resultados", &con_resultados);
    agregar_grupo_md(&mut md, "### Ejecutadas sin hallazgos", &sin_hallazgos);
    agregar_grupo_md(&mut md, "### Fallidas", &fallidas);
    agregar_grupo_md(&mut md, "### Omitidas: herramienta ausente", &ausentes);
    agregar_grupo_md(
        &mut md,
        "### Omitidas: deshabilitadas por configuración",
        &deshabilitadas,
    );
    agregar_grupo_md(
        &mut md,
        "### Omitidas por alcance/configuración",
        &omitidas_otras,
    );
    agregar_grupo_md(&mut md, "### Intervención manual", &manuales);
    agregar_grupo_md(&mut md, "### Destinos de exportación", &exportacion);
    agregar_grupo_md(&mut md, "### Pendientes", &pendientes);
    if agentes_total > 0 {
        md.push(String::new());
        md.push("### Agentes internos".into());
        md.push(String::new());
        md.push(format!(
            "- Análisis, validación y síntesis: {agentes_completadas}/{agentes_total} completadas."
        ));
        md.extend(agentes_fallidas);
    }

    if !informe.observaciones.is_empty() {
        md.push(String::new());
        md.push("## Evidencias".into());
        md.push(String::new());
        md.extend(
            informe
                .observaciones
                .iter()
                .map(|texto| format!("- {}", linea(texto))),
        );
    }

    md.push(String::new());
    md.push("## Hallazgos".into());
    md.push(String::new());
    if informe.hallazgos.is_empty() {
        md.push("- No hay hallazgos registrados.".into());
    }
    for hallazgo in &informe.hallazgos {
        let validacion = match &hallazgo.validacion {
            Validacion::Pendiente { dato_faltante } => {
                format!("pendiente de validación ({})", motivo_limpio(dato_faltante))
            }
            Validacion::Descartada { motivo } => {
                format!("descartado ({})", motivo_limpio(motivo))
            }
            Validacion::Confirmada { id_evidencia } => {
                format!("confirmado por {id_evidencia}")
            }
        };
        md.push(format!("- **Activo:** {}", linea(&hallazgo.activo)));
        md.push(format!(
            "  - **Conclusión:** {}",
            linea(&hallazgo.conclusion)
        ));
        md.push(format!("  - **Validación:** {validacion}"));
        md.push(format!(
            "  - **Severidad:** {} · **Confianza:** {:?}",
            hallazgo.severidad, hallazgo.confianza
        ));
        md.push(format!(
            "  - **Impacto:** {}",
            motivo_limpio(&hallazgo.impacto)
        ));
        md.push(format!(
            "  - **Evidencias:** {}",
            referencias(&hallazgo.evidencias)
        ));
    }

    md.push(String::new());
    md.push("## Evaluación del servidor".into());
    md.push(String::new());
    let lineas_evaluacion: Vec<String> = informe.evaluacion_servidor.lines().map(linea).collect();
    md.push(lineas_evaluacion.join("\n\n"));

    md.push(String::new());
    md.push("## Limitaciones".into());
    md.push(String::new());
    if informe.limitaciones.is_empty() {
        md.push("- Ninguna registrada.".into());
    } else {
        md.extend(
            informe
                .limitaciones
                .iter()
                .map(|item| format!("- {}", linea(item))),
        );
    }

    md.push(String::new());
    md.push("## Correcciones priorizadas".into());
    md.push(String::new());
    if informe.correcciones.is_empty() {
        md.push("- No hay correcciones registradas.".into());
    } else {
        md.extend(informe.correcciones.iter().map(|item| {
            format!(
                "- **Prioridad {:?}:** {}",
                item.prioridad,
                linea(&item.descripcion)
            )
        }));
    }

    if !informe.activos_descubiertos.is_empty() {
        md.push(String::new());
        md.push("## Activos descubiertos (inventario, no vulnerabilidades)".into());
        md.push(String::new());
        md.extend(
            informe
                .activos_descubiertos
                .iter()
                .map(|activo| format!("- {}", linea(activo))),
        );
    }

    md.push(String::new());
    md.push("---".into());
    md.push(String::new());
    md.push("_Informe generado por pentsts. Los hallazgos de escáneres quedan pendientes de validación y no constituyen vulnerabilidades confirmadas._".into());
    md.push(String::new());
    md.join("\n")
}

fn agregar_grupo_md(lineas: &mut Vec<String>, titulo: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    lineas.push(String::new());
    lineas.push(titulo.to_owned());
    lineas.push(String::new());
    lineas.extend(items.iter().cloned());
}

fn agregar_grupo(lineas: &mut Vec<String>, titulo: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    lineas.push(format!("\n{titulo}"));
    lineas.extend(items.iter().cloned());
}

fn duracion_texto(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

fn motivo_limpio(texto: &str) -> String {
    linea(texto).trim().trim_end_matches('.').trim().to_owned()
}

pub(crate) fn directorio_descargas() -> Option<PathBuf> {
    if let Ok(valor) = std::env::var("PENTSTS_DESCARGAS") {
        let valor = valor.trim();
        if !valor.is_empty() {
            return Some(PathBuf::from(valor));
        }
    }
    let user = directories::UserDirs::new()?;
    if let Some(descargas) = user.download_dir() {
        return Some(descargas.to_path_buf());
    }
    Some(user.home_dir().join("Downloads"))
}

pub(crate) fn guardar_informe_markdown(informe: &Informe) -> io::Result<PathBuf> {
    let directorio = directorio_descargas().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "No se pudo determinar la carpeta de Descargas",
        )
    })?;
    guardar_informe_markdown_en(informe, &directorio)
}

pub(crate) fn guardar_informe_markdown_en(
    informe: &Informe,
    directorio: &Path,
) -> io::Result<PathBuf> {
    fs::create_dir_all(directorio)?;
    let base = nombre_informe_markdown(informe);
    let tallo = base.trim_end_matches(".md");
    let mut ruta = directorio.join(&base);
    let mut sufijo = 2u32;
    while ruta.exists() {
        ruta = directorio.join(format!("{tallo}-{sufijo}.md"));
        sufijo += 1;
    }
    fs::write(&ruta, presentar_informe_markdown(informe))?;
    Ok(ruta)
}

pub(crate) fn nombre_informe_markdown(informe: &Informe) -> String {
    let digitos: String = informe.fecha.chars().filter(char::is_ascii_digit).collect();
    let marca = if digitos.len() >= 14 {
        format!("{}-{}", &digitos[..8], &digitos[8..14])
    } else {
        "sin-fecha".to_owned()
    };
    let host = url::Url::parse(&informe.alcance.objetivo)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "objetivo".to_owned());
    let host_limpio: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(80)
        .collect();
    let host_limpio = host_limpio.trim_matches('-');
    let host_limpio = if host_limpio.is_empty() {
        "objetivo"
    } else {
        host_limpio
    };
    format!("pentsts-informe-{marca}-{host_limpio}.md")
}

use crate::dominio::informe::{linea, referencias};
