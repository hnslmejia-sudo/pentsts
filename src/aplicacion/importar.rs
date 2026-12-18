use super::agentes;
use super::ejecutar::{
    ErrorOrquestacion, SolicitudRevision, aplicar_resumen_ia, cerrar_analisis, ejecutar_tarea,
    revisiones_con_fuente, validar_plan,
};
use super::evaluar::{self as evaluacion, ErrorEvaluacion};
use super::planificar::{self as planificador, ErrorPlanificacion};
use crate::dominio::alcance::AlcanceValidado;
use crate::dominio::{IdEvidencia, Informe};
use crate::infraestructura::almacenamiento::Almacenamiento;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::{self, File},
    io::Cursor,
};

/// Flujo del modo `--manifest`: importa informes locales.
pub fn ejecutar_revision(
    almacenamiento: &Almacenamiento,
    solicitud: SolicitudRevision<'_>,
) -> Result<Informe, ErrorOrquestacion> {
    let fecha = solicitud.fecha.trim();
    if fecha.is_empty() {
        return Err(ErrorOrquestacion::Evaluacion(ErrorEvaluacion::FechaVacia));
    }
    let fuentes: Vec<_> = solicitud
        .informes
        .iter()
        .map(|informe| informe.fuente)
        .collect();
    let plan = planificador::planificar(solicitud.id_ejecucion, solicitud.alcance, &fuentes)
        .map_err(ErrorOrquestacion::Planificacion)?;
    let etapas = validar_plan(&plan)?;
    let validado = AlcanceValidado::nuevo(plan.alcance.clone())
        .map_err(|e| ErrorOrquestacion::Planificacion(ErrorPlanificacion::from(e)))?;
    let mut archivos = HashMap::new();
    for informe in solicitud.informes {
        let referencia = informe.fuente.referencia;
        if informe.ruta.is_none()
            && (informe.fuente.herramienta != "http-head"
                || informe.fuente.activo != plan.alcance.objetivo)
        {
            return Err(ErrorOrquestacion::PlanInvalido);
        }
        if archivos
            .insert(referencia, informe.ruta)
            .is_some_and(|anterior| anterior != informe.ruta)
        {
            return Err(ErrorOrquestacion::ReferenciaAmbigua(referencia.to_owned()));
        }
    }
    let mut registro = almacenamiento
        .crear_ejecucion(plan.clone())
        .map_err(ErrorOrquestacion::Almacenamiento)?;

    let mut fuentes_importadas = Vec::new();
    let mut ids_fallidos = HashSet::new();
    for tarea in etapas.recolecciones {
        let referencia = &tarea.fuentes_permitidas[0];
        let ruta = archivos
            .get(referencia.as_str())
            .ok_or(ErrorOrquestacion::PlanInvalido)?;
        let importada = ejecutar_tarea(almacenamiento, &mut registro, tarea, |registro| {
            let contenido: Box<dyn std::io::Read> = if let Some(ruta) = ruta {
                let tipo = fs::metadata(ruta)
                    .map_err(|causa| causa.to_string())?
                    .file_type();
                if !tipo.is_file() {
                    return Err("La fuente debe ser un archivo regular".into());
                }
                Box::new(File::open(ruta).map_err(|causa| causa.to_string())?)
            } else {
                Box::new(Cursor::new(
                    crate::infraestructura::herramientas::http_head::consultar_head(
                        &plan.alcance.objetivo,
                        &validado,
                    )?,
                ))
            };
            let resumen = agentes::recolectar(
                tarea,
                referencia,
                contenido,
                IdEvidencia::nuevo(tarea.id.valor()),
                fecha,
                solicitud.max_muestra,
                Some(&validado),
            )
            .map_err(|causa| causa.to_string())?;
            registro.evidencias.push(resumen.evidencia.clone());
            Ok((Some(resumen.evidencia.id), resumen))
        })?;
        if let Some(resumen) = importada {
            fuentes_importadas.push(resumen);
        } else {
            ids_fallidos.insert(IdEvidencia::nuevo(tarea.id.valor()));
        }
    }

    let (revisiones, revisiones_pendientes) =
        revisiones_con_fuente(solicitud.revisiones, &ids_fallidos);
    let analisis = ejecutar_tarea(almacenamiento, &mut registro, etapas.analisis, |_| {
        agentes::analizar(etapas.analisis, &fuentes_importadas)
            .map(|analisis| (None, analisis))
            .map_err(|causa| causa.to_string())
    })?;
    let revision = cerrar_analisis(
        almacenamiento,
        &mut registro,
        etapas,
        analisis,
        revisiones,
        revisiones_pendientes,
    )?;

    let ids_disponibles: HashSet<_> = registro
        .evidencias
        .iter()
        .map(|evidencia| evidencia.id)
        .collect();
    let (atribuciones, faltantes): (Vec<_>, Vec<_>) = solicitud
        .atribuciones
        .iter()
        .copied()
        .partition(|a| ids_disponibles.contains(&a.evidencia));
    let mut informe =
        evaluacion::generar_informe(&registro, revision.as_ref(), &atribuciones, fecha)
            .map_err(ErrorOrquestacion::Evaluacion)?;
    let sin_atribucion: BTreeSet<_> = faltantes.iter().map(|a| a.evidencia).collect();
    for id in sin_atribucion {
        informe.limitaciones.push(format!(
            "No se aplicó la atribución de {id} porque falta esa evidencia."
        ));
    }
    aplicar_resumen_ia(&mut informe, solicitud.modelo, &registro.evidencias);
    registro.informe = Some(informe.clone());
    almacenamiento
        .guardar_avance(&registro)
        .map_err(ErrorOrquestacion::Almacenamiento)?;
    Ok(informe)
}
