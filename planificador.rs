//! Construye un plan de revisión defensiva a partir de informes locales o de
//! las herramientas configuradas para ejecutarse contra la URL objetivo.

use std::collections::HashSet;
use std::fmt;

use crate::alcance::{AlcanceValidado, ErrorAlcance, url_http};
use crate::catalogo::{self, DefinicionHerramienta};
use crate::config_herramientas::ConfigHerramientas;
use crate::cvss;
use crate::dominio::{Alcance, Capacidad, IdEjecucion, IdTarea, Importacion, Plan, Rol, Tarea};
use crate::herramientas::Formato;

/// Informe local seleccionado por el usuario. La referencia la resuelve el llamador.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FuenteDisponible<'a> {
    pub herramienta: &'a str,
    pub referencia: &'a str,
    pub activo: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ErrorPlanificacion {
    ObjetivoInvalido,
    DominioInvalido(String),
    RutaInvalida(String),
    ExclusionInvalida(String),
    SinFuentes,
    ReferenciaVacia,
    HerramientaDesconocida(String),
    DestinoDeInforme(String),
    ActivoInvalido(String),
    ActivoFueraDeAlcance(String),
    OperacionInvalida(String),
}

impl From<ErrorAlcance> for ErrorPlanificacion {
    fn from(error: ErrorAlcance) -> Self {
        match error {
            ErrorAlcance::ObjetivoInvalido => Self::ObjetivoInvalido,
            ErrorAlcance::DominioInvalido(v) => Self::DominioInvalido(v),
            ErrorAlcance::RutaInvalida(v) => Self::RutaInvalida(v),
            ErrorAlcance::ExclusionInvalida(v) => Self::ExclusionInvalida(v),
            ErrorAlcance::ActivoInvalido(v) => Self::ActivoInvalido(v),
            ErrorAlcance::ActivoFueraDeAlcance(v) => Self::ActivoFueraDeAlcance(v),
        }
    }
}

impl fmt::Display for ErrorPlanificacion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ObjetivoInvalido => f.write_str("El objetivo debe ser una URL HTTP o HTTPS"),
            Self::DominioInvalido(valor) => write!(f, "Dominio autorizado inválido: {valor}"),
            Self::RutaInvalida(valor) => write!(f, "Ruta autorizada inválida: {valor}"),
            Self::ExclusionInvalida(valor) => write!(f, "Exclusión inválida: {valor}"),
            Self::SinFuentes => f.write_str("Selecciona al menos un informe local para revisar"),
            Self::ReferenciaVacia => f.write_str("Un informe no tiene referencia"),
            Self::HerramientaDesconocida(clave) => write!(f, "Herramienta desconocida: {clave}"),
            Self::DestinoDeInforme(clave) => write!(f, "{clave} es un destino de informes"),
            Self::ActivoInvalido(valor) => write!(f, "Activo inválido: {valor}"),
            Self::ActivoFueraDeAlcance(valor) => write!(
                f,
                "El activo {valor} está fuera del alcance o se solapa con una exclusión"
            ),
            Self::OperacionInvalida(motivo) => write!(f, "Operación inválida: {motivo}"),
        }
    }
}

impl std::error::Error for ErrorPlanificacion {}

/// Plan del modo `--manifest`: una tarea por informe local.
pub fn planificar(
    id_ejecucion: IdEjecucion,
    alcance: Alcance,
    fuentes: &[FuenteDisponible<'_>],
) -> Result<Plan, ErrorPlanificacion> {
    let validado = AlcanceValidado::nuevo(alcance).map_err(ErrorPlanificacion::from)?;
    if fuentes.is_empty() {
        return Err(ErrorPlanificacion::SinFuentes);
    }

    let mut revisiones = Vec::new();
    let mut vistas = HashSet::new();
    for fuente in fuentes {
        if fuente.referencia.trim().is_empty() {
            return Err(ErrorPlanificacion::ReferenciaVacia);
        }
        let Some(definicion) = catalogo::definicion(fuente.herramienta) else {
            return Err(ErrorPlanificacion::HerramientaDesconocida(
                fuente.herramienta.to_owned(),
            ));
        };
        if definicion.formato == Formato::EntregaDeInforme {
            return Err(ErrorPlanificacion::DestinoDeInforme(
                fuente.herramienta.to_owned(),
            ));
        }
        validado
            .validar_activo(
                fuente.activo,
                definicion.requiere_url,
                definicion.agrupa_rutas,
            )
            .map_err(ErrorPlanificacion::from)?;
        if vistas.insert(*fuente) {
            revisiones.push((definicion, fuente));
        }
    }
    let mut tareas = Vec::new();
    for (definicion, fuente) in revisiones {
        let id = siguiente_id(&tareas);
        tareas.push(Tarea {
            id,
            rol: Rol::Recoleccion,
            proposito: format!(
                "Importar el informe local de {} para {}",
                fuente.herramienta, fuente.activo
            ),
            fuentes_permitidas: vec![fuente.referencia.to_owned()],
            importacion: Some(Importacion {
                herramienta: fuente.herramienta.to_owned(),
                activo: fuente.activo.to_owned(),
            }),
            capacidad: definicion.capacidad,
            nota: None,
            dependencias: Vec::new(),
            criterio_cierre: "Registrar las observaciones con su referencia de origen o indicar por qué no pudieron leerse.".into(),
        });
    }
    agregar_revisiones(&mut tareas);
    Ok(Plan {
        id_ejecucion,
        alcance: validado.alcance().clone(),
        tareas,
        autonomo: false,
    })
}

/// Plan del modo autónomo: incluye todas las integraciones del catálogo para
/// que el informe muestre las ejecutables, las manuales, las omitidas y las
/// incompatibles con el alcance.
pub fn planificar_autonoma(
    id_ejecucion: IdEjecucion,
    alcance: Alcance,
    config: &ConfigHerramientas,
) -> Result<Plan, ErrorPlanificacion> {
    let validado = AlcanceValidado::nuevo(alcance).map_err(ErrorPlanificacion::from)?;
    let objetivo = validado.alcance().objetivo.clone();
    let host = validado.host_objetivo();
    let url_objetivo = validado
        .url_objetivo()
        .ok_or(ErrorPlanificacion::ObjetivoInvalido)?;
    let dominio = url_objetivo.host_str().unwrap_or("").to_owned();
    let puerto = puerto_de(&url_objetivo);
    let es_ip = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok();

    let mut tareas = Vec::new();
    for definicion in catalogo::HERRAMIENTAS {
        let resuelta = config
            .resolver(definicion.clave)
            .map_err(|e| ErrorPlanificacion::OperacionInvalida(e.to_string()))?;
        let activo = if definicion.usa_host {
            host.clone()
        } else {
            objetivo.clone()
        };
        let mut nota: Option<String> = None;
        let mut activos_operacion: Vec<String> = vec![activo.clone()];

        if matches!(definicion.capacidad, Capacidad::Manual) {
            nota = Some(definicion.descripcion.to_owned());
        } else if matches!(definicion.capacidad, Capacidad::Exportacion) {
            nota = Some(format!(
                "{} La exportación se realiza fuera de las comprobaciones de pentsts.",
                definicion.descripcion
            ));
        } else if !resuelta.habilitada {
            nota = Some("Deshabilitada en la configuración de herramientas.".into());
        } else if validado.tiene_exclusiones() && !definicion.respeta_exclusiones {
            nota = Some(format!(
                "Se omite porque el alcance tiene exclusiones y {} no ofrece controles suficientes para respetarlas.",
                definicion.clave
            ));
        } else if matches!(definicion.clave, "whois-rdap" | "subfinder" | "amass") && es_ip {
            nota =
                Some("La operación requiere un dominio y el objetivo es una dirección IP.".into());
        } else if definicion.clave == "sqlmap" {
            activos_operacion.clear();
            if resuelta.endpoints_autorizados.is_empty() {
                nota = Some("Sin endpoints parametrizados autorizados explícitamente; SQLMap no se ejecuta.".into());
                activos_operacion.push(activo.clone());
            }
            for endpoint in &resuelta.endpoints_autorizados {
                validar_endpoint_sqlmap(&validado, endpoint)?;
                activos_operacion.push(endpoint.clone());
            }
        } else if definicion.clave == "metasploit" {
            if resuelta.modulos.is_empty() {
                nota = Some(
                    "Sin módulos auxiliares permitidos configurados; Metasploit no se ejecuta."
                        .into(),
                );
            }
        } else if definicion.clave == "cvss" {
            match &resuelta.vector {
                Some(vector) => {
                    cvss::puntuacion_base(vector)
                        .map_err(|e| ErrorPlanificacion::OperacionInvalida(format!("CVSS: {e}")))?;
                }
                None => nota = Some("Sin vector CVSS configurado.".into()),
            }
        } else {
            let activo_validado = validado
                .validar_activo(&activo, definicion.requiere_url, definicion.agrupa_rutas)
                .map_err(ErrorPlanificacion::from)?;
            let _ = (&activo_validado, &dominio, &puerto);
            if activo_validado.url.is_none() && definicion.requiere_url {
                nota = Some("El activo no es una URL válida.".into());
            }
        }

        if definicion.clave != "sqlmap" && activos_operacion.len() > 1 {
            activos_operacion.truncate(1);
        }
        for (indice, activo_tarea) in activos_operacion.into_iter().enumerate() {
            let id = siguiente_id(&tareas);
            let referencia = if definicion.clave == "sqlmap" && nota.is_none() {
                format!("{}#{}", definicion.clave, indice)
            } else {
                definicion.clave.to_owned()
            };
            let proposito = if definicion.capacidad == Capacidad::Manual {
                format!("Intervención manual requerida: {}", definicion.descripcion)
            } else if definicion.capacidad == Capacidad::Exportacion {
                format!("Destino de exportación: {}", definicion.descripcion)
            } else if nota.is_some() {
                format!("{}: {}", definicion.clave, nota.clone().unwrap_or_default())
            } else {
                format!("Ejecutar {} para {}", definicion.clave, activo_tarea)
            };
            tareas.push(Tarea {
                id,
                rol: Rol::Recoleccion,
                proposito,
                fuentes_permitidas: vec![referencia],
                importacion: Some(Importacion {
                    herramienta: definicion.clave.to_owned(),
                    activo: activo_tarea,
                }),
                capacidad: definicion.capacidad,
                nota: nota.clone(),
                dependencias: Vec::new(),
                criterio_cierre: "Registrar la ejecución, sus evidencias o el motivo de omisión."
                    .into(),
            });
        }
    }
    agregar_revisiones(&mut tareas);
    Ok(Plan {
        id_ejecucion,
        alcance: validado.alcance().clone(),
        tareas,
        autonomo: true,
    })
}

fn validar_endpoint_sqlmap(
    alcance: &AlcanceValidado,
    endpoint: &str,
) -> Result<(), ErrorPlanificacion> {
    let url = url_http(endpoint).ok_or_else(|| {
        ErrorPlanificacion::OperacionInvalida(format!(
            "endpoint SQLMap inválido (se requiere URL HTTP/HTTPS): {endpoint}"
        ))
    })?;
    let query = url.query().unwrap_or("");
    let tiene_parametros = query.split('&').any(|par| {
        par.split_once('=')
            .is_some_and(|(k, v)| !k.is_empty() && !v.is_empty())
    });
    if !tiene_parametros {
        return Err(ErrorPlanificacion::OperacionInvalida(format!(
            "endpoint SQLMap sin parámetros explícitos: {endpoint}"
        )));
    }
    alcance
        .validar_url(endpoint, false)
        .map_err(ErrorPlanificacion::from)?;
    Ok(())
}

fn puerto_de(url: &url::Url) -> String {
    url.port_or_known_default()
        .map(|p| p.to_string())
        .unwrap_or_default()
}

fn agregar_revisiones(tareas: &mut Vec<Tarea>) {
    let recolecciones: Vec<_> = tareas.iter().map(|tarea| tarea.id).collect();
    let analisis = agregar_revision(
        tareas,
        Rol::Analisis,
        recolecciones.clone(),
        "Interpretar las observaciones de las operaciones ejecutadas.",
        "Registrar hipótesis vinculadas a la evidencia y explicar los datos faltantes.",
    );
    let mut entradas_validacion = recolecciones;
    entradas_validacion.push(analisis);
    let validacion = agregar_revision(
        tareas,
        Rol::Validacion,
        entradas_validacion,
        "Contrastar las hipótesis del análisis con las observaciones originales.",
        "Justificar si cada hipótesis queda confirmada, descartada o pendiente.",
    );
    agregar_revision(
        tareas,
        Rol::Sintesis,
        vec![validacion],
        "Preparar hallazgos y correcciones para la evaluación final.",
        "Agrupar hallazgos duplicados, conservar sus referencias y comunicar limitaciones.",
    );
}

fn siguiente_id(tareas: &[Tarea]) -> IdTarea {
    IdTarea::nuevo(tareas.len() as u64 + 1)
}

fn agregar_revision(
    tareas: &mut Vec<Tarea>,
    rol: Rol,
    dependencias: Vec<IdTarea>,
    proposito: &str,
    criterio_cierre: &str,
) -> IdTarea {
    let id = siguiente_id(tareas);
    tareas.push(Tarea {
        id,
        rol,
        proposito: proposito.to_owned(),
        fuentes_permitidas: Vec::new(),
        importacion: None,
        capacidad: Capacidad::Interno,
        nota: None,
        dependencias,
        criterio_cierre: criterio_cierre.to_owned(),
    });
    id
}

/// Comprueba que una definición puede operar con las exclusiones del alcance.
pub fn herramienta_compatible_con_exclusiones(
    definicion: &DefinicionHerramienta,
    alcance: &Alcance,
) -> bool {
    definicion.respeta_exclusiones || alcance.exclusiones.is_empty()
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn alcance() -> Alcance {
        Alcance {
            objetivo: "http://127.0.0.1:8080/".into(),
            dominios: vec!["127.0.0.1".into()],
            rutas: vec!["/".into()],
            exclusiones: vec![],
        }
    }

    #[test]
    fn plan_autonomo_incluye_todo_el_catalogo_y_capacidades() {
        let plan = planificar_autonoma(
            IdEjecucion::nuevo(1),
            alcance(),
            &ConfigHerramientas::por_defecto(),
        )
        .unwrap();
        let manuales: Vec<_> = plan
            .tareas
            .iter()
            .filter(|t| t.capacidad == Capacidad::Manual)
            .filter_map(|t| t.importacion.as_ref().map(|i| i.herramienta.clone()))
            .collect();
        assert!(manuales.contains(&"burp-community".to_string()));
        assert!(manuales.contains(&"wappalyzer".to_string()));
        assert!(manuales.contains(&"burp-repeater".to_string()));
        assert!(
            plan.tareas
                .iter()
                .any(|t| t.capacidad == Capacidad::Exportacion)
        );
    }

    #[test]
    fn exclusiones_omiten_herramientas_sin_control_suficiente() {
        let mut a = alcance();
        a.exclusiones.push("/privado".into());
        let plan =
            planificar_autonoma(IdEjecucion::nuevo(1), a, &ConfigHerramientas::por_defecto())
                .unwrap();
        let nuclei = plan
            .tareas
            .iter()
            .find(|t| {
                t.importacion
                    .as_ref()
                    .is_some_and(|i| i.herramienta == "nuclei")
            })
            .unwrap();
        assert!(nuclei.nota.as_deref().unwrap_or("").contains("exclusiones"));
    }

    #[test]
    fn sqlmap_requiere_endpoints_parametrizados_en_alcance() {
        let mut config = ConfigHerramientas::por_defecto();
        let sqlmap = config.herramientas.entry("sqlmap".into()).or_default();
        sqlmap.endpoints_autorizados = vec!["http://127.0.0.1:8080/x?id=1".into()];
        sqlmap.habilitada = Some(true);
        let plan = planificar_autonoma(IdEjecucion::nuevo(1), alcance(), &config).unwrap();
        assert!(plan.tareas.iter().any(|t| {
            t.importacion.as_ref().is_some_and(|i| {
                i.herramienta == "sqlmap" && i.activo == "http://127.0.0.1:8080/x?id=1"
            })
        }));

        let mut mala = config.clone();
        mala.herramientas
            .get_mut("sqlmap")
            .unwrap()
            .endpoints_autorizados = vec!["http://127.0.0.1:8080/x".into()];
        assert!(planificar_autonoma(IdEjecucion::nuevo(1), alcance(), &mala).is_err());

        let mut fuera = config;
        fuera
            .herramientas
            .get_mut("sqlmap")
            .unwrap()
            .endpoints_autorizados = vec!["http://otro.test/x?id=1".into()];
        assert!(planificar_autonoma(IdEjecucion::nuevo(1), alcance(), &fuera).is_err());
    }
}
