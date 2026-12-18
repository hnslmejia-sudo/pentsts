//! Construye un plan de revisión defensiva a partir de informes locales o de
//! las herramientas configuradas para ejecutarse contra la URL objetivo.

use std::collections::HashSet;
use std::fmt;

use crate::dominio::alcance::{AlcanceValidado, ErrorAlcance};
use crate::dominio::{Alcance, Capacidad, IdEjecucion, IdTarea, Importacion, Plan, Rol, Tarea};
use crate::infraestructura::config_herramientas::ConfigHerramientas;
use crate::infraestructura::herramientas::Formato;
use crate::infraestructura::herramientas::catalogo::{self, DefinicionHerramienta};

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

/// Plan del modo autónomo: incluye las herramientas ejecutables del catálogo.
/// Las que estén deshabilitadas, no apliquen al tipo de objetivo o no puedan
/// respetar las exclusiones quedan registradas con el motivo de omisión.
pub fn planificar_autonoma(
    id_ejecucion: IdEjecucion,
    alcance: Alcance,
    config: &ConfigHerramientas,
) -> Result<Plan, ErrorPlanificacion> {
    let validado = AlcanceValidado::nuevo(alcance).map_err(ErrorPlanificacion::from)?;
    let objetivo = validado.alcance().objetivo.clone();
    let host = validado.host_objetivo();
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
        // Las herramientas opt-in (como ZAP) no forman parte del plan habitual
        // hasta que el usuario las habilita explícitamente.
        if !definicion.habilitada_por_defecto
            && config
                .herramientas
                .get(definicion.clave)
                .and_then(|c| c.habilitada)
                != Some(true)
        {
            continue;
        }
        let activo = if definicion.clave == "zap" {
            crate::infraestructura::herramientas::zap::url_contexto(validado.alcance())
                .unwrap_or_else(|| objetivo.clone())
        } else if definicion.usa_host {
            host.clone()
        } else {
            objetivo.clone()
        };
        let mut nota: Option<String> = None;

        if !resuelta.habilitada {
            nota = Some("Deshabilitada en la configuración de herramientas.".into());
        } else if validado.tiene_exclusiones() && !definicion.respeta_exclusiones {
            nota = Some(format!(
                "Se omite porque el alcance tiene exclusiones y {} no ofrece controles suficientes para respetarlas.",
                definicion.clave
            ));
        } else if matches!(definicion.clave, "whois-rdap" | "subfinder") && es_ip {
            nota =
                Some("La operación requiere un dominio y el objetivo es una dirección IP.".into());
        } else {
            let activo_validado = validado
                .validar_activo(&activo, definicion.requiere_url, definicion.agrupa_rutas)
                .map_err(ErrorPlanificacion::from)?;
            if activo_validado.url.is_none() && definicion.requiere_url {
                nota = Some("El activo no es una URL válida.".into());
            }
        }

        let id = siguiente_id(&tareas);
        let proposito = if let Some(nota) = &nota {
            format!("{}: {}", definicion.clave, nota)
        } else {
            format!("Ejecutar {} para {}", definicion.clave, activo)
        };
        tareas.push(Tarea {
            id,
            rol: Rol::Recoleccion,
            proposito,
            fuentes_permitidas: vec![definicion.clave.to_owned()],
            importacion: Some(Importacion {
                herramienta: definicion.clave.to_owned(),
                activo,
            }),
            capacidad: definicion.capacidad,
            nota,
            dependencias: Vec::new(),
            criterio_cierre: "Registrar la ejecución, sus evidencias o el motivo de omisión."
                .into(),
        });
    }
    agregar_revisiones(&mut tareas);
    Ok(Plan {
        id_ejecucion,
        alcance: validado.alcance().clone(),
        tareas,
        autonomo: true,
    })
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
    fn plan_autonomo_incluye_solo_las_herramientas_que_se_ejecutan() {
        let plan = planificar_autonoma(
            IdEjecucion::nuevo(1),
            Alcance {
                objetivo: "https://ejemplo.test/".into(),
                dominios: vec!["ejemplo.test".into()],
                rutas: vec!["/".into()],
                exclusiones: vec![],
            },
            &ConfigHerramientas::por_defecto(),
        )
        .unwrap();
        let claves: Vec<_> = plan
            .tareas
            .iter()
            .filter(|t| t.rol == Rol::Recoleccion)
            .filter_map(|t| t.importacion.as_ref().map(|i| i.herramienta.clone()))
            .collect();
        assert_eq!(
            claves,
            vec![
                "http-head",
                "whois-rdap",
                "webanalyze",
                "subfinder",
                "httpx",
                "naabu",
                "katana",
                "nuclei",
                "ffuf",
                "gobuster"
            ]
        );
        assert!(
            plan.tareas
                .iter()
                .filter(|t| t.rol == Rol::Recoleccion)
                .all(|t| t.nota.is_none())
        );
        assert!(
            plan.tareas
                .iter()
                .filter(|t| t.rol == Rol::Recoleccion)
                .all(|t| t.capacidad != Capacidad::Manual && t.capacidad != Capacidad::Exportacion)
        );
    }

    #[test]
    fn objetivo_ip_omite_consulta_de_dominio() {
        let plan = planificar_autonoma(
            IdEjecucion::nuevo(1),
            alcance(),
            &ConfigHerramientas::por_defecto(),
        )
        .unwrap();
        let con_nota: Vec<_> = plan
            .tareas
            .iter()
            .filter(|t| t.nota.is_some())
            .filter_map(|t| t.importacion.as_ref().map(|i| i.herramienta.as_str()))
            .collect();
        assert_eq!(con_nota, vec!["whois-rdap", "subfinder"]);
    }

    #[test]
    fn zap_solo_aparece_si_se_habilita_y_se_omite_con_exclusiones() {
        let config = ConfigHerramientas::por_defecto();
        let plan = planificar_autonoma(IdEjecucion::nuevo(1), alcance(), &config).unwrap();
        assert!(plan.tareas.iter().all(|tarea| {
            tarea
                .importacion
                .as_ref()
                .is_none_or(|i| i.herramienta != "zap")
        }));

        let mut config = config;
        config.herramientas.get_mut("zap").unwrap().habilitada = Some(true);
        let plan = planificar_autonoma(IdEjecucion::nuevo(2), alcance(), &config).unwrap();
        let zap = plan
            .tareas
            .iter()
            .find(|t| {
                t.importacion
                    .as_ref()
                    .is_some_and(|i| i.herramienta == "zap")
            })
            .unwrap();
        assert!(zap.nota.is_none());
        assert_eq!(
            zap.importacion.as_ref().unwrap().activo,
            "http://127.0.0.1:8080/"
        );

        let mut con_exclusiones = alcance();
        con_exclusiones.exclusiones.push("/privado".into());
        let plan = planificar_autonoma(IdEjecucion::nuevo(3), con_exclusiones, &config).unwrap();
        let zap = plan
            .tareas
            .iter()
            .find(|t| {
                t.importacion
                    .as_ref()
                    .is_some_and(|i| i.herramienta == "zap")
            })
            .unwrap();
        assert!(zap.nota.is_none());
    }

    #[test]
    fn nmap_es_opt_in_y_escanea_el_host_al_habilitarlo() {
        let config = ConfigHerramientas::por_defecto();
        let plan = planificar_autonoma(IdEjecucion::nuevo(1), alcance(), &config).unwrap();
        assert!(plan.tareas.iter().all(|tarea| {
            tarea
                .importacion
                .as_ref()
                .is_none_or(|i| i.herramienta != "nmap")
        }));

        let mut config = config;
        config.herramientas.get_mut("nmap").unwrap().habilitada = Some(true);
        let plan = planificar_autonoma(IdEjecucion::nuevo(2), alcance(), &config).unwrap();
        let nmap = plan
            .tareas
            .iter()
            .find(|t| {
                t.importacion
                    .as_ref()
                    .is_some_and(|i| i.herramienta == "nmap")
            })
            .unwrap();
        assert!(nmap.nota.is_none());
        assert_eq!(nmap.importacion.as_ref().unwrap().activo, "127.0.0.1");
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
}
