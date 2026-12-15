//! Construye un plan de revisión defensiva a partir de informes locales disponibles.

use std::collections::HashSet;
use std::{fmt, net::Ipv6Addr};

use url::{Host, Url};

use crate::dominio::{Alcance, IdEjecucion, IdTarea, Importacion, Plan, Rol, Tarea};
use crate::herramientas::{CATALOGO, Formato};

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
            Self::ActivoFueraDeAlcance(valor) => {
                write!(
                    f,
                    "El activo {valor} está fuera del alcance o se solapa con una exclusión"
                )
            }
        }
    }
}

impl std::error::Error for ErrorPlanificacion {}

/// Usa el orden del catálogo para enumerar fuentes independientes.
pub fn planificar(
    id_ejecucion: IdEjecucion,
    alcance: Alcance,
    fuentes: &[FuenteDisponible<'_>],
) -> Result<Plan, ErrorPlanificacion> {
    url_http(&alcance.objetivo).ok_or(ErrorPlanificacion::ObjetivoInvalido)?;
    let dominios: HashSet<_> = alcance
        .dominios
        .iter()
        .map(|dominio| {
            normalizar_host(dominio)
                .ok_or_else(|| ErrorPlanificacion::DominioInvalido(dominio.clone()))
        })
        .collect::<Result<_, _>>()?;
    if let Some(ruta) = alcance.rutas.iter().find(|ruta| !es_ruta(ruta)) {
        return Err(ErrorPlanificacion::RutaInvalida(ruta.clone()));
    }
    let exclusiones: Vec<_> = alcance
        .exclusiones
        .iter()
        .map(|valor| {
            Exclusion::desde(valor)
                .ok_or_else(|| ErrorPlanificacion::ExclusionInvalida(valor.clone()))
        })
        .collect::<Result<_, _>>()?;
    if fuentes.is_empty() {
        return Err(ErrorPlanificacion::SinFuentes);
    }

    let mut revisiones = Vec::new();
    let mut vistas = HashSet::new();
    for fuente in fuentes {
        if fuente.referencia.trim().is_empty() {
            return Err(ErrorPlanificacion::ReferenciaVacia);
        }
        let Some(orden) = CATALOGO
            .iter()
            .position(|(clave, _)| *clave == fuente.herramienta)
        else {
            return Err(ErrorPlanificacion::HerramientaDesconocida(
                fuente.herramienta.to_owned(),
            ));
        };
        let formato = CATALOGO[orden].1;
        if formato == Formato::EntregaDeInforme {
            return Err(ErrorPlanificacion::DestinoDeInforme(
                fuente.herramienta.to_owned(),
            ));
        }
        let activo = Activo::desde(fuente.activo)
            .ok_or_else(|| ErrorPlanificacion::ActivoInvalido(fuente.activo.to_owned()))?;
        let agrupa_rutas = matches!(
            formato,
            Formato::Katana | Formato::ZapJson | Formato::Nuclei | Formato::FfufJson
        );
        let requiere_url = agrupa_rutas || matches!(formato, Formato::Httpx | Formato::Wappalyzer);
        if requiere_url && activo.url.is_none() {
            return Err(ErrorPlanificacion::ActivoInvalido(fuente.activo.to_owned()));
        }
        let ruta_autorizada = activo.url.as_ref().is_none_or(|url| {
            alcance
                .rutas
                .iter()
                .any(|ruta| contiene_ruta(ruta, url.path()))
        });
        if !dominios.contains(&activo.host)
            || !ruta_autorizada
            || exclusiones
                .iter()
                .any(|exclusion| exclusion.afecta(&activo, agrupa_rutas))
        {
            return Err(ErrorPlanificacion::ActivoFueraDeAlcance(
                fuente.activo.to_owned(),
            ));
        }
        if vistas.insert(*fuente) {
            revisiones.push((orden, fuente));
        }
    }
    revisiones.sort_by_key(|(orden, _)| *orden);

    let mut tareas = Vec::new();
    for (_, fuente) in revisiones {
        let id = siguiente_id(&tareas);
        tareas.push(Tarea {
            id,
            rol: Rol::Recoleccion,
            proposito: if fuente.herramienta == "http-head" { format!("Examinar la respuesta HEAD de {}", fuente.activo) } else { format!("Importar el informe local de {} para {}", fuente.herramienta, fuente.activo) },
            fuentes_permitidas: vec![fuente.referencia.to_owned()],
            importacion: Some(Importacion {
                herramienta: fuente.herramienta.to_owned(),
                activo: fuente.activo.to_owned(),
            }),
            dependencias: Vec::new(),
            criterio_cierre: "Registrar las observaciones con su referencia de origen o indicar por qué no pudieron leerse.".into(),
        });
    }

    let recolecciones: Vec<_> = tareas.iter().map(|tarea| tarea.id).collect();
    let analisis = agregar_revision(
        &mut tareas,
        Rol::Analisis,
        recolecciones.clone(),
        "Interpretar las observaciones de los informes importados.",
        "Registrar hipótesis vinculadas a la evidencia y explicar los datos faltantes.",
    );
    let mut entradas_validacion = recolecciones;
    entradas_validacion.push(analisis);
    let validacion = agregar_revision(
        &mut tareas,
        Rol::Validacion,
        entradas_validacion,
        "Contrastar las hipótesis del análisis con las observaciones originales.",
        "Justificar si cada hipótesis queda confirmada, descartada o pendiente.",
    );
    agregar_revision(
        &mut tareas,
        Rol::Sintesis,
        vec![validacion],
        "Preparar hallazgos y correcciones para la evaluación final.",
        "Agrupar hallazgos duplicados, conservar sus referencias y comunicar limitaciones.",
    );
    Ok(Plan {
        id_ejecucion,
        alcance,
        tareas,
    })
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
        dependencias,
        criterio_cierre: criterio_cierre.to_owned(),
    });
    id
}

struct Activo {
    host: String,
    url: Option<Url>,
}

impl Activo {
    fn desde(valor: &str) -> Option<Self> {
        let url = url_http(valor);
        let host = normalizar_host(url.as_ref().and_then(Url::host_str).unwrap_or(valor))?;
        Some(Self { host, url })
    }
}

enum Exclusion {
    Host(String),
    Ruta(String),
    Url(Url),
}

impl Exclusion {
    fn desde(valor: &str) -> Option<Self> {
        if es_ruta(valor) {
            return Some(Self::Ruta(valor.to_owned()));
        }
        if let Some(url) = url_http(valor) {
            return (url.query().is_none() && url.fragment().is_none()).then_some(Self::Url(url));
        }
        normalizar_host(valor).map(Self::Host)
    }

    fn afecta(&self, activo: &Activo, agrupa_rutas: bool) -> bool {
        let coincide_o_se_solapa = |excluida: &str, seleccionada: &str| {
            contiene_ruta(excluida, seleccionada)
                || (agrupa_rutas && contiene_ruta(seleccionada, excluida))
        };
        match self {
            Self::Host(host) => *host == activo.host,
            Self::Ruta(ruta) => activo
                .url
                .as_ref()
                .is_some_and(|url| coincide_o_se_solapa(ruta, url.path())),
            Self::Url(excluida) => activo.url.as_ref().is_some_and(|url| {
                excluida.scheme() == url.scheme()
                    && excluida.port_or_known_default() == url.port_or_known_default()
                    && excluida.host_str().and_then(normalizar_host).as_deref()
                        == Some(activo.host.as_str())
                    && coincide_o_se_solapa(excluida.path(), url.path())
            }),
        }
    }
}

fn url_http(valor: &str) -> Option<Url> {
    let url = Url::parse(valor).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
}

fn normalizar_host(valor: &str) -> Option<String> {
    if valor.is_empty()
        || valor
            .chars()
            .any(|c| c.is_whitespace() || "/\\@?#%".contains(c))
    {
        return None;
    }
    if let Ok(ip) = valor.parse::<Ipv6Addr>() {
        return Some(Host::<String>::Ipv6(ip).to_string());
    }
    Host::parse(valor.trim_end_matches('.'))
        .ok()
        .map(|host| host.to_string())
}

fn es_ruta(valor: &str) -> bool {
    valor.starts_with('/')
        && !valor.starts_with("//")
        && !valor.chars().any(|c| c.is_control() || "\\?#".contains(c))
}

fn contiene_ruta(base: &str, ruta: &str) -> bool {
    let base = base.trim_end_matches('/');
    ruta == base
        || ruta
            .strip_prefix(base)
            .is_some_and(|sufijo| sufijo.starts_with('/'))
}
