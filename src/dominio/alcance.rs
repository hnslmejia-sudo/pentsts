//! Validación reutilizable del alcance autorizado antes de programar o
//! ejecutar cualquier operación.

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv6Addr;

use url::{Host, Url};

use serde::{Deserialize, Serialize};

/// Objetivo autorizado y delimitación de la evaluación.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alcance {
    /// URL del objetivo configurado.
    pub objetivo: String,
    /// Dominios autorizados para la evaluación.
    pub dominios: Vec<String>,
    /// Rutas autorizadas dentro de los dominios.
    pub rutas: Vec<String>,
    /// Activos o rutas excluidos explícitamente.
    pub exclusiones: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ErrorAlcance {
    ObjetivoInvalido,
    DominioInvalido(String),
    RutaInvalida(String),
    ExclusionInvalida(String),
    ActivoInvalido(String),
    ActivoFueraDeAlcance(String),
}

impl fmt::Display for ErrorAlcance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ObjetivoInvalido => f.write_str("El objetivo debe ser una URL HTTP o HTTPS"),
            Self::DominioInvalido(valor) => write!(f, "Dominio autorizado inválido: {valor}"),
            Self::RutaInvalida(valor) => write!(f, "Ruta autorizada inválida: {valor}"),
            Self::ExclusionInvalida(valor) => write!(f, "Exclusión inválida: {valor}"),
            Self::ActivoInvalido(valor) => write!(f, "Activo inválido: {valor}"),
            Self::ActivoFueraDeAlcance(valor) => write!(
                f,
                "El activo {valor} está fuera del alcance o se solapa con una exclusión"
            ),
        }
    }
}

impl std::error::Error for ErrorAlcance {}

/// Alcance normalizado con utilidades de comprobación.
#[derive(Debug, Clone)]
pub struct AlcanceValidado {
    alcance: Alcance,
    dominios: HashSet<String>,
    rutas: Vec<String>,
    exclusiones: Vec<Exclusion>,
}

/// Activo ya validado contra el alcance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivoValidado {
    pub valor: String,
    pub host: String,
    pub url: Option<Url>,
    pub es_ip: bool,
}

impl AlcanceValidado {
    pub fn nuevo(alcance: Alcance) -> Result<Self, ErrorAlcance> {
        url_http(&alcance.objetivo).ok_or(ErrorAlcance::ObjetivoInvalido)?;
        let dominios: HashSet<_> = alcance
            .dominios
            .iter()
            .map(|dominio| {
                normalizar_host(dominio)
                    .ok_or_else(|| ErrorAlcance::DominioInvalido(dominio.clone()))
            })
            .collect::<Result<_, _>>()?;
        if let Some(ruta) = alcance.rutas.iter().find(|ruta| !es_ruta(ruta)) {
            return Err(ErrorAlcance::RutaInvalida(ruta.clone()));
        }
        let exclusiones = alcance
            .exclusiones
            .iter()
            .map(|valor| {
                Exclusion::desde(valor)
                    .ok_or_else(|| ErrorAlcance::ExclusionInvalida(valor.clone()))
            })
            .collect::<Result<_, _>>()?;
        let rutas = alcance.rutas.clone();
        Ok(Self {
            alcance,
            dominios,
            rutas,
            exclusiones,
        })
    }

    pub fn alcance(&self) -> &Alcance {
        &self.alcance
    }

    pub fn tiene_exclusiones(&self) -> bool {
        !self.exclusiones.is_empty()
    }

    pub fn dominio_objetivo(&self) -> Option<String> {
        let url = url_http(&self.alcance.objetivo)?;
        url.host_str().and_then(normalizar_host)
    }

    /// Valida que una URL o activo pueda revisarse. `agrupa_rutas` considera
    /// que la operación puede alcanzar rutas descendientes (crawlers, escáneres).
    pub fn validar_activo(
        &self,
        valor: &str,
        requiere_url: bool,
        agrupa_rutas: bool,
    ) -> Result<ActivoValidado, ErrorAlcance> {
        let activo =
            Activo::desde(valor).ok_or_else(|| ErrorAlcance::ActivoInvalido(valor.to_owned()))?;
        if requiere_url && activo.url.is_none() {
            return Err(ErrorAlcance::ActivoInvalido(valor.to_owned()));
        }
        let ruta_autorizada = activo.url.as_ref().is_none_or(|url| {
            self.rutas
                .iter()
                .any(|ruta| contiene_ruta(ruta, url.path()))
        });
        if !self.dominios.contains(&activo.host)
            || !ruta_autorizada
            || self
                .exclusiones
                .iter()
                .any(|exclusion| exclusion.afecta(&activo, agrupa_rutas))
        {
            return Err(ErrorAlcance::ActivoFueraDeAlcance(valor.to_owned()));
        }
        let es_ip = activo
            .host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok();
        Ok(ActivoValidado {
            valor: valor.to_owned(),
            host: activo.host,
            url: activo.url,
            es_ip,
        })
    }

    pub fn validar_url(&self, valor: &str, agrupa_rutas: bool) -> Result<Url, ErrorAlcance> {
        self.validar_activo(valor, true, agrupa_rutas)?
            .url
            .ok_or_else(|| ErrorAlcance::ActivoInvalido(valor.to_owned()))
    }

    /// Activo descubierto por una herramienta. Debe registrarse; solo se
    /// considera dentro de alcance si coincide con dominios/rutas autorizados
    /// y no está excluido.
    pub fn activo_descubierto_permitido(&self, valor: &str) -> bool {
        self.validar_activo(valor, false, false).is_ok()
    }

    pub fn host_permitido(&self, valor: &str) -> bool {
        normalizar_host(valor).is_some_and(|host| self.dominios.contains(&host))
    }

    pub fn host_objetivo(&self) -> String {
        url_http(&self.alcance.objetivo)
            .and_then(|url| url.host_str().and_then(normalizar_host))
            .unwrap_or_default()
    }

    pub fn url_objetivo(&self) -> Option<Url> {
        url_http(&self.alcance.objetivo)
    }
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

#[derive(Debug, Clone)]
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

pub fn url_http(valor: &str) -> Option<Url> {
    let url = Url::parse(valor).ok()?;
    (matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
}

pub fn normalizar_host(valor: &str) -> Option<String> {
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

pub fn es_ruta(valor: &str) -> bool {
    valor.starts_with('/')
        && !valor.starts_with("//")
        && !valor.chars().any(|c| c.is_control() || "\\?#".contains(c))
}

pub fn contiene_ruta(base: &str, ruta: &str) -> bool {
    let base = base.trim_end_matches('/');
    ruta == base
        || ruta
            .strip_prefix(base)
            .is_some_and(|sufijo| sufijo.starts_with('/'))
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn alcance(exclusiones: &[&str]) -> AlcanceValidado {
        AlcanceValidado::nuevo(Alcance {
            objetivo: "https://ejemplo.test/app/inicio".into(),
            dominios: vec!["ejemplo.test".into()],
            rutas: vec!["/app".into()],
            exclusiones: exclusiones.iter().map(|s| s.to_string()).collect(),
        })
        .unwrap()
    }

    #[test]
    fn rechaza_host_ruta_y_exclusion() {
        let a = alcance(&["/app/privado", "otro.test"]);
        assert!(a.validar_url("https://ejemplo.test/app/ok", true).is_ok());
        assert!(a.validar_url("https://otro.test/app/ok", true).is_err());
        assert!(a.validar_url("https://ejemplo.test/otra", true).is_err());
        assert!(
            a.validar_url("https://ejemplo.test/app/privado/x", true)
                .is_err()
        );
        assert!(
            a.validar_url("https://ejemplo.test/app/privado", true)
                .is_err()
        );
    }

    #[test]
    fn activo_descubierto_debe_estar_en_alcance() {
        let a = alcance(&[]);
        assert!(a.activo_descubierto_permitido("https://ejemplo.test/app/x"));
        assert!(!a.activo_descubierto_permitido("https://sub.ejemplo.test/app/x"));
        assert!(!a.activo_descubierto_permitido("https://fuera.test/"));
    }
}
