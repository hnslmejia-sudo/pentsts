//! Cálculo verificable de la puntuación base CVSS v3.1 (FIRST.org).
//! No usa el vector temporal ni ambiental.

use std::fmt;

use crate::dominio::Severidad;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PuntuacionCvss {
    pub puntuacion: String,
    pub severidad: Severidad,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorCvss {
    VectorVacio,
    PrefijoInvalido,
    MetricaAusente(&'static str),
    MetricaInvalida(char, String),
    VersionNoSoportada(String),
}

impl fmt::Display for ErrorCvss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VectorVacio => f.write_str("El vector CVSS está vacío"),
            Self::PrefijoInvalido => {
                f.write_str("El vector debe empezar por CVSS:3.1/ o CVSS:3.0/")
            }
            Self::MetricaAusente(m) => write!(f, "Falta la métrica {m} en el vector CVSS"),
            Self::MetricaInvalida(m, v) => write!(f, "Valor inválido para {m}: {v}"),
            Self::VersionNoSoportada(v) => write!(f, "Versión CVSS no soportada: {v}"),
        }
    }
}

impl std::error::Error for ErrorCvss {}

/// Calcula la puntuación base a partir de un vector `CVSS:3.1/AV:...`.
pub fn puntuacion_base(vector: &str) -> Result<PuntuacionCvss, ErrorCvss> {
    let vector = vector.trim();
    if vector.is_empty() {
        return Err(ErrorCvss::VectorVacio);
    }
    let mut partes = vector.split('/');
    let prefijo = partes.next().unwrap_or("");
    let version = prefijo
        .strip_prefix("CVSS:")
        .ok_or(ErrorCvss::PrefijoInvalido)?;
    if !matches!(version, "3.1" | "3.0") {
        return Err(ErrorCvss::VersionNoSoportada(version.to_owned()));
    }
    let mut av = None;
    let mut ac = None;
    let mut pr = None;
    let mut ui = None;
    let mut scope = None;
    let mut c = None;
    let mut i = None;
    let mut a = None;
    for parte in partes {
        let (clave, valor) = parte.split_once(':').ok_or(ErrorCvss::PrefijoInvalido)?;
        match clave {
            "AV" => av = Some(valor),
            "AC" => ac = Some(valor),
            "PR" => pr = Some(valor),
            "UI" => ui = Some(valor),
            "S" => scope = Some(valor),
            "C" => c = Some(valor),
            "I" => i = Some(valor),
            "A" => a = Some(valor),
            _ => {}
        }
    }
    let av = av.ok_or(ErrorCvss::MetricaAusente("AV"))?;
    let ac = ac.ok_or(ErrorCvss::MetricaAusente("AC"))?;
    let pr = pr.ok_or(ErrorCvss::MetricaAusente("PR"))?;
    let ui = ui.ok_or(ErrorCvss::MetricaAusente("UI"))?;
    let scope = scope.ok_or(ErrorCvss::MetricaAusente("S"))?;
    let c = c.ok_or(ErrorCvss::MetricaAusente("C"))?;
    let i = i.ok_or(ErrorCvss::MetricaAusente("I"))?;
    let a = a.ok_or(ErrorCvss::MetricaAusente("A"))?;

    let av: f64 = match av {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return Err(ErrorCvss::MetricaInvalida('V', av.to_owned())),
    };
    let ac: f64 = match ac {
        "L" => 0.77,
        "H" => 0.44,
        _ => return Err(ErrorCvss::MetricaInvalida('C', ac.to_owned())),
    };
    let scope_cambiada = match scope {
        "U" => false,
        "C" => true,
        _ => return Err(ErrorCvss::MetricaInvalida('S', scope.to_owned())),
    };
    let pr: f64 = match (pr, scope_cambiada) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return Err(ErrorCvss::MetricaInvalida('P', pr.to_owned())),
    };
    let ui: f64 = match ui {
        "N" => 0.85,
        "R" => 0.62,
        _ => return Err(ErrorCvss::MetricaInvalida('U', ui.to_owned())),
    };
    let cia = |valor: &str| -> Result<f64, ErrorCvss> {
        match valor {
            "H" => Ok(0.56),
            "L" => Ok(0.22),
            "N" => Ok(0.0),
            _ => Err(ErrorCvss::MetricaInvalida('C', valor.to_owned())),
        }
    };
    let c = cia(c)?;
    let i = cia(i)?;
    let a = cia(a)?;

    let iss: f64 = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    let impacto: f64 = if scope_cambiada {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let explotabilidad: f64 = 8.22 * av * ac * pr * ui;
    let bruta: f64 = if impacto <= 0.0 {
        0.0
    } else if scope_cambiada {
        (1.08 * (impacto + explotabilidad)).min(10.0)
    } else {
        (impacto + explotabilidad).min(10.0)
    };
    let puntuacion = if bruta <= 0.0 {
        0.0
    } else {
        (bruta * 10.0).ceil() / 10.0
    };
    let severidad = match puntuacion {
        p if p >= 9.0 => Severidad::Critica,
        p if p >= 7.0 => Severidad::Alta,
        p if p >= 4.0 => Severidad::Media,
        p if p > 0.0 => Severidad::Baja,
        _ => Severidad::Informativa,
    };
    Ok(PuntuacionCvss {
        puntuacion: format!("{puntuacion:.1}"),
        severidad,
    })
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn vectores_conocidos_first() {
        let critica = puntuacion_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap();
        assert_eq!(critica.puntuacion, "9.8");
        assert_eq!(critica.severidad, Severidad::Critica);

        let media = puntuacion_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N").unwrap();
        assert_eq!(media.puntuacion, "6.1");
        assert_eq!(media.severidad, Severidad::Media);

        let nula = puntuacion_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").unwrap();
        assert_eq!(nula.puntuacion, "0.0");
        assert_eq!(nula.severidad, Severidad::Informativa);
    }

    #[test]
    fn rechaza_vectores_invalidos() {
        assert_eq!(puntuacion_base(""), Err(ErrorCvss::VectorVacio));
        assert_eq!(
            puntuacion_base("CVSS:2.0/AV:N"),
            Err(ErrorCvss::VersionNoSoportada("2.0".into()))
        );
        assert!(matches!(
            puntuacion_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"),
            Err(ErrorCvss::MetricaAusente("A"))
        ));
        assert!(matches!(
            puntuacion_base("CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Err(ErrorCvss::MetricaInvalida('V', valor)) if valor == "Z"
        ));
    }
}
