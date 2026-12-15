//! Guarda y recupera el estado local de una ejecución.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::dominio::{
    EstadoTarea, Evidencia, Hallazgo, IdEjecucion, Informe, Plan, ResultadoTarea,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroEjecucion {
    pub plan: Plan,
    pub resultados: Vec<ResultadoTarea>,
    pub evidencias: Vec<Evidencia>,
    pub hallazgos: Vec<Hallazgo>,
    pub informe: Option<Informe>,
}

#[derive(Debug)]
pub enum ErrorAlmacenamiento {
    DirectorioDeDatosNoDisponible,
    YaExiste(IdEjecucion),
    Inexistente(IdEjecucion),
    IdentidadInconsistente(PathBuf),
    EntradaSalida {
        ruta: PathBuf,
        causa: io::Error,
    },
    Json {
        ruta: PathBuf,
        causa: serde_json::Error,
    },
}

impl fmt::Display for ErrorAlmacenamiento {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirectorioDeDatosNoDisponible => {
                write!(f, "No se pudo determinar el directorio local de datos")
            }
            Self::YaExiste(id) => write!(f, "La ejecución {id} ya existe"),
            Self::Inexistente(id) => write!(f, "La ejecución {id} no existe"),
            Self::IdentidadInconsistente(ruta) => {
                write!(
                    f,
                    "Identificadores de ejecución inconsistentes en {}",
                    ruta.display()
                )
            }
            Self::EntradaSalida { ruta, causa } => write!(f, "{}: {causa}", ruta.display()),
            Self::Json { ruta, causa } => write!(f, "Error de JSON en {}: {causa}", ruta.display()),
        }
    }
}

impl std::error::Error for ErrorAlmacenamiento {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EntradaSalida { causa, .. } => Some(causa),
            Self::Json { causa, .. } => Some(causa),
            _ => None,
        }
    }
}

pub struct Almacenamiento {
    directorio: PathBuf,
}

impl Almacenamiento {
    pub fn local() -> Result<Self, ErrorAlmacenamiento> {
        let base = BaseDirs::new().ok_or(ErrorAlmacenamiento::DirectorioDeDatosNoDisponible)?;
        Ok(Self::en(
            base.data_local_dir().join("pentsts").join("ejecuciones"),
        ))
    }

    pub fn en(directorio: impl Into<PathBuf>) -> Self {
        Self {
            directorio: directorio.into(),
        }
    }

    pub fn crear_ejecucion(&self, plan: Plan) -> Result<RegistroEjecucion, ErrorAlmacenamiento> {
        let id = plan.id_ejecucion;
        let ruta = self.ruta_ejecucion(id);
        let resultados = plan
            .tareas
            .iter()
            .map(|tarea| ResultadoTarea {
                tarea: tarea.id,
                estado: EstadoTarea::Pendiente,
                evidencias: Vec::new(),
                capacidad: tarea.capacidad,
                operacion: None,
            })
            .collect();
        let registro = RegistroEjecucion {
            plan,
            resultados,
            evidencias: Vec::new(),
            hallazgos: Vec::new(),
            informe: None,
        };

        fs::create_dir_all(&self.directorio).map_err(|causa| error_io(&self.directorio, causa))?;
        let temporal = self.preparar_escritura(&ruta, &registro)?;
        match temporal.persist_noclobber(&ruta) {
            Ok(_) => Ok(registro),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                Err(ErrorAlmacenamiento::YaExiste(id))
            }
            Err(error) => Err(error_io(&ruta, error.error)),
        }
    }

    /// El orquestador debe guardar los avances de una ejecución en orden.
    pub fn guardar_avance(&self, registro: &RegistroEjecucion) -> Result<(), ErrorAlmacenamiento> {
        let id = registro.plan.id_ejecucion;
        let ruta = self.ruta_ejecucion(id);
        validar_identidad(registro, id, &ruta)?;
        fs::metadata(&ruta).map_err(|causa| error_al_abrir(&ruta, id, causa))?;

        let temporal = self.preparar_escritura(&ruta, registro)?;
        temporal
            .persist(&ruta)
            .map_err(|error| error_io(&ruta, error.error))?;
        Ok(())
    }

    pub fn cargar_ejecucion(
        &self,
        id: IdEjecucion,
    ) -> Result<RegistroEjecucion, ErrorAlmacenamiento> {
        let ruta = self.ruta_ejecucion(id);
        let datos = fs::read(&ruta).map_err(|causa| error_al_abrir(&ruta, id, causa))?;
        let registro =
            serde_json::from_slice(&datos).map_err(|causa| ErrorAlmacenamiento::Json {
                ruta: ruta.clone(),
                causa,
            })?;
        validar_identidad(&registro, id, &ruta)?;
        Ok(registro)
    }

    /// Guarda un artefacto de salida (stdout/stderr) bajo
    /// `ejecuciones/<id>/<nombre>` y devuelve su ruta relativa al directorio
    /// de ejecuciones.
    pub fn guardar_artefacto(
        &self,
        id: IdEjecucion,
        nombre: &str,
        datos: &[u8],
    ) -> Result<String, ErrorAlmacenamiento> {
        let directorio = self.directorio.join(id.to_string());
        fs::create_dir_all(&directorio).map_err(|causa| error_io(&directorio, causa))?;
        let ruta = directorio.join(nombre);
        let mut temporal =
            NamedTempFile::new_in(&directorio).map_err(|causa| error_io(&directorio, causa))?;
        temporal
            .write_all(datos)
            .map_err(|causa| error_io(&ruta, causa))?;
        temporal
            .as_file()
            .sync_all()
            .map_err(|causa| error_io(&ruta, causa))?;
        temporal
            .persist(&ruta)
            .map_err(|error| error_io(&ruta, error.error))?;
        Ok(format!("{id}/{nombre}"))
    }

    /// Prepara la ruta de un archivo de salida para una operación, creando su
    /// directorio. No crea el archivo si la herramienta aún no lo ha escrito.
    pub fn preparar_ruta_artefacto(
        &self,
        id: IdEjecucion,
        nombre: &str,
    ) -> Result<PathBuf, ErrorAlmacenamiento> {
        let directorio = self.directorio.join(id.to_string());
        fs::create_dir_all(&directorio).map_err(|causa| error_io(&directorio, causa))?;
        Ok(directorio.join(nombre))
    }

    pub fn ruta_artefacto(&self, referencia: &str) -> Result<PathBuf, ErrorAlmacenamiento> {
        let ruta = Path::new(referencia);
        if ruta.is_absolute()
            || ruta
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(ErrorAlmacenamiento::IdentidadInconsistente(
                ruta.to_path_buf(),
            ));
        }
        Ok(self.directorio.join(ruta))
    }

    pub fn leer_artefacto(&self, referencia: &str) -> Result<Vec<u8>, ErrorAlmacenamiento> {
        let ruta = self.ruta_artefacto(referencia)?;
        fs::read(&ruta).map_err(|causa| error_io(&ruta, causa))
    }

    fn ruta_ejecucion(&self, id: IdEjecucion) -> PathBuf {
        self.directorio.join(format!("{id}.json"))
    }

    fn preparar_escritura(
        &self,
        ruta: &Path,
        registro: &RegistroEjecucion,
    ) -> Result<NamedTempFile, ErrorAlmacenamiento> {
        let datos =
            serde_json::to_vec_pretty(registro).map_err(|causa| ErrorAlmacenamiento::Json {
                ruta: ruta.to_path_buf(),
                causa,
            })?;
        let mut temporal = NamedTempFile::new_in(&self.directorio)
            .map_err(|causa| error_io(&self.directorio, causa))?;
        temporal
            .write_all(&datos)
            .map_err(|causa| error_io(ruta, causa))?;
        temporal
            .as_file()
            .sync_all()
            .map_err(|causa| error_io(ruta, causa))?;
        Ok(temporal)
    }
}

fn validar_identidad(
    registro: &RegistroEjecucion,
    id: IdEjecucion,
    ruta: &Path,
) -> Result<(), ErrorAlmacenamiento> {
    if registro.plan.id_ejecucion != id
        || registro
            .informe
            .as_ref()
            .is_some_and(|informe| informe.id_ejecucion != id)
    {
        return Err(ErrorAlmacenamiento::IdentidadInconsistente(
            ruta.to_path_buf(),
        ));
    }
    Ok(())
}

fn error_io(ruta: &Path, causa: io::Error) -> ErrorAlmacenamiento {
    ErrorAlmacenamiento::EntradaSalida {
        ruta: ruta.to_path_buf(),
        causa,
    }
}

fn error_al_abrir(ruta: &Path, id: IdEjecucion, causa: io::Error) -> ErrorAlmacenamiento {
    if causa.kind() == io::ErrorKind::NotFound {
        return ErrorAlmacenamiento::Inexistente(id);
    }
    error_io(ruta, causa)
}
