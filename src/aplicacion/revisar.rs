use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::aplicacion::agentes::RevisionAnalista;
use crate::aplicacion::ejecutar::{
    ErrorOrquestacion, InformeLocal, SolicitudAutonoma, SolicitudRevision, ejecutar_revision,
    ejecutar_revision_autonoma,
};
use crate::aplicacion::evaluar::Atribucion;
use crate::aplicacion::planificar::FuenteDisponible;
use crate::dominio::{Alcance, IdEjecucion, Informe};
use crate::infraestructura::almacenamiento::{Almacenamiento, ErrorAlmacenamiento};
use crate::infraestructura::config_herramientas::ConfigHerramientas;
use crate::infraestructura::configuracion::ConfigModelo;

type ErrorRevision = Box<dyn std::error::Error>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifiesto {
    informes: Vec<FuenteManifiesto>,
    #[serde(default)]
    revisiones: Vec<RevisionAnalista>,
    #[serde(default)]
    atribuciones: Vec<Atribucion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FuenteManifiesto {
    herramienta: String,
    ruta: PathBuf,
    referencia: Option<String>,
    activo: Option<String>,
}

pub(crate) fn revisar(
    manifest: Option<&Path>,
    herramientas: Option<&ConfigHerramientas>,
    alcance: Alcance,
    max_muestra: usize,
    almacenamiento: &Almacenamiento,
    modelo: Option<&ConfigModelo>,
) -> Result<Informe, ErrorRevision> {
    let ahora = OffsetDateTime::now_utc();
    let fecha = ahora.format(&Rfc3339)?;
    let id_inicial = u64::try_from(ahora.unix_timestamp_nanos())?;

    if manifest.is_none() {
        let config = herramientas
            .cloned()
            .unwrap_or_else(ConfigHerramientas::por_defecto);
        for desplazamiento in 0..8 {
            let id = id_inicial
                .checked_add(desplazamiento)
                .ok_or("No se pudo asignar un ID de ejecución")?;
            match ejecutar_revision_autonoma(
                almacenamiento,
                SolicitudAutonoma {
                    id_ejecucion: IdEjecucion::nuevo(id),
                    alcance: alcance.clone(),
                    fecha: &fecha,
                    max_muestra,
                    config: &config,
                    modelo,
                },
            ) {
                Ok(informe) => return Ok(informe),
                Err(ErrorOrquestacion::Almacenamiento(ErrorAlmacenamiento::YaExiste(_))) => {}
                Err(error) => return Err(error.into()),
            }
        }
        return Err("No se pudo asignar un ID libre para la ejecución".into());
    }

    let ruta = manifest.unwrap();
    let contenido = fs::read_to_string(ruta)
        .map_err(|error| format!("No se pudo leer el manifiesto {}. {error}", ruta.display()))?;
    let manifiesto: Manifiesto = toml::from_str(&contenido)
        .map_err(|error| format!("Manifiesto inválido en {}. {error}", ruta.display()))?;
    let directorio = ruta.parent().unwrap_or(Path::new("."));
    let rutas: Vec<_> = manifiesto
        .informes
        .iter()
        .map(|f| directorio.join(&f.ruta))
        .collect();
    let referencias: Vec<_> = manifiesto
        .informes
        .iter()
        .map(|f| {
            f.referencia
                .clone()
                .unwrap_or_else(|| f.ruta.to_string_lossy().into_owned())
        })
        .collect();
    let informes: Vec<_> = manifiesto
        .informes
        .iter()
        .zip(&rutas)
        .zip(&referencias)
        .map(|((f, ruta), referencia)| InformeLocal {
            fuente: FuenteDisponible {
                herramienta: &f.herramienta,
                referencia,
                activo: f.activo.as_deref().unwrap_or(&alcance.objetivo),
            },
            ruta: Some(ruta.as_path()),
        })
        .collect();
    eprintln!("Revisión iniciada con {} fuente(s).", informes.len());
    for desplazamiento in 0..8 {
        let id = id_inicial
            .checked_add(desplazamiento)
            .ok_or("No se pudo asignar un ID de ejecución")?;
        match ejecutar_revision(
            almacenamiento,
            SolicitudRevision {
                id_ejecucion: IdEjecucion::nuevo(id),
                alcance: alcance.clone(),
                informes: &informes,
                fecha: &fecha,
                max_muestra,
                revisiones: &manifiesto.revisiones,
                atribuciones: &manifiesto.atribuciones,
                modelo,
            },
        ) {
            Ok(informe) => return Ok(informe),
            Err(ErrorOrquestacion::Almacenamiento(ErrorAlmacenamiento::YaExiste(_))) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err("No se pudo asignar un ID libre para la ejecución".into())
}

#[cfg(test)]
mod pruebas_revision {
    use super::*;
    use crate::dominio::{Alcance, Capacidad, EstadoTarea, Informe};
    use crate::infraestructura::informes::{guardar_informe_markdown_en, presentar_informe};
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::time::Instant;
    use std::{
        fs,
        io::{self, Write},
    };

    fn alcance(objetivo: String) -> Alcance {
        Alcance {
            objetivo,
            dominios: vec!["127.0.0.1".into()],
            rutas: vec!["/".into()],
            exclusiones: vec![],
        }
    }

    fn config_solo(clave_activa: Option<&str>) -> ConfigHerramientas {
        let mut config = ConfigHerramientas::por_defecto();
        for (nombre, herramienta) in config.herramientas.iter_mut() {
            herramienta.habilitada = Some(Some(nombre.as_str()) == clave_activa);
        }
        config
    }

    /// Crea un script que actúa como ejecutable simulado. Devuelve programa y
    /// argumentos prefijo; `{url}` se añade al final en los argumentos de la herramienta.
    fn script(dir: &Path, nombre: &str, contenido: &str) -> (String, Vec<String>) {
        let ruta = dir.join(nombre);
        fs::write(&ruta, contenido).unwrap();
        #[cfg(windows)]
        {
            (
                "powershell.exe".into(),
                vec![
                    "-NoProfile".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-File".into(),
                    ruta.to_string_lossy().into_owned(),
                ],
            )
        }
        #[cfg(unix)]
        {
            ("sh".into(), vec![ruta.to_string_lossy().into_owned()])
        }
    }

    #[test]
    fn run_autonomo_ejecuta_herramienta_simulada_y_guarda_artefactos() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (prog, mut args) = script(
            dir.path(),
            "httpx.ps1",
            "param([string]$Url)\nWrite-Output ('{\"url\":\"' + $Url + '\",\"status_code\":200}')\n",
        );
        #[cfg(unix)]
        let (prog, mut args) = script(
            dir.path(),
            "httpx.sh",
            "printf '{\"url\":\"%s\",\"status_code\":200}\\n' \"$1\"\n",
        );
        args.push("{url}".into());
        let mut config = config_solo(Some("httpx"));
        let httpx = config.herramientas.get_mut("httpx").unwrap();
        httpx.ruta = Some(prog);
        httpx.argumentos = Some(args);
        httpx.timeout_segundos = Some(20);
        let almacen = Almacenamiento::en(dir.path().join("ejecuciones"));
        let objetivo = alcance("http://127.0.0.1:9999/inicio".into());
        let informe = revisar(None, Some(&config), objetivo, 5, &almacen, None).unwrap();
        let httpx_resultado = informe
            .resultados
            .iter()
            .find(|r| {
                r.capacidad == Capacidad::Cli
                    && r.operacion
                        .as_ref()
                        .is_some_and(|o| o.herramienta == "httpx")
            })
            .unwrap();
        assert_eq!(httpx_resultado.estado, EstadoTarea::Completada);
        assert!(informe.evidencias_o_observaciones_contienen("Estado HTTP: 200"));
        let registro = almacen.cargar_ejecucion(informe.id_ejecucion).unwrap();
        let ev = registro
            .evidencias
            .iter()
            .find(|e| e.fuente == "httpx")
            .unwrap();
        assert!(ev.observacion.contains("Estado HTTP: 200"));
        let op = httpx_resultado.operacion.as_ref().unwrap();
        assert!(op.stdout.is_some());
        let stdout = almacen
            .leer_artefacto(op.stdout.as_deref().unwrap())
            .unwrap();
        assert!(String::from_utf8_lossy(&stdout).contains("status_code"));
        assert!(op.version.is_some());
        assert!(informe.parcial.is_some());
        let texto = presentar_informe(&informe);
        assert!(texto.contains("Ejecutadas con resultados"));
        assert!(texto.contains("Omitidas: deshabilitadas por configuración"));
        assert!(texto.contains("Agentes internos"));
        assert!(!texto.contains("no aportó"));
        assert!(
            informe
                .activos_descubiertos
                .iter()
                .any(|a| a.contains("127.0.0.1:9999"))
        );
        assert!(
            !informe
                .limitaciones
                .iter()
                .any(|l| l.starts_with("Activo descubierto"))
        );
    }

    #[test]
    fn salida_vacia_se_reporta_como_sin_hallazgos_no_como_fallo() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (prog, mut args) = script(dir.path(), "vacio.ps1", "param([string]$Url)\n");
        #[cfg(unix)]
        let (prog, mut args) = script(dir.path(), "vacio.sh", "exit 0\n");
        args.push("{url}".into());
        let mut config = config_solo(Some("httpx"));
        let httpx = config.herramientas.get_mut("httpx").unwrap();
        httpx.ruta = Some(prog);
        httpx.argumentos = Some(args);
        let almacen = Almacenamiento::en(dir.path().join("ejecuciones"));
        let informe = revisar(
            None,
            Some(&config),
            alcance("http://127.0.0.1:9999/".into()),
            5,
            &almacen,
            None,
        )
        .unwrap();
        let tarea = informe
            .resultados
            .iter()
            .find(|r| {
                r.operacion
                    .as_ref()
                    .is_some_and(|o| o.herramienta == "httpx")
            })
            .unwrap();
        assert!(matches!(tarea.estado, EstadoTarea::Completada));
        assert!(tarea.evidencias.is_empty());
        assert_eq!(
            tarea.operacion.as_ref().unwrap().estado,
            Some(crate::dominio::EstadoOperacion::SalidaVacia)
        );
        let texto = presentar_informe(&informe);
        assert!(texto.contains("Ejecutadas sin hallazgos"));
        assert!(
            !informe
                .limitaciones
                .iter()
                .any(|l| l.contains("sin resultados"))
        );
        assert!(!texto.contains("no aportó"));
    }

    trait ContieneEvidencias {
        fn evidencias_o_observaciones_contienen(&self, texto: &str) -> bool;
    }
    impl ContieneEvidencias for Informe {
        fn evidencias_o_observaciones_contienen(&self, texto: &str) -> bool {
            self.observaciones.iter().any(|o| o.contains(texto))
        }
    }

    #[test]
    fn run_autonomo_head_no_sigue_redireccion_fuera_de_alcance() {
        let servidor = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = servidor.local_addr().unwrap();
        let hilo = std::thread::spawn(move || {
            let (mut conexion, _) = servidor.accept().unwrap();
            let mut peticion = String::new();
            BufReader::new(&conexion).read_line(&mut peticion).unwrap();
            assert_eq!(peticion, "HEAD /inicio HTTP/1.1\r\n");
            write!(
                conexion,
                "HTTP/1.1 302 Found\r\nLocation: http://fuera.invalid/otra\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let almacen = Almacenamiento::en(dir.path());
        let config = config_solo(Some("http-head"));
        let objetivo = alcance(format!("http://{direccion}/inicio"));
        let informe = revisar(None, Some(&config), objetivo, 5, &almacen, None).unwrap();
        hilo.join().unwrap();
        let registro = almacen.cargar_ejecucion(informe.id_ejecucion).unwrap();
        let head = registro
            .evidencias
            .iter()
            .find(|e| e.fuente == "http-head")
            .unwrap();
        assert!(head.observacion.contains("HEAD HTTP 302"));
        assert!(
            head.observacion
                .contains("Redirección fuera del alcance no seguida")
        );
    }

    #[test]
    fn rechaza_ruta_excluida_antes_de_conectar() {
        let servidor = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut objetivo = alcance(format!("http://{}/privado", servidor.local_addr().unwrap()));
        objetivo.exclusiones.push("/privado".into());
        let dir = tempfile::tempdir().unwrap();
        let config = config_solo(Some("http-head"));
        assert!(
            revisar(
                None,
                Some(&config),
                objetivo,
                5,
                &Almacenamiento::en(dir.path()),
                None
            )
            .is_err()
        );
        servidor.set_nonblocking(true).unwrap();
        assert_eq!(
            servidor.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn guarda_informe_markdown_determinista_en_descargas() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (prog, mut args) = script(
            dir.path(),
            "httpx.ps1",
            "param([string]$Url)\nWrite-Output ('{\"url\":\"' + $Url + '\",\"status_code\":200}')\n",
        );
        #[cfg(unix)]
        let (prog, mut args) = script(
            dir.path(),
            "httpx.sh",
            "printf '{\"url\":\"%s\",\"status_code\":200}\\n' \"$1\"\n",
        );
        args.push("{url}".into());
        let mut config = config_solo(Some("httpx"));
        let httpx = config.herramientas.get_mut("httpx").unwrap();
        httpx.ruta = Some(prog);
        httpx.argumentos = Some(args);
        let almacen = Almacenamiento::en(dir.path().join("ejecuciones"));
        let mut informe = revisar(
            None,
            Some(&config),
            alcance("http://127.0.0.1:9999/inicio".into()),
            5,
            &almacen,
            None,
        )
        .unwrap();
        informe.resumen_ia = Some("resumen de OpenCode para el informe".into());
        informe.uso_ia = Some(crate::dominio::UsoTokensInforme {
            input_tokens: 12,
            output_tokens: 7,
        });

        let descargas = dir.path().join("Descargas");
        let ruta = guardar_informe_markdown_en(&informe, &descargas).unwrap();
        assert_eq!(ruta.parent(), Some(descargas.as_path()));
        assert_eq!(ruta.extension().and_then(|e| e.to_str()), Some("md"));
        let nombre = ruta.file_name().unwrap().to_string_lossy();
        assert!(nombre.starts_with("pentsts-informe-"));
        assert!(nombre.ends_with(".md"));

        let contenido = fs::read_to_string(&ruta).unwrap();
        assert!(contenido.starts_with("# Informe de pentsts"));
        assert!(contenido.contains("## Cobertura"));
        assert!(contenido.contains("## Hallazgos"));
        assert!(contenido.contains("Estado HTTP: 200"));
        assert!(contenido.contains("## Resumen de OpenCode"));
        assert!(contenido.contains("resumen de OpenCode para el informe"));
        assert!(contenido.contains("12 tokens de entrada, 7 de salida"));

        let segunda = guardar_informe_markdown_en(&informe, &descargas).unwrap();
        assert_ne!(ruta, segunda);
        assert!(
            segunda
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-2.md")
        );
    }

    #[test]
    fn manifiesto_explicito_importa_sin_conectar() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("informes.toml");
        fs::write(
            &manifest,
            "[[informes]]\nherramienta='httpx'\nruta='httpx.txt'\n",
        )
        .unwrap();
        fs::write(dir.path().join("httpx.txt"), "http://127.0.0.1/ [200]\n").unwrap();
        let informe = revisar(
            Some(&manifest),
            None,
            alcance("http://127.0.0.1/".into()),
            5,
            &Almacenamiento::en(dir.path()),
            None,
        )
        .unwrap();
        assert!(informe.parcial.is_none());
        assert!(presentar_informe(&informe).contains("200"));
    }

    #[test]
    fn herramienta_ausente_y_timeout_se_distinguen() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config_solo(Some("httpx"));
        config.herramientas.get_mut("httpx").unwrap().ruta =
            Some("programa-inexistente-pentsts".into());
        let almacen = Almacenamiento::en(dir.path().join("ejecuciones"));
        let objetivo = alcance("http://127.0.0.1:9999/".into());
        let informe = revisar(None, Some(&config), objetivo, 5, &almacen, None).unwrap();
        let tarea = informe
            .resultados
            .iter()
            .find(|r| {
                r.operacion
                    .as_ref()
                    .is_some_and(|o| o.herramienta == "httpx")
            })
            .unwrap();
        assert!(matches!(tarea.estado, EstadoTarea::Omitida { .. }));
        assert_eq!(
            tarea.operacion.as_ref().unwrap().estado,
            Some(crate::dominio::EstadoOperacion::Ausente)
        );
        let texto = presentar_informe(&informe);
        assert!(texto.contains("herramienta ausente"));
        assert!(!texto.contains("no aportó"));
        assert!(!texto.contains("no aportó un resumen"));

        #[cfg(windows)]
        let (prog, mut args) = script(dir.path(), "lento.ps1", "Start-Sleep -Seconds 20\n");
        #[cfg(unix)]
        let (prog, mut args) = script(dir.path(), "lento.sh", "sleep 20\n");
        args.push("{url}".into());
        let mut config = config_solo(Some("httpx"));
        let httpx = config.herramientas.get_mut("httpx").unwrap();
        httpx.ruta = Some(prog);
        httpx.argumentos = Some(args);
        httpx.timeout_segundos = Some(1);
        let almacen = Almacenamiento::en(dir.path().join("ejecuciones2"));
        let inicio = Instant::now();
        let informe = revisar(
            None,
            Some(&config),
            alcance("http://127.0.0.1:9999/".into()),
            5,
            &almacen,
            None,
        )
        .unwrap();
        assert!(inicio.elapsed() < std::time::Duration::from_secs(10));
        let tarea = informe
            .resultados
            .iter()
            .find(|r| {
                r.operacion
                    .as_ref()
                    .is_some_and(|o| o.herramienta == "httpx")
            })
            .unwrap();
        assert!(matches!(tarea.estado, EstadoTarea::Fallida { .. }));
        assert_eq!(
            tarea.operacion.as_ref().unwrap().estado,
            Some(crate::dominio::EstadoOperacion::TiempoAgotado)
        );
    }

    #[test]
    fn herramienta_con_exclusiones_no_compatible_se_omite() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config_solo(Some("nuclei"));
        config.herramientas.get_mut("nuclei").unwrap().ruta = Some("no-se-ejecuta".into());
        let mut objetivo = alcance("http://127.0.0.1:9999/".into());
        objetivo.exclusiones.push("/privado".into());
        let informe = revisar(
            None,
            Some(&config),
            objetivo,
            5,
            &Almacenamiento::en(dir.path()),
            None,
        )
        .unwrap();
        let tarea = informe
            .resultados
            .iter()
            .find(|r| {
                r.operacion
                    .as_ref()
                    .is_some_and(|o| o.herramienta == "nuclei")
            })
            .unwrap();
        assert!(matches!(tarea.estado, EstadoTarea::Omitida { .. }));
        assert!(
            tarea
                .operacion
                .as_ref()
                .unwrap()
                .motivo
                .as_deref()
                .unwrap()
                .contains("exclusiones")
        );
    }

    #[test]
    fn version_incompatible_impide_ejecutar() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (_prog, mut args) = script(
            dir.path(),
            "vieja.ps1",
            "param([string]$Url)\nWrite-Output 'httpx 0.1.0'\n",
        );
        #[cfg(unix)]
        let (prog, mut args) = script(
            dir.path(),
            "vieja.sh",
            "if [ \"$1\" = '--version' ]; then echo 'httpx 0.1.0'; else echo '{\"url\":\"x\",\"status_code\":200}'; fi\n",
        );
        args.push("{url}".into());
        // En Windows la detección de versión ejecuta powershell.exe --version, no el script;
        // usamos directamente el intérprete como programa con --version no verificable.
        #[cfg(windows)]
        {
            let mut config = config_solo(Some("httpx"));
            let httpx = config.herramientas.get_mut("httpx").unwrap();
            httpx.ruta = Some("cmd.exe".into());
            httpx.argumentos = Some(vec!["/C".into(), "echo x".into()]);
            httpx.version_minima = Some("99.0.0".into());
            let informe = revisar(
                None,
                Some(&config),
                alcance("http://127.0.0.1:9999/".into()),
                5,
                &Almacenamiento::en(dir.path().join("e")),
                None,
            )
            .unwrap();
            let tarea = informe
                .resultados
                .iter()
                .find(|r| {
                    r.operacion
                        .as_ref()
                        .is_some_and(|o| o.herramienta == "httpx")
                })
                .unwrap();
            assert_eq!(
                tarea.operacion.as_ref().unwrap().estado,
                Some(crate::dominio::EstadoOperacion::VersionIncompatible)
            );
        }
        #[cfg(unix)]
        {
            let mut config = config_solo(Some("httpx"));
            let httpx = config.herramientas.get_mut("httpx").unwrap();
            httpx.ruta = Some(prog);
            httpx.argumentos = Some(args);
            httpx.version_minima = Some("9.0.0".into());
            let informe = revisar(
                None,
                Some(&config),
                alcance("http://127.0.0.1:9999/".into()),
                5,
                &Almacenamiento::en(dir.path().join("e")),
                None,
            )
            .unwrap();
            let tarea = informe
                .resultados
                .iter()
                .find(|r| {
                    r.operacion
                        .as_ref()
                        .is_some_and(|o| o.herramienta == "httpx")
                })
                .unwrap();
            assert_eq!(
                tarea.operacion.as_ref().unwrap().estado,
                Some(crate::dominio::EstadoOperacion::VersionIncompatible)
            );
        }
    }
}
