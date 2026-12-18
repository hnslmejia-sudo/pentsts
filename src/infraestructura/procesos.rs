//! Ejecución controlada de procesos externos: sin shell, con captura
//! simultánea de stdout/stderr, límites de salida, timeout y cancelación.

use std::fmt;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::dominio::EstadoOperacion;

pub static CANCELADO: AtomicBool = AtomicBool::new(false);

pub fn instalar_manejador_cancelacion() {
    let _ = ctrlc::set_handler(|| {
        CANCELADO.store(true, Ordering::SeqCst);
    });
}

#[derive(Debug, Clone)]
pub enum ErrorLanzamiento {
    Ausente(String),
    Otro(String),
}

impl fmt::Display for ErrorLanzamiento {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ausente(detalle) => write!(f, "No se encontró el ejecutable: {detalle}"),
            Self::Otro(detalle) => write!(f, "No se pudo iniciar el proceso: {detalle}"),
        }
    }
}

impl std::error::Error for ErrorLanzamiento {}

#[derive(Debug)]
pub struct SalidaProceso {
    pub estado: EstadoOperacion,
    pub codigo_salida: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub truncada: bool,
    pub inicio: String,
    pub fin: String,
    pub duracion_ms: u64,
}

fn ahora() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

fn leer_limitado<R: Read + Send + 'static>(
    mut lector: R,
    limite: usize,
) -> (thread::JoinHandle<(Vec<u8>, usize, bool)>, ()) {
    let hilo = thread::spawn(move || {
        let mut guardado = Vec::new();
        let mut total = 0usize;
        let mut truncada = false;
        let mut buffer = [0u8; 8192];
        loop {
            match lector.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if guardado.len() < limite {
                        let restante = limite - guardado.len();
                        let tomar = restante.min(n);
                        guardado.extend_from_slice(&buffer[..tomar]);
                        if tomar < n {
                            truncada = true;
                        }
                    } else {
                        truncada = true;
                    }
                }
            }
        }
        (guardado, total, truncada)
    });
    (hilo, ())
}

/// Ejecuta un programa con argumentos separados. `cancelado` permite cancelar
/// la espera cooperativamente y terminar el árbol de procesos.
pub fn ejecutar_proceso(
    programa: &str,
    argumentos: &[String],
    timeout: Duration,
    limite_salida: usize,
    cancelado: &AtomicBool,
) -> Result<SalidaProceso, ErrorLanzamiento> {
    ejecutar_proceso_con_entorno(programa, argumentos, timeout, limite_salida, cancelado, &[])
}

/// Igual que [`ejecutar_proceso`], añadiendo variables de entorno al proceso
/// hijo sin persistirlas en argumentos ni en la salida registrada.
pub fn ejecutar_proceso_con_entorno(
    programa: &str,
    argumentos: &[String],
    timeout: Duration,
    limite_salida: usize,
    cancelado: &AtomicBool,
    entorno: &[(String, String)],
) -> Result<SalidaProceso, ErrorLanzamiento> {
    let inicio = ahora();
    let reloj = Instant::now();
    let mut comando = Command::new(programa);
    comando
        .args(argumentos)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (nombre, valor) in entorno {
        comando.env(nombre, valor);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        comando.process_group(0);
    }
    let mut hijo = comando.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ErrorLanzamiento::Ausente(error.to_string())
        } else {
            ErrorLanzamiento::Otro(error.to_string())
        }
    })?;
    let stdout = hijo.stdout.take();
    let stderr = hijo.stderr.take();
    let lector_out = stdout.map(|s| leer_limitado(s, limite_salida).0);
    let lector_err = stderr.map(|s| leer_limitado(s, limite_salida).0);

    let mut estado = EstadoOperacion::Completada;
    let mut codigo_salida = None;
    loop {
        match hijo.try_wait() {
            Ok(Some(estado_salida)) => {
                codigo_salida = estado_salida.code();
                if codigo_salida.is_none() {
                    estado = EstadoOperacion::Fallida;
                }
                break;
            }
            Ok(None) => {}
            Err(_) => {
                estado = EstadoOperacion::Fallida;
                break;
            }
        }
        if cancelado.load(Ordering::SeqCst) {
            estado = EstadoOperacion::Cancelada;
            terminar_arbol(&mut hijo);
            break;
        }
        if reloj.elapsed() >= timeout {
            estado = EstadoOperacion::TiempoAgotado;
            terminar_arbol(&mut hijo);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if estado == EstadoOperacion::Completada && codigo_salida.is_some_and(|c| c != 0) {
        estado = EstadoOperacion::Fallida;
    }
    let (stdout, stdout_bytes, truncada_out) = lector_out
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (Vec::new(), 0, false));
    let (stderr, stderr_bytes, truncada_err) = lector_err
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (Vec::new(), 0, false));
    Ok(SalidaProceso {
        estado,
        codigo_salida,
        stdout,
        stderr,
        stdout_bytes,
        stderr_bytes,
        truncada: truncada_out || truncada_err,
        inicio,
        fin: ahora(),
        duracion_ms: reloj.elapsed().as_millis().min(u64::MAX as u128) as u64,
    })
}

fn terminar_arbol(hijo: &mut std::process::Child) {
    let pid = hijo.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = hijo.kill();
    let _ = hijo.wait();
}

/// Devuelve la versión informada por el ejecutable, si responde a `--version`.
pub fn detectar_version(
    programa: &str,
    cancelado: &AtomicBool,
) -> Result<Option<String>, ErrorLanzamiento> {
    detectar_version_con_argumentos(programa, &["--version".to_string()], cancelado)
}

/// Igual que [`detectar_version`], usando los argumentos indicados por la
/// configuración de la herramienta (por ejemplo, ZAP usa `-version`).
pub fn detectar_version_con_argumentos(
    programa: &str,
    argumentos: &[String],
    cancelado: &AtomicBool,
) -> Result<Option<String>, ErrorLanzamiento> {
    detectar_version_con_argumentos_timeout(programa, argumentos, Duration::from_secs(5), cancelado)
}

/// Igual que [`detectar_version_con_argumentos`], con tiempo de espera
/// configurable (útil para herramientas que arrancan una JVM).
pub fn detectar_version_con_argumentos_timeout(
    programa: &str,
    argumentos: &[String],
    timeout: Duration,
    cancelado: &AtomicBool,
) -> Result<Option<String>, ErrorLanzamiento> {
    let salida = ejecutar_proceso(programa, argumentos, timeout, 16 * 1024, cancelado)?;
    let texto_out = String::from_utf8_lossy(&salida.stdout);
    let texto_err = String::from_utf8_lossy(&salida.stderr);
    Ok(elegir_linea_version(
        texto_out.lines().chain(texto_err.lines()),
    ))
}

fn tiene_digito(texto: &str) -> bool {
    texto.chars().any(|c| c.is_ascii_digit())
}

fn extraer_token_version(linea: &str) -> Option<String> {
    for token in linea.split_whitespace() {
        let limpio =
            token.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'));
        let sin_prefijo = limpio.trim_start_matches(['v', 'V']);
        let version: String = sin_prefijo
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        // Debe ser una terna numérica tipo 2.17.1 y no un nombre de archivo,
        // una ruta o un número suelto como el contador de un log de Java.
        if version.contains('.')
            && !version.starts_with('.')
            && !version.ends_with('.')
            && !version.contains("..")
            && version.chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            return Some(version);
        }
    }
    None
}

fn elegir_linea_version<'a>(lineas: impl Iterator<Item = &'a str>) -> Option<String> {
    let candidatas: Vec<&str> = lineas
        .map(str::trim)
        .filter(|linea| !linea.is_empty())
        .collect();
    let mut mejor: Option<(u8, String)> = None;
    for &linea in &candidatas {
        let Some(token) = extraer_token_version(linea) else {
            continue;
        };
        let baja = linea.to_ascii_lowercase();
        let solo_version = linea == token
            || linea.strip_prefix('v').or_else(|| linea.strip_prefix('V')) == Some(token.as_str());
        let puntuacion = if solo_version {
            3
        } else if baja.contains("version") || baja.contains("versi") {
            2
        } else {
            1
        };
        if mejor
            .as_ref()
            .is_none_or(|(actual, _)| puntuacion > *actual)
        {
            mejor = Some((puntuacion, token));
        }
        if puntuacion == 3 {
            break;
        }
    }
    if let Some((_, token)) = mejor {
        return Some(token);
    }
    // Fallback cuando la herramienta no imprime una versión numérica reconocible.
    let con_ternario = candidatas
        .iter()
        .find(|linea| tiene_digito(linea) && linea.contains('.'));
    let con_digito = candidatas.iter().find(|linea| tiene_digito(linea));
    let elegida = con_ternario.or(con_digito).or_else(|| candidatas.first())?;
    Some(
        elegida
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect(),
    )
}

/// Extrae la primera terna numérica de una cadena de versión.
pub fn parsear_version(texto: &str) -> Option<(u64, u64, u64)> {
    let mut numeros = Vec::new();
    let mut actual = String::new();
    for c in texto.chars() {
        if c.is_ascii_digit() {
            actual.push(c);
        } else if !actual.is_empty() {
            numeros.push(actual.parse().ok()?);
            actual.clear();
            if numeros.len() == 3 {
                break;
            }
        }
    }
    if !actual.is_empty() && numeros.len() < 3 {
        numeros.push(actual.parse().ok()?);
    }
    if numeros.len() < 3 {
        numeros.resize(3, 0);
    }
    Some((numeros[0], numeros[1], numeros[2]))
}

pub fn version_compatible(informada: &str, minima: &str) -> bool {
    match (parsear_version(informada), parsear_version(minima)) {
        (Some(a), Some(b)) => a >= b,
        _ => false,
    }
}

fn es_clave_sensible(clave: &str) -> bool {
    let tokens: Vec<String> = clave
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect();
    const SENSIBLES: &[&str] = &[
        "password",
        "passwd",
        "pass",
        "token",
        "secret",
        "apikey",
        "authorization",
        "cookie",
        "session",
        "credential",
    ];
    tokens
        .iter()
        .any(|token| SENSIBLES.contains(&token.as_str()))
        || tokens
            .windows(2)
            .any(|par| par[0] == "api" && par[1] == "key")
}

fn redactar_valor(texto: &str) -> String {
    if let Some((base, query)) = texto.split_once('?') {
        return format!("{base}?{}", redactar_query(query));
    }
    if let Some((antes, _)) = texto.split_once('=') {
        if es_clave_sensible(antes) {
            return format!("{antes}=***");
        }
    }
    texto.to_owned()
}

fn redactar_query(query: &str) -> String {
    query
        .split('&')
        .map(|par| {
            if let Some((clave, _)) = par.split_once('=') {
                if es_clave_sensible(clave) {
                    return format!("{clave}=***");
                }
            }
            par.to_owned()
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Redacta valores sensibles en argumentos antes de persistirlos.
pub fn redactar_argumentos(argumentos: &[String]) -> Vec<String> {
    let mut salida = Vec::with_capacity(argumentos.len());
    let mut ocultar_siguiente = false;
    for arg in argumentos {
        if ocultar_siguiente {
            salida.push("***".into());
            ocultar_siguiente = false;
            continue;
        }
        if arg.starts_with('-') {
            if let Some((clave, _)) = arg
                .split_once('=')
                .filter(|(clave, _)| es_clave_sensible(clave))
            {
                salida.push(format!("{clave}=***"));
                continue;
            }
        }
        if arg.starts_with('-') && es_clave_sensible(arg.trim_start_matches('-')) {
            salida.push(arg.clone());
            ocultar_siguiente = true;
            continue;
        }
        salida.push(redactar_valor(arg));
    }
    salida
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicBool;

    fn script(dir: &std::path::Path, nombre: &str, contenido: &str) -> (String, Vec<String>) {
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
    fn captura_salida_grande_sin_bloquear() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (prog, args) = script(
            dir.path(),
            "grande.ps1",
            "param([int]$n)\n1..$n | ForEach-Object { 'línea ' + $_ }\n[Console]::Error.WriteLine('error de prueba')\n",
        );
        #[cfg(unix)]
        let (prog, args) = script(
            dir.path(),
            "grande.sh",
            "i=0; while [ $i -lt 5000 ]; do echo \"linea $i\"; i=$((i+1)); done; echo 'error de prueba' >&2\n",
        );
        let mut todos = args.clone();
        #[cfg(windows)]
        todos.push("5000".into());
        let cancelado = AtomicBool::new(false);
        let salida =
            ejecutar_proceso(&prog, &todos, Duration::from_secs(30), 1024, &cancelado).unwrap();
        assert_eq!(salida.estado, EstadoOperacion::Completada);
        assert!(salida.stdout_bytes > 1024);
        assert!(salida.stdout.len() <= 1024);
        assert!(salida.truncada);
        assert!(String::from_utf8_lossy(&salida.stderr).contains("error de prueba"));
    }

    #[test]
    fn tiempo_agotado_termina_el_proceso() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (prog, args) = script(dir.path(), "lento.ps1", "Start-Sleep -Seconds 10\n");
        #[cfg(unix)]
        let (prog, args) = script(dir.path(), "lento.sh", "sleep 10\n");
        let cancelado = AtomicBool::new(false);
        let inicio = Instant::now();
        let salida =
            ejecutar_proceso(&prog, &args, Duration::from_millis(400), 1024, &cancelado).unwrap();
        assert_eq!(salida.estado, EstadoOperacion::TiempoAgotado);
        assert!(inicio.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn herramienta_ausente_y_cancelacion() {
        let cancelado = AtomicBool::new(false);
        let err = ejecutar_proceso(
            "programa-que-no-existe-pentsts",
            &[],
            Duration::from_secs(1),
            1024,
            &cancelado,
        )
        .unwrap_err();
        assert!(matches!(err, ErrorLanzamiento::Ausente(_)));

        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let (prog, args) = script(dir.path(), "cancelar.ps1", "Start-Sleep -Seconds 10\n");
        #[cfg(unix)]
        let (prog, args) = script(dir.path(), "cancelar.sh", "sleep 10\n");
        let cancelado = AtomicBool::new(true);
        let salida =
            ejecutar_proceso(&prog, &args, Duration::from_secs(5), 1024, &cancelado).unwrap();
        assert_eq!(salida.estado, EstadoOperacion::Cancelada);
    }

    #[test]
    fn redacta_argumentos_y_versiones() {
        let args = vec![
            "--token=abc".to_string(),
            "--password".to_string(),
            "secreto".to_string(),
            "https://host/x?api_key=123&ok=1".to_string(),
            "enum".to_string(),
            "-passive".to_string(),
            "-d".to_string(),
            "ejemplo.test".to_string(),
        ];
        let r = redactar_argumentos(&args);
        assert_eq!(r[0], "--token=***");
        assert_eq!(r[2], "***");
        assert_eq!(r[3], "https://host/x?api_key=***&ok=1");
        assert_eq!(r[5], "-passive");
        assert_eq!(r[6], "-d");
        assert_eq!(r[7], "ejemplo.test");

        let banner =
            "__    __  __       _  __\n  / / / / / /_  __/ /_/ /_\n httpx version 1.13.1\n";
        assert_eq!(
            elegir_linea_version(banner.lines()).as_deref(),
            Some("1.13.1")
        );
        let banner_katana = "   __        __\n  / /_____ _/ /____ ____  ___ _\n katana 1.9.0\n";
        assert_eq!(
            elegir_linea_version(banner_katana.lines()).as_deref(),
            Some("1.9.0")
        );
        let ansi = "\u{1b}[34mINF\u{1b}[0m] Nuclei Engine Version: v3.11.1\n";
        assert_eq!(
            elegir_linea_version(ansi.lines()).as_deref(),
            Some("3.11.1")
        );
        let zap = "Defaulting ZAP install dir to C:\\Users\\User\\AppData\\Local\\pentsts\\zap\n\
887 [main] INFO  org.parosproxy.paros.Constant - Copying default configuration to C:\\Users\\User\\ZAP\\config.xml\n\
2.17.1\n";
        assert_eq!(elegir_linea_version(zap.lines()).as_deref(), Some("2.17.1"));
        assert_eq!(parsear_version("httpx version 1.6.9"), Some((1, 6, 9)));
        assert!(version_compatible("1.6.9", "1.0.0"));
        assert!(!version_compatible("0.9.0", "1.0.0"));
    }
}
