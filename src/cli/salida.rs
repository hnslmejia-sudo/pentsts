//! Presentacion de resultados y errores en la terminal.

use std::io::{self, Write};
use std::process::ExitCode;

pub(super) fn mostrar(resultado: Result<String, super::ErrorCli>) -> ExitCode {
    match resultado {
        Ok(salida) => match writeln!(io::stdout().lock(), "{salida}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("pentsts: {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("pentsts: {error}");
            ExitCode::FAILURE
        }
    }
}
