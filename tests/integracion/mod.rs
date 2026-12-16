use std::process::Command;

#[test]
fn binario_conecta_la_cli_de_la_biblioteca() {
    let version = Command::new(env!("CARGO_BIN_EXE_pentsts"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        concat!("pentsts ", env!("CARGO_PKG_VERSION"))
    );

    let ayuda = Command::new(env!("CARGO_BIN_EXE_pentsts"))
        .args(["run", "--help"])
        .output()
        .unwrap();
    assert!(ayuda.status.success());
    let texto = String::from_utf8(ayuda.stdout).unwrap();
    assert!(texto.contains("--manifest"));
    assert!(texto.contains("--tools"));
}
