use super::*;

use super::catalogo::DefinicionHerramienta;
use crate::dominio::Capacidad;

pub(super) const DEFINICION: DefinicionHerramienta = DefinicionHerramienta {
    clave: "nmap",
    capacidad: Capacidad::Cli,
    descripcion: "Nmap sobre el host del objetivo con escaneo TCP connect, detección de servicios/versiones y salida XML oficial (opt-in).",
    formato: Formato::NmapXml,
    habilitada_por_defecto: false,
    respeta_exclusiones: true,
    requiere_url: false,
    agrupa_rutas: false,
    usa_host: true,
    usa_archivo_salida: false,
    argumentos_por_defecto: &[
        "-sT",
        "-sV",
        "--version-light",
        "-Pn",
        "-n",
        "--top-ports",
        "100",
        "-T3",
        "--host-timeout",
        "240s",
        "-oX",
        "-",
        "{host}",
    ],
};

pub(super) fn leer(contenido: &str, _activo: &str) -> io::Result<BTreeSet<String>> {
    let inicio = contenido
        .find("<nmaprun")
        .ok_or_else(|| invalido("Nmap: XML sin elemento raíz nmaprun"))?;
    let documento = roxmltree::Document::parse(&contenido[inicio..])
        .map_err(|error| invalido(format!("Nmap: XML inválido: {error}")))?;
    let raiz = documento.root_element();
    if raiz.tag_name().name() != "nmaprun" {
        return Err(invalido("Nmap: XML sin elemento raíz nmaprun"));
    }

    let mut salida = BTreeSet::new();
    for host in hijos(raiz, "host") {
        let estado = hijos(host, "status")
            .next()
            .and_then(|nodo| nodo.attribute("state"))
            .unwrap_or("up");
        if !estado.eq_ignore_ascii_case("up") {
            continue;
        }
        let direccion = hijos(host, "address")
            .find(|nodo| {
                matches!(
                    nodo.attribute("addrtype").unwrap_or("ipv4"),
                    "ipv4" | "ipv6"
                )
            })
            .and_then(|nodo| nodo.attribute("addr"))
            .map(str::trim)
            .filter(|valor| !valor.is_empty());
        let Some(puertos) = hijos(host, "ports").next() else {
            continue;
        };
        for puerto in hijos(puertos, "port") {
            let abierto = hijos(puerto, "state")
                .next()
                .and_then(|nodo| nodo.attribute("state"))
                == Some("open");
            if !abierto {
                continue;
            }
            let protocolo = puerto
                .attribute("protocol")
                .map(str::trim)
                .filter(|valor| !valor.is_empty())
                .unwrap_or("tcp");
            let numero = puerto
                .attribute("portid")
                .map(str::trim)
                .filter(|valor| !valor.is_empty())
                .ok_or_else(|| invalido("Nmap: puerto sin atributo portid"))?;
            numero
                .parse::<u16>()
                .map_err(|_| invalido(format!("Nmap: portid inválido: {numero}")))?;
            let servicio = hijos(puerto, "service").next();
            salida.insert(observacion_puerto(numero, protocolo, direccion, servicio));
        }
    }
    Ok(salida)
}

fn hijos<'a, 'input>(
    nodo: roxmltree::Node<'a, 'input>,
    nombre: &'static str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'input>> {
    nodo.children()
        .filter(move |hijo| hijo.is_element() && hijo.tag_name().name() == nombre)
}

fn observacion_puerto(
    puerto: &str,
    protocolo: &str,
    direccion: Option<&str>,
    servicio: Option<roxmltree::Node<'_, '_>>,
) -> String {
    let ubicacion = direccion.map(|ip| format!(" en {ip}")).unwrap_or_default();
    let Some(servicio) = servicio else {
        return format!("Puerto abierto registrado por Nmap: {puerto}/{protocolo}{ubicacion}");
    };
    let atributo = |nombre: &str| {
        servicio
            .attribute(nombre)
            .map(str::trim)
            .filter(|valor| !valor.is_empty())
    };
    let nombre = atributo("name").filter(|valor| !valor.eq_ignore_ascii_case("unknown"));
    let producto = atributo("product");
    let version = atributo("version");
    if nombre.is_none() && producto.is_none() && version.is_none() {
        return format!("Puerto abierto registrado por Nmap: {puerto}/{protocolo}{ubicacion}");
    }
    let mut detalles = Vec::new();
    if let Some(producto) = producto {
        detalles.push(format!("producto: {producto}"));
    }
    if let Some(version) = version {
        detalles.push(format!("versión: {version}"));
    }
    if let Some(confianza) = atributo("conf") {
        if let Some(valor) = confianza.parse::<u8>().ok().filter(|valor| *valor <= 10) {
            detalles.push(format!("confianza de identificación: {valor}/10"));
        }
    }
    if let Some(metodo) = atributo("method") {
        detalles.push(format!("método: {metodo}"));
    }
    let nombre = nombre.unwrap_or("servicio sin nombre");
    if detalles.is_empty() {
        format!(
            "Servicio identificado por Nmap: {puerto}/{protocolo} abierto{ubicacion} — {nombre}"
        )
    } else {
        format!(
            "Servicio identificado por Nmap: {puerto}/{protocolo} abierto{ubicacion} — {nombre} ({})",
            detalles.join("; ")
        )
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -oX - 127.0.0.1" version="7.95">
<host>
<status state="up" reason="user-set" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22">
<state state="open" reason="syn-ack" reason_ttl="64"/>
<service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10"/>
</port>
<port protocol="tcp" portid="443">
<state state="open" reason="syn-ack" reason_ttl="64"/>
<service name="https" product="nginx &amp; co" version="1.25.0" method="probed" conf="10"><cpe>cpe:/a:nginx:nginx:1.25.0</cpe></service>
</port>
<port protocol="tcp" portid="8080">
<state state="closed" reason="conn-refused" reason_ttl="64"/>
<service name="http-proxy" method="table" conf="3"/>
</port>
<port protocol="tcp" portid="8443">
<state state="open" reason="syn-ack"/>
</port>
<port protocol="udp" portid="5353">
<state state="open|filtered" reason="no-response"/>
</port>
</ports>
</host>
</nmaprun>
"#;

    #[test]
    fn parsea_xml_oficial_con_servicios_versiones_y_confianza() {
        let observaciones = leer(XML, "127.0.0.1").unwrap();
        let lista: Vec<&str> = observaciones.iter().map(String::as_str).collect();
        assert_eq!(
            lista,
            vec![
                "Puerto abierto registrado por Nmap: 8443/tcp en 127.0.0.1",
                "Servicio identificado por Nmap: 22/tcp abierto en 127.0.0.1 — ssh (producto: OpenSSH; versión: 9.6p1; confianza de identificación: 10/10; método: probed)",
                "Servicio identificado por Nmap: 443/tcp abierto en 127.0.0.1 — https (producto: nginx & co; versión: 1.25.0; confianza de identificación: 10/10; método: probed)",
            ]
        );
    }

    #[test]
    fn servicio_unknown_sin_producto_se_reporta_solo_como_puerto_abierto() {
        let xml = r#"<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="18080"><state state="open"/><service name="unknown" method="table" conf="3"/></port></ports></host></nmaprun>"#;
        assert_eq!(
            leer(xml, "127.0.0.1")
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            vec!["Puerto abierto registrado por Nmap: 18080/tcp en 127.0.0.1"]
        );
    }

    #[test]
    fn ignora_hosts_caidos_y_puertos_cerrados() {
        let xml = r#"<nmaprun><host><status state="down"/><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>"#;
        assert!(leer(xml, "192.0.2.10").unwrap().is_empty());
    }

    #[test]
    fn rechaza_xml_ausente_o_invalido() {
        assert!(leer("no es xml", "127.0.0.1").is_err());
        assert!(leer("<nmaprun><host>", "127.0.0.1").is_err());
        let xml = r#"<nmaprun><host><status state="up"/><ports><port protocol="tcp" portid="no"><state state="open"/></port></ports></host></nmaprun>"#;
        assert!(leer(xml, "127.0.0.1").is_err());
    }
}
