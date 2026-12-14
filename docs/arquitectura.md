# Arquitectura de pentsts

La primera fase de construcción fija la arquitectura que guiará la implementación. Cada vez que el usuario lance `pentsts run`, la CLI recorrerá tres fases de ejecución dentro de esa arquitectura.

## Un binario con módulos internos

Para la primera versión se adopta un monolito modular en Rust. Cargo producirá un binario y los agentes serán tareas locales coordinadas por el mismo proceso. Esta decisión permite instalar una sola CLI y compartir el estado de una ejecución mediante tipos de Rust. El acceso al modelo se hará a través de un adaptador de OpenCode.

| Módulo previsto | Responsabilidad |
| --- | --- |
| `cli` | Interpretar `config model`, `config target` y `run`. Cargar la configuración y mostrar progreso, errores y ubicación del informe. |
| `orquestacion` | Abrir y cerrar la ejecución, validar el plan y administrar tareas, permisos, límites y cancelaciones. |
| `agentes` | Recoger observaciones, analizarlas, validar su respaldo y agrupar los hallazgos por activo. |
| `evaluacion` | Relacionar los hallazgos validados con los componentes del despliegue, determinar el impacto sustentado y producir el contenido del informe. |
| `dominio` | Definir los tipos compartidos para alcance, tarea, evidencia, hallazgo e informe. Estos tipos son independientes del proveedor de modelos y del formato de los archivos. |
| `adaptadores` | Conectar el núcleo con OpenCode, el almacén de credenciales, las fuentes de evidencia y el almacenamiento local. Aquí se traducen los datos y errores propios de cada integración. |

La CLI conecta los adaptadores al iniciar el comando. Los módulos de las fases trabajan con operaciones concretas, como consultar el modelo o leer una observación. Así se puede verificar el flujo completo con fuentes de prueba y sustituir el proveedor o el formato de almacenamiento sin cambiar las reglas de las fases.

## Responsabilidades y entregas entre fases

| Fase | Recibe | Decide y entrega | Criterio de cierre |
| --- | --- | --- | --- |
| **1. Planificación** | Objetivo, alcance, exclusiones, fuentes disponibles y límites. | El planificador propone las tareas. El orquestador comprueba que cada una tenga una fuente permitida, dependencias válidas y un criterio de cierre. Entrega el plan aceptado. | Las tareas se pueden ordenar y ejecutar dentro del alcance, o queda registrado el motivo que impide iniciar la revisión. |
| **2. Cadena de agentes** | Una tarea aceptada, los resultados de sus dependencias y acceso a las fuentes asignadas. | Recolección registra observaciones. Análisis formula hipótesis. Validación contrasta cada hipótesis con sus fuentes. Síntesis agrupa duplicados y conserva las referencias originales. Entrega hallazgos y cobertura. | Cada tarea tiene un resultado o una causa registrada de fallo u omisión. Cada hallazgo confirmado cita evidencia. |
| **3. Evaluación de exposición** | Hallazgos, cobertura y datos de arquitectura disponibles al cierre de la fase 2. | Atribuye las observaciones al componente correspondiente, explica qué exposición puede sostenerse y prioriza las correcciones. Entrega el informe. | Cada conclusión identifica su respaldo y cada cuestión abierta indica qué información falta. |

La planificación termina al aceptar el plan. El **orquestador** sigue activo hasta guardar el informe y es el único componente que cambia el estado de las tareas. Un agente puede señalar que falta una fuente. El orquestador decide si corresponde revisar el plan dentro del alcance original y registra el motivo. La fase 3 trabaja sobre la evidencia ya reunida.

## Contrato de los datos

| Registro | Contenido mínimo | Quién lo produce |
| --- | --- | --- |
| Ejecución | Identificador, objetivo, alcance y límites vigentes al inicio. | Orquestador |
| Tarea | Identificador, propósito, rol, fuentes permitidas, dependencias y criterio de cierre. | Planificador, con validación del orquestador |
| Evidencia | Identificador, tarea de origen, activo, fuente, momento y observación. | Agente de recolección |
| Resultado de tarea | Identificador de tarea, estado, referencias a evidencias y motivo si quedó incompleta. | El agente devuelve el resultado y el orquestador registra el estado. |
| Hallazgo | Activo, conclusión, estado de validación, referencias a evidencias y limitaciones. | Agentes de validación y síntesis |
| Informe | Identificador de ejecución, cobertura, hallazgos, evaluación del servidor, incertidumbres y correcciones. | Evaluación, con almacenamiento a cargo del orquestador |

El adaptador de OpenCode recibe el modelo y la variante configurados y obtiene la clave del almacén de credenciales. La clave queda fuera de los tipos compartidos, la entrada de los agentes y los registros de ejecución. La interfaz concreta de OpenCode v2 y el catálogo de herramientas quedan pendientes para la fase de integraciones.

## Ejemplo de recorrido y fallo parcial

Supongamos que el usuario aporta una respuesta pública de su web y la configuración esperada del proxy. El planificador crea tareas para revisar ambas fuentes y el orquestador registra de qué entradas depende la comparación. El agente de recolección vincula cada observación a su fuente. Validación comprueba si la cabecera observada coincide con la configuración aportada. La evaluación final indica qué recibió el cliente y qué se pudo atribuir al proxy.

Si el archivo del proxy resulta ilegible, el orquestador guarda el error, marca la comparación como omitida por falta de una entrada y conserva la respuesta pública. La fase 3 entrega un informe parcial que identifica la observación disponible y deja pendiente su atribución al proxy o al servidor de origen. Este recorrido sirve como criterio de aceptación para la futura implementación de los tres módulos.
