# pentsts

`pentsts` es el nombre provisional de una herramienta de línea de comandos en Rust para coordinar agentes que evalúen la seguridad de una web propia o autorizada. Una ejecución organiza el trabajo, reúne evidencia, valida los hallazgos y genera un informe sobre la aplicación y la posible exposición del servidor.

Este documento define el funcionamiento previsto del proyecto. El repositorio está en etapa de diseño y los comandos descritos representan la interfaz propuesta. La implementación de la CLI, la integración con OpenCode y el catálogo de herramientas quedan pendientes.

La primera fase de construcción define los módulos de Rust, quién controla una ejecución y qué datos intercambian las tres fases. [Arquitectura de la CLI](docs/arquitectura.md)

## Experiencia de uso

El objetivo es que el usuario clone el repositorio, instale el binario, configure su modelo y su objetivo una vez, y ejecute `pentsts run` para iniciar el flujo completo.

| Momento | Acción prevista | Resultado |
| --- | --- | --- |
| Preparación | Clonar el repositorio e instalar la CLI | El comando `pentsts` queda disponible en la terminal. |
| Configuración del modelo | `pentsts config model <modelo> --variant <variante>` | La CLI solicita la API key mediante entrada oculta, valida la selección y guarda la configuración. |
| Configuración del objetivo | `pentsts config target <url>` | La CLI registra la web y permite definir los dominios y rutas autorizados. |
| Ejecución | `pentsts run` | Se ejecutan las tres fases y se muestra el progreso. |
| Entrega | Consultar el informe generado | El usuario obtiene hallazgos, evidencia, cobertura y correcciones priorizadas. |

El método concreto de instalación se definirá con la implementación. La experiencia deberá identificar las dependencias necesarias y explicar cómo resolver cualquier requisito pendiente antes de iniciar una evaluación.

La API key se introduce de forma interactiva para evitar que aparezca en el historial de comandos. El almacenamiento de credenciales deberá utilizar un mecanismo adecuado al sistema operativo, y los informes y registros deberán ocultar los secretos.

## Flujo completo

```mermaid
flowchart TD
    A[Usuario ejecuta pentsts run] --> B[Comprobar configuración y alcance]
    B --> C[Fase 1 · Planificador y orquestador]
    C --> D[Fase 2 · Cadena de agentes]
    D --> E[Fase 3 · Evaluación de exposición del servidor]
    E --> F[Informe y evidencia]
    D --> G[Actualizar tareas con nueva evidencia]
    G --> C
```

El orquestador mantiene el control durante toda la ejecución. La planificación puede ajustarse si aparece información nueva, siempre dentro del alcance y de los límites configurados. Cada ejecución debe terminar con un estado explícito y un informe, incluso cuando algunas comprobaciones queden incompletas.

## Fase 1. Planificador y orquestador

Esta fase convierte el objetivo configurado en un conjunto de tareas concretas.

Recibe la URL, los activos autorizados, las exclusiones y el contexto que el usuario haya aportado. Ese contexto puede incluir arquitectura, documentación, código o configuraciones de despliegue cuando estén disponibles.

El planificador determina qué revisiones corresponden a la información disponible. Para cada tarea define el propósito, las entradas, el agente responsable, las herramientas permitidas, las dependencias y la evidencia necesaria para evaluar el resultado.

El orquestador administra la ejecución del plan. Decide qué tareas están listas, inicia los agentes, recibe sus resultados y controla los límites de tiempo, solicitudes, concurrencia y consumo del modelo. Los valores concretos de esos límites se definirán durante la implementación.

La salida de esta fase es un plan trazable. Debe permitir saber qué se revisará, por qué se revisará y qué condiciones permiten dar por terminada cada tarea.

## Fase 2. Cadena de agentes

Los agentes trabajan sobre tareas delimitadas y comparten resultados mediante un registro de evidencia común. La cadena expresa dependencias entre tareas. Las tareas independientes podrán ejecutarse en paralelo bajo el control del orquestador.

Se proponen inicialmente los siguientes roles.

| Rol | Responsabilidad | Resultado esperado |
| --- | --- | --- |
| Recolección | Obtener observaciones del objetivo y de las fuentes autorizadas | Evidencia con origen, activo y momento de obtención. |
| Análisis | Interpretar las observaciones y formular posibles problemas de seguridad | Hipótesis vinculadas a evidencia y comprobaciones pendientes. |
| Validación | Comprobar si la evidencia respalda cada hipótesis | Un resultado confirmado, descartado o pendiente, con su justificación. |
| Síntesis | Agrupar resultados relacionados y explicar su impacto | Hallazgos coherentes, sin duplicados y con correcciones propuestas. |

Estos roles describen responsabilidades y pueden concretarse en varios agentes especializados cuando se defina el catálogo de comprobaciones. El número de agentes dependerá del plan de cada ejecución.

Cada agente recibe su tarea, el contexto relevante y las herramientas que necesita. Devuelve un resultado estructurado que incluya el estado de la tarea, la evidencia obtenida, sus conclusiones y cualquier limitación encontrada.

El contenido recuperado de la web se procesa como datos del objetivo. Los permisos y las decisiones de ejecución se mantienen en el orquestador para que una página o una respuesta del servidor carezca de capacidad para modificar el alcance de la evaluación.

## Fase 3. Evaluación de exposición del servidor

Esta fase desarrolla la idea de una posible ruta de intrusión al servidor mediante el análisis de los hallazgos y sus relaciones. Su pregunta central es qué evidencia permite concluir que la aplicación podría exponer el servidor o sus recursos.

Recibe los resultados validados de la fase anterior y los contrasta con la arquitectura y la configuración disponibles. Describe las condiciones observadas, las relaciones entre los hallazgos, el impacto que se puede sostener y los puntos que requieren información adicional.

Cada relación propuesta entre hallazgos debe indicar su evidencia y sus supuestos. Una observación en un componente intermedio, como un CDN o un proxy, debe atribuirse a ese componente según lo que pueda demostrarse. La evaluación del servidor de origen necesita evidencia que permita identificarlo.

Si la evidencia resulta insuficiente, el resultado debe expresar esa limitación. La fase termina cuando entrega una evaluación sustentada o documenta los datos que faltan para completarla.

El producto de esta fase es una explicación de la posible exposición del servidor, acompañada de prioridades de corrección y condiciones de validación. Las comprobaciones concretas y su profundidad se definirán junto con las herramientas autorizadas para los agentes.

## Responsabilidades de Rust, OpenCode y las herramientas

| Componente | Responsabilidad prevista |
| --- | --- |
| CLI en Rust | Gestionar comandos, configuración, alcance, ejecución, estado, credenciales y archivos de salida. |
| Orquestador | Coordinar las fases, asignar tareas y aplicar permisos y límites. |
| Integración con OpenCode | Proporcionar al flujo el acceso al modelo configurado y gestionar errores de autenticación o disponibilidad. |
| Modelo | Proponer el plan, interpretar evidencia y redactar conclusiones dentro de las tareas asignadas. |
| Herramientas | Ejecutar comprobaciones concretas y devolver resultados observables. |
| Registro de evidencia | Conservar las observaciones y sus referencias para sustentar los hallazgos. |

La configuración del modelo contempla la API key de OpenCode, el identificador del proveedor y modelo, y su variante. El proyecto conserva la referencia a «OpenCode v2» como requisito por precisar. Antes de implementar la integración se deberá identificar la interfaz exacta, su autenticación y la forma de seleccionar modelos y variantes.

El catálogo de herramientas se definirá en una etapa posterior. Para cada integración se documentarán su propósito, entradas, salidas, permisos, dependencias y límites de ejecución. La CLI comprobará su disponibilidad antes de programar tareas que la requieran.

Como propuesta inicial, los agentes se ejecutarán localmente desde la CLI. El despliegue en infraestructura remota queda como una decisión pendiente de producto.

## Estado de ejecución y manejo de fallos

Cada ejecución tendrá un identificador y cada tarea conservará su estado. Los estados previstos son pendiente, en ejecución, completada, fallida y omitida con motivo registrado.

Si falla una herramienta o una llamada al modelo, el orquestador debe registrar qué ocurrió y conservar la evidencia ya obtenida. Los reintentos deben ser acotados y considerar si repetir la operación puede producir efectos adicionales.

Una interrupción debe detener el trabajo de forma controlada y guardar un resultado parcial. Los registros deberán permitir distinguir una comprobación que terminó sin hallazgos de otra que quedó pendiente o falló.

## Informe final

Cada ejecución entrega un informe legible y conserva resultados estructurados para facilitar su consulta posterior. Los formatos y las rutas definitivas se concretarán con la CLI.

El informe deberá contener lo siguiente.

- Objetivo, alcance autorizado, fecha e identificador de ejecución.
- Cobertura de las comprobaciones realizadas y tareas incompletas.
- Hallazgos con activo afectado, evidencia, nivel de confianza e impacto justificado.
- Evaluación de la posible exposición del servidor y supuestos pendientes.
- Correcciones priorizadas según el impacto observado.
- Limitaciones y fallos que afectaron las conclusiones.

Un hallazgo debe poder rastrearse hasta la tarea y la evidencia que lo originaron. Las conclusiones deben reflejar lo que se comprobó durante esa ejecución.

## Decisiones actuales y pendientes

Se han definido Rust como lenguaje, una interfaz CLI, la configuración persistente del modelo y del objetivo, el comando `run` y el flujo de tres fases. La integración prevista utilizará una API key de OpenCode.

Se proponen `pentsts` como nombre del binario, la ejecución local de agentes y la entrada oculta para la API key. Estas propuestas podrán ajustarse antes de implementar.

Quedan por definir la interfaz concreta de OpenCode v2, el catálogo de herramientas, la profundidad de las comprobaciones, los sistemas operativos soportados, el método de instalación y los formatos finales de configuración e informe.

La primera versión estará lista cuando, después de instalar y configurar la CLI, `pentsts run` pueda completar las tres fases sobre un objetivo autorizado y entregar un informe cuyos hallazgos se puedan rastrear hasta evidencia verificable.
