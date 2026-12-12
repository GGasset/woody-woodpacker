# Revisión del mandatory — subject 2.1

Referencia: `docs/en.subject.pdf`, capítulos III–V. Esta revisión acompaña la
integración dinámica/PIE de la PR #12; **no certifica el mandatory completo**.

## Requisitos y evidencia actual

| Requisito del subject | Evidencia | Estado |
| --- | --- | --- |
| Programa en C y Makefile con reglas habituales | `Makefile` construye `woody_woodpacker`; descifrado en ASM; reglas `all`, `clean`, `fclean`, `re` y `test` | Implementado; `re` secuencial para evitar carreras con `make -j` |
| Entrada ELF64 y rechazo de arquitectura no soportada | Validaciones de clase, endianness y máquina; pruebas de ELF32, tipo y rangos inválidos | Cubierto en los casos probados, no verificación ELF exhaustiva |
| Salida predeterminada `woody` | Prueba del nombre predeterminado y una ruta opcional | Implementado |
| Cifrado con algoritmo justificable | BTEA en C y descifrado equivalente en ASM; pruebas de contenido completo; [notas para la defensa](defensa_btea.md) | Implementado en los casos probados; evaluación de la justificación pendiente |
| Clave aleatoria mostrada por stdout | Lectura completa de 16 bytes de `/dev/urandom`, formato hexadecimal y empaquetados distintos; fallos de apertura/lectura/EOF/cierre y stdout probados | Cubierto en los casos probados |
| Mensaje exacto `....WOODY....` y salto al programa | Pruebas estáticas, dinámicas no PIE y PIE; deltas de ambos signos | Cubierto en los casos probados |
| Ejecución sin alteraciones ni crashes | Argumentos, entorno, stdout y stderr no vacíos, pila/registros, TLS, lazy/now, init/fini, `atexit`, callbacks de biblioteca y retorno | Parcial: hay límites de compatibilidad y las dependencias no se analizan |
| Funciones permitidas | Auxiliares propios y lista cerrada de símbolos; auditoría de objetos/ELF con `-O0`, `-O2`, `-O3` | Cubierto en el entorno probado; [detalle y dependencias del runtime](auditoria_funciones.md) |

## Restricciones de implementación, no excepciones concedidas por el subject

El texto pide ELF64 y conservación de la ejecución; no define por separado una
matriz de PIE, RELR, secciones o tamaños. Sus omisiones **no autorizan a considerar
completo el mandatory** mientras se rechazan ejecutables normales por estas causas.

1. **Tamaño de `.text`: límite de `short` eliminado.** BTEA usa `size_t` para
   palabras e índices y el stub divide con un contador de 64 bits. El prefijo
   sigue requiriendo al menos 8 bytes y rangos válidos, pero ya no tiene el máximo
   artificial de 131068 bytes. Se ejecutan pruebas integradas de 131068, 131072,
   131076 y 4194307 bytes de `.text`; la última conserva una cola de 3 bytes.
   El descifrado completo C/ASM se comprueba hasta 1048576 palabras (4 MiB).
2. **Selección de región.** Con secciones se exige `.text` y entry dentro de
   ella. Sin secciones se admite el recorrido conservador desde el entry,
   con metadatos acotados por segmentos/etiquetas/hashes y las restricciones
   de layout del contrato; no implica aceptar todos los ELF sin secciones.
3. **Carga dinámica acotada.** Se actualiza o crea `PT_PHDR`. No se soportan REL
   ni preinit simbólico arbitrario (se admite el importado acotado del contrato). IFUNC propio, `IRELATIVE` y preinit
   de punteros propios conocidos usan el recorrido protegido del contrato. PIE estático admite
   el subconjunto autorrelocante del contrato, sin dependencias externas.
   RELR se admite con tabla de solo lectura y los límites del contrato.
   Se rechazan etiquetas/flags desconocidos y cargas que compartan páginas.
4. **Código previo al entry.** Se protegen callbacks propios conocidos sin
   reordenarlos. No se analizan intérprete, bibliotecas ni `LD_PRELOAD`; una
   dependencia que llame al texto cifrado antes de cualquier gate o entry queda
   fuera del soporte. Un inicializador de biblioteca puede imprimir antes del
   mensaje WOODY: las pruebas lo contemplan sin cambiar el orden de sus callbacks.
5. **Errores y salida.** No se sobrescriben salidas existentes. Si falla la
   escritura o el cierre, se intenta eliminar la salida creada; si el sistema
   impide la limpieza, se informa explícitamente. `test-errors` inyecta fallos de
   apertura, lectura, escritura, cierre, fuente aleatoria y cada reserva del
   fixture; prueba operaciones cortas y `EINTR`. Un fallo de stdout devuelve error
   conservando el ejecutable completo. No se promete publicación atómica ni
   protección frente a cambios concurrentes de rutas en un directorio hostil.
   Los cuatro fallos de `mprotect` se prueban en el stub aislado. Esto no sustituye pruebas
   exhaustivas de todo el entorno ni de todos los tamaños y caminos de asignación.
6. **Entorno y permisos.** Linux x86-64, páginas de 4096 bytes y permiso para
   `mprotect` temporal RWX; el stub restaura RX. No se soportan permisos arbitrarios.

## Revisión de esta entrega

- Comprobados límites y desbordamientos antes de seguir offsets utilizados por
  el empaquetador; índices de símbolos y destinos completos de relocación acotados.
- Las pruebas negativas verifican retorno de error, ausencia de salida y entrada
  intacta. El helper rechaza además terminaciones por señal y diagnósticos UBSan.
- Esto no valida exhaustivamente el contenido interno de hashes, versiones y
  todas las estructuras consumidas por el cargador; no equivale a certificar que
  cualquier ELF aceptado, especialmente uno manipulado, vaya a ejecutarse bien.
- La lectura ahora crece geométricamente, evitando copiar el archivo completo en
  cada lectura de 4 KiB.
- Sustituidas las llamadas a `strcmp`, `memchr`, `memcmp`, `memcpy` y `memset`
  por auxiliares propios y desactivadas las sustituciones de builtins que
  introducían `fwrite` y `putchar`. `test-symbols` revisa referencias de objetos e
  importaciones del ejecutable, separando las dependencias del runtime y las
  variantes fortificadas de funciones autorizadas mediante listas explícitas.

## Verificación reproducible

```sh
make -B all test
git diff --check
```

La suite informa las bases distintas observadas al ejecutar PIE repetidamente;
en entornos sin ASLR puede observar una sola. El alcance detallado del formato
está en [el contrato de integración](contrato_integracion.md).

## Pasada de aceptación de #5 — 2026-12-12

Base revisada: `1dce85d76bd37eedfaa49b8e4f63817018e80e08` (PR #12
fusionada en `main`). Contrastados los capítulos III–V del subject 2.1.

- `make -B -j4 all test`: todas las suites pasan sobre la base fusionada.
- Ampliada `test-inserter` con rechazo de invocaciones sin argumento, argumentos
  de más, entrada inexistente y directorio: código 1, diagnóstico por stderr,
  stdout vacío, sin salida creada y original intacto.
- El fixture dinámico ahora escribe también por stderr; se exige el mismo
  contenido no vacío en original y empaquetado, tanto en no PIE como PIE y con
  enlace lazy/now. Se comparan stdout y stderr por separado, no su orden relativo.
- `make -j4 test`: todas las suites pasan con estas ampliaciones.
- `make test-errors FAULT_CFLAGS='-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g'`:
  pasa sin diagnósticos de los sanitizadores.
- Comprobadas `clean` (conserva ejecutables), reconstrucción `all`, un segundo
  `all` sin recompilar, `fclean` (elimina artefactos conocidos) y `make -j4 re`.

**#3:** la prueba aislada verifica registros generales, `rsp` y las entradas de
pila hasta el terminador de auxv. La integración dinámica comprueba argumentos,
entorno y finalizadores de una biblioteca, ejercitando el callback recibido en
`rdx`. Esto cubre sus criterios en el ABI probado; no promete preservar flags,
SIMD/FPU ni todos los datos apuntados por la pila.

**#4:** el contrato está implementado en la base fusionada y sus criterios están
cubiertos por la generación conjunta de blob/offsets y las pruebas C/ASM e
integradas. Su cierre no certifica compatibilidad universal.

**#5 permanece abierta.** La aceptación confirma el subconjunto documentado, no
el mandatory completo. Quedaban las restricciones de secciones, `PT_PHDR`, RELR,
PIE estático, preinit/IFUNC y el código previo al entry descritas arriba, además
de preparar la justificación del algoritmo para la defensa. El siguiente paso
es reproducir incompatibilidades en ELF válidos y priorizar su soporte; no basta
con añadir pruebas de rechazo para declararlas resueltas.

### Reproducción de incompatibilidades en ELF ejecutables

`make probe-compatibility` compila fixtures en un directorio temporal y exige
que **cada original**, incluida cada variante modificada, termine con código 42
y stdout/stderr conocidos antes de probar el packer. Las entradas deben quedar
intactas; un rechazo no puede dejar salida, y un empaquetado aceptado debe
reproducir ambos canales y el retorno, añadiendo solo el mensaje WOODY a stdout.

Resultado inicial en el entorno de desarrollo, antes de implementar RELR:

| Fixture | Original | Empaquetador actual |
| --- | --- | --- |
| Dinámico no PIE (control) | Ejecuta correctamente | Acepta; comportamiento conservado |
| Dinámico PIE (control) | Ejecuta correctamente | Acepta; comportamiento conservado |
| No PIE sin tabla de secciones anunciada | Ejecuta correctamente | Rechaza en selección de `.text` |
| PIE sin tabla de secciones anunciada | Ejecuta correctamente | Rechaza en selección de `.text` |
| No PIE sin `PT_PHDR` | Ejecuta correctamente | Rechaza en validación del loader |
| PIE con RELR no vacía | Ejecuta correctamente | Rechaza en validación del loader |
| PIE estático con `PT_DYNAMIC`, sin intérprete | Ejecuta correctamente | Rechaza en validación del loader |

Los casos sin secciones ponen a cero `e_shoff`, `e_shentsize`, `e_shnum` y
`e_shstrndx`; no modifican las cargas ni pretenden eliminar físicamente todos
los bytes de las antiguas tablas. El caso sin `PT_PHDR` convierte esa entrada
en `PT_NULL`, manteniendo la tabla original en el archivo. Su ejecución previa
es evidencia para estos fixtures en este host, no una prueba formal del formato.
El fixture RELR exige las tres etiquetas dinámicas y tamaño no nulo; no se
limita a insertar una etiqueta ficticia. PIE estático se enlaza con
`-fPIE -static-pie` y se comprueba su tipo y sus segmentos.

**Prioridad propuesta tras el diagnóstico inicial (RELR y `PT_PHDR` implementados abajo):**

1. **RELR dinámico:** ampliar la validación con tabla respaldada por archivo,
   tamaños/entrada coherentes, decodificación acotada de direcciones y bitmaps,
   comprobación de desbordamientos y cada destino completo en memoria escribible
   no ejecutable. Mantener el rechazo de relocaciones sobre el texto cifrado;
   comprobar ejecución real y casos negativos, no solo admitir etiquetas.
2. **Ausencia de `PT_PHDR`:** diseñar su creación al reubicar la tabla, sin
   sobrescribir otros segmentos útiles; cubrir también PIE con un original que
   funcione. El diagnóstico actual solo demuestra este caso en no PIE.
3. **Ausencia de secciones:** revisar conjuntamente la selección de región y
   los límites de tablas dinámicas, hoy derivados de secciones. No sustituir
   `.text` ciegamente por todo el segmento RX.
4. **PIE estático y callbacks previos al entry:** requieren analizar cuándo se
   aplican relocaciones y qué código puede ejecutarse antes del descifrado;
   no basta con quitar los rechazos existentes.

Este diagnóstico por sí solo no modifica la compatibilidad del código de producción ni
certifica el mandatory. Los preinit/IFUNC reales ya se ejecutan como baseline y
se comprueba su rechazo en `test-inserter`.

### Avance: soporte RELR dinámico

Implementado después del diagnóstico anterior. El packer valida la terna de
etiquetas, los límites y permisos de la tabla y los destinos decodificados de
direcciones y bitmaps, sin modificar la tabla ni aplicar él mismo relocaciones.
Se exige sección `SHT_RELR` coherente y cargas legibles no escribibles; el resto
de restricciones de selección y loader siguen vigentes. Véase el contrato.

`test-inserter` añade PIE RELR lazy/now con argumentos, entorno, TLS, init/fini,
retorno y ambos canales de salida. Otro fixture comprueba 200 punteros a función
reubicados, al menos tres bitmaps consecutivos y el bit 63. Las pruebas negativas
mutan etiquetas ausentes/duplicadas, tamaños, punteros, secciones, permisos,
bitmap inicial y destinos sobre código, solo lectura, fuera de cargas y destinos
que cruzan su límite. Se exige rechazo sin salida y original intacto.

La integración completa pasa también con ASan/UBSan:

```sh
make -B test-inserter CFLAGS='-Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g'
```

Después debe reconstruirse con flags normales (`make -B all`): cambiar `CFLAGS`
no obliga por sí solo a recompilar un ejecutable que ya está actualizado.

El diagnóstico tras ese avance tenía **3 soportados y 4 gaps**: el PIE con RELR ya
ejecuta conservando stdout/stderr/retorno. Siguen pendientes no PIE/PIE sin
secciones, no PIE sin `PT_PHDR` y PIE estático. La siguiente prioridad propuesta
es crear `PT_PHDR` cuando falta, sin reutilizar segmentos útiles a ciegas.

Verificación final: `make -B -j4 all test probe-compatibility` pasa con flags
normales, incluida la auditoría de símbolos O0/O2/O3. `git diff --check` no
detecta errores de whitespace. Estos resultados no cierran #5.

### Avance: creación de `PT_PHDR` cuando falta

El empaquetador ya no exige una entrada original `PT_PHDR`. Si falta, la añade
al principio de la tabla reubicada, antes de las cargas; conserva todas las
entradas originales, incluidos `PT_NULL`, notas y propiedades, y añade el
`PT_LOAD` final por separado. Los tamaños y comprobaciones de desbordamiento
incluyen las dos entradas adicionales. Si existe `PT_PHDR`, se exige unicidad,
orden anterior a las cargas y offset, tamaños y mapeo virtual coherentes.

Pruebas:

- No PIE dinámico con el `PT_PHDR` convertido en `PT_NULL` y con la entrada
  retirada de la tabla. Ambos originales se ejecutan correctamente; sus salidas
  empaquetadas conservan argumentos, entorno, TLS, init/fini, retorno y stdout/
  stderr con lazy/now.
- `ET_DYN` mínimo sin intérprete ni tabla dinámica: se comprueba ahora también
  la ejecución del original y la creación correcta del nuevo `PT_PHDR`.
- Comprobación estructural de número y orden de entradas, mapeo y tamaño de
  `PT_PHDR`, ubicación del stub y preservación exacta de las otras entradas.
- Entrada con 1024 program headers: original funcional, salida con 1026 entradas
  funcional; se rechaza una entrada con 1025 headers por el límite documentado.
- Rechazo de `PT_PHDR` duplicado, posterior a una carga o con offset, dirección
  virtual o tamaños incoherentes, sin modificar entrada ni crear salida.
- Integración completa con ASan/UBSan y reconstrucción normal con todas las
  suites y diagnóstico de compatibilidad.

**Límite de la evidencia PIE:** convertir en `PT_NULL` el `PT_PHDR` de un PIE
dinámico convencional produce un original que termina por SIGSEGV con el loader
del host, antes de empaquetar. Se descartó esa variante del diagnóstico: no se
presenta como un ELF funcional ni como compatibilidad demostrada. La prueba
`ET_DYN` sin intérprete es mínima y no cubre un PIE dinámico arbitrario.

El diagnóstico tras ese avance tenía **4 soportados y 3 gaps**. El no PIE sin `PT_PHDR` ya
conserva comportamiento; permanecen los dos fixtures sin secciones y PIE
estático, además de los límites no incluidos en esa matriz. Próxima prioridad:
eliminar la dependencia de secciones conjuntamente en selección de región y
validación de metadatos dinámicos. #5 sigue abierta.

### Avance: ejecutables sin tabla de secciones

Implementado el recorrido alternativo del contrato: región desde el entry en
una carga RX, sin tocar el prefijo previo, recortada antes de init/fini cuando
corresponde, con validación dinámica independiente de las secciones. Las tablas
presentes malformadas no activan este recorrido. La restricción de layout para
GNU hash vacío sin SysV está descrita expresamente en el contrato.

Las pruebas borran los bytes de las antiguas tablas de secciones, no solo sus
punteros. Exigen que el original siga funcionando y que el empaquetado conserve
stdout/stderr/retorno en estáticos, no PIE, PIE lazy/now, RELR, hashes GNU/SysV/
ambos, versiones definidas y requeridas, TLS, callbacks de biblioteca y variantes
sin `PT_PHDR`. Se compara byte a byte el archivo original: solo pueden cambiar
los campos previstos de la cabecera y el prefijo cifrado; el resto, incluidos
prefijo anterior al entry y cola, queda intacto.

Negativos específicos: hashes fuera de rango, bloom inválido, cadenas sin
terminador/cíclicas, ausencia de cota de símbolos, punteros y tamaños dinámicos,
versiones y auxiliares manipulados, índices y nombres inválidos, IFUNC/preinit
reales y metadatos solapados con el cifrado. También se prueban destinos y
encoding RELR sin secciones. Deben fallar con diagnóstico, sin señal, stdout,
salida parcial ni modificación del original.

La integración pasa con ASan/UBSan. Se conserva la prueba de auditoría de
funciones y la reconstrucción normal con todas las suites. El diagnóstico de
la matriz inicial queda en **6 soportados y 1 gap: PIE estático**. Esto no agota
los pendientes del mandatory: siguen los límites de callbacks previos al entry,
layouts no soportados, dependencias no analizadas y justificación del algoritmo.
#5 permanece abierta.

### Avance: PIE estático autorrelocante

Admitido `ET_DYN` con `PT_DYNAMIC` sin intérprete. Antes de retirar el rechazo
se contrastó el arranque glibc: no hay callbacks de intérprete antes del entry;
el stub descifra antes de saltar al arranque original que aplica RELATIVE/RELR
y ejecuta resolutores IRELATIVE. La reubicación de program headers conserva las
cargas y la tabla dinámica usadas para calcular la base. No se modifica el stub,
no se aplican relocaciones por adelantado ni se parchea auxv.

Se limita RELA estático a NONE/RELATIVE/IRELATIVE, con destinos RW no X y
resolutores RX respaldados por archivo, símbolo cero y addend no negativo.
Las dependencias externas y `ET_EXEC` con tabla dinámica sin intérprete se
rechazan. Se conservan el rechazo de preinit, IFUNC/IRELATIVE con intérprete,
las restricciones de GNU hash vacío y el resto de límites del contrato.

Pruebas integradas: originales funcionales PIE estáticos normales, NOW, RELR,
hash SysV/GNU/ambos, con/sin secciones, argumentos, entorno, TLS, init/fini,
atexit, stdout/stderr y retorno. Se comprueba cifrado y preservación de headers,
la creación de PT_PHDR y ejecución repetida a distintas bases cuando hay ASLR.
Un IFUNC propio real imprime mediante syscall desde el resolutor: se exige
WOODY antes de RESOLVER, con/sin secciones y con/sin RELR. El fixture de 200
punteros reubicados y sus negativos RELR se ejecutan también como PIE estático.
Negativos adicionales cubren destinos y resolutores inválidos, índices de
símbolos, relocaciones simbólicas no soportadas, PLT y RELACOUNT, sin salida ni
modificación del original, también sin secciones.

Verificación: integración completa con ASan/UBSan sin diagnósticos; reconstrucción
normal con `make -B -j4 all test probe-compatibility` (incluye auditoría de símbolos
O0/O2/O3). Se mantiene la comprobación `git diff --check`.

La matriz inicial alcanza **7 soportados y 0 gaps entre esos siete fixtures**.
No certifica el mandatory completo ni compatibilidad universal: siguen los
límites de layouts, preinit, callbacks previos al entry dinámico, dependencias
no analizadas y justificación del algoritmo. #5 sigue abierta; sin merge.

### Avance: preinit, IFUNC e IRELATIVE propios antes del entry

Se sustituye el rechazo de estos callbacks por wrappers individuales: dynsym
IFUNC redirige su `st_value`, IRELATIVE su addend y preinit el productor conocido
de cada puntero (RELA RELATIVE/RELR/directo ET_EXEC). Cada wrapper ejecuta un
descifrado compartido una sola vez y salta al destino original. El entry usa
la misma rutina. No se adelantan callbacks, no se reordena la aplicación de
relocaciones y no se confía en un IRELATIVE artificial "primero". El mensaje
WOODY puede aparecer antes del entry cuando hay un callback protegido temprano.

El texto vuelve a RX antes de publicar el guard; la página propia del guard
pasa temporalmente a RWX y vuelve a RX. Se comprueba cada uno de esos cuatro
`mprotect`. Esto presupone arranque serial y no pretende sincronizar actividad
arbitraria de otras dependencias antes del primer gate. Los resolutores deben
ser RX file-backed, IRELATIVE usa símbolo cero, las tablas RELA y los dynsym
IFUNC son de solo lectura y los slots preinit no pueden tener productores
duplicados, solapados o simbólicos. Se conserva la restricción de GNU hash vacío.
Preinit estático también se admite: el entry ya descifra antes de su arranque.

Evidencia integrada:

- Originales funcionales no PIE/PIE, lazy/now, RELR y hashes GNU/SysV/ambos,
  con/sin secciones. Fixture combinado con 130 preinit y 133–134 wrappers en
  varias páginas, IFUNC exportados/locales, IRELATIVE, TLS, argumentos/entorno,
  init/fini/atexit y biblioteca que llama al principal después del primer gate.
- Se conserva stdout/stderr/retorno y orden original de resolutores/callbacks,
  añadiendo un único mensaje WOODY. Comprobación byte a byte: solo cambian los
  campos de cabecera, texto cifrado y campos explícitos de redirección; entrada
  intacta. Se comprueba el nuevo destino de cada campo dentro de la carga RX.
- Negativos de resolutores/índices/secciones inválidos, etiquetas preinit
  ausentes/duplicadas, tamaños/punteros/secciones incoherentes, productores
  RELA/RELR inexistentes, duplicados/solapados o simbólicos, y metadatos
  escribibles, con y sin secciones: error sin señal, salida ni modificación.
- El stub aislado prueba dos llamadas con un solo mensaje/descifrado, GPRs,
  `rsp`, pila y XMM0/XMM15; se comprueba RX del texto y del blob. Fallos de los
  cuatro `mprotect` y write inyectados. El fixture de errores del packer añade
  crecimiento del plan y blob extendido: se inyecta el fallo de cada reserva.
- Integración y errores pasan con ASan/UBSan. Se reconstruye normal y se ejecuta
  `make -B -j4 all test probe-compatibility`, incluida auditoría O0/O2/O3, y
  `git diff --check`.

El diagnóstico conserva los **7/7 fixtures de la matriz inicial** y añade cinco
controles de preinit/IFUNC/combinación RELR: **12 soportados, 0 gaps entre esos
12 fixtures**. No agota la compatibilidad ELF64 ni cierra #5.

**Límites pendientes:** preinit simbólico externo y layouts rechazados; llamadas
arbitrarias desde dependencias/auditores/LD_PRELOAD anteriores a cualquier gate,
incluida actividad de relocación o INITFIRST; y justificación del algoritmo.
El original PIE cuya DSO reubica un puntero a su IFUNC falla en este host con
"unsatisfiable circular dependency"; se descarta esa variante de la evidencia,
no se afirma que el packer la resuelva. Las referencias DSO→IFUNC de un principal
ET_EXEC sí tienen original funcional y prueba integrada.

Estos cambios y los de PIE estático siguen locales, sin commit/push/merge.
#5 permanece abierta. Las notas de rechazo de preinit/IFUNC anteriores a este
avance describen las etapas previas, no el estado actual.

### Diagnóstico: llamadas externas anteriores al primer gate

`make probe-early-calls` construye originales ET_EXEC y PIE con función normal
exportada y verifica salida, stderr y retorno 42 antes de empaquetar. Una DSO
llama esa función desde su constructor, como dependencia ordinaria, dependencia
`INITFIRST` o mediante `LD_PRELOAD`. Otro fixture usa `LD_AUDIT`: su callback de
resolución llama a la función exportada antes de devolverla al cargador. En este
host los ocho originales funcionan, pero las ocho salidas empaquetadas reciben
una señal antes de imprimir WOODY:
son **gaps de ejecución**, no rechazos seguros. El número de señal puede cambiar
porque el texto cifrado depende de la clave. La comparación conserva el orden
original y exige exactamente un mensaje si alguna variante llega a funcionar.

También se compila un preinit que apunta mediante símbolo externo a una función
de DSO. Ambos originales funcionan y ambos empaquetados se rechazan con diagnóstico,
sin salida y sin modificar la entrada. El diagnóstico añade diez casos a los 12
anteriores: no sustituye esa matriz ni trata los rechazos como soporte.

Los gates de IFUNC/preinit no interceptan una función normal exportada. Redirigir
solo símbolos dinámicos tampoco demuestra cobertura de punteros internos o
direcciones obtenidas por otros medios; analizar el ejecutable no revela lo que
harán `LD_PRELOAD`, auditores o dependencias elegidas en ejecución. Un gate antes
de toda actividad externa requeriría justificar su posición en el orden real del
cargador, incluyendo relocaciones y `INITFIRST`, sin ejecutar callbacks antes de
tiempo. Los gates actuales tampoco sincronizan entradas concurrentes/reentrantes.
No se ha demostrado una solución general que respete esas condiciones.

Para el preinit simbólico externo no basta con sustituir su slot: el loader debe
resolver el símbolo original y el wrapper conservar ese resultado sin modificar
el orden ni la semántica de la relocación. Requiere diseñar y validar almacenamiento
y relocaciones adicionales; se mantiene el rechazo. No se han explorado nuevos
layouts funcionales rechazados; siguen pendientes. No se ha añadido soporte ni
retirado restricciones en esta pasada. El fallo aceptado de los ocho casos impide
afirmar aceptación mandatory.

### Revisión adicional del subject y layout GNU hash vacío — 2026-12-13

Releídos los capítulos III–V de `docs/en.subject.pdf`. El subject pide ejecución
idéntica salvo el mensaje y que el programa cifrado no termine por crash; los
ocho crashes reproducidos arriba son incompatibilidades reales con esos objetivos,
no excepciones que el subject conceda. Los dos rechazos de preinit externo también
son gaps de compatibilidad. Por tanto **no se aprueba el mandatory completo**.
Los otros requisitos se mantienen con la evidencia y límites de la tabla inicial;
las notas [defensa_btea.md](defensa_btea.md) preparan la explicación del algoritmo,
pero no sustituyen la evaluación ni certifican seguridad criptográfica.

Se amplía `make probe-compatibility` con un ET_EXEC GNU hash vacío sin tabla de
secciones. Partiendo de un binario enlazado normalmente, el fixture copia dynsym
a espacio previamente no incluido al final de su primera carga de solo lectura,
amplía dicha carga y actualiza `DT_SYMTAB`: dynsym queda después de dynstr. La
tabla de secciones deja de anunciarse. Se verifica hash GNU realmente vacío,
ausencia de hash SysV, integridad de la tabla copiada y espacio disponible antes
de la siguiente carga. El original modificado ejecuta con el stdout, stderr y
retorno esperados; el empaquetador lo rechaza limpiamente. En este host la matriz
pasa a **12 soportados y 1 gap**, además de los diez de `probe-early-calls`.
Es evidencia de una restricción de layout real, no prueba de que sea seguro
derivar la cuenta de símbolos a partir de un `PT_LOAD` completo o del mayor índice
referenciado por relocaciones. Se conserva el rechazo hasta disponer de una cota
completa que también cubra símbolos definidos accesibles al cargador.

Antes de añadir el fixture de layout, `make -B -j4 all test probe-compatibility
probe-early-calls` pasó en flags normales, incluida auditoría O0/O2/O3; los
diagnósticos terminan con código cero aun informando gaps. Tras añadirlo se
repitió `make probe-compatibility`, con el resultado 12/1 indicado. La aceptación
final, la investigación de esos gaps y la cobertura de otros cargadores y layouts
siguen pendientes. No se ha modificado el código de producción en esta pasada.

### Avance: tamaño explícito de dynsym

La gABI define `DT_SYMTABSZ` como tamaño en bytes de la tabla dinámica de
símbolos. Se admite ahora esa etiqueta única, con tamaño no nulo y múltiplo de
24, rango respaldado fuera del cifrado y sin solapar dynstr. La cuenta debe
coincidir con SysV y GNU no vacío cuando están presentes; si hay sección dynsym,
también debe coincidir con esta. GNU vacío mantiene la comprobación de
`symoffset`. Se siguen requiriendo hashes y todas las demás validaciones del
contrato. No se extrapola el tamaño desde el fin de `PT_LOAD`.

Al fixture anterior se le añade una variante con `DT_SYMTABSZ` y espacio para
`DT_NULL`: el original funciona en este host y el empaquetado conserva salida y
retorno. La variante sin esa etiqueta continúa siendo un gap. El diagnóstico
queda en **13 soportados y 1 gap**, además de los diez de llamadas tempranas.
Es un subconjunto adicional, no una solución general para GNU hash vacío.

`test-inserter` incluye ahora originales funcionales ET_EXEC, PIE y PIE estático,
con hashes GNU, SysV y ambos, con y sin secciones y con preinit e IFUNC. Comprueba
lazy/now, callback y descifrado único, y rechaza etiquetas duplicadas, tamaños
cero, no múltiplos, desbordados o incoherentes en esos fixtures. La integración
completa, incluido este nuevo recorrido, pasa con ASan/UBSan. Los metadatos de
un archivo manipulado pueden mentir: sin otra fuente independiente que contradiga
el tamaño explícito, no se afirma haber demostrado su exactitud semántica.
Reconstruida la versión normal, `make -B -j4 all test probe-compatibility
probe-early-calls` pasa, incluida la auditoría de símbolos O0/O2/O3; los
diagnósticos informan los gaps mencionados aunque terminen con código cero.
`git diff --check` está limpio. #5 sigue abierta y los cambios permanecen locales.

### Investigación: preinit externo que vuelve al principal

`probe-early-calls` incluye ahora dos variantes adicionales, ET_EXEC y PIE, cuyo
preinit simbólico apunta a una DSO que escribe `EXTERNAL`, llama a una función
exportada del principal y después deja continuar a `main`. Ambos originales
producen `EXTERNAL`, `CALL`, `MAIN`, en ese orden, y terminan con 42. Ambos se
rechazan limpiamente al empaquetar. El diagnóstico contiene ahora **12 gaps**:
ocho crashes y cuatro rechazos; sus resultados son independientes de la matriz
de compatibilidad. Esto demuestra por qué no basta con dejar intacto el slot
simbólico externo: el callback puede entrar al texto cifrado antes del entry.

En la fuente consultada de glibc, [`_dl_init`](https://github.com/bminor/glibc/blob/master/elf/dl-init.c)
ejecuta primero `INITFIRST`, después los preinit del principal y después los
inicializadores de dependencias. Las relocaciones pueden ejecutar resolutores o
auditores antes de ese recorrido; el orden exacto depende del loader y del
entorno. Un gate insertado como preinit no garantiza por tanto ser el primero.
Redirigir símbolos exportados tampoco intercepta punteros calculados por otras
vías y puede cambiar la igualdad observable de direcciones. Son obstáculos a
resolver, no razones para afirmar que esos casos ya están soportados.

Una posible línea para el slot simbólico sería conservar la resolución original
del loader en almacenamiento adicional y hacer que una puerta invoque el valor
resuelto en el momento original; requiere demostrar orden, versiones, auditoría,
permisos/RELRO, identidad observable del slot y conflictos de escrituras antes
de implementar o retirar rechazos. No se ha demostrado todavía esa equivalencia.
No se han modificado el packer ni sus restricciones en esta investigación;
el mandatory sigue sin certificarse y #5 permanece abierta.

### Avance: ocho crashes de llamadas tempranas resueltos en los fixtures

Se instalan puertas temporales en las direcciones originales de las entradas
exportadas STT_FUNC del principal, no en sus valores de dynsym. Así se mantienen
la resolución simbólica y la identidad de punteros internos/externos. Los saltos
van a wrappers que comparten `decrypt_once`; antes de BTEA se restauran los bytes
cifrados sustituidos. No se ejecutan callbacks adicionales ni se adelantan los
existentes. Se conserva `ENDBR64` cuando está presente. El contrato detalla el
formato, controles y límites nuevos: tamaño mínimo declarado 5/9, ausencia de
solapamientos y alcance rel32. La concurrencia sigue fuera del soporte.

Los ocho originales ET_EXEC/PIE de dependencia, INITFIRST, LD_PRELOAD y LD_AUDIT
continúan funcionando y ahora sus empaquetados conservan stdout/stderr/retorno,
añadiendo exactamente un WOODY. `test-inserter` los exige como regresiones, no
solo como diagnóstico permisivo. Añade originales con alias exactos, comparación
de punteros entre DSO y principal, 150 funciones extra, lazy/now, con/sin secciones
y con/sin ENDBR, repetidos tres veces. Se rechazan tamaños cero/cortos, ventanas
solapadas (incluida distancia ocho con ENDBR) y salto fuera de alcance. Para este
último caso se verifica primero el original funcional con una cola BSS grande.

`probe-early-calls` queda en **8 soportados y 4 gaps de rechazo**, sin crashes en
esos doce fixtures. Los cuatro preinit simbólicos externos siguen rechazándose:
no se ha retirado esa restricción. `probe-compatibility` conserva 13 soportados
y 1 gap de GNU hash vacío sin tamaño explícito. No demuestra protección frente
a direcciones arbitrarias, entradas no tipadas, lectura temprana del código o
cargadores alternativos, ni certifica el mandatory. #5 sigue abierta.

Verificación de esta implementación: integración completa y errores inyectados
con ASan/UBSan, sin diagnósticos; reconstrucción normal con
`make -B -j4 all test probe-compatibility probe-early-calls`, incluida auditoría
O0/O2/O3, y `git diff --check`. Todo sigue local, sin commit/push/PR/merge.

### Avance: preinit importado sin sustituir el resultado del loader

Se admite un único productor `R_X86_64_64`, addend cero, símbolo importado
`STT_FUNC`, global/default. Se conservan byte a byte su relocación, slot,
símbolos, hashes y versiones. No se añade almacenamiento ni una relocación
sustitutiva; el loader mantiene la resolución original y llama al callback con
sus argumentos en el orden original. Las puertas in situ ya implementadas
protegen las vueltas al principal por sus entradas públicas: no basta con
dejar pasar el slot si se retiran esas puertas. No se promete descifrar antes
de entrar en el callback externo ni interceptar direcciones arbitrarias.

Contrastado `_dl_init` y `elf_machine_rela` en las fuentes glibc enlazadas en el
contrato; el host informa glibc 2.43. Las relocaciones preceden a inicializadores;
`INITFIRST` precede a preinit. Un wrapper en el slot con resultado original en
almacenamiento auxiliar cambia la identidad observable antes de que pueda
restaurarla. `test_external_preinit.py` reproduce un contraejemplo sin cifrado:
el constructor `INITFIRST` detecta el proxy y termina con 91; el original con
slot simbólico real termina con 42. No se afirma que cualquier diseño auxiliar
sea imposible, sino que esa sustitución por sí sola no demuestra equivalencia.

Nueva prueba integrada en `test-inserter`:

- Originales ET_EXEC/PIE funcionales con callbacks externo/propio/externo,
  argumentos/entorno, stdout/stderr/retorno e identidad desde `INITFIRST`, desde
  los callbacks y desde main. El callback externo llama al principal antes del
  entry. Se exige un solo WOODY sin alterar la secuencia original de eventos.
- Dos versiones de símbolo: se usa `EXT_1`, mientras el default `EXT_2` termina
  con error si se pierde la versión. Un preload con `EXT_1` debe interponer el
  destino conservando la identidad. El auditor observa la resolución PLT de
  una entrada del principal y devuelve un destino alternativo, cuya ejecución
  también se exige; no se afirma que glibc audite `R_X86_64_64` como
  una llamada PLT. Se comparan los eventos con cada original lazy/now.
- Con/sin secciones, RELR real en PIE, arranques repetidos; preservación binaria
  de slots externos/RELA/dynsym/versiones/hashes y `PT_GNU_RELRO`.
- Rechazo de addends distintos de cero, tipos de símbolo/visibilidad/binding no
  admitidos, otros tipos de relocación, escritores duplicados o parciales,
  conflicto RELR y entrada pública demasiado corta para el gate. Sin salida ni
  modificación de la entrada, también sin secciones.

`probe-early-calls` pasa a **12 soportados y 0 gaps entre esos doce fixtures**;
ahora todos son regresiones estrictas en `test-inserter`. La matriz de
compatibilidad y el gap de GNU hash vacío sin tamaño explícito son independientes.
Persisten los límites de entradas interiores/NOTYPE, inspección temprana del
código, concurrencia/reentrada y CET no demostrado en hardware. Otros preinit
simbólicos, incluidos weak y addends no nulos, siguen rechazados. Esto no
certifica el mandatory ni actualiza la issue publicada: #5 continúa abierta,
sin commit/push/PR/merge.

Verificación de este avance: `make -B test-inserter` con ASan/UBSan y
`make test-errors` con `FAULT_CFLAGS` de ASan/UBSan pasan sin diagnósticos.
Después se reconstruye y valida con flags normales mediante
`make -B -j4 all test probe-compatibility probe-early-calls`, incluida auditoría
de símbolos O0/O2/O3. `git diff --check` está limpio. Se mantienen los 13
soportados y 1 gap de compatibilidad; llamadas tempranas queda en 12/0.
