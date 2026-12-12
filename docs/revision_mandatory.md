# Revisión del mandatory — subject 2.1

Referencia: `docs/en.subject.pdf`, capítulos III–V. Esta revisión acompaña la
integración dinámica/PIE de la PR #12; **no certifica el mandatory completo**.

## Requisitos y evidencia actual

| Requisito del subject | Evidencia | Estado |
| --- | --- | --- |
| Programa en C y Makefile con reglas habituales | `Makefile` construye `woody_woodpacker`; descifrado en ASM; reglas `all`, `clean`, `fclean`, `re` y `test` | Implementado; `re` secuencial para evitar carreras con `make -j` |
| Entrada ELF64 y rechazo de arquitectura no soportada | Validaciones de clase, endianness y máquina; pruebas de ELF32, tipo y rangos inválidos | Cubierto en los casos probados, no verificación ELF exhaustiva |
| Salida predeterminada `woody` | Prueba del nombre predeterminado y una ruta opcional | Implementado |
| Cifrado con algoritmo justificable | BTEA en C y descifrado equivalente en ASM; pruebas de contenido completo | Implementado; preparar justificación del algoritmo, sin afirmar seguridad criptográfica moderna |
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
3. **Carga dinámica acotada.** Se actualiza o crea `PT_PHDR`. No se soportan REL,
   PIE estático con `PT_DYNAMIC`, `preinit`, IFUNC propio ni `IRELATIVE`.
   RELR dinámico se admite con tabla de solo lectura y los límites del contrato.
   Se rechazan etiquetas/flags desconocidos y cargas que compartan páginas.
4. **Código previo al entry.** No se analizan intérprete, bibliotecas ni
   `LD_PRELOAD`; una dependencia que llame al texto cifrado antes del stub queda
   fuera del soporte. Un inicializador de biblioteca puede imprimir antes del
   mensaje WOODY: las pruebas lo contemplan sin cambiar el orden de sus callbacks.
5. **Errores y salida.** No se sobrescriben salidas existentes. Si falla la
   escritura o el cierre, se intenta eliminar la salida creada; si el sistema
   impide la limpieza, se informa explícitamente. `test-errors` inyecta fallos de
   apertura, lectura, escritura, cierre, fuente aleatoria y cada reserva del
   fixture; prueba operaciones cortas y `EINTR`. Un fallo de stdout devuelve error
   conservando el ejecutable completo. No se promete publicación atómica ni
   protección frente a cambios concurrentes de rutas en un directorio hostil.
   Los fallos de `mprotect` se prueban en el stub aislado. Esto no sustituye pruebas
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
