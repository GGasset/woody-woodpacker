# woody-woodpacker
Create a simple virus that infects and encrypts ELF64 binaries using C

El [contrato de integración](docs/contrato_integracion.md) recoge las
decisiones, la implementación y las restricciones para conectar cifrado, stub
e inserter. La integración funciona en el subconjunto descrito a continuación;
no implica que el mandatory completo esté terminado.

La [revisión frente al mandatory](docs/revision_mandatory.md) recoge la evidencia
actual, las restricciones y los pendientes antes de dar la entrega por completa.

## Primera integración del empaquetador

`make` compila `woody_woodpacker`. La integración acepta ELF64 x86-64
`ET_EXEC` estáticos y ejecutables dinámicos no PIE y PIE (`ET_DYN`),
con una región cifrable verificable, y crea
`woody` por defecto; también admite una ruta de salida como segundo argumento.
Genera y muestra una clave BTEA, cifra la región elegida e inserta el stub real, que
descifra y salta al entry original. Para los dinámicos valida la tabla dinámica,
los símbolos y las relocaciones RELA/RELR admitidas antes de cifrar. Rechaza
`preinit`, IFUNC definidos en el ejecutable, `IRELATIVE`, `TEXTREL`, REL,
destinos de relocación no escribibles y metadatos o funciones dinámicas no
admitidos. Al reubicar la tabla de segmentos, actualiza `PT_PHDR` si existe o
crea una entrada nueva antes de las cargas si falta, sin reutilizar otros segmentos.
También conserva el caso mínimo `ET_DYN` sin intérprete ni tabla dinámica.
No se garantiza compatibilidad con cualquier ELF: la región debe tener al menos 8
bytes cifrables, estar respaldada por archivo y ocupar páginas RX sin
solapamientos con otros segmentos. Los estáticos PIE con tabla dinámica siguen
rechazándose. Las bibliotecas y el intérprete deben ser compatibles con el ABI
probado y no invocar código cifrado del ejecutable antes de su entry; no se
analizan dependencias, `LD_PRELOAD` ni cargadores alternativos.
La validación de entradas y gestión de errores no están completas; usa copias
y un directorio de pruebas. Por precaución, rechaza cualquier ruta de salida que ya
exista, en lugar de sobrescribirla. Si falla la escritura o el cierre, intenta
eliminar la salida creada; si tampoco puede borrarla, informa de la ruta parcial.
Un fallo al mostrar la clave devuelve error, pero conserva el ejecutable completo.

`make test-inserter` compila ejecutables estáticos, dinámicos no PIE y PIE en un
directorio temporal. Comprueba cifrado, stub real, argumentos, entorno, TLS,
constructores, `atexit`, destructores, inicialización/finalización de una biblioteca
compartida y código de retorno, con enlace perezoso e inmediato. También prueba
el `ET_DYN` mínimo, rechazo de `preinit` e IFUNC reales, tablas dinámicas manipuladas,
relocaciones inseguras y protección de archivos existentes. No es un verificador
exhaustivo del formato ELF ni demuestra compatibilidad con cualquier biblioteca.

`make test-errors` inyecta fallos de apertura, lectura, escritura, cierre y cada
reserva de memoria del fixture en una compilación de pruebas del empaquetador.
Comprueba limpieza de salidas parciales, errores de `/dev/urandom`, protección
de archivos existentes y recuperación de `EINTR` y operaciones cortas. También
prueba el fallo de stdout con `/dev/full`. Los hooks no se compilan en producción.
Para repetir con detección de errores de memoria y comportamiento indefinido:

```bash
make test-errors FAULT_CFLAGS='-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g'
```

`make test` ejecuta todas las suites. Incluye `test-libft`, que contrasta los
auxiliares propios de memoria y cadenas con libc y páginas de guarda, y
`test-symbols`, que comprueba las funciones externas del empaquetador y sus
objetos con `-O0`, `-O2` y `-O3`. La [auditoría de funciones](docs/auditoria_funciones.md)
documenta la lista del subject, los símbolos del runtime y las variantes
fortificadas. La compilación de producción usa `-fno-builtin` para evitar
sustituciones de impresión por funciones no autorizadas.

`make probe-compatibility` genera ELF de control y variantes sin secciones,
sin `PT_PHDR`, con RELR y PIE estático. Primero exige que cada original funcione
en el host; después informa `SUPPORTED` o `GAP` y verifica el comportamiento de
las salidas aceptadas. No forma parte de `make test`: un `GAP` es una carencia
del mandatory, aunque el diagnóstico termine con código 0. Requiere soporte del
compilador/enlazador y del runtime para estos fixtures; un fallo al construirlos
o ejecutar el original es un error del diagnóstico, no un rechazo del packer.

## Estado de entrada del stub

El stub preserva todos los registros generales x86-64, incluido `rdx` (que el
cargador dinámico puede usar para entregar la función de finalización), y
restaura `rsp` y el contenido original de la pila antes de saltar al entry
original. Esto conserva `argc`, `argv`, el entorno, el vector auxiliar y la
alineación con los que fue invocado. Utiliza espacio por debajo de `rsp`
para guardar registros y la dirección de salto; no preserva su contenido previo.

No preserva los flags ni el estado de registros SIMD/FPU. Además, la prueba es
aislada: por sí sola no demuestra la integración con el empaquetador. Los errores
de `write` se ignoran y no se restauran permisos originales distintos de RX.
Como los cambios en el stub modifican sus offsets,
la integración debe obtener de nuevo los offsets de los datos parcheables.

Para comprobar el salto, los registros y la pila tras el descifrado, ejecutar
`make test-stub-entry` (requiere Linux x86-64, Python 3,
NASM y `ld`). La prueba compara las entradas desde `argc` hasta el terminador
del vector auxiliar, con argumentos y variables de entorno de ejemplo; no
compara los bytes de las cadenas u otros datos apuntados por esas entradas.
La ruta de descifrado comprueba que el bloque cambia, no que el resultado BTEA
sea correcto. Para probar una versión anterior del stub se puede ejecutar
`python3 tests/test_stub_entry.py --stub /ruta/al/stub.asm`.

## Stub y pruebas de descifrado

`make` genera `src/stub/stub.bin` y los metadatos que permiten al empaquetador
parchear la clave, la longitud y los desplazamientos antes de ejecutarlo.

Para comprobarlo de forma aislada, desde la raíz:

```bash
make test-stub
```

Dependencias: Linux x86-64 con páginas de 4096 bytes, Python 3, NASM,
compilador C, GNU binutils (`nm`, `objcopy` y `readelf`) y `make`. El entorno
debe permitir `mprotect` con permisos de escritura y ejecución. Las pruebas
compilan en un directorio temporal y no necesitan el inserter.

Se cifra con `btea_encrypt` del proyecto y se verifica el contenido completo
descifrado, el mensaje exacto y la ejecución del destino parcheado. Se prueban
2, 3, 16, 1024, 2049, 32767, 32768, 32769, 65536 y 1048576 palabras, con datos y destino tanto antes como
después del stub. Los datos empiezan cerca de un límite de página; los tamaños
mayores cubren múltiples páginas. También se comprueba el round trip C.
El contador usa `size_t` en C y 64 bits en ASM, sin el antiguo límite de `short`.
Esta prueba aislada no
valida la integración ELF ni la preservación del estado inicial del proceso.

El contrato acepta longitudes cifradas múltiplos de cuatro de al menos 8 bytes,
sin máximo artificial de BTEA. La integración prueba hasta 4 MiB de prefijo cifrado
y una cola de 3 bytes intacta. El stub rechaza otras longitudes y los desbordamientos
del rango redondeado a páginas. Si falla cualquiera de los dos `mprotect`,
termina el proceso con código 1 sin saltar al entry; si falla el primero,
tampoco descifra. Se ignoran los errores de `write`: el mensaje es informativo.
Las pruebas comprueban los permisos en `/proc/self/maps`, los desbordamientos y
simulan errores de `mprotect` y `write` con seccomp. También comprueban el
contenido antes y después del descifrado. Requieren que seccomp esté permitido
y que `/proc/self/maps` sea accesible.

El stub presupone páginas de 4096 bytes y restaura siempre RX, no consulta los
permisos originales. El inserter debe validar que todas las páginas afectadas
pueden restaurarse íntegramente a RX, además de verificar rangos, direcciones y
solapamientos; de lo contrario debe rechazar el ELF. La primera integración
implementa comprobaciones conservadoras, pero aún no demuestra todos los casos.

El soporte RELR dinámico exige las tres etiquetas coherentes, entradas de 8
bytes y una tabla respaldada por una carga legible no escribible. Si hay
secciones, además exige una sección `SHT_RELR` coherente.
Decodifica direcciones y bitmaps comprobando cada destino completo en una carga
escribible no ejecutable. El intérprete aplica las relocaciones; el packer no
reescribe esa tabla. `test-inserter` cubre PIE lazy/now, 200 punteros reubicados,
bitmaps consecutivos, bit 63 y metadatos/destinos malformados. Se mantiene la
validación de las secciones si están presentes; PIE estático sigue fuera del soporte.

Sin tabla de secciones, se seleccionan bytes desde el entry en una carga RX
hasta su fin en archivo, recortando antes de `DT_INIT`/`DT_FINI` si aparecen
después del entry. El prefijo anterior al entry y la cola no cifrada se conservan.
Se validan los metadatos dinámicos por segmentos y etiquetas, sin recuperar
secciones borradas: hashes SysV/GNU para símbolos, strings, versiones y
relocaciones. Un hash GNU vacío sin SysV solo se admite si `DT_STRTAB` acota
una tabla de símbolos con entradas completas en el layout soportado. Tablas
de secciones incoherentes no activan este camino alternativo. Consulta el
[contrato](docs/contrato_integracion.md) para el alcance y las limitaciones.

## Knowledge required
### ELF64 binaries structure

### Encryption algorithms

### Execute arbitrary assembly instructions stored as plain text during runtime
