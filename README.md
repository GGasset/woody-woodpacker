# woody-woodpacker
Proyecto de 42 en C y ensamblador para Linux x86-64. El empaquetador lee un
ejecutable ELF64 y crea un archivo independiente. El original se conserva.

Para retomar el trabajo en pareja, empieza por el [relevo y guion de defensa](docs/estado_relevo.md).

El [contrato de integración](docs/contrato_integracion.md) recoge las
decisiones, la implementación y las restricciones para conectar cifrado, stub
e inserter. La integración funciona en el subconjunto descrito a continuación;
no implica que el mandatory completo esté terminado.

La [revisión frente al mandatory](docs/revision_mandatory.md) recoge la evidencia
actual, las restricciones y los pendientes antes de dar la entrega por completa.
Las [notas sobre BTEA](docs/defensa_btea.md) explican la elección del algoritmo
y los límites de seguridad del ejercicio.

## Alcance de `main`

`make` compila `woody_woodpacker`. La integración acepta ELF64 x86-64
`ET_EXEC` estáticos y ejecutables dinámicos no PIE y PIE (`ET_DYN`),
con una sección `.text` verificable, y crea
`woody` por defecto; también admite una ruta de salida como segundo argumento.
Genera y muestra una clave BTEA, cifra el prefijo de `.text` múltiplo de cuatro
(quedan intactos de 0 a 3 bytes finales) e inserta el stub, que
descifra y salta al entry original. Para los dinámicos valida la tabla dinámica,
los símbolos y las relocaciones RELA admitidas antes de cifrar. Rechaza
`preinit`, IFUNC definidos en el ejecutable, `IRELATIVE`, `TEXTREL`, REL/RELR,
destinos de relocación no escribibles y metadatos o funciones dinámicas no
admitidos. Para los ejecutables con intérprete se exige un `PT_PHDR` existente.
También conserva el caso mínimo `ET_DYN` sin intérprete ni tabla dinámica.
No se garantiza compatibilidad con cualquier ELF: `.text` debe tener al menos 8
bytes cifrables, estar respaldada por secciones y ocupar páginas RX sin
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

`make test-invalid-inputs` comprueba argumentos, archivos inválidos, FIFO sin
escritor, enlaces a FIFO, dispositivos y errores simulados de lectura sin
generar ni ejecutar `woody`. Se exige un archivo regular y se rechaza una
lectura cuya longitud difiera del tamaño inicial. Esto no detecta cambios de
contenido que conserven el tamaño.

`make test-errors` incluye esos casos e inyecta fallos de apertura, lectura, escritura, cierre y cada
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

## Material de estudio

Las guías en [español](docs/en_ES/) e [inglés](docs/en_EN/) exploran distintas
alternativas. Para conocer las decisiones de esta versión, consulta el contrato
de integración y la revisión del mandatory enlazados al principio.
