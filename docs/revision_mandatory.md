# Revisión del mandatory — subject 2.1

Referencia: [subject 2.1](en.subject.pdf), capítulos III–V y VII.
Esta revisión describe `main` en `91a90dc` (PR #12 y #13).
**La aceptación del mandatory sigue abierta en la [issue #5](https://github.com/GGasset/woody-woodpacker/issues/5).**

## Alcance de la revisión

La [hoja de 2021](https://github.com/mharriso/school21-checklists/blob/master/ng_infosec_woody-woodpacker.pdf)
y la [copia de EvalHub](https://www.42evalhub.com/spec/woody-woodpacker)
sirven de orientación. No se ha confirmado a qué versión del subject corresponde
cada una. Ambas coinciden con la página 6 en `....WOODY....` seguido de salto
de línea. La página 7 y el `resources/woody` local tienen cinco puntos finales.
`resources/sample` es ELF32, mientras que `resources/woody` es ELF64.
Estos ejemplos se distribuyen por separado y quedan fuera de Git.

La rama `test/5-mandatory-acceptance` contiene pruebas y cambios de compatibilidad
que no están en esta versión. Los resultados históricos de esa rama no miden
`main`. En particular, los 112 casos admitidos, 32 rechazos y 16 discrepancias
de ejecución de la matriz experimental no son resultados de esta revisión.

## Requisitos y evidencia actual

| Requisito del subject | Evidencia | Estado |
| --- | --- | --- |
| Programa en C y Makefile con reglas habituales | `Makefile` construye `woody_woodpacker`; descifrado en ASM; reglas `all`, `clean`, `fclean`, `re` y `test` | Implementado; `re` secuencial para evitar carreras con `make -j` |
| Entrada ELF64 y rechazo de arquitectura no soportada | Archivo regular, tamaño, clase, endianness y máquina; `test-invalid-inputs` cubre 19 casos negativos | Cobertura parcial; se mantienen las restricciones de formato indicadas abajo |
| Salida predeterminada `woody` | Prueba del nombre predeterminado y una ruta opcional | Implementado |
| Cifrado con algoritmo justificable | BTEA en C y descifrado en ASM; pruebas de recuperación del bloque | [Elección y límites documentados](defensa_btea.md); la explicación oral se evalúa en la defensa |
| Clave aleatoria mostrada por stdout | Lectura completa de 16 bytes de `/dev/urandom`, formato hexadecimal y empaquetados distintos; fallos de apertura/lectura/EOF/cierre y stdout probados | Cubierto en los casos probados |
| Mensaje exacto `....WOODY....` y salto al programa | Pruebas estáticas, dinámicas no PIE y PIE; deltas de ambos signos | Cubierto en los casos probados |
| Ejecución sin alteraciones ni crashes | Argumentos, entorno, pila/registros, TLS, lazy/now, init/fini, `atexit`, callbacks de biblioteca y retorno | Parcial: hay límites de compatibilidad y las dependencias no se analizan |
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
2. **Selección por secciones.** Se exige `.text`, entry dentro de ella y tablas
   de secciones verificables. No se soportan binarios sin esas tablas.
3. **Carga dinámica acotada.** En ejecutables con intérprete se exige un único
   `PT_PHDR` original coherente. No se soportan REL,
   RELR, PIE estático con `PT_DYNAMIC`, `preinit`, IFUNC propio ni `IRELATIVE`.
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

## Pendientes para el relevo

La tabla describe qué cubre cada prueba. Para distinguir lo verificado de lo
que sigue pendiente, consulta el [registro de relevo](estado_relevo.md).
La issue #5 recoge el seguimiento de la entrega.

## Comprobaciones de la implementación

- Comprobados límites y desbordamientos antes de seguir offsets utilizados por
  el empaquetador; índices de símbolos y destinos completos de relocación acotados.
- `test-invalid-inputs` exige código 1, stdout vacío, diagnóstico en stderr
  y ausencia de `woody`. El auxiliar `reject` de `test_inserter.py` comprueba
  además la integridad del original, pero admite cualquier código positivo
  y no exige un diagnóstico explícito.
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
