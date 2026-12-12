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
3. **Carga dinámica acotada.** Se exige `PT_PHDR` existente. No se soportan REL,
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
