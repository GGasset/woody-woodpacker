# Revisión del mandatory — subject 2.1

Referencia: `docs/en.subject.pdf`, capítulos III–V. Esta revisión acompaña la
integración dinámica/PIE de la PR #12; **no certifica el mandatory completo**.

## Requisitos y evidencia actual

| Requisito del subject | Evidencia | Estado |
| --- | --- | --- |
| Programa en C y Makefile con reglas habituales | `Makefile` construye `woody_woodpacker`; descifrado en ASM | Implementado; auditar reglas y herramientas para la entrega final |
| Entrada ELF64 y rechazo de arquitectura no soportada | Validaciones de clase, endianness y máquina; pruebas de ELF32, tipo y rangos inválidos | Cubierto en los casos probados, no verificación ELF exhaustiva |
| Salida predeterminada `woody` | Prueba del nombre predeterminado y una ruta opcional | Implementado |
| Cifrado con algoritmo justificable | BTEA en C y descifrado equivalente en ASM; pruebas de contenido completo | Implementado; preparar justificación del algoritmo, sin afirmar seguridad criptográfica moderna |
| Clave aleatoria mostrada por stdout | Lectura completa de 16 bytes de `/dev/urandom`, formato hexadecimal y empaquetados distintos | Implementado; faltan pruebas de fallo de la fuente aleatoria |
| Mensaje exacto `....WOODY....` y salto al programa | Pruebas estáticas, dinámicas no PIE y PIE; deltas de ambos signos | Cubierto en los casos probados |
| Ejecución sin alteraciones ni crashes | Argumentos, entorno, pila/registros, TLS, lazy/now, init/fini, `atexit`, callbacks de biblioteca y retorno | Parcial: hay límites de compatibilidad y las dependencias no se analizan |
| Funciones permitidas | El subject permite funciones de libft y una lista de funciones de sistema | Pendiente auditoría final de llamadas y símbolos; revisar en particular `strcmp` |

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
5. **Errores y salida.** No se sobrescriben salidas existentes. Un fallo de
   escritura puede dejar una salida parcial. Faltan pruebas de fallos de lectura,
   escritura, cierre y asignación; los errores de `mprotect` sí se prueban en el
   stub aislado. No se ignoran estos pendientes por mantener la PR como borrador.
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

## Verificación reproducible

```sh
make -B all test-inserter test-stub test-stub-entry
git diff --check
```

La suite informa las bases distintas observadas al ejecutar PIE repetidamente;
en entornos sin ASLR puede observar una sola. El alcance detallado del formato
está en [el contrato de integración](contrato_integracion.md).
