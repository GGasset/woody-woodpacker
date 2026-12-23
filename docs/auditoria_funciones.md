# Auditoría de funciones — subject 2.1

Referencia: capítulo IV de `docs/en.subject.pdf`. Se permite `open`, `close`,
`exit`, `fflush`, `lseek`, `mmap`, `munmap`, `mprotect`, `perror`, `strerror`,
`syscall`, la familia `printf` y las funciones autorizadas en libft (el texto
ejemplifica `read`, `write`, `malloc`, `free`). La entrada `fpusts` aparece así en
el PDF; este proyecto no depende de interpretar esa errata ni llama a `fputs`.

## Código de producción

- El empaquetador utiliza `open`, `close`, `read`, `write`, `malloc`, `free`,
  `strerror`, `syscall`, `printf`, `fprintf` y `fflush`.
- Las copias, búsquedas, inicializaciones y comparaciones usan implementaciones
  propias en `src/libft/memory.c`: `ft_memcpy`, `ft_memset`, `ft_memchr`,
  `ft_memcmp` y `ft_strcmp`. El `ft_strlen` existente sigue siendo propio.
- La comprobación de tipo y tamaño del archivo abierto usa `syscall(SYS_fstat, ...)`
  en Linux x86-64. Se comprueba el descriptor antes de leer datos.
- La eliminación de una salida incompleta usa `syscall(SYS_unlink, ...)`, sin
  añadir una llamada a la función libc `unlink`.
- El ejemplo independiente de `btea.c` no forma parte del ejecutable:
  `BTEA_LIBRARY_ONLY` excluye su `main` y sus dependencias de demostración.
- El stub ensamblado no enlaza libc; usa directamente las syscalls Linux de
  escritura, protección de memoria y salida. La extracción comprueba que no
  quedan relocaciones pendientes.

## Compilador y runtime

`-fno-builtin` forma parte de las opciones de producción, además de `CFLAGS`.
Evita que llamadas de la familia `printf` se reescriban como `fwrite`, `puts` o
`putchar`. No basta con revisar los nombres escritos en C: también se auditan
los objetos compilados y las importaciones del ELF enlazado.

La auditoría separa explícitamente estas dependencias del código de aplicación:

- `stdout` y `stderr`: datos de la biblioteca de entrada/salida.
- `__errno_location`: acceso a `errno` mediante la implementación de glibc.
- `__stack_chk_fail` y `_GLOBAL_OFFSET_TABLE_`: soporte del compilador.
- `__printf_chk`, `__fprintf_chk` y `__read_chk`: variantes fortificadas de
  funciones autorizadas, introducidas por las cabeceras de glibc en compilaciones
  optimizadas. Se conservan las comprobaciones de seguridad; no se acepta
  cualquier símbolo que empiece por `__` o termine en `_chk`.
- `__libc_start_main`, `__cxa_finalize`, `__gmon_start__` y las dos referencias
  `_ITM_*TMCloneTable` enumeradas en el test: arranque y finalización generados por
  la herramienta de enlace. Solo se admiten en el ELF final, no como referencias
  sin resolver del código propio.

Estas categorías son detalles de implementación de GNU/Linux, no una ampliación
de la lista de funciones que puede llamar la aplicación. La lista es cerrada:
una dependencia nueva obliga a revisar el resultado y justificarla o eliminarla.
Las compilaciones con sanitizadores tienen dependencias adicionales y no son el
artefacto de entrega auditado.

## Pruebas reproducibles

```sh
make all test
make test-symbols
make test-libft CFLAGS='-Wall -Wextra -Werror -O2 -fsanitize=address,undefined -fno-sanitize-recover=all -g'
```

`test-symbols` comprueba el empaquetador actual y recompila sus fuentes en un
directorio temporal con `-O0`, `-O2` y `-O3`, auditando tanto objetos como ELF.
Prueba también que el verificador rechaza referencias fuertes y débiles a las
funciones no autorizadas, incluidas `__memcpy_chk`, `fwrite` y `putchar`.

`test-libft` compara los auxiliares con libc, incluidos bytes con el bit alto,
longitud cero, conversiones a byte, buffers desalineados y páginas de guarda que
detectan accesos más allá del rango. Las funciones de libc usadas como referencia
y los hooks de `test-errors` pertenecen exclusivamente a las pruebas.

La auditoría pasa con el compilador `cc` de este entorno. No certifica todos los
compiladores, plataformas o flags posibles ni da por completo el mandatory.
