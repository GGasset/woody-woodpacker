# BTEA: notas para la defensa

## Qué elegimos y por qué

El proyecto usa la variante **Corrected Block TEA**, también llamada XXTEA;
`btea` es el nombre de las funciones locales, no una afirmación de que TEA,
XTEA y XXTEA sean el mismo algoritmo. Es un cifrado simétrico de bloque de
anchura variable, no una rotación fija de caracteres. Elegimos una construcción
compacta, con operaciones enteras fáciles de reproducir en C y en un stub ASM
independiente de libc. Una región de código se trata como un bloque completo,
lo que evita introducir padding o añadir un modo de bloques al formato de salida.
Es una elección para este ejercicio de empaquetado, **no una recomendación de
cifrado para un sistema real**. La nota que obtenga depende de la evaluación.

## Cómo funciona aquí

- `src/encryption/btea.c` cifra `n` palabras `uint32_t`; la clave es de cuatro
  palabras, es decir, 128 bits. En el host x86-64 se interpretan en little-endian.
- Con `n >= 2`, se hacen `6 + floor(52/n)` pasadas sobre el bloque. Cada
  actualización combina palabras vecinas, una palabra de clave seleccionada
  por posición y ronda, y un acumulador que cambia con la constante `DELTA`.
  Se usan sumas módulo 2^32, XOR y desplazamientos; no se aplica una misma
  sustitución independiente a cada byte. Descifrar recorre las palabras en
  sentido inverso y deshace las sumas con restas.
- El inserter cifra el prefijo completo múltiplo de cuatro como un único bloque;
  deja intactos 0–3 bytes de cola y rechaza prefijos menores de 8 bytes. No
  garantiza que todo el código del ELF quede cifrado.
- La clave se obtiene leyendo exactamente 16 bytes de `/dev/urandom`; un error
  o lectura incompleta aborta. Se muestra en stdout y se copia al stub. El stub
  cambia temporalmente permisos, descifra en memoria y restaura RX antes de
  continuar. Los gates y sus límites se explican en el contrato de integración.

## Evidencia y límites de seguridad

`make test-stub` compara el bloque descifrado por ASM con el original completo,
prueba también la ida y vuelta C y cubre tamaños de 2 a 1048576 palabras. La
integración comprueba que el fichero generado contiene texto cambiado y que los
programas cubiertos ejecutan correctamente. Estas pruebas demuestran concordancia
y comportamiento en esos casos, **no** son una demostración criptográfica ni
una validación por vectores independientes publicados.

La clave está tanto impresa como incorporada al ejecutable y el código debe
descifrarse en memoria: quien controle el binario o su proceso puede recuperar
ambos. No hay autenticación de integridad; el formato no garantiza detectar
manipulaciones del cifrado. Hay criptoanálisis publicado de XXTEA, por lo que no
debe presentarse como una alternativa moderna de propósito general ni prometer
confidencialidad frente a un atacante. Para protección real de datos, usar una
solución de cifrado autenticado actual y gestión de claves externa; cambiar de
algoritmo por sí solo no ocultaría una clave incluida en el propio ejecutable.

## Referencias

- [Wheeler y Needham, *Corrections to Block TEA*](https://www.movable-type.co.uk/scripts/xxtea.pdf),
  formulación original de Corrected Block TEA; ver también la
  [transcripción de la rutina C](https://www.movable-type.co.uk/scripts/tea-block.html).
- [Yarrkov, *Cryptanalysis of XXTEA* (2010)](https://eprint.iacr.org/2010/254),
  análisis de seguridad de XXTEA; no implica que la prueba de integración sea
  una prueba de seguridad.
- [Contrato de integración](contrato_integracion.md) y
  [revisión frente al subject](revision_mandatory.md), para límites del packer.
