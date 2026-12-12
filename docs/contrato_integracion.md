# Contrato de integración: cifrado, stub e inserter

Este documento fija una primera versión del contrato de la issue #4. Es una
base de trabajo para #2 y #6; la sección de estado refleja la implementación
actual, pero no garantiza compatibilidad con cualquier ELF. Las
decisiones pueden revisarse si la integración demuestra que son insuficientes.

## Estado y contrato de la primera integración

El inserter conserva el enfoque de añadir al final del archivo una tabla de
program headers y un segmento `PT_LOAD` RX con la tabla y el stub. Alinea ambos
a 4096 bytes y actualiza `e_phoff`, `e_phnum`, `e_entry` y `PT_PHDR`. Si falta
`PT_PHDR`, crea una entrada al principio de la nueva tabla, antes de cualquier
`PT_LOAD`, sin reemplazar entradas originales. Añade una entrada por la nueva
carga y otra por `PT_PHDR` cuando falta; no reutiliza `PT_NULL`, notas ni propiedades.
No desplaza los segmentos originales. Esto aún no demuestra que todos los ELF
aceptados puedan cargarse: hay que ampliar las validaciones y pruebas.

Actualmente acepta ELF64 little-endian x86-64 `ET_EXEC` estáticos y dinámicos,
y PIE dinámicos `ET_DYN`, con hasta 1024 program headers de entrada y una región
verificable en un único segmento RX. Con secciones se usa `.text` y se exige
el entry dentro de ella. Sin secciones se usa el recorrido desde el entry
descrito abajo. Se cifra el prefijo múltiplo de cuatro de la región elegida,
se inserta el stub real y se parchean clave, longitud y deltas.
Los offsets y el blob se generan juntos a partir del mismo objeto sin
relocaciones. La salida se crea exclusivamente si no existe; no se
sobrescriben archivos previos. Si falla la escritura o el cierre se intenta borrar
la salida creada; si tampoco se puede borrar, se informa explícitamente de su ruta.
Estas limitaciones describen el código actual, no sustituyen los objetivos de
integración y compatibilidad descritos a continuación. La compatibilidad con
estáticos arbitrarios, cargadores alternativos y el rechazo seguro de todos los
ELF manipulados aún no están demostrados. No se analizan las dependencias ni el
entorno del cargador: bibliotecas, resolutores externos o `LD_PRELOAD` que llamen
al código cifrado del ejecutable antes del entry quedan fuera del soporte.

### Recorrido actual, paso a paso

1. Se comprueba la cabecera y los rangos de la tabla de segmentos; se requieren
   cargas ordenadas, direcciones inferiores a 2^47 y páginas de carga disjuntas.
   Se busca `.text` mediante la tabla de nombres de secciones. Su entry debe
   estar dentro de ella y sus bytes no pueden solapar cabeceras ni otras cargas.
   Si las secciones están ausentes de forma coherente, se usa la alternativa
   desde el entry descrita en la siguiente sección.
2. Se comprueba que las páginas de la región coinciden con un único `PT_LOAD` RX,
   sin otros segmentos de carga que compartan dichas páginas. Los últimos 0–3
   bytes se dejan intactos; el resto debe medir al menos 8 bytes.
3. En dinámicos se valida el recorrido del cargador descrito a continuación.
   Se leen exactamente 16 bytes de `/dev/urandom`. El inserter añade la nueva
   tabla y el stub ensamblado en un segmento RX, conservando el entry original.
4. Se cifra el prefijo en una copia alineada y se escribe en su posición original
   del archivo. Se parchean la clave y la longitud en bytes. Las direcciones
   parcheadas son deltas virtuales desde el inicio del stub, no offsets de fichero.
5. Se crea la salida sin sobrescribir archivos existentes y se muestra la clave.
   Si falla la escritura o el cierre, se intenta eliminar la salida creada;
   un fallo de limpieza se informa con la ruta que puede estar incompleta.
   Si solo falla mostrar la clave, se devuelve error conservando la salida completa.
   Al ejecutar la salida, el stub imprime el mensaje, cambia las páginas a RWX,
   descifra, las restaura a RX y salta al entry original.

`src/stub/generate_header.py` obtiene blob y offsets del mismo objeto durante
`make`; rechaza relocaciones, símbolos ausentes, campos fuera de rango o
solapados. El límite de 1024 program headers de entrada es una restricción de
esta etapa, no un límite general del formato ELF. La salida puede tener hasta
1026 entradas si deben añadirse `PT_PHDR` y `PT_LOAD`. No se debe inferir de estas comprobaciones
que cualquier estático aceptado sea seguro o que todos los ELF válidos funcionen.

### Subconjunto dinámico implementado

- Se requiere un único `PT_INTERP` terminado en NUL, un `PT_DYNAMIC` acotado y
  terminado en `DT_NULL`. Si existe `PT_PHDR`, debe ser único, preceder las cargas
  y describir la tabla original con offset, tamaños y mapeo virtual coherentes.
  Se actualiza o crea para que el cargador reciba la tabla reubicada y calcule
  la base del PIE. Se conserva el orden y contenido de las demás entradas.
- Los metadatos deben estar respaldados por cargas, fuera del texto cifrado;
  si hay secciones, las asignadas deben ser coherentes y los símbolos dinámicos
  deben coincidir con `DT_SYMTAB`. Sin secciones se usan hashes y etiquetas con
  los límites descritos abajo. Se validan tamaños y nombres antes de acceder.
- Se aceptan relocaciones RELA `NONE`, `RELATIVE`, `64`, `GLOB_DAT`, `JUMP_SLOT`,
  `COPY`, `DTPMOD64`, `DTPOFF64`, `TPOFF64` y `TLSDESC`. Sus índices se acotan;
  los destinos completos deben estar en una carga escribible no ejecutable.
  `COPY` usa el tamaño del símbolo y `TLSDESC` ocupa 16 bytes.
- Se comprueba el prefijo `DT_RELACOUNT`. Se rechazan `IRELATIVE`, IFUNC definidos
  en el ejecutable, `DT_PREINIT_ARRAY`/`DT_PREINIT_ARRAYSZ`, `TEXTREL`, REL,
  etiquetas desconocidas y flags fuera del subconjunto implementado. Este rechazo
  es deliberado: no se descifra antes de la ejecución de callbacks del cargador.
- RELR dinámico: se requieren conjuntamente `DT_RELR`, `DT_RELRSZ` y
  `DT_RELRENT`, sin duplicados, con entradas de 8 bytes. Una tabla no vacía debe
  estar alineada a 8, respaldada por archivo y fuera del texto cifrado. Si hay
  secciones, debe coincidir con una sección `SHT_RELR` asignada y no escribible,
  de igual tamaño y tamaño de entrada. Las cargas que exponen sus bytes deben
  ser legibles no escribibles, con o sin secciones.
  La representación vacía se admite con dirección y tamaño cero y entrada de 8.
  Se exige una dirección inicial antes de cualquier bitmap; cada bitmap cubre
  63 posiciones. Se comprueban desbordamientos del cursor y todos los destinos
  completos de 8 bytes en una carga escribible no ejecutable. El intérprete aplica
  las relocaciones antes del entry; el empaquetador solo valida y conserva la tabla.
  La codificación sigue la [tabla de relocaciones relativas de la gABI](https://gabi.xinuos.com/elf/06-reloc.html#relative-relocation-table).
- Los constructores y destructores normales del ejecutable se prueban con el
  arranque de libc del entorno. Las bibliotecas compartidas no se cifran y pueden
  ejecutar inicializadores antes del stub; por tanto el mensaje WOODY no tiene
  por qué ser la primera salida si una dependencia imprime durante su arranque.
- Sin intérprete se sigue rechazando `PT_DYNAMIC`; el `ET_DYN` mínimo sin tablas
  de relocación es un fixture controlado, no una prueba de independencia de
  posición para código arbitrario. PIE estático convencional sigue pendiente.

Estas comprobaciones no sustituyen un verificador completo de todas las tablas
internas ELF ni un análisis del comportamiento de las dependencias. El soporte
se prueba con el ABI y el cargador Linux x86-64 del entorno de desarrollo.

## Alcance y selección de la región

### Alternativa sin tabla de secciones

Se admiten `e_shoff = e_shnum = e_shstrndx = 0`, con `e_shentsize` cero o el
tamaño normal de `Elf64_Shdr`. Una tabla presente pero incoherente, o un formato
extendido no soportado, se rechaza; no se reinterpreta como ausencia.

Se busca una única carga RX respaldada por archivo que contenga el entry. La
región empieza exactamente en el entry y termina al final de sus bytes en el
archivo, o antes de `DT_INIT`/`DT_FINI` si alguna de esas direcciones está dentro
del intervalo. No se cifra el prefijo previo al entry ni se incluye BSS. Se
mantienen las comprobaciones de tamaño mínimo, páginas disjuntas, alias de
archivo, cabeceras, metadatos y destinos de relocación. No se afirma que toda
esa región sea `.text`, ni que se cifre todo el código del ejecutable.

Para dinámicos, `PT_DYNAMIC` acota las etiquetas y `PT_LOAD` los bytes de las
tablas. `DT_HASH` proporciona `nchain`; para GNU hash no vacío se acotan header,
bloom, buckets y la cadena terminal del bucket de mayor índice. Se rechazan
índices fuera de rango, cadenas SysV cíclicas y cadenas GNU sin terminador dentro
del respaldo en archivo. Cuando están ambos hashes, sus cuentas no vacías deben
coincidir. Todos los símbolos recorridos se validan y se rechazan IFUNC propios.

**Caso GNU hash vacío:** no proporciona el total de símbolos importados. Sin
SysV solo se soporta el layout donde `DT_STRTAB > DT_SYMTAB` y la distancia es
múltiplo exacto de `sizeof(Elf64_Sym)`; ese intervalo acota el recorrido, sujeto
a respaldo íntegro, nombres y demás comprobaciones. Se rechaza un `symoffset`
mayor que la cuenta obtenida. No se inventa una cuenta hasta el final de la carga.
Esto es una restricción de layout, no una regla general de todos los ELF.

Se acotan la tabla completa `DT_VERSYM` y las listas `DT_VERNEED`/`DT_VERDEF` y
sus auxiliares, con progreso hacia delante, presupuesto global ligado al archivo,
versiones de formato, nombres y límites de índices. Las tablas RELA/RELR y los
arrays init/fini siguen validados por sus tamaños y segmentos. Estas
comprobaciones no certifican toda la semántica de hashes/versiones ni analizan
las dependencias o llamadas arbitrarias anteriores al entry.

### Reglas comunes

- El objetivo inicial son ejecutables Linux x86-64 ELF64 `ET_EXEC` y PIE
  `ET_DYN`, incluidos los enlazados dinámicamente, siempre que superen las
  validaciones de integración. Los demás archivos se rechazan explícitamente.
- El empaquetador selecciona una única región contigua de código respaldada
  por bytes del archivo y mapeada en memoria ejecutable. Como punto de partida,
  puede usar `.text` si existe y puede verificarse su correspondencia con un
  `PT_LOAD` adecuado; no se presupone que las secciones estén presentes.
- La región elegida debe permanecer sin utilizar ni modificar desde la carga
  hasta que el stub tome el control. En particular hay que considerar el
  cargador dinámico, relocaciones y código ejecutado antes del entry. Si no se
  puede garantizar para una entrada, se rechaza: cifrar a ciegas `.text` o todo
  un segmento ejecutable no es suficiente para garantizarlo.
- Se cifra un prefijo de longitud múltiplo de cuatro; los últimos 0–3 bytes,
  si existen, quedan sin cifrar. No se insertan bytes de padding en el código
  existente ni se sobreescriben bytes vecinos. El prefijo debe tener al menos 8
  bytes, sin máximo artificial del cifrador; sigue sujeto a las validaciones de
  rangos ELF, espacio de direcciones y memoria disponible. Se cifra el prefijo
  completo como un único bloque, sin truncarlo ni dividirlo.
- El stub y sus datos no pueden estar dentro de la región cifrada. El entry
  original debe seguir siendo alcanzable después del descifrado. El empaquetador
  comprueba los rangos de archivo y memoria, los desbordamientos y la ausencia
  de solapamientos peligrosos antes de escribir la salida.

## Cifrado y datos parcheados

Se usa el BTEA implementado en `src/encryption/btea.c` y su descifrado en el
stub, sobre palabras `uint32_t` little-endian. La clave contiene 16 bytes,
interpretados como cuatro palabras little-endian en el mismo orden por ambos
lados. Se genera una clave nueva con una fuente aleatoria del sistema; si no se
obtienen los 16 bytes, se aborta. El empaquetador la muestra según el subject.
La función actual `fill_randomly` todavía no comunica errores ni lecturas
incompletas: no basta con llamarla para cumplir este requisito.

`btea_encrypt` y `btea_decrypt` reciben `size_t n` en **palabras**, no bytes,
y usan índices `size_t`. Para `n < 2` no acceden al bloque ni a la clave; el
empaquetador rechaza esos tamaños. En Linux x86-64 el contador es de 64 bits,
igual que el contador y la división de rondas del stub. La longitud parcheada
es `n * 4` **en bytes**. Se validan los rangos y desbordamientos antes de cifrar
y antes del `mprotect`; no se cifra con una longitud y se descifra con otra.

Los campos del blob se escriben en little-endian:

| Campo ASM | Tamaño | Valor |
| --- | ---: | --- |
| `stub_key` | 16 bytes | Clave BTEA. |
| `enc_delta` | 8 bytes | `encrypted_vaddr - stub_vaddr`, delta con signo. |
| `enc_len` | 8 bytes | Longitud cifrada en bytes. |
| `entry_delta` | 8 bytes | `original_entry_vaddr - stub_vaddr`, delta con signo. |

`stub_vaddr` es la dirección virtual ELF del primer byte del blob, es decir,
`stub_base`/`_start`, y `original_entry_vaddr` es el `e_entry` original. Los
deltas se calculan con aritmética comprobada, deben caber en 64 bits con signo
y se codifican en complemento a dos. No son offsets dentro del archivo. En PIE,
stub, región y entry deben pertenecer al mismo objeto cargado: la base de carga
común se cancela al sumar los deltas en ejecución. Hay que comprobar también
que las direcciones y rangos resultantes sean válidos para el ELF elegido.

## Offsets del blob

No se deben copiar a mano offsets numéricos: cambian al editar el ASM. El
proceso de construcción de la integración debe obtener `stub_key`,
`enc_delta`, `enc_len` y `entry_delta` del **mismo objeto ensamblado** del que
se extrae `.text`, restando el símbolo `_start`, como hacen las pruebas
aisladas. Debe fallar si falta algún símbolo, hay relocaciones incompatibles
con el blob, un campo se sale del blob o los campos se solapan. Los metadatos y
el blob deben regenerarse juntos al cambiar el stub; no se reutilizan offsets
de otra compilación. El mecanismo concreto de generación corresponde a #6.

## Páginas, permisos y errores

El stub actual asume páginas de 4096 bytes, cambia temporalmente todas las
páginas que cubren la región a RWX y después las deja RX. Para esta primera
integración se aceptan únicamente rangos cuyas páginas puedan restaurarse
íntegramente a RX sin cambiar los permisos requeridos por otros datos o
mapeos; se rechazan los casos que compartan páginas con datos que deban ser
escribibles o tengan otros permisos incompatibles. El empaquetador debe
verificar también el rango redondeado a páginas y sus desbordamientos. Soportar
otros tamaños de página o permisos originales requiere ampliar el diseño.

Si falla cualquiera de los dos `mprotect`, el stub termina con código 1 y no
salta al entry original; tampoco descifra si falla el primero. El stub rechaza
longitudes inválidas y desbordamientos del rango redondeado a páginas. Ignora
los errores de `write`: el mensaje es informativo. Estas políticas se prueban
de forma aislada; aún no garantizan la seguridad del flujo integrado.

## Responsabilidades y validación

- **Empaquetador/inserter:** valida ELF, región, límites, páginas y direcciones;
  genera y muestra la clave; cifra el prefijo; inserta el blob real en un
  segmento cargable ejecutable; parchea los cuatro campos; conserva el entry
  original y establece el nuevo. Debe rechazar entradas que no pueda manejar y
  no modificar el archivo original.
- **Stub:** imprime el mensaje, cambia permisos, descifra con los parámetros
  recibidos, restaura permisos y salta al entry original, preservando el estado
  de entrada documentado en el README. Recibe parámetros ya validados y comprueba
  en ejecución las longitudes, el rango redondeado y los errores de `mprotect`.
- **Pruebas:** las pruebas aisladas existentes cubren el algoritmo, los deltas
  de ambos signos y el estado de entrada, pero no la carga ELF. #6 debe probar
  ejecutables PIE y no PIE, dinámicos, argumentos, entorno, salidas y código de
  retorno, además de entradas rechazadas y casos que afecten páginas. #5
  verifica finalmente los requisitos del subject de extremo a extremo.

Las restricciones de selección, permisos y límites son deliberadamente
conservadoras. Si dejan fuera un caso requerido por el subject, habrá que
ampliar el diseño y sus pruebas; rechazarlos no demuestra por sí solo que el
mandatory esté completo.
