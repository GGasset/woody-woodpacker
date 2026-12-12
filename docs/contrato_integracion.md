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
y PIE dinámicos y estáticos `ET_DYN`, con hasta 1024 program headers de entrada y una región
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
al código cifrado del ejecutable antes de la primera puerta protegida o del
entry quedan fuera del soporte. No se garantiza descifrado antes de cualquier
actividad arbitraria de una dependencia.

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
   Con intérprete añade wrappers para callbacks propios validados y redirige
   solo sus campos de símbolo/relocación/puntero, según se detalla abajo.
4. Se cifra el prefijo en una copia alineada y se escribe en su posición original
   del archivo. Se parchean la clave y la longitud en bytes. Las direcciones
   parcheadas son deltas virtuales desde el inicio del stub, no offsets de fichero.
5. Se crea la salida sin sobrescribir archivos existentes y se muestra la clave.
   Si falla la escritura o el cierre, se intenta eliminar la salida creada;
   un fallo de limpieza se informa con la ruta que puede estar incompleta.
   Si solo falla mostrar la clave, se devuelve error conservando la salida completa.
   La primera puerta protegida o el entry imprime el mensaje, cambia las páginas
   a RWX, descifra y las restaura a RX. Marca su guard y restaura también su
   página a RX antes de continuar con el callback o entry original. Los demás
   pasos por el stub no imprimen ni descifran de nuevo.

`src/stub/generate_header.py` obtiene blob y offsets del mismo objeto durante
`make`; rechaza relocaciones, símbolos ausentes, campos fuera de rango o
solapados. El límite de 1024 program headers de entrada es una restricción de
esta etapa, no un límite general del formato ELF. La salida puede tener hasta
1026 entradas si deben añadirse `PT_PHDR` y `PT_LOAD`. No se debe inferir de estas comprobaciones
que cualquier estático aceptado sea seguro o que todos los ELF válidos funcionen.

### Subconjunto dinámico implementado

- Con intérprete se requiere un único `PT_INTERP` terminado en NUL, un `PT_DYNAMIC` acotado y
  terminado en `DT_NULL`. Si existe `PT_PHDR`, debe ser único, preceder las cargas
  y describir la tabla original con offset, tamaños y mapeo virtual coherentes.
  Se actualiza o crea para que el cargador reciba la tabla reubicada y calcule
  la base del PIE. Se conserva el orden y contenido de las demás entradas.
- Los metadatos deben estar respaldados por cargas, fuera del texto cifrado;
  si hay secciones, las asignadas deben ser coherentes y los símbolos dinámicos
  deben coincidir con `DT_SYMTAB`. Sin secciones se usan hashes y etiquetas con
  los límites descritos abajo. Se validan tamaños y nombres antes de acceder.
- Se aceptan relocaciones RELA `NONE`, `RELATIVE`, `IRELATIVE`, `64`, `GLOB_DAT`, `JUMP_SLOT`,
  `COPY`, `DTPMOD64`, `DTPOFF64`, `TPOFF64` y `TLSDESC`. Sus índices se acotan;
  los destinos completos deben estar en una carga escribible no ejecutable.
  `COPY` usa el tamaño del símbolo y `TLSDESC` ocupa 16 bytes. Las tablas RELA
  deben estar respaldadas por cargas legibles no escribibles, para que las
  relocaciones no puedan reescribir los addends que aún debe consumir el loader.
- Se comprueba el prefijo `DT_RELACOUNT`. IFUNC propios, `IRELATIVE` y
  `DT_PREINIT_ARRAY`/`DT_PREINIT_ARRAYSZ` siguen el recorrido protegido de abajo.
  Se rechazan `TEXTREL`, REL, etiquetas desconocidas y flags no implementados.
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
  las relocaciones antes del entry en dinámicos; el empaquetador solo valida y conserva la tabla.
  La codificación sigue la [tabla de relocaciones relativas de la gABI](https://gabi.xinuos.com/elf/06-reloc.html#relative-relocation-table).
- Los constructores y destructores normales del ejecutable se prueban con el
  arranque de libc del entorno. Las bibliotecas compartidas no se cifran y pueden
  ejecutar inicializadores antes del stub; por tanto el mensaje WOODY no tiene
  por qué ser la primera salida si una dependencia imprime durante su arranque.
- Sin intérprete y sin `PT_DYNAMIC` se conserva el subconjunto mínimo sin tablas
  de relocación; no demuestra independencia de posición para código arbitrario.

### Callbacks propios antes del entry

Con intérprete, no se confía en un supuesto orden global de relocaciones ni se
añade un resolutor "primero" que podría llegar después de otro IFUNC. Se genera
un plan de wrappers individuales en la nueva carga RX, con deltas comprobados:

- Para cada IFUNC definido de dynsym se redirige `st_value`. La tabla de símbolos
  debe ser legible no escribible; se rechazan índices de sección reservados
  (incluido `SHN_ABS`) y el resolutor debe estar respaldado por una carga RX.
- Para cada RELA `IRELATIVE` se redirige su addend, conservando tipo, símbolo cero
  y destino completo RW no X. El addend original debe ser no negativo y RX
  respaldado por archivo, tanto en la tabla normal como en PLT.
- Para preinit se requieren las dos etiquetas, tamaño múltiplo de 8, dirección
  alineada y respaldo completo fuera del cifrado. Si hay secciones se exige
  `SHT_PREINIT_ARRAY` asignada, de igual dirección, offset, tamaño y entrada de 8.
  Cada slot propio debe producir un puntero conocido a código RX del ejecutable: un
  único `RELATIVE` con símbolo cero (se parchea su addend), una posición RELR
  (se parchea el puntero almacenado), o un puntero directo sin relocación en
  `ET_EXEC`. Un PIE requiere exactamente un productor por slot. Se rechazan
  productores duplicados/solapados y escrituras COPY/TLSDESC. Con intérprete se
  admite además un único `R_X86_64_64` exacto con addend cero a un símbolo
  `STT_FUNC` importado (`SHN_UNDEF`), global y default. Este caso conserva
  **intactos slot y relocación**: no se le aplica un wrapper ni se calcula su
  destino en el packer. Otras escrituras simbólicas siguen rechazadas. La pareja
  vacía solo admite dirección y tamaño cero. Sin secciones se mantienen todos
  los controles salvo la correspondencia con `SHT_PREINIT_ARRAY`.

Cada wrapper llama a `decrypt_once` y salta al destino original, sin consumir
la dirección de retorno del loader ni cambiar sus argumentos. Preserva GPRs y
`rsp`; ni el wrapper ni el descifrador usan SIMD/FPU, libc, GOT ni TLS. No se
emula el retorno del resolutor: el loader recibe directamente su resultado.
El entry también usa esa rutina compartida. El guard se establece solo después
de descifrar y restaurar el texto a RX; su página propia pasa temporalmente de RX
a RWX y vuelve a RX. No se usan segmentos RWX permanentes ni un estado de libc.
Se presupone arranque serial del loader antes de entrar al código de usuario:
el guard no es un protocolo de sincronización para callbacks concurrentes o
reentrantes creados por dependencias arbitrarias antes del primer gate.

No se añade ni reordena ningún callback, ni se desplaza la tabla dinámica, GOT,
arrays o tablas de relocación. Las entradas preinit conservan su orden. Los
bytes RELR codificados permanecen intactos, aunque cambie un puntero de preinit
reubicado por RELR. Los únicos cambios adicionales en el archivo original son
los campos de callbacks enumerados arriba y las puertas temporales de entradas
exportadas descritas a continuación. Todo el texto seleccionado sigue
cifrándose, incluidos los cuerpos de resolutores/callbacks dentro de la región.

Para el preinit simbólico importado, el loader sigue resolviendo el símbolo y
su versión en el mismo objeto, orden, tipo de relocación y destino originales.
No se añaden búsquedas ni relocaciones ni se cambia RELRO. El puntero observable
del slot sigue siendo el resultado original, incluso desde `INITFIRST`, antes
de preinit. Los argumentos y la llamada los entrega el loader sin intermediario.
El callback externo puede imprimir antes de WOODY: **no se garantiza descifrar
antes de entrar en la DSO**. Si vuelve al principal por una entrada exportada
protegida, esa puerta in situ descifra; si evita esas entradas, permanecen los
límites descritos abajo. Permitir el slot sin esas puertas no sería suficiente.

Se descartó para este subconjunto mover el resultado a almacenamiento auxiliar
y colocar una puerta en el slot: una DSO `INITFIRST` puede comparar el slot con
el símbolo resuelto antes de ejecutar la puerta. Restaurarlo dentro de ella
llegaría tarde, y además podría requerir modificar páginas RELRO. La prueba
`tests/test_external_preinit.py` reproduce esa diferencia con un proxy sin
cifrado, y exige identidad tanto antes como durante/después de preinit con el
recorrido que conserva el slot. No demuestra equivalencia de un diseño general
con almacenamiento auxiliar ni soporte de destinos simbólicos arbitrarios.

Las entradas `STT_FUNC` definidas de dynsym, globales o débiles y de visibilidad
default/protected, que empiezan dentro del prefijo cifrado reciben puertas
temporales **en su dirección original**. No se cambia `st_value`, tipo, tamaño,
hash ni versión del símbolo. Los alias exactos comparten puerta. Se requiere
un tamaño declarado y respaldo cifrado de al menos cinco bytes; si empieza por
`ENDBR64`, se conserva esa instrucción seguida del salto (nueve bytes en total).
Las ventanas no pueden solaparse con otras puertas/parches y el wrapper debe
estar a alcance de `jmp rel32`; de lo contrario se rechaza sin publicar salida.

Se cifra el bloque completo primero. Después se guardan en la carga RX añadida
los cinco/nueve bytes **cifrados** sustituidos y se instala el salto. En la primera
entrada, `decrypt_once` cambia el texto a RWX, restaura todas esas ventanas desde
registros de 24 bytes (delta desde stub, hasta nueve bytes, longitud y padding),
y solo entonces ejecuta BTEA sobre el bloque original completo. No se reubican ni
ejecutan instrucciones parciales: la puerta salta al principio original ya
restaurado. El resto de puertas desaparece durante ese mismo descifrado; entry,
IFUNC y callbacks comparten el guard. No se adelanta ninguna llamada del loader.
La tabla de registros usa delta y cuenta generados/parcheados junto al blob.

Esto cubre llamadas tempranas a esas entradas desde dependencias, `INITFIRST`,
`LD_PRELOAD` y auditores en los fixtures ET_EXEC/PIE del host. No prueba IBT/SHSTK
habilitados en hardware: solo la conservación de ENDBR y la estructura de calls/ret.
**No** intercepta llamadas arbitrarias desde dependencias, auditores,
`LD_PRELOAD` o resolutores externos a funciones normales del principal antes
del primer gate si evitan esas entradas (p. ej. punteros al interior, símbolos
NOTYPE u otras direcciones calculadas). Tampoco preserva inspecciones del código
antes del descifrado ni soporta ejecución concurrente/reentrante durante él.
Incluso preinit no precede a todas las actividades del loader:
las relocaciones y `DF_1_INITFIRST` pueden ejecutarse antes. Se mantiene ese
límite de soporte; véase [orden de inicialización glibc](https://github.com/bminor/glibc/blob/master/elf/dl-init.c).
En el host probado, una DSO que reubica un puntero a un IFUNC del principal PIE
es rechazada por glibc como dependencia circular en el original; no se presenta
ese patrón como soporte demostrado. Sí se prueban IFUNC locales en PIE y
referencias desde DSO al IFUNC de un principal `ET_EXEC` con original funcional.

### PIE estático autorrelocante

Se admite `ET_DYN` con un único `PT_DYNAMIC` y sin `PT_INTERP`, con los mismos
límites de metadatos, símbolos, hashes (incluido GNU hash vacío), RELR y región.
No se admite este camino para `ET_EXEC` con tabla dinámica. Se rechazan
`DT_NEEDED`, `DT_SONAME`, `DT_RPATH` y `DT_RUNPATH`: no se intenta cargar ni
resolver dependencias externas. REL, TEXTREL y etiquetas/flags
desconocidos siguen rechazados.

El kernel entra directamente en el stub, sin intérprete que ejecute callbacks.
El stub usa únicamente código/datos propios sin relocaciones: imprime, descifra,
restaura RX y salta al entry original. Solo entonces el arranque autorrelocante
aplica las relocaciones y llama a sus resolutores e inicializadores. No se
aplican relocaciones en el empaquetador ni se altera auxv, GOT o tablas dinámicas.
Preinit también se valida y admite: se ejecuta tras el descifrado en el arranque
original, por lo que no necesita wrappers ni cambios de sus punteros.
Los deltas del stub siguen cancelando la base de carga común.

El subconjunto RELA estático se limita a `NONE`, `RELATIVE` e `IRELATIVE`, con
índice de símbolo cero para estas dos últimas y destinos completos de 8 bytes
en cargas escribibles no ejecutables. En PLT solo se admite `NONE`/`IRELATIVE`.
El prefijo `DT_RELACOUNT` sigue exigiendo `RELATIVE`. El addend de `IRELATIVE`
debe ser no negativo y apuntar a bytes respaldados por archivo en una carga RX
no escribible. Un IFUNC definido en dynsym debe tener también su entry en RX.
No se inspecciona el cuerpo ni el grafo de llamadas de los resolutores; pueden
usar el texto seleccionado porque ya se ha descifrado. Con intérprete se usan
los wrappers de la sección anterior; sin intérprete el entry descifra primero.

La evidencia corresponde al arranque glibc del host Linux x86-64, no a cualquier
autorrelocador. En las fuentes consultadas, glibc obtiene su base a partir de
`__ehdr_start` y la carga original con offset cero, y encuentra su tabla dinámica
mediante `_DYNAMIC`. La tabla de program headers reubicada conserva esas cargas
y `PT_DYNAMIC`; la creación de `PT_PHDR` no sustituye su dirección de cabecera.
Referencias: [autorrelocación glibc](https://github.com/bminor/glibc/blob/master/elf/dl-reloc-static-pie.c)
y [ABI x86-64 glibc](https://github.com/bminor/glibc/blob/master/sysdeps/x86_64/dl-machine.h).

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
coincidir. Todos los símbolos recorridos se validan, incluidos los resolutores
IFUNC propios y sus campos redirigidos.

**Caso GNU hash vacío:** no proporciona el total de símbolos importados. Sin
SysV ni `DT_SYMTABSZ`, solo se soporta el layout donde `DT_STRTAB > DT_SYMTAB`
y la distancia es múltiplo exacto de `sizeof(Elf64_Sym)`; ese intervalo acota
el recorrido. Alternativamente se admite la etiqueta gABI
[`DT_SYMTABSZ`](https://gabi.xinuos.com/elf/08-dynamic.html#dynamic-section),
si es única, no nula y múltiplo de 24: da un tamaño explícito sin imponer orden
entre dynsym y dynstr. La tabla debe estar respaldada íntegramente, no solaparse
con dynstr y superar las demás comprobaciones. Si existen hash SysV, GNU no vacío
o sección dynsym se exige que sus cuentas/tamaños coincidan; con GNU vacío se
rechaza un `symoffset` mayor que la cuenta indicada. La etiqueta no permite
prescindir de todos los hashes en la implementación actual. Un tamaño explícito
manipulado sin sección ni hash que lo contradiga no se puede certificar como la
cuenta real: estas validaciones no son una verificación ELF completa. No se
inventa una cuenta hasta el final de la carga; sin tamaño explícito permanece la
restricción de layout, que no es una regla general de todos los ELF.

Se acotan la tabla completa `DT_VERSYM` y las listas `DT_VERNEED`/`DT_VERDEF` y
sus auxiliares, con progreso hacia delante, presupuesto global ligado al archivo,
versiones de formato, nombres y límites de índices. Las tablas RELA/RELR y los
arrays preinit/init/fini siguen validados por sus tamaños y segmentos. Estas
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
| `entry_records_delta` | 8 bytes | Delta desde el stub a los registros de restauración de puertas in situ. |
| `entry_records_count` | 8 bytes | Número de registros de restauración (cero si no hay entradas exportadas protegidas). |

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

La misma generación obtiene `decrypt_once`, principio/tamaño de la plantilla de
callbacks y sus campos `callback_gate_delta`/`callback_target_delta`. Valida que
plantilla, gate y campos estén dentro del blob y que los parches no se solapen.
Cada copia recibe dos deltas virtuales con signo desde su propio comienzo al
gate compartido y al callback original. No se copian offsets ASM a mano en C.

## Páginas, permisos y errores

El stub actual asume páginas de 4096 bytes, cambia temporalmente todas las
páginas que cubren la región a RWX y después las deja RX. Para esta primera
integración se aceptan únicamente rangos cuyas páginas puedan restaurarse
íntegramente a RX sin cambiar los permisos requeridos por otros datos o
mapeos; se rechazan los casos que compartan páginas con datos que deban ser
escribibles o tengan otros permisos incompatibles. El empaquetador debe
verificar también el rango redondeado a páginas y sus desbordamientos. Soportar
otros tamaños de página o permisos originales requiere ampliar el diseño.

La primera ejecución también cambia temporalmente a RWX la página del guard en
la nueva carga y la restaura a RX. Al ser una página de la carga RX añadida no
comparte permisos con los datos originales. Las siguientes llamadas no cambian
permisos, no imprimen ni repiten el descifrado.

Si falla cualquiera de los cuatro `mprotect`, el stub termina con código 1 y no
salta al entry original; tampoco descifra si falla el primero. El stub rechaza
longitudes inválidas y desbordamientos del rango redondeado a páginas. Ignora
los errores de `write`: el mensaje es informativo. Estas políticas se prueban
de forma aislada; aún no garantizan la seguridad del flujo integrado.

## Responsabilidades y validación

- **Empaquetador/inserter:** valida ELF, región, límites, páginas y direcciones;
  genera y muestra la clave; cifra el prefijo; inserta el blob real en un
   segmento cargable ejecutable; parchea los cuatro campos y, cuando corresponde,
   los deltas de wrappers y campos de callbacks validados; conserva el entry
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
