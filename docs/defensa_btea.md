# Elección de BTEA y límites del ejercicio

El nombre `btea` en [el código C](../src/encryption/btea.c) corresponde a
Corrected Block TEA (XXTEA). El proyecto usa una clave de 128 bits y trabaja
con palabras de 32 bits. Se eligió por su tamaño reducido y porque permite
tratar una región de longitud variable como un bloque. Las operaciones
enteras se pueden comparar entre las implementaciones C y ASM.

El capítulo V pide justificar la complejidad del algoritmo. A diferencia de
una rotación fija, la transformación de una palabra depende de otras palabras
del bloque y de la clave a lo largo de varias pasadas. El coste es que se
recorre el bloque varias veces. Además, la implementación necesita al menos
dos palabras completas y deja sin transformar hasta tres bytes finales.

## Qué demuestran las pruebas

`test-stub` comprueba la recuperación del bloque original en los tamaños
ensayados y la ida y vuelta en C. La coincidencia entre implementaciones
aporta evidencia de corrección funcional. No aporta una garantía de seguridad
ni sustituye una validación con vectores independientes.

El enunciado exige mostrar la clave y la salida también la contiene. Quien
reciba el ejecutable tiene acceso a ella. El ejercicio no garantiza
confidencialidad frente a ese destinatario ni autentica la integridad del
contenido. Una clave aleatoria nueva en cada ejecución no cambia esos límites.

Véanse el [contrato de integración](contrato_integracion.md) y la
[revisión del mandatory](revision_mandatory.md).
