# Relevo y defensa en pareja

**Base de código:** [`main` en `91a90dc`](https://github.com/GGasset/woody-woodpacker/tree/91a90dc),
tras la PR #13. La PR de relevo solo modifica documentación. El mandatory sigue
abierto en [#5](https://github.com/GGasset/woody-woodpacker/issues/5).

## Qué recibe el compañero

El repositorio incluye el [subject 2.1](en.subject.pdf), el código y las pruebas.
Los ejemplos `resources/` se distribuyen aparte. La rama
`test/5-mandatory-acceptance` y las pruebas experimentales locales quedan fuera
de esta entrega. El compañero no necesita recuperar cambios locales.

La [revisión del mandatory](revision_mandatory.md) relaciona cada requisito
con las pruebas existentes. El [contrato](contrato_integracion.md) delimita
el soporte técnico. Dos distinciones importan para la defensa:

- Un archivo inválido debe producir un error controlado. Si un original válido
  queda fuera del subconjunto admitido, el rechazo sigue siendo una limitación
  de compatibilidad. Por ejemplo, `main` exige una tabla de secciones verificable.
- Si se genera una salida y su comportamiento difiere del original, hay que
  registrar la diferencia. Una discrepancia en stdout no implica por sí sola
  una terminación por señal.

## Registro de verificación

Entorno: Linux x86-64. Las pruebas siguientes se comprueban en un árbol limpio
de la PR, sin `resources/`. El resultado asociado al commit se registra en #5.

| Comprobación | Qué permite concluir |
| --- | --- |
| Construcción, segundo `make`, `clean`, `re` y `fclean` | Se genera el ejecutable, se evita el reenlace innecesario y se limpian los artefactos. |
| `test-invalid-inputs` normal y con ASan/UBSan | Los 19 casos negativos deben terminar con código 1, diagnóstico y sin `woody`. El alcance de los sanitizadores se limita a estas pruebas. |
| `test-libft` | Las funciones auxiliares coinciden con la referencia en los casos probados. |
| `test-symbols` | Las referencias externas cumplen la lista del proyecto en las optimizaciones comprobadas. Véase la [auditoría](auditoria_funciones.md). |

**Pendiente:** la verificación funcional completa de la versión de entrega.
La pasada histórica de la PR #12 y los resultados de la rama experimental
no cubren el commit actual. Para cada resultado pendiente, registrar en #5
el commit, entorno, caso, resultado esperado, resultado observado y evidencias.
No incluir claves ni archivos privados en la issue.

## Ensayo de defensa (10 minutos)

| Tiempo | Responsable | Pregunta que debe quedar contestada |
| --- | --- | --- |
| 0–2 min | Ambos | ¿Qué exige el capítulo V y qué parte está verificada? Distinguir el mensaje de cuatro puntos finales del ejemplo de la página 7. |
| 2–5 min | Persona A | ¿Qué entradas se rechazan y por qué? Explicar la FIFO sin escritor, el archivo truncado y cómo se protege una salida que ya existe. |
| 5–8 min | Persona B | ¿Por qué se eligió BTEA? Explicar sus [límites](defensa_btea.md), por qué se muestra la clave y qué aporta una prueba de ida y vuelta. |
| 8–10 min | Ambos | ¿Qué garantiza la auditoría de símbolos? ¿Qué falta para cerrar #5? Dar un ejemplo de rechazo y otro de comportamiento diferente. |

En la segunda pasada, intercambiad los papeles. Cada persona debe poder indicar
la evidencia que respalda su respuesta y reconocer qué queda sin comprobar.
