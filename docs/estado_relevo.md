# Estado para continuar el mandatory

## Situación de la rama

- Rama local: `test/5-mandatory-acceptance`.
- Último commit de la rama al preparar este relevo: `74ffcd4`.
- Hay modificaciones y archivos nuevos **sin commit**. No estarán disponibles
  en el remoto hasta que se incluyan expresamente en un commit y se publiquen.
- No se ha abierto una PR con los cambios locales ni se han integrado en `main`.

## Verificación

- `make -j4 all test`: completado correctamente en este entorno sobre el árbol
  de trabajo actual. Incluye las pruebas nuevas enumeradas en `test-inserter`.
- `git diff --check`: sin errores en los archivos seguidos por Git. No comprueba
  los archivos nuevos sin seguimiento.
- Las pruebas experimentales no forman parte de `make test`. Su estado y sus
  límites se recogen en `docs/revision_mandatory.md`; la última ampliación de
  `tests/probe_interp_btea.py` no se ha ejecutado.

## Pendiente antes de integrar

1. Revisar el diff y los archivos nuevos, distinguiendo código de producción,
   pruebas y experimentos. No incluir accidentalmente `tests/__pycache__/`.
2. Decidir qué cambios deben formar parte de la PR y verificar ese conjunto.
3. Documentar las limitaciones sin presentar los resultados de la suite como
   certificación de compatibilidad completa.
4. Preparar el commit y publicar la rama; después abrir la PR hacia `main`.

El subject pide preservar la ejecución del original. Siguen documentados casos
de rechazo o fallos de ejecución en `docs/revision_mandatory.md`; por ello no se
ha declarado terminado el mandatory.
