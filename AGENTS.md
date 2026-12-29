# NullPDF — Reglas Estrictas y Definition of Done

Este proyecto implementa **NullPDF (v1.0)**, un censurador destructivo y verificable de PDFs, 100% local/offline y Open Source.

## Reglas obligatorias

1. **Sin OCR, sin IA/LLM en la nube, sin telemetría ni sincronización online en v1.0.**
2. **Licencias de dependencias 100% permisivas:** PROHIBIDO usar dependencias AGPL como `PyMuPDF`/`fitz`. (La licencia propia del repositorio NullPDF es GNU AGPLv3 según elección explícita del usuario.)
3. **Sin datos personales reales ni PDFs privados en el repositorio.** Todos los PDFs de prueba deben generarse programáticamente con `reportlab` y `pikepdf`.
4. **TDD adversario:** ninguna fase se considera terminada hasta que `uv run pytest` pase al 100%, incluyendo los tests que intentan romper la censura.
5. **Commits atómicos y descriptivos por fase**, trabajando en `main` (sin publicar releases públicos).
6. **Nunca modificar el PDF original in-place**; siempre generar un archivo de salida nuevo.
7. **Privacidad por defecto:** el PDF censurado debe salir 100% anónimo sin ninguna huella ni metadato de NullPDF salvo que el usuario pase explícitamente `--attest`.
8. **Plugins de usuario:** nunca cargar código Python externo automáticamente; solo cuando se pase el flag explícito `--plugin <ruta.py>`.
9. **Servidor UI estrictamente local:** `127.0.0.1` en puerto efímero, cero llamadas externas.
