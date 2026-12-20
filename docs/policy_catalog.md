# Catálogo de políticas

| ID | Política | Severidad | Determinista / Semántica | Estado |
|---|---|---|---|---|
| GHA001 | Acciones fijadas a SHA de commit | Alta | Determinista | Implementada |
| GHA002 | `permissions:` explícito y mínimo | Alta | Determinista | Implementada |
| GHA003 | Inyección de scripts (`${{ github.event.* }}` en `run:`) | Crítica | Mixta | Pendiente |
| GHA004 | `pull_request_target` con checkout del PR | Crítica | Mixta | Pendiente |
| GHA005 | `secrets: inherit` innecesario | Media | Determinista | Pendiente |
| GHA006 | Runners self-hosted en repos públicos | Media | Determinista | Pendiente |

## Plantilla por política
- **Riesgo:** …
- **Ejemplo vulnerable:** …
- **Ejemplo corregido:** …
- **Referencias:** …
