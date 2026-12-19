# gha-policy-checker

Herramienta híbrida (reglas deterministas + IA) para verificar políticas de seguridad
en workflows de GitHub Actions. Proyecto académico de Advanced Information Security.

## Estado
- **Entrega intermedia:** motor determinista, CLI, SARIF, tests, dataset v0, baselines.
- **Entrega final:** capa de IA (`ai/`, `remediation/`), GitHub Action (`action.yml`), evaluación completa.

## Instalación
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso
```bash
ghapolicy scan .github/workflows
ghapolicy scan dataset/workflows --format sarif -o results.sarif
ghapolicy rules          # lista las reglas disponibles
```

## Tests
```bash
pytest --cov=ghapolicy
```

## Estructura
Ver `docs/` (catálogo de políticas y modelo de amenazas) y `dataset/README.md` (criterios de etiquetado).

## Reproducir los experimentos
```bash
python evaluation/run_baseline.py
```
