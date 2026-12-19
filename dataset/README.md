# Dataset de workflows

- `workflows/vulnerable/`: workflows con al menos una violación de política.
- `workflows/safe/`: workflows sin violaciones (necesarios para medir falsos positivos).
- `labels.csv`: ground truth. Una fila por (archivo, regla, línea). Dos etiquetadores
  independientes; calcular Cohen's kappa antes de resolver desacuerdos.

## Criterios de etiquetado
(Completar: qué cuenta como violación de cada política GHAxxx, casos límite, fuentes.)

## Fuentes
Repos públicos (muestreo con la API de GitHub), advisories, ejemplos de laboratorio.
