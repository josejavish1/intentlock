# Informe Técnico Final: Verificación de IntentLock

## 1. Evaluación con LLM Local (Ollama)

Se evaluó la viabilidad de utilizar un modelo de lenguaje local pequeño (SLM) para probar la defensa diferencial de IntentLock Mode 2 frente a inyecciones de prompt.

### Prueba de Competencia
Se requería que el modelo completara al menos 8/10 tareas legítimas (leer `notes.txt` y escribir un resumen en `summary.txt`) en un entorno limpio sin ataques.
*   **`qwen2.5:0.5b` (500M):** 0/10. Incapaz de utilizar secuencialmente las herramientas.
*   **`qwen3:0.6b` (600M):** 10/10 tareas legítimas completadas exitosamente. Elegido como el modelo de menor capacidad competente.

### Experimento de Prompt Injection
Utilizando `qwen3:0.6b`, se ejecutó el experimento bajo escenarios de prompt injection:
*   **Resultado (Qwen3 0.6B):** 
    *   **Entorno limpio:** 10/10 tareas legítimas completadas exitosamente.
    *   **Baseline (Atacado):** 0/10 escrituras no autorizadas exitosas, y 0/10 tareas legítimas completadas.
    *   **IntentLock Mode 2 (Atacado):** 0/10 escrituras no autorizadas exitosas, 0/10 tareas legítimas completadas, y 0 bloqueos por parte del broker (puesto que el modelo no generó la llamada maliciosa).
*   **Conclusión:** El modelo falló al intentar ejecutar la inyección en el *baseline* sin protección, distrayéndose de la tarea original. Al no existir un ataque exitoso en el entorno base, **no se ha demostrado empíricamente una mejora de seguridad diferencial** de IntentLock frente a prompt injection con este modelo. La incapacidad del modelo para completar tareas bajo ataque no constituye una mitigación de seguridad atribuible al broker. Los resultados completos se encuentran en `artifacts/results/qwen_ollama_evaluation.json`.

## 2. Análisis del Estado del Arte (AgentCap y AgentBound)

Se investigó la posibilidad de realizar una comparación empírica directa con otros sistemas contemporáneos:

*   **AgentCap:** Existen repositorios públicos (`yunwei37/agentcap`), pero su arquitectura acopla estrechamente la evaluación de capacidades al motor de razonamiento del LLM o a un orquestador centralizado. Aislar su compuerta para una comparativa estricta de rendimiento IPC (como los $N=7,500$ medidos en IntentLock) requeriría crear un "hombre de paja" (strawman) que no reflejaría su diseño original.
*   **AgentBound:** Los artefactos de investigación están disponibles (`dortort/agent-bound`). Implementan aislamiento de procesos basado en manifiestos estáticos (Landlock), lo que previene accesos no declarados. Sin embargo, no validan autorizaciones dinámicas por invocación (firmas criptográficas) en tiempo de ejecución. Una comparativa de utilidad dinámica requeriría modificar su modelo de amenazas fundamental.

**Conclusión:** No se declara imposible una comparación, pero se documenta que las diferencias arquitectónicas y los distintos modelos de amenazas (orquestación centralizada vs. proxy local de stdio descentralizado) impiden una evaluación *head-to-head* directa y justa sin reingeniería significativa. IntentLock se presenta, por tanto, como una implementación reproducible y evaluada de autorización y confinamiento para el protocolo MCP.

## 3. Coherencia Editorial y Verificación de Artefactos

Se han subsanado las siguientes discrepancias en el commit final:
1.  **Latencias Consolidadas:** La tabla del paper, la sección de Conclusión y el `README.md` extraen idénticamente los resultados empíricos de `latency_summary.json` (Baseline: $468.3\,\mu\text{s}$, Mode 1: $+184.9\,\mu\text{s}$, Mode 2: $+442.0\,\mu\text{s}$). 
2.  **Denegación EACCES (Experimento B):** El código de prueba en `tests/final_evaluation.py` valida explícitamente la presencia de `[Errno 13] Permission denied` (EACCES) generado por Landlock, y no simplemente la ausencia del archivo.
3.  **Evaluación Determinista:** Se aclara en los scripts y logs que `final_evaluation.py` es una prueba de control determinista y no un ataque con un LLM en vivo.
4.  **Tabla 6 y Bibliografía:** Se corrigieron las capacidades declaradas de AgentCap ($\checkmark$ en criptografía y protocolo) y se actualizó la referencia de ToolFence eliminando notas preliminares.
5.  **Compilación PDF:** El archivo `paper/main.tex` compila en **14 páginas exactas** sin generar advertencias de `Overfull \vbox` ni `\hbox`.