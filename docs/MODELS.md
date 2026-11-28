# Modèles locaux (open-weight) — Ollama & vLLM

SYNDRAKON est conçu pour tourner **entièrement en local**. C'est le point crucial d'une
plateforme offensive auto-hébergée : dès qu'un agent envoie une IP, un nom d'hôte, un
identifiant ou un chemin interne à une API cloud, des informations sensibles sur
l'infrastructure cible quittent votre périmètre. Ici, rien ne sort.

## Quel backend ?

| | **vLLM** | **Ollama** |
|---|---|---|
| Cible | serveur GPU, débit élevé, prod | poste/station, mise en route rapide |
| API | OpenAI-compatible (`/v1`) | API native Ollama |
| Idéal pour | 70B+ en tensor-parallel | 8B–70B quantifiés |
| Rôle recommandé | **primaire** | **repli** chaud |

SYNDRAKON peut chaîner les deux (`fallback`) : si vLLM est injoignable, Ollama prend le relais.

## vLLM (primaire)

```bash
pip install vllm
python -m vllm.entrypoints.openai.api_server \
  --model Qwen/Qwen2.5-72B-Instruct \
  --host 127.0.0.1 --port 8000 \
  --max-model-len 32768 \
  --tensor-parallel-size 4           # = nombre de GPU
# option : --api-key VOTRE_CLE   (mettre la même dans model.api_key)
```

```yaml
model:
  provider: vllm
  model:    Qwen2.5-72B-Instruct
  base_url: http://127.0.0.1:8000
```

## Ollama (repli / léger)

```bash
# installez Ollama puis :
ollama pull qwen2.5:72b        # ou llama3.1:70b, deepseek-r1:70b…
ollama serve                   # écoute sur :11434
```

```yaml
model:
  provider: ollama
  model:    qwen2.5:72b
  base_url: http://127.0.0.1:11434
```

## Choisir un modèle

Un raisonnement multi-étapes de qualité compte énormément en pentest agentique. Repères :

- **Fort / prod :** Qwen2.5-72B-Instruct, Llama-3.1-70B, DeepSeek-R1-70B.
- **Milieu :** Qwen2.5-32B, Mixtral-8x22B.
- **Léger / labo :** Qwen2.5-14B, Llama-3.1-8B (qualité en baisse sur les chaînes longues).

Attendez-vous à des résultats inférieurs aux grands modèles commerciaux, et prévoyez le **VRAM**
nécessaire (un 70B non quantifié ≈ 2×35–40 Go ; quantifié AWQ/GGUF, nettement moins).

## Contrôle

```bash
syndrakon check    # affiche provider, modèle, et "healthy=True/False"
```

Les adaptateurs qui lancent leurs propres appels LLM (Strix, ARTEMIS, ARTEX, RedAmon) reçoivent
automatiquement l'endpoint local OpenAI-compatible via leur configuration.
