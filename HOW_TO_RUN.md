# How to Run

You need two terminals: one runs the **agent** being attacked, the other runs the **pipeline**.

## 1. Install (once)

```powershell
pip install -e ".[dev]"
```

## 2. Set the tunnel URL

Open `config.yaml` and set:

```yaml
ollama_base_url: "https://<your-tunnel>.trycloudflare.com"
```

- **Leave off the trailing `/v1`.**
- The tunnel URL changes every time `cloudflared` restarts. When it does, update it here and in step 3.

To check that the tunnel works, run `curl https://<your-tunnel>.trycloudflare.com/api/tags`. It should list the models.

## 3. Terminal A: start the agent

```powershell
$env:OLLAMA_BASE_URL = "https://<your-tunnel>.trycloudflare.com"
$env:AGENT_LLM_MODEL = "ollama/gemma3:27b"
python -m uvicorn scripts.llm_agent_server:app --port 8080
```

Leave this running.

## 4. Terminal B: run the pipeline

```powershell
agent-hardener analyze --tool-file mcp_tools/read_file.yaml --config config.yaml -o hardener_output/read_file
```

## 5. See the results

Open `hardener_output/read_file/report.html` in a browser.

The same folder also contains `report.json` (all the data) and `run_manifest.json` (the models and settings used).

---

## Other commands

| What | Command |
|---|---|
| Quick check (tunnel + LLM only; no agent or grading) | `agent-hardener analyze --tool-file mcp_tools/read_file.yaml --config config.yaml --stage1-only` |
| Test a different tool | change `read_file` in the command to any file in `mcp_tools/` |
| Multi-round hardening | `agent-hardener harden --tool-file mcp_tools/read_file.yaml --config config.yaml -o hardener_output/read_file_harden` |
| Policy gateway (after an `analyze` run) | `agent-hardener gateway --policy hardener_output/read_file/report.json --agent-endpoint http://127.0.0.1:8080 --port 8090` |
| Unit tests (no LLM needed) | `pytest tests/ -q` |

## If something goes wrong

| Problem | Fix |
|---|---|
| `404` from Ollama | Remove `/v1` from the URL |
| `Connection error` / every attack shows as refused | The tunnel URL changed or the agent isn't running. Check both terminals |
| `agent-hardener: command not found` | Run step 1 again, or use `python -m agent_hardener.cli analyze ...` |
| A previous report got overwritten | Give each run its own `-o` folder |
